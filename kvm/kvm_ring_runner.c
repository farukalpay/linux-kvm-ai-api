/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "kvm_mmu.h"
#include "rings/ring_abi.h"
#include "uapi/gate_uapi.h"

#define DEFAULT_FIRMWARE_PATH "build/rings_firmware.bin"
#define MAX_KVM_RUN_EXITS     1024

struct runner_result {
    int exit_reason;
    int faulted;
    uint32_t fault_vector;
    uint32_t fault_error_code;
    uint64_t fault_rip;
    uint64_t fault_cr2;
    struct ring3_mailbox mailbox;
    char error_msg[256];
};

static int load_firmware(const char *path, uint8_t *guest_mem, size_t mem_size)
{
    FILE *f;
    long sz;
    size_t nread;

    f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "Failed to open firmware '%s': %s\n", path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    sz = ftell(f);
    if (sz <= 0 || (uint64_t)sz > (mem_size - RING0_TEXT_ADDR)) {
        fprintf(stderr, "Invalid firmware size %ld\n", sz);
        fclose(f);
        return -1;
    }
    rewind(f);
    nread = fread(guest_mem + RING0_TEXT_ADDR, 1, (size_t)sz, f);
    fclose(f);
    if (nread != (size_t)sz) {
        fprintf(stderr, "Short firmware read\n");
        return -1;
    }
    return 0;
}

static void init_ringfs(uint8_t *guest_mem)
{
    struct ringfs_image *fs = (struct ringfs_image *)(guest_mem + RINGFS_BASE_ADDR);
    memset(fs, 0, sizeof(*fs));
    fs->sb.magic = RINGFS_MAGIC;
    fs->sb.version = 1U;
    fs->sb.inode_count = 1U;
    fs->sb.inode_max = RINGFS_MAX_INODES;
    fs->sb.block_size = 512U;
    fs->sb.blocks_used = 1U;
    fs->sb.blocks_max = 32U;
    fs->sb.tx_seq = 0U;
    fs->sb.fs_flags = 0x7U; /* mounted | writable | quota_enforced */
    fs->sb.journal_head = 0U;
    fs->sb.wal_state = 0U;
    fs->sb.wal_tx_seq = 0U;
    fs->sb.ringfs_data_bitmap[0] = 0x1U; /* block 0 reserved for superblock mirror/boot */

    fs->inodes[0].inode_id = 1U;
    fs->inodes[0].mode = 0600U;
    fs->inodes[0].size_bytes = 512U;
    fs->inodes[0].block_offset = 0U;
    fs->inodes[0].block_count = 1U;
    fs->inodes[0].flags = 1U;
}

static int setup_cpuid(int kvm_fd, int vcpu_fd)
{
    size_t nent = 256;
    size_t sz = sizeof(struct kvm_cpuid2) + nent * sizeof(struct kvm_cpuid_entry2);
    struct kvm_cpuid2 *cpuid = calloc(1, sz);
    int rc;

    if (!cpuid)
        return -1;

    cpuid->nent = (uint32_t)nent;
    if (ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, cpuid) < 0) {
        free(cpuid);
        return -1;
    }

    rc = ioctl(vcpu_fd, KVM_SET_CPUID2, cpuid);
    free(cpuid);
    return rc < 0 ? -1 : 0;
}

static int setup_vcpu_regs(int vcpu_fd)
{
    struct kvm_sregs sregs;
    struct kvm_regs regs;

    if (ioctl(vcpu_fd, KVM_GET_SREGS, &sregs) < 0)
        return -1;

    sregs.cr0 = 0x80010033ULL; /* PE | MP | ET | NE | WP | PG */
    sregs.cr3 = PML4_ADDR;
    sregs.cr4 = 0xA0ULL;       /* PAE | PGE */
    sregs.efer = 0xD00ULL;     /* LME | LMA | NXE */

    memset(&sregs.cs, 0, sizeof(sregs.cs));
    sregs.cs.selector = RING0_CS;
    sregs.cs.limit = 0xFFFFFFFFU;
    sregs.cs.type = 0xB;
    sregs.cs.present = 1;
    sregs.cs.s = 1;
    sregs.cs.l = 1;
    sregs.cs.g = 1;

    memset(&sregs.ds, 0, sizeof(sregs.ds));
    sregs.ds.selector = RING0_DS;
    sregs.ds.limit = 0xFFFFFFFFU;
    sregs.ds.type = 0x3;
    sregs.ds.present = 1;
    sregs.ds.s = 1;
    sregs.ds.db = 1;
    sregs.ds.g = 1;

    sregs.es = sregs.ds;
    sregs.ss = sregs.ds;

    memset(&sregs.fs, 0, sizeof(sregs.fs));
    memset(&sregs.gs, 0, sizeof(sregs.gs));

    memset(&sregs.tr, 0, sizeof(sregs.tr));
    sregs.tr.selector = TSS_SEL;
    sregs.tr.base = TSS_ADDR;
    sregs.tr.limit = (uint32_t)(sizeof(struct kvm_tss64) - 1U);
    sregs.tr.type = 0xB;
    sregs.tr.present = 1;

    memset(&sregs.ldt, 0, sizeof(sregs.ldt));
    sregs.ldt.type = 0x2;

    sregs.gdt.base = GDT_ADDR;
    sregs.gdt.limit = GDT_LIMIT;
    sregs.idt.base = IDT_ADDR;
    sregs.idt.limit = 0xFFFU;

    if (ioctl(vcpu_fd, KVM_SET_SREGS, &sregs) < 0)
        return -1;

    memset(&regs, 0, sizeof(regs));
    regs.rip = RING0_TEXT_ADDR;
    regs.rsp = RING0_STACK_TOP;
    regs.rflags = 0x2ULL;

    if (ioctl(vcpu_fd, KVM_SET_REGS, &regs) < 0)
        return -1;

    return 0;
}

static int run_guest_req(const char *fw_path, uint32_t test_mode, uint32_t op,
                         const uint32_t args[8], const struct ai_exec_request *ai_req,
                         struct runner_result *res)
{
    int kvm_fd = -1, vm_fd = -1, vcpu_fd = -1;
    int api_ver, mmap_size;
    uint8_t *guest_mem = MAP_FAILED;
    struct kvm_run *run = MAP_FAILED;
    struct kvm_userspace_memory_region region;
    struct ring3_mailbox *mb;
    int exits = 0;
    int rc = -1;

    memset(res, 0, sizeof(*res));

    kvm_fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm_fd < 0) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "open /dev/kvm failed: %s", strerror(errno));
        goto out;
    }

    api_ver = ioctl(kvm_fd, KVM_GET_API_VERSION, 0);
    if (api_ver != 12) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "unexpected KVM_API_VERSION=%d", api_ver);
        goto out;
    }

    vm_fd = ioctl(kvm_fd, KVM_CREATE_VM, 0);
    if (vm_fd < 0) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "KVM_CREATE_VM failed: %s", strerror(errno));
        goto out;
    }

    guest_mem = mmap(NULL, KVM_GUEST_MEM_SIZE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guest_mem == MAP_FAILED) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "mmap guest RAM failed: %s", strerror(errno));
        goto out;
    }

    memset(&region, 0, sizeof(region));
    region.slot = 0;
    region.guest_phys_addr = 0;
    region.memory_size = KVM_GUEST_MEM_SIZE;
    region.userspace_addr = (uint64_t)(uintptr_t)guest_mem;
    if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &region) < 0) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "KVM_SET_USER_MEMORY_REGION failed: %s", strerror(errno));
        goto out;
    }

    vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0);
    if (vcpu_fd < 0) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "KVM_CREATE_VCPU failed: %s", strerror(errno));
        goto out;
    }

    if (setup_cpuid(kvm_fd, vcpu_fd) < 0) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "KVM_SET_CPUID2 failed: %s", strerror(errno));
        goto out;
    }

    mmap_size = ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (mmap_size < (int)sizeof(struct kvm_run)) {
        snprintf(res->error_msg, sizeof(res->error_msg), "bad KVM_GET_VCPU_MMAP_SIZE");
        goto out;
    }

    run = mmap(NULL, (size_t)mmap_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd, 0);
    if (run == MAP_FAILED) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "mmap kvm_run failed: %s", strerror(errno));
        goto out;
    }

    if (kvm_mmu_init_tables(guest_mem, KVM_GUEST_MEM_SIZE) < 0) {
        snprintf(res->error_msg, sizeof(res->error_msg), "kvm_mmu_init_tables failed");
        goto out;
    }

    if (load_firmware(fw_path, guest_mem, KVM_GUEST_MEM_SIZE) < 0) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "load_firmware('%s') failed", fw_path);
        goto out;
    }

    init_ringfs(guest_mem);
    memset(guest_mem + SUPERVISOR_STAGE_ADDR, 0, 0x2000U);

    mb = (struct ring3_mailbox *)(guest_mem + RING3_MAILBOX_ADDR);
    memset(mb, 0, KVM_PAGE_SIZE);
    mb->magic = RING3_MAILBOX_MAGIC;
    mb->test_mode = test_mode;
    mb->op = op;
    mb->inode_id = 1U;
    memcpy(mb->args, args, sizeof(mb->args));
    if (ai_req)
        mb->ai_req = *ai_req;

    if (setup_vcpu_regs(vcpu_fd) < 0) {
        snprintf(res->error_msg, sizeof(res->error_msg),
                 "setup_vcpu_regs failed: %s", strerror(errno));
        goto out;
    }

    while (exits++ < MAX_KVM_RUN_EXITS) {
        if (ioctl(vcpu_fd, KVM_RUN, 0) < 0) {
            if (errno == EINTR)
                continue;
            snprintf(res->error_msg, sizeof(res->error_msg),
                     "KVM_RUN failed: %s", strerror(errno));
            goto out;
        }
        res->exit_reason = (int)run->exit_reason;
        if (run->exit_reason == KVM_EXIT_IO) {
            if (run->io.direction == KVM_EXIT_IO_OUT && run->io.port == KVM_PORT_DONE) {
                rc = 0;
                break;
            }
            if (run->io.direction == KVM_EXIT_IO_OUT && run->io.port == KVM_PORT_FAULT) {
                res->faulted = 1;
                rc = 0;
                break;
            }
            if (run->io.port == KVM_PORT_DIAG)
                continue;
        } else if (run->exit_reason == KVM_EXIT_HLT) {
            rc = 0;
            break;
        } else if (run->exit_reason == KVM_EXIT_SHUTDOWN) {
            snprintf(res->error_msg, sizeof(res->error_msg), "guest triple-fault / shutdown");
            break;
        } else if (run->exit_reason == KVM_EXIT_FAIL_ENTRY) {
            snprintf(res->error_msg, sizeof(res->error_msg),
                     "KVM_EXIT_FAIL_ENTRY reason=0x%llx",
                     (unsigned long long)run->fail_entry.hardware_entry_failure_reason);
            break;
        } else if (run->exit_reason == KVM_EXIT_INTERNAL_ERROR) {
            snprintf(res->error_msg, sizeof(res->error_msg),
                     "KVM_EXIT_INTERNAL_ERROR suberror=0x%x",
                     run->internal.suberror);
            break;
        } else {
            snprintf(res->error_msg, sizeof(res->error_msg),
                     "unexpected KVM exit reason %u", run->exit_reason);
            break;
        }
    }

    memcpy(&res->mailbox, mb, sizeof(res->mailbox));
    res->fault_vector = mb->fault_vector;
    res->fault_error_code = mb->fault_error_code;
    res->fault_rip = mb->fault_rip;
    res->fault_cr2 = mb->fault_cr2;

out:
    if (run != MAP_FAILED)
        munmap(run, (size_t)mmap_size);
    if (guest_mem != MAP_FAILED)
        munmap(guest_mem, KVM_GUEST_MEM_SIZE);
    if (vcpu_fd >= 0)
        close(vcpu_fd);
    if (vm_fd >= 0)
        close(vm_fd);
    if (kvm_fd >= 0)
        close(kvm_fd);
    return rc;
}

static int run_guest(const char *fw_path, uint32_t test_mode, uint32_t op,
                     const uint32_t args[8], struct runner_result *res)
{
    return run_guest_req(fw_path, test_mode, op, args, NULL, res);
}

static int cmd_eval(const char *fw_path, int argc, char **argv)
{
    uint32_t op;
    uint32_t args[8] = {0};
    struct runner_result res;
    const struct ring3_mailbox *mb;
    unsigned int i;
    int rc;
    int hops_ok = 0;
    static const uint32_t expected_hops[7] = {3, 2, 1, 0, 1, 2, 3};

    if (argc < 1) {
        fprintf(stderr, "Usage: kvm_ring_runner eval <op_id> [arg0..arg7]\n");
        return 1;
    }

    op = (uint32_t)strtoul(argv[0], NULL, 0);
    if (op >= DG_OP_COUNT) {
        fprintf(stderr, "Invalid op_id %u (expected 0..%u)\n", op, DG_OP_COUNT - 1U);
        return 1;
    }
    for (i = 1; i < (unsigned int)argc && i <= 8U; ++i)
        args[i - 1U] = (uint32_t)strtoul(argv[i], NULL, 0);

    rc = run_guest(fw_path, RING_TEST_EVAL, op, args, &res);
    mb = &res.mailbox;

    if (rc == 0 && !res.faulted && mb->hop_count == 7U) {
        hops_ok = 1;
        for (i = 0; i < 7U; ++i) {
            if (mb->hops[i].cpl != expected_hops[i]) {
                hops_ok = 0;
                break;
            }
        }
    }

    printf("{\n");
    printf("  \"op\": %u,\n", mb->op);
    printf("  \"status\": %u,\n", mb->status);
    printf("  \"faulted\": %s,\n", res.faulted ? "true" : "false");
    if (res.faulted) {
        printf("  \"fault_vector\": %u,\n", res.fault_vector);
        printf("  \"fault_error_code\": %u,\n", res.fault_error_code);
        printf("  \"fault_rip\": \"0x%" PRIx64 "\",\n", res.fault_rip);
        printf("  \"fault_cr2\": \"0x%" PRIx64 "\",\n", res.fault_cr2);
    }
    printf("  \"cpl_hops\": [");
    for (i = 0; i < mb->hop_count && i < 8U; ++i)
        printf("%s%u", i ? ", " : "", mb->hops[i].cpl);
    printf("],\n");
    printf("  \"hops\": [\n");
    for (i = 0; i < mb->hop_count && i < 8U; ++i) {
        printf("    {\"step\": %u, \"cpl\": %u, \"rsp\": \"0x%" PRIx64 "\", \"tsc\": %" PRIu64 "}%s\n",
               mb->hops[i].step, mb->hops[i].cpl, mb->hops[i].rsp, mb->hops[i].tsc,
               (i + 1U < mb->hop_count && i + 1U < 8U) ? "," : "");
    }
    printf("  ],\n");
    printf("  \"cr3\": \"0x%" PRIx64 "\",\n", mb->cr3_observed);
    printf("  \"c_out\": [%u, %u, %u, %u],\n",
           mb->c_out[0], mb->c_out[1], mb->c_out[2], mb->c_out[3]);
    printf("  \"asm_out\": [%u, %u, %u, %u],\n",
           mb->asm_out[0], mb->asm_out[1], mb->asm_out[2], mb->asm_out[3]);
    printf("  \"asm_parity\": %u,\n", mb->asm_parity);
    printf("  \"ring2_quota_rem\": %u,\n", mb->ring2_quota_rem);
    printf("  \"ringfs_tx_seq\": %u,\n", mb->ringfs_tx_seq);
    printf("  \"ring1_policy_digest\": \"0x%016" PRIx64 "\",\n", mb->ring1_policy_digest);
    printf("  \"ring0_receipt_hash\": \"0x%016" PRIx64 "\",\n", mb->ring0_receipt_hash);
    printf("  \"r0\": {\n");
    printf("    \"cr0\": \"0x%" PRIx64 "\",\n", mb->r0.cr0);
    printf("    \"cr3\": \"0x%" PRIx64 "\",\n", mb->r0.cr3);
    printf("    \"cr4\": \"0x%" PRIx64 "\",\n", mb->r0.cr4);
    printf("    \"efer\": \"0x%" PRIx64 "\",\n", mb->r0.efer);
    printf("    \"gs_percpu_base\": \"0x%" PRIx64 "\",\n", mb->r0.gs_percpu_base);
    printf("    \"ist1_rsp\": \"0x%" PRIx64 "\",\n", mb->r0.ist1_rsp);
    printf("    \"gdtr_limit\": %u,\n", mb->r0.gdtr_limit);
    printf("    \"idtr_limit\": %u,\n", mb->r0.idtr_limit);
    printf("    \"tr_sel\": %u,\n", mb->r0.tr_sel);
    printf("    \"pmm_total_frames\": %u,\n", mb->r0.pmm_total_frames);
    printf("    \"pmm_free_frames\": %u,\n", mb->r0.pmm_free_frames);
    printf("    \"tlb_invlpg_count\": %u,\n", mb->r0.tlb_invlpg_count);
    printf("    \"wp_extable_caught\": %u,\n", mb->r0.wp_extable_caught);
    printf("    \"spinlock_acquires\": %u,\n", mb->r0.spinlock_acquires);
    printf("    \"crc32c_hw_seal\": \"0x%016" PRIx64 "\"\n", mb->r0.crc32c_hw_seal);
    printf("  },\n");
    printf("  \"r1\": {\n");
    printf("    \"cap_id\": %u,\n", mb->r1.cap_id);
    printf("    \"cap_rights\": %u,\n", mb->r1.cap_rights);
    printf("    \"cap_verified\": %u,\n", mb->r1.cap_verified);
    printf("    \"tcb_pid\": %u,\n", mb->r1.tcb_pid);
    printf("    \"tcb_quantum_rem\": %u,\n", mb->r1.tcb_quantum_rem);
    printf("    \"pte_scanned\": %u,\n", mb->r1.pte_scanned);
    printf("    \"pte_wx_violations\": %u,\n", mb->r1.pte_wx_violations);
    printf("    \"pte_guard_pages\": %u,\n", mb->r1.pte_guard_pages);
    printf("    \"mmu_layout_digest\": \"0x%016" PRIx64 "\"\n", mb->r1.mmu_layout_digest);
    printf("  },\n");
    printf("  \"r2\": {\n");
    printf("    \"user_ptr_checked\": %u,\n", mb->r2.user_ptr_checked);
    printf("    \"bcache_hits\": %u,\n", mb->r2.bcache_hits);
    printf("    \"bcache_misses\": %u,\n", mb->r2.bcache_misses);
    printf("    \"bcache_flushes\": %u,\n", mb->r2.bcache_flushes);
    printf("    \"wal_state\": %u,\n", mb->r2.wal_state);
    printf("    \"alloc_block_no\": %u,\n", mb->r2.alloc_block_no);
    printf("    \"block_crc32c\": \"0x%08x\",\n", mb->r2.block_crc32c);
    printf("    \"fsck_ok\": %u\n", mb->r2.fsck_ok);
    printf("  },\n");
    printf("  \"r3\": {\n");
    printf("    \"heap_alloc_bytes\": %u,\n", mb->r3.heap_alloc_bytes);
    printf("    \"heap_canary_ok\": %u,\n", mb->r3.heap_canary_ok);
    printf("    \"open_fds\": %u,\n", mb->r3.open_fds);
    printf("    \"syscall_fast_ok\": %u,\n", mb->r3.syscall_fast_ok);
    printf("    \"syscall_fast_ret\": \"0x%" PRIx64 "\",\n", mb->r3.syscall_fast_ret);
    printf("    \"syscall_fast_tsc\": %" PRIu64 "\n", mb->r3.syscall_fast_tsc);
    printf("  },\n");
    printf("  \"nested_l3\": {\n");
    printf("    \"nested_executed\": %u,\n", mb->nested.nested_executed);
    printf("    \"virt_vendor\": %u,\n", mb->nested.virt_vendor);
    printf("    \"npt_enabled\": %u,\n", mb->nested.npt_enabled);
    printf("    \"guest_asid\": %u,\n", mb->nested.guest_asid);
    printf("    \"vmexit_code\": %" PRIu64 ",\n", mb->nested.vmexit_code);
    printf("    \"vmrun_tsc_cycles\": %" PRIu64 ",\n", mb->nested.vmrun_tsc_cycles);
    printf("    \"l3_attestation_hash\": \"0x%016" PRIx64 "\",\n", mb->nested.l3_attestation_hash);
    printf("    \"l3_rip_after_exit\": \"0x%" PRIx64 "\"\n", mb->nested.l3_rip_after_exit);
    printf("  },\n");
    printf("  \"ai_exec\": {\n");
    printf("    \"executed\": %u,\n", mb->ai_exec.executed);
    printf("    \"escalated_from_cpl\": %u,\n", mb->ai_exec.escalated_from_cpl);
    printf("    \"executed_at_cpl\": %u,\n", mb->ai_exec.executed_at_cpl);
    printf("    \"cap_minted_rights\": %u,\n", mb->ai_exec.cap_minted_rights);
    printf("    \"ret_rax\": \"0x%" PRIx64 "\",\n", mb->ai_exec.ret_rax);
    printf("    \"ret_rdx\": \"0x%" PRIx64 "\",\n", mb->ai_exec.ret_rdx);
    printf("    \"exec_tsc_cycles\": %" PRIu64 ",\n", mb->ai_exec.exec_tsc_cycles);
    printf("    \"exec_va\": \"0x%" PRIx64 "\",\n", mb->ai_exec.exec_va);
    printf("    \"l3_ai_executed\": %u,\n", mb->ai_exec.l3_ai_executed);
    printf("    \"l3_vmexit_code\": %u,\n", mb->ai_exec.l3_vmexit_code);
    printf("    \"l3_ret_rax\": \"0x%" PRIx64 "\"\n", mb->ai_exec.l3_ret_rax);
    printf("  }");
    if (res.error_msg[0] != '\0')
        printf(",\n  \"error\": \"%s\"", res.error_msg);
    printf("\n}\n");

    return (rc == 0 && !res.faulted && hops_ok && mb->asm_parity == 1U) ? 0 : 1;
}

static void print_fault_json(const char *name, const struct runner_result *r, int passed, int trailing_comma)
{
    printf("  \"%s\": {\n", name);
    printf("    \"faulted\": %s,\n", r->faulted ? "true" : "false");
    printf("    \"vector\": %u,\n", r->fault_vector);
    printf("    \"error_code\": %u,\n", r->fault_error_code);
    printf("    \"rip\": \"0x%" PRIx64 "\",\n", r->fault_rip);
    printf("    \"cr2\": \"0x%" PRIx64 "\",\n", r->fault_cr2);
    printf("    \"passed\": %s\n", passed ? "true" : "false");
    printf("  }%s\n", trailing_comma ? "," : "");
}

static int cmd_verify_isolation(const char *fw_path)
{
    uint32_t args[8] = {0};
    struct runner_result r_gp, r_pf, r_priv, r_nx;
    int rc_gp, rc_pf, rc_priv, rc_nx;
    int gp_ok, pf_ok, priv_ok, nx_ok, verified;

    rc_gp = run_guest(fw_path, RING_TEST_ILLEGAL_GATE, DG_OP_INFO, args, &r_gp);
    rc_pf = run_guest(fw_path, RING_TEST_ILLEGAL_SUPERVISOR_READ, DG_OP_INFO, args, &r_pf);
    rc_priv = run_guest(fw_path, RING_TEST_PRIVILEGED_INSN, DG_OP_INFO, args, &r_priv);
    rc_nx = run_guest(fw_path, RING_TEST_USER_NX_EXEC, DG_OP_INFO, args, &r_nx);

    gp_ok = (rc_gp == 0 && r_gp.faulted && r_gp.fault_vector == 13U);
    pf_ok = (rc_pf == 0 && r_pf.faulted && r_pf.fault_vector == 14U &&
             r_pf.fault_cr2 == RINGFS_BASE_ADDR);
    priv_ok = (rc_priv == 0 && r_priv.faulted && r_priv.fault_vector == 13U);
    nx_ok = (rc_nx == 0 && r_nx.faulted && r_nx.fault_vector == 14U &&
             r_nx.fault_cr2 == RING3_HEAP_ADDR);
    verified = (gp_ok && pf_ok && priv_ok && nx_ok);

    printf("{\n");
    print_fault_json("illegal_gate", &r_gp, gp_ok, 1);
    print_fault_json("illegal_supervisor_read", &r_pf, pf_ok, 1);
    print_fault_json("privileged_insn", &r_priv, priv_ok, 1);
    print_fault_json("user_nx_exec", &r_nx, nx_ok, 1);
    printf("  \"isolation_verified\": %s\n", verified ? "true" : "false");
    printf("}\n");

    return verified ? 0 : 1;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_hex_bytes(const char *hex, uint8_t *out, size_t max_len, uint32_t *out_len)
{
    size_t len, i;
    if (!hex)
        return -1;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
        hex += 2;
    len = strlen(hex);
    if (len == 0 || (len & 1U) || (len / 2U) > max_len)
        return -1;
    for (i = 0; i < len / 2U; ++i) {
        int hi = hex_nibble(hex[2U * i]);
        int lo = hex_nibble(hex[2U * i + 1U]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = (uint32_t)(len / 2U);
    return 0;
}

static int cmd_exec_ai(const char *fw_path, int argc, char **argv)
{
    uint32_t target_cpl, cap_rights;
    struct ai_exec_request ai_req;
    struct runner_result res;
    const struct ring3_mailbox *mb;
    uint32_t args[8] = {0};
    unsigned int i;
    int rc;

    if (argc < 3) {
        fprintf(stderr,
                "Usage: kvm_ring_runner exec-ai <target_cpl> <cap_rights> <code_hex> [initial_rdi] [initial_rsi] [l3_code_hex]\n");
        return 1;
    }

    target_cpl = (uint32_t)strtoul(argv[0], NULL, 0);
    cap_rights = (uint32_t)strtoul(argv[1], NULL, 0);
    if (target_cpl > 3U) {
        fprintf(stderr, "Invalid target_cpl %u (expected 0..3)\n", target_cpl);
        return 1;
    }

    memset(&ai_req, 0, sizeof(ai_req));
    ai_req.enabled = 1U;
    ai_req.target_cpl = target_cpl;
    ai_req.requested_caps = cap_rights;
    if (parse_hex_bytes(argv[2], ai_req.code, AI_MAX_CODE_BYTES, &ai_req.code_len) < 0) {
        fprintf(stderr, "Invalid code_hex (must be even-length hex <= %u bytes)\n",
                AI_MAX_CODE_BYTES);
        return 1;
    }
    if (argc >= 4)
        ai_req.initial_rdi = strtoull(argv[3], NULL, 0);
    if (argc >= 5)
        ai_req.initial_rsi = strtoull(argv[4], NULL, 0);
    if (argc >= 6 && argv[5][0] != '\0') {
        if (parse_hex_bytes(argv[5], ai_req.l3_code, AI_MAX_L3_CODE_BYTES,
                            &ai_req.l3_code_len) < 0) {
            fprintf(stderr, "Invalid l3_code_hex (must be even-length hex <= %u bytes)\n",
                    AI_MAX_L3_CODE_BYTES);
            return 1;
        }
        ai_req.run_l3_payload = 1U;
    }

    rc = run_guest_req(fw_path, RING_TEST_AI_EXEC, DG_OP_INFO, args, &ai_req, &res);
    mb = &res.mailbox;

    printf("{\n");
    printf("  \"op\": %u,\n", mb->op);
    printf("  \"status\": %u,\n", mb->status);
    printf("  \"faulted\": %s,\n", res.faulted ? "true" : "false");
    if (res.faulted) {
        printf("  \"fault_vector\": %u,\n", res.fault_vector);
        printf("  \"fault_error_code\": %u,\n", res.fault_error_code);
        printf("  \"fault_rip\": \"0x%" PRIx64 "\",\n", res.fault_rip);
        printf("  \"fault_cr2\": \"0x%" PRIx64 "\",\n", res.fault_cr2);
    }
    printf("  \"cpl_hops\": [");
    for (i = 0; i < mb->hop_count && i < 8U; ++i)
        printf("%s%u", i ? ", " : "", mb->hops[i].cpl);
    printf("],\n");
    printf("  \"nested_l3\": {\n");
    printf("    \"nested_executed\": %u,\n", mb->nested.nested_executed);
    printf("    \"virt_vendor\": %u,\n", mb->nested.virt_vendor);
    printf("    \"npt_enabled\": %u,\n", mb->nested.npt_enabled);
    printf("    \"guest_asid\": %u,\n", mb->nested.guest_asid);
    printf("    \"vmexit_code\": %" PRIu64 ",\n", mb->nested.vmexit_code);
    printf("    \"vmrun_tsc_cycles\": %" PRIu64 ",\n", mb->nested.vmrun_tsc_cycles);
    printf("    \"l3_attestation_hash\": \"0x%016" PRIx64 "\",\n", mb->nested.l3_attestation_hash);
    printf("    \"l3_rip_after_exit\": \"0x%" PRIx64 "\"\n", mb->nested.l3_rip_after_exit);
    printf("  },\n");
    printf("  \"ai_exec\": {\n");
    printf("    \"executed\": %u,\n", mb->ai_exec.executed);
    printf("    \"escalated_from_cpl\": %u,\n", mb->ai_exec.escalated_from_cpl);
    printf("    \"executed_at_cpl\": %u,\n", mb->ai_exec.executed_at_cpl);
    printf("    \"cap_minted_rights\": %u,\n", mb->ai_exec.cap_minted_rights);
    printf("    \"ret_rax\": \"0x%" PRIx64 "\",\n", mb->ai_exec.ret_rax);
    printf("    \"ret_rdx\": \"0x%" PRIx64 "\",\n", mb->ai_exec.ret_rdx);
    printf("    \"exec_tsc_cycles\": %" PRIu64 ",\n", mb->ai_exec.exec_tsc_cycles);
    printf("    \"exec_va\": \"0x%" PRIx64 "\",\n", mb->ai_exec.exec_va);
    printf("    \"l3_ai_executed\": %u,\n", mb->ai_exec.l3_ai_executed);
    printf("    \"l3_vmexit_code\": %u,\n", mb->ai_exec.l3_vmexit_code);
    printf("    \"l3_ret_rax\": \"0x%" PRIx64 "\"\n", mb->ai_exec.l3_ret_rax);
    printf("  }");
    if (res.error_msg[0] != '\0')
        printf(",\n  \"error\": \"%s\"", res.error_msg);
    printf("\n}\n");

    return (rc == 0 && !res.faulted && mb->ai_exec.executed == 1U) ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *fw_path = getenv("KVM_RINGS_FIRMWARE");
    int idx = 1;

    if (!fw_path || fw_path[0] == '\0')
        fw_path = DEFAULT_FIRMWARE_PATH;

    while (idx < argc && strcmp(argv[idx], "--firmware") == 0) {
        if (idx + 1 >= argc) {
            fprintf(stderr, "--firmware requires a path\n");
            return 1;
        }
        fw_path = argv[idx + 1];
        idx += 2;
    }

    if (idx >= argc) {
        fprintf(stderr,
                "Usage: %s [--firmware <path>] <eval <op_id> [args...] | verify-isolation | exec-ai <target_cpl> <cap_rights> <code_hex> [rdi] [rsi] [l3_hex]>\n",
                argv[0]);
        return 1;
    }

    if (strcmp(argv[idx], "eval") == 0)
        return cmd_eval(fw_path, argc - (idx + 1), argv + (idx + 1));
    if (strcmp(argv[idx], "verify-isolation") == 0)
        return cmd_verify_isolation(fw_path);
    if (strcmp(argv[idx], "exec-ai") == 0)
        return cmd_exec_ai(fw_path, argc - (idx + 1), argv + (idx + 1));

    fprintf(stderr, "Unknown subcommand: %s\n", argv[idx]);
    return 1;
}
