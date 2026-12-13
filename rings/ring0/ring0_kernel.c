/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "core/decision_gates.h"
#include "rings/ring_abi.h"

#define MSR_EFER           0xC0000080U
#define MSR_STAR           0xC0000081U
#define MSR_LSTAR          0xC0000082U
#define MSR_SFMASK         0xC0000084U
#define MSR_GS_BASE        0xC0000101U
#define MSR_KERNEL_GS_BASE 0xC0000102U

#define RING_OP_INFO             0U
#define RING_OP_NESTED_VIRT_GATE 17U
#define RING_FEAT_SCALAR_V1      (1U << 0)
#define RING_FEAT_ASM_X86_64     (1U << 1)
#define RING_FEAT_EXTENDED_GATES (1U << 4)
#define RING_FEAT_NESTED_VIRT    (1U << 5)

extern void ring0_syscall_entry(void);
extern void ring0_pmm_init(void);
extern void ring0_pmm_mmu_exercise(void);
extern uint64_t ring0_pmm_alloc_frame(void);
extern void ring0_pmm_free_frame(uint64_t pa);
extern void ring0_mmu_map_page(uint64_t va, uint64_t pa, uint64_t flags);
extern void ring0_mmu_unmap_page(uint64_t va);
extern uint32_t ring0_pmm_get_free_frames(void);
extern uint64_t ring0_irqsave_lock(void);
extern void ring0_irqrestore_unlock(uint64_t flags);
extern void ring0_populate_hw_telemetry(struct ring0_hw_telemetry *r0,
                                        uint64_t receipt_hash,
                                        const uint32_t c_out[4]);
extern void ring0_exec_at_cpl(uint64_t code_va, uint64_t trampoline_va,
                              uint32_t target_cpl, uint64_t rdi_arg,
                              uint64_t rsi_arg, struct ai_exec_telemetry *out);
extern void nested_svm_execute(uint64_t receipt_hash, struct nested_l3_telemetry *out);
extern void nested_svm_execute_ai(const uint8_t *l3_code, uint32_t l3_code_len,
                                  uint64_t rdi_arg, uint64_t rsi_arg,
                                  struct ai_exec_telemetry *out);

static inline uint32_t r0_read_cpl(void)
{
    uint16_t cs;
    __asm__ volatile("mov %%cs, %0" : "=r"(cs));
    return (uint32_t)(cs & 3U);
}

static inline uint64_t r0_read_rsp(void)
{
    uint64_t rsp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    return rsp;
}

static inline uint64_t r0_read_cr0(void)
{
    uint64_t cr0;
    __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
    return cr0;
}

static inline uint64_t r0_read_cr3(void)
{
    uint64_t cr3;
    __asm__ volatile("mov %%cr3, %0" : "=r"(cr3));
    return cr3;
}

static inline uint64_t r0_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline uint64_t r0_rdmsr64(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void r0_wrmsr64(uint32_t msr, uint64_t val)
{
    uint32_t lo = (uint32_t)val;
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi) : "memory");
}

void ring0_init_subsystems(void)
{
    volatile uint64_t *percpu = (volatile uint64_t *)(uintptr_t)RING0_PERCPU_ADDR;
    uint64_t efer;

    /* Initialize per-CPU struct for SWAPGS + SYSCALL */
    percpu[0] = RING0_STACK_TOP - 0x800UL;
    percpu[1] = 0ULL;
    percpu[2] = 0ULL;

    r0_wrmsr64(MSR_GS_BASE, 0ULL);
    r0_wrmsr64(MSR_KERNEL_GS_BASE, RING0_PERCPU_ADDR);
    r0_wrmsr64(MSR_STAR,
               ((uint64_t)(USER32_DUMMY_CS | 3U) << 48) | ((uint64_t)RING0_CS << 32));
    r0_wrmsr64(MSR_LSTAR, (uint64_t)(uintptr_t)ring0_syscall_entry);
    r0_wrmsr64(MSR_SFMASK, 0x4700ULL);

    efer = r0_rdmsr64(MSR_EFER);
    r0_wrmsr64(MSR_EFER, efer | 1ULL); /* Enable EFER.SCE */

    ring0_pmm_init();
}

uint64_t ring0_fast_syscall(uint64_t nr, uint64_t arg0)
{
    uint64_t cr0 = r0_read_cr0();
    uint32_t free_frames = ring0_pmm_get_free_frames();
    (void)nr;
    (void)arg0;
    return (cr0 & 0xFFFFULL) | ((uint64_t)free_frames << 32);
}

void ring0_handle_exception(uint64_t vector, uint64_t error_code, uint64_t rip, uint64_t cr2)
{
    volatile struct ring3_mailbox *mb =
        (volatile struct ring3_mailbox *)RING3_MAILBOX_ADDR;

    mb->fault_vector = (uint32_t)vector;
    mb->fault_error_code = (uint32_t)error_code;
    mb->fault_rip = rip;
    mb->fault_cr2 = cr2;
    mb->cr3_observed = r0_read_cr3();
    mb->status = 0xF4010000U | ((uint32_t)vector & 0xFFU);

    __asm__ volatile(
        "mov %0, %%al\n\t"
        "outb %%al, %1\n\t"
        "1: hlt\n\t"
        "jmp 1b\n\t"
        :
        : "r"((uint8_t)vector), "i"(KVM_PORT_FAULT)
        : "al", "memory");
}

void ring0_service(void)
{
    volatile struct ring_supervisor_frame *sf =
        (volatile struct ring_supervisor_frame *)SUPERVISOR_STAGE_ADDR;
    volatile struct ring3_mailbox *mb =
        (volatile struct ring3_mailbox *)RING3_MAILBOX_ADDR;
    uint32_t args_local[8];
    uint32_t c_out[4] = {0U, 0U, 0U, 0U};
    uint32_t asm_out[4] = {0U, 0U, 0U, 0U};
    uint32_t receipt_words[16];
    struct nested_l3_telemetry nested_out;
    struct ring0_hw_telemetry r0_hw;
    uint32_t h, parity = 0U;
    uint64_t receipt_hash, irq_flags;
    int rc_c, rc_asm;
    unsigned int i;

    mb->cr3_observed = r0_read_cr3();

    /* Record hop 3 (CPL=0) */
    h = sf->hop_count;
    if (h < 8U) {
        sf->hops[h].step = h;
        sf->hops[h].cpl = r0_read_cpl();
        sf->hops[h].rsp = r0_read_rsp();
        sf->hops[h].tsc = r0_rdtsc();
        sf->hop_count = h + 1U;
    }

    for (i = 0; i < 8U; ++i)
        args_local[i] = sf->args[i];

    irq_flags = ring0_irqsave_lock();

    /* Exercise PMM alloc/free + dynamic map/unmap + INVLPG + CR0.WP __ex_table trap */
    ring0_pmm_mmu_exercise();

    if (sf->op == RING_OP_INFO) {
        c_out[0] = 2U;
        c_out[1] = RING_OP_NESTED_VIRT_GATE;
        c_out[2] = RING_FEAT_SCALAR_V1 | RING_FEAT_ASM_X86_64 |
                   RING_FEAT_EXTENDED_GATES | RING_FEAT_NESTED_VIRT;
        c_out[3] = r0_read_cpl();
        for (i = 0; i < 4U; ++i)
            asm_out[i] = c_out[i];
        parity = 1U;
    } else {
        rc_c = dg_dispatch_c(sf->op, args_local, c_out);
        rc_asm = dg_dispatch_asm(sf->op, args_local, asm_out);
        if (rc_c == 0 && rc_asm == 0 &&
            c_out[0] == asm_out[0] &&
            c_out[1] == asm_out[1] &&
            c_out[2] == asm_out[2] &&
            c_out[3] == asm_out[3]) {
            parity = 1U;
        }
    }

    for (i = 0; i < 4U; ++i) {
        sf->ring0_c_out[i] = c_out[i];
        sf->ring0_asm_out[i] = asm_out[i];
    }
    sf->ring0_asm_parity = parity;

    receipt_words[0] = sf->op;
    receipt_words[1] = sf->inode_id;
    receipt_words[2] = sf->ringfs_tx_seq;
    receipt_words[3] = parity;
    for (i = 0; i < 8U; ++i)
        receipt_words[4U + i] = args_local[i];
    for (i = 0; i < 4U; ++i)
        receipt_words[12U + i] = c_out[i];

    receipt_hash = dg_fnv1a64_words(receipt_words, 16U);
    sf->ring0_receipt_hash = receipt_hash;

    ring0_populate_hw_telemetry(&r0_hw, receipt_hash, c_out);
    sf->r0 = r0_hw;

    ring0_irqrestore_unlock(irq_flags);

    nested_svm_execute(receipt_hash, &nested_out);
    sf->nested_l3 = nested_out;

    if (sf->ai_req.enabled &&
        sf->ai_req.code_len > 0U &&
        sf->ai_req.code_len <= AI_MAX_CODE_BYTES) {
        uint64_t pa = ring0_pmm_alloc_frame();
        if (pa) {
            struct ai_exec_telemetry ai_out;
            volatile uint8_t *exec_page = (volatile uint8_t *)(uintptr_t)VMM_AI_EXEC_ADDR;
            volatile uint8_t *tramp = exec_page + 0xF00UL;
            uint64_t perm_flags = (sf->ai_req.target_cpl == 3U) ? (1ULL << 2) : 0ULL;
            uint64_t t0, t1;

            ai_out.executed = 0U;
            ai_out.escalated_from_cpl = 3U;
            ai_out.executed_at_cpl = 0U;
            ai_out.cap_minted_rights = sf->ai_exec.cap_minted_rights;
            ai_out.ret_rax = 0ULL;
            ai_out.ret_rdx = 0ULL;
            ai_out.exec_tsc_cycles = 0ULL;
            ai_out.exec_va = VMM_AI_EXEC_ADDR;
            ai_out.l3_ai_executed = 0U;
            ai_out.l3_vmexit_code = 0U;
            ai_out.l3_ret_rax = 0ULL;

            ring0_mmu_map_page(VMM_AI_EXEC_ADDR, pa, (1ULL << 1) | (1ULL << 63) | perm_flags);
            for (i = 0U; i < 4096U; ++i)
                exec_page[i] = 0U;
            for (i = 0U; i < sf->ai_req.code_len; ++i)
                exec_page[i] = sf->ai_req.code[i];

            /* Trampoline at 0x102F00: call 0x102000 (E8 FB F0 FF FF); int $0x9E (CD 9E) */
            tramp[0] = 0xE8U;
            tramp[1] = 0xFBU;
            tramp[2] = 0xF0U;
            tramp[3] = 0xFFU;
            tramp[4] = 0xFFU;
            tramp[5] = 0xCDU;
            tramp[6] = (uint8_t)GATE_VEC_AI_RET;

            /* Remap strictly R-X (W=0, NX=0) + INVLPG */
            ring0_mmu_map_page(VMM_AI_EXEC_ADDR, pa, perm_flags);

            t0 = r0_rdtsc();
            ring0_exec_at_cpl(VMM_AI_EXEC_ADDR,
                              VMM_AI_EXEC_ADDR + 0xF00UL,
                              sf->ai_req.target_cpl,
                              sf->ai_req.initial_rdi,
                              sf->ai_req.initial_rsi,
                              &ai_out);
            t1 = r0_rdtsc();

            ai_out.executed = 1U;
            ai_out.exec_tsc_cycles = t1 - t0;

            ring0_mmu_unmap_page(VMM_AI_EXEC_ADDR);
            ring0_pmm_free_frame(pa);

            if (sf->ai_req.run_l3_payload &&
                sf->ai_req.l3_code_len > 0U &&
                sf->ai_req.l3_code_len <= AI_MAX_L3_CODE_BYTES) {
                uint8_t l3_buf[AI_MAX_L3_CODE_BYTES];
                for (i = 0U; i < sf->ai_req.l3_code_len; ++i)
                    l3_buf[i] = sf->ai_req.l3_code[i];
                nested_svm_execute_ai(l3_buf, sf->ai_req.l3_code_len,
                                      ai_out.ret_rax, sf->ai_req.initial_rsi,
                                      &ai_out);
            }

            sf->ai_exec = ai_out;
        }
    }
}
