/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "rings/ring_abi.h"

extern void svm_launch_l3(uint64_t guest_vmcb_pa, uint64_t host_vmcb_pa);
extern void l3_guest_entry(void);
extern uint64_t ring0_pmm_alloc_frame(void);
extern void ring0_pmm_free_frame(uint64_t pa);
extern void ring0_mmu_map_page(uint64_t va, uint64_t pa, uint64_t flags);

#define MSR_EFER           0xC0000080U
#define MSR_KERNEL_GS_BASE 0xC0000102U
#define MSR_VM_CR          0xC0010114U
#define MSR_VM_HSAVE_PA    0xC0010117U

#define EFER_SCE           (1ULL << 0)
#define EFER_SVME          (1ULL << 12)
#define EFER_LME           (1ULL << 8)
#define EFER_LMA           (1ULL << 10)
#define EFER_NXE           (1ULL << 11)

#define CR4_PAE            (1ULL << 5)
#define CR4_PGE            (1ULL << 7)
#define CR0_GUEST_VAL      0x80010033ULL

#define VM_CR_SVMDIS       (1ULL << 4)
#define VMEXIT_VMMCALL     0x81ULL

struct __attribute__((packed)) vmcb_seg {
    uint16_t selector;
    uint16_t attrib;
    uint32_t limit;
    uint64_t base;
};

static inline void cpuid_leaf(uint32_t leaf, uint32_t subleaf,
                              uint32_t *eax, uint32_t *ebx,
                              uint32_t *ecx, uint32_t *edx)
{
    __asm__ volatile("cpuid"
                     : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                     : "a"(leaf), "c"(subleaf));
}

static inline uint64_t rdmsr64(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void wrmsr64(uint32_t msr, uint64_t val)
{
    uint32_t lo = (uint32_t)val;
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi) : "memory");
}

static inline uint64_t svm_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static void zero_page(uint64_t addr)
{
    volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)addr;
    unsigned int i;
    for (i = 0; i < 512U; ++i)
        p[i] = 0ULL;
}

static void write_seg(uint8_t *save, unsigned int off,
                      uint16_t sel, uint16_t attr, uint32_t lim, uint64_t base)
{
    volatile struct vmcb_seg *s = (volatile struct vmcb_seg *)(save + off);
    s->selector = sel;
    s->attrib = attr;
    s->limit = lim;
    s->base = base;
}

void nested_svm_execute(uint64_t receipt_hash, struct nested_l3_telemetry *out)
{
    uint32_t eax, ebx, ecx, edx;
    uint64_t vm_cr, efer, saved_kgs_base;
    uint8_t *vmcb = (uint8_t *)(uintptr_t)VMCB_ADDR;
    uint8_t *save = vmcb + 0x400;
    volatile struct l3_nested_mailbox *l3mb =
        (volatile struct l3_nested_mailbox *)(uintptr_t)L3_MAILBOX_ADDR;
    uint32_t npt_cap = 0U, max_asid = 0U;
    uint64_t t0, t1, exit_code, rip_after;

    out->nested_executed = 0U;
    out->virt_vendor = 0U;
    out->npt_enabled = 0U;
    out->guest_asid = 0U;
    out->vmexit_code = 0ULL;
    out->vmrun_tsc_cycles = 0ULL;
    out->l3_attestation_hash = 0ULL;
    out->l3_rip_after_exit = 0ULL;

    cpuid_leaf(0x80000000U, 0U, &eax, &ebx, &ecx, &edx);
    if (eax < 0x80000001U)
        return;

    cpuid_leaf(0x80000001U, 0U, &eax, &ebx, &ecx, &edx);
    if (!(ecx & (1U << 2)))
        return;

    out->virt_vendor = 1U;

    vm_cr = rdmsr64(MSR_VM_CR);
    if (vm_cr & VM_CR_SVMDIS)
        return;

    cpuid_leaf(0x80000000U, 0U, &eax, &ebx, &ecx, &edx);
    if (eax >= 0x8000000AU) {
        cpuid_leaf(0x8000000AU, 0U, &eax, &ebx, &ecx, &edx);
        max_asid = ebx;
        npt_cap = (edx & 1U) ? 1U : 0U;
    }
    if (max_asid < 2U)
        return;

    efer = rdmsr64(MSR_EFER);
    if (!(efer & EFER_SVME))
        wrmsr64(MSR_EFER, efer | EFER_SVME);

    saved_kgs_base = rdmsr64(MSR_KERNEL_GS_BASE);

    zero_page(VM_HSAVE_ADDR);
    wrmsr64(MSR_VM_HSAVE_PA, VM_HSAVE_ADDR);

    zero_page(VMCB_ADDR);
    zero_page(L3_MAILBOX_ADDR);

    /* VMCB Control Area (offset 0x000) */
    *(volatile uint32_t *)(vmcb + 0x010) = (1U << 0) | (1U << 1); /* VMRUN | VMMCALL */
    *(volatile uint32_t *)(vmcb + 0x058) = 1U;                    /* guest_asid */
    *(volatile uint32_t *)(vmcb + 0x05C) = 1U;                    /* tlb_control = flush ASID */
    if (npt_cap) {
        *(volatile uint64_t *)(vmcb + 0x090) = 1ULL;              /* NP_ENABLE */
        *(volatile uint64_t *)(vmcb + 0x0B0) = NPT_PML4_ADDR;     /* nested_cr3 */
    }

    /* VMCB Save Area (offset 0x400) */
    write_seg(save, 0x000, RING0_DS, 0x0C93U, 0xFFFFFFFFU, 0ULL); /* es */
    write_seg(save, 0x010, RING0_CS, 0x0A9BU, 0xFFFFFFFFU, 0ULL); /* cs */
    write_seg(save, 0x020, RING0_DS, 0x0C93U, 0xFFFFFFFFU, 0ULL); /* ss */
    write_seg(save, 0x030, RING0_DS, 0x0C93U, 0xFFFFFFFFU, 0ULL); /* ds */
    write_seg(save, 0x040, 0U, 0x0093U, 0U, 0ULL);                /* fs */
    write_seg(save, 0x050, 0U, 0x0093U, 0U, 0ULL);                /* gs */
    write_seg(save, 0x060, 0U, 0U, GDT_LIMIT, GDT_ADDR);          /* gdtr */
    write_seg(save, 0x080, 0U, 0U, 0xFFFU, IDT_ADDR);             /* idtr */
    write_seg(save, 0x090, TSS_SEL, 0x008BU, 103U, TSS_ADDR);     /* tr */

    *(volatile uint8_t *)(save + 0x0CB) = 0U;                     /* cpl */
    *(volatile uint64_t *)(save + 0x0D0) = EFER_SVME | EFER_LME | EFER_LMA | EFER_NXE | EFER_SCE;
    *(volatile uint64_t *)(save + 0x148) = CR4_PAE | CR4_PGE;     /* cr4 */
    *(volatile uint64_t *)(save + 0x150) = PML4_ADDR;             /* cr3 */
    *(volatile uint64_t *)(save + 0x158) = CR0_GUEST_VAL;         /* cr0 */
    *(volatile uint64_t *)(save + 0x160) = 0x400ULL;              /* dr7 */
    *(volatile uint64_t *)(save + 0x168) = 0xFFFF0FF0ULL;         /* dr6 */
    *(volatile uint64_t *)(save + 0x170) = 0x2ULL;                /* rflags */
    *(volatile uint64_t *)(save + 0x178) = (uint64_t)(uintptr_t)l3_guest_entry;
    *(volatile uint64_t *)(save + 0x1D8) = L3_STACK_TOP;          /* rsp */
    *(volatile uint64_t *)(save + 0x1F8) = receipt_hash;          /* rax */
    *(volatile uint64_t *)(save + 0x268) = 0x0007040600070406ULL; /* g_pat */

    {
        uint64_t host_vmcb = ring0_pmm_alloc_frame();
        if (!host_vmcb)
            return;
        zero_page(host_vmcb);
        t0 = svm_rdtsc();
        svm_launch_l3(VMCB_ADDR, host_vmcb);
        t1 = svm_rdtsc();
        ring0_pmm_free_frame(host_vmcb);
    }

    /* Restore host KernelGSBase just in case */
    wrmsr64(MSR_KERNEL_GS_BASE, saved_kgs_base);

    exit_code = *(volatile uint64_t *)(vmcb + 0x070);
    rip_after = *(volatile uint64_t *)(save + 0x178);

    out->nested_executed = (exit_code == VMEXIT_VMMCALL && l3mb->executed == 1U) ? 1U : 0U;
    out->virt_vendor = 1U;
    out->npt_enabled = npt_cap;
    out->guest_asid = 1U;
    out->vmexit_code = exit_code;
    out->vmrun_tsc_cycles = t1 - t0;
    out->l3_attestation_hash = l3mb->attestation_hash;
    out->l3_rip_after_exit = rip_after;
}

static void write_u64_le(volatile uint8_t *dst, uint64_t val)
{
    unsigned int i;
    for (i = 0U; i < 8U; ++i) {
        dst[i] = (uint8_t)(val & 0xFFU);
        val >>= 8;
    }
}

void nested_svm_execute_ai(const uint8_t *l3_code, uint32_t l3_code_len,
                             uint64_t rdi_arg, uint64_t rsi_arg,
                             struct ai_exec_telemetry *out)
{
    uint32_t eax, ebx, ecx, edx;
    uint64_t vm_cr, efer, saved_kgs_base, exit_code, host_vmcb;
    uint8_t *vmcb = (uint8_t *)(uintptr_t)VMCB_ADDR;
    uint8_t *save = vmcb + 0x400;
    volatile uint8_t *l3_page = (volatile uint8_t *)(uintptr_t)VMM_AI_L3_ADDR;
    volatile uint8_t *wrap = l3_page + 0xF00UL;
    volatile struct l3_nested_mailbox *l3mb =
        (volatile struct l3_nested_mailbox *)(uintptr_t)L3_MAILBOX_ADDR;
    uint32_t npt_cap = 0U, max_asid = 0U;
    unsigned int i, pos = 0U;

    out->l3_ai_executed = 0U;
    out->l3_vmexit_code = 0U;
    out->l3_ret_rax = 0ULL;

    if (!l3_code || !l3_code_len || l3_code_len > AI_MAX_L3_CODE_BYTES)
        return;

    cpuid_leaf(0x80000000U, 0U, &eax, &ebx, &ecx, &edx);
    if (eax < 0x80000001U)
        return;
    cpuid_leaf(0x80000001U, 0U, &eax, &ebx, &ecx, &edx);
    if (!(ecx & (1U << 2)))
        return;
    vm_cr = rdmsr64(MSR_VM_CR);
    if (vm_cr & VM_CR_SVMDIS)
        return;
    cpuid_leaf(0x80000000U, 0U, &eax, &ebx, &ecx, &edx);
    if (eax >= 0x8000000AU) {
        cpuid_leaf(0x8000000AU, 0U, &eax, &ebx, &ecx, &edx);
        max_asid = ebx;
        npt_cap = (edx & 1U) ? 1U : 0U;
    }
    if (max_asid < 2U)
        return;

    /* Ensure VMM_AI_L3_ADDR is writable before writing payload + wrapper */
    ring0_mmu_map_page(VMM_AI_L3_ADDR, VMM_AI_L3_ADDR, (1ULL << 1) | (1ULL << 63));
    zero_page(VMM_AI_L3_ADDR);
    for (i = 0U; i < l3_code_len; ++i)
        l3_page[i] = l3_code[i];

    /* Build L3 wrapper at VMM_AI_L3_ADDR + 0xF00 (0x075F00) */
    wrap[pos++] = 0x48; wrap[pos++] = 0xBF; /* movabs rdi_arg, %rdi */
    write_u64_le(wrap + pos, rdi_arg);
    pos += 8U;
    wrap[pos++] = 0x48; wrap[pos++] = 0xBE; /* movabs rsi_arg, %rsi */
    write_u64_le(wrap + pos, rsi_arg);
    pos += 8U;
    /* call 0x075000 (RIP after call = 0x075F19, disp = -0x0F19 = 0xFFFFF0E7) */
    wrap[pos++] = 0xE8;
    wrap[pos++] = 0xE7; wrap[pos++] = 0xF0; wrap[pos++] = 0xFF; wrap[pos++] = 0xFF;
    wrap[pos++] = 0x49; wrap[pos++] = 0xB9; /* movabs L3_MAILBOX_ADDR, %r9 */
    write_u64_le(wrap + pos, L3_MAILBOX_ADDR);
    pos += 8U;
    /* movq %rax, 24(%r9) */
    wrap[pos++] = 0x49; wrap[pos++] = 0x89; wrap[pos++] = 0x41; wrap[pos++] = 0x18;
    /* movl $1, 4(%r9) */
    wrap[pos++] = 0x41; wrap[pos++] = 0xC7; wrap[pos++] = 0x41; wrap[pos++] = 0x04;
    wrap[pos++] = 0x01; wrap[pos++] = 0x00; wrap[pos++] = 0x00; wrap[pos++] = 0x00;
    /* vmmcall */
    wrap[pos++] = 0x0F; wrap[pos++] = 0x01; wrap[pos++] = 0xD9;
    /* hlt; jmp .-1 */
    wrap[pos++] = 0xF4; wrap[pos++] = 0xEB; wrap[pos++] = 0xFD;

    /* Remap VMM_AI_L3_ADDR strictly R-X (W=0, NX=0) + INVLPG */
    ring0_mmu_map_page(VMM_AI_L3_ADDR, VMM_AI_L3_ADDR, 0ULL);

    efer = rdmsr64(MSR_EFER);
    if (!(efer & EFER_SVME))
        wrmsr64(MSR_EFER, efer | EFER_SVME);
    saved_kgs_base = rdmsr64(MSR_KERNEL_GS_BASE);

    zero_page(VM_HSAVE_ADDR);
    wrmsr64(MSR_VM_HSAVE_PA, VM_HSAVE_ADDR);
    zero_page(VMCB_ADDR);
    zero_page(L3_MAILBOX_ADDR);

    *(volatile uint32_t *)(vmcb + 0x010) = (1U << 0) | (1U << 1);
    *(volatile uint32_t *)(vmcb + 0x058) = 1U;
    *(volatile uint32_t *)(vmcb + 0x05C) = 1U;
    if (npt_cap) {
        *(volatile uint64_t *)(vmcb + 0x090) = 1ULL;
        *(volatile uint64_t *)(vmcb + 0x0B0) = NPT_PML4_ADDR;
    }

    write_seg(save, 0x000, RING0_DS, 0x0C93U, 0xFFFFFFFFU, 0ULL);
    write_seg(save, 0x010, RING0_CS, 0x0A9BU, 0xFFFFFFFFU, 0ULL);
    write_seg(save, 0x020, RING0_DS, 0x0C93U, 0xFFFFFFFFU, 0ULL);
    write_seg(save, 0x030, RING0_DS, 0x0C93U, 0xFFFFFFFFU, 0ULL);
    write_seg(save, 0x040, 0U, 0x0093U, 0U, 0ULL);
    write_seg(save, 0x050, 0U, 0x0093U, 0U, 0ULL);
    write_seg(save, 0x060, 0U, 0U, GDT_LIMIT, GDT_ADDR);
    write_seg(save, 0x080, 0U, 0U, 0xFFFU, IDT_ADDR);
    write_seg(save, 0x090, TSS_SEL, 0x008BU, 103U, TSS_ADDR);

    *(volatile uint8_t *)(save + 0x0CB) = 0U;
    *(volatile uint64_t *)(save + 0x0D0) = EFER_SVME | EFER_LME | EFER_LMA | EFER_NXE | EFER_SCE;
    *(volatile uint64_t *)(save + 0x148) = CR4_PAE | CR4_PGE;
    *(volatile uint64_t *)(save + 0x150) = PML4_ADDR;
    *(volatile uint64_t *)(save + 0x158) = CR0_GUEST_VAL;
    *(volatile uint64_t *)(save + 0x160) = 0x400ULL;
    *(volatile uint64_t *)(save + 0x168) = 0xFFFF0FF0ULL;
    *(volatile uint64_t *)(save + 0x170) = 0x2ULL;
    *(volatile uint64_t *)(save + 0x178) = VMM_AI_L3_ADDR + 0xF00UL;
    *(volatile uint64_t *)(save + 0x1D8) = L3_STACK_TOP;
    *(volatile uint64_t *)(save + 0x1F8) = rdi_arg;
    *(volatile uint64_t *)(save + 0x268) = 0x0007040600070406ULL;

    host_vmcb = ring0_pmm_alloc_frame();
    if (host_vmcb) {
        zero_page(host_vmcb);
        svm_launch_l3(VMCB_ADDR, host_vmcb);
        ring0_pmm_free_frame(host_vmcb);
    }

    wrmsr64(MSR_KERNEL_GS_BASE, saved_kgs_base);
    ring0_mmu_map_page(VMM_AI_L3_ADDR, VMM_AI_L3_ADDR, (1ULL << 1) | (1ULL << 63));

    exit_code = *(volatile uint64_t *)(vmcb + 0x070);
    out->l3_ai_executed = (exit_code == VMEXIT_VMMCALL && l3mb->executed == 1U) ? 1U : 0U;
    out->l3_vmexit_code = (uint32_t)exit_code;
    out->l3_ret_rax = l3mb->attestation_hash;
}
