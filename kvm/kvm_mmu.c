/* SPDX-License-Identifier: GPL-2.0 */
#include <string.h>

#include "kvm_mmu.h"
#include "rings/ring_abi.h"

static uint64_t make_gdt_desc(uint32_t base, uint32_t limit, uint8_t access, uint8_t flags_nibble)
{
    uint64_t desc = 0;
    desc |= (uint64_t)(limit & 0xFFFFU);
    desc |= (uint64_t)(base & 0xFFFFFFU) << 16;
    desc |= (uint64_t)access << 40;
    desc |= (uint64_t)((limit >> 16) & 0x0FU) << 48;
    desc |= (uint64_t)(flags_nibble & 0x0FU) << 52;
    desc |= (uint64_t)((base >> 24) & 0xFFU) << 56;
    return desc;
}

static void init_gdt_and_tss(uint8_t *guest_mem)
{
    uint64_t *gdt = (uint64_t *)(guest_mem + GDT_ADDR);
    struct kvm_tss64 *tss = (struct kvm_tss64 *)(guest_mem + TSS_ADDR);
    uint64_t tss_base = TSS_ADDR;
    uint32_t tss_limit = (uint32_t)(sizeof(struct kvm_tss64) - 1U);

    memset(guest_mem + GDT_ADDR, 0, KVM_PAGE_SIZE);
    memset(guest_mem + IDT_ADDR, 0, KVM_PAGE_SIZE);

    /* 0x00: Null */
    gdt[0] = 0ULL;
    /* 0x08: Ring 0 Code (64-bit, DPL=0, L=1, G=1) */
    gdt[1] = make_gdt_desc(0, 0xFFFFFU, 0x9AU, 0xAU);
    /* 0x10: Ring 0 Data (DPL=0, D/B=1, G=1) */
    gdt[2] = make_gdt_desc(0, 0xFFFFFU, 0x92U, 0xCU);
    /* 0x18 (sel 0x19): Ring 1 Code (64-bit, DPL=1, L=1, G=1) */
    gdt[3] = make_gdt_desc(0, 0xFFFFFU, 0xBAU, 0xAU);
    /* 0x20 (sel 0x21): Ring 1 Data (DPL=1, D/B=1, G=1) */
    gdt[4] = make_gdt_desc(0, 0xFFFFFU, 0xB2U, 0xCU);
    /* 0x28 (sel 0x2A): Ring 2 Code (64-bit, DPL=2, L=1, G=1) */
    gdt[5] = make_gdt_desc(0, 0xFFFFFU, 0xDAU, 0xAU);
    /* 0x30 (sel 0x32): Ring 2 Data (DPL=2, D/B=1, G=1) */
    gdt[6] = make_gdt_desc(0, 0xFFFFFU, 0xD2U, 0xCU);
    /* 0x38 (sel 0x3B): Ring 3 Code (64-bit, DPL=3, L=1, G=1) */
    gdt[7] = make_gdt_desc(0, 0xFFFFFU, 0xFAU, 0xAU);
    /* 0x40 (sel 0x43): Ring 3 Data (DPL=3, D/B=1, G=1) */
    gdt[8] = make_gdt_desc(0, 0xFFFFFU, 0xF2U, 0xCU);
    /* 0x48..0x57 (sel 0x48): 64-bit TSS descriptor (busy=0x8B initially for KVM sregs) */
    gdt[9] = make_gdt_desc((uint32_t)tss_base, tss_limit, 0x8BU, 0x0U);
    gdt[10] = (uint64_t)(tss_base >> 32);
    /* 0x58: USER32_DUMMY_CS (DPL=3 32-bit compatibility CS for STAR[63:48]) */
    gdt[11] = make_gdt_desc(0, 0xFFFFFU, 0xFAU, 0xCU);
    /* 0x60 (sel 0x63): RING3_SYSRET_DS (DPL=3 Data) */
    gdt[12] = make_gdt_desc(0, 0xFFFFFU, 0xF2U, 0xCU);
    /* 0x68 (sel 0x6B): RING3_SYSRET_CS (DPL=3 64-bit Code) */
    gdt[13] = make_gdt_desc(0, 0xFFFFFU, 0xFAU, 0xAU);

    memset(tss, 0, sizeof(*tss));
    tss->rsp0 = RING0_STACK_TOP;
    tss->rsp1 = RING1_STACK_TOP;
    tss->rsp2 = RING2_STACK_TOP;
    tss->ist[0] = RING0_IST1_TOP;
    tss->iomap_base = (uint16_t)sizeof(*tss);
}

static uint64_t l2_page_flags(uint64_t addr)
{
    const uint64_t rw_kern = KVM_PTE_PRESENT | KVM_PTE_WRITABLE | KVM_PTE_NX;
    const uint64_t rx_kern = KVM_PTE_PRESENT;
    const uint64_t rw_user = KVM_PTE_PRESENT | KVM_PTE_WRITABLE | KVM_PTE_USER | KVM_PTE_NX;
    const uint64_t rx_user = KVM_PTE_PRESENT | KVM_PTE_USER;

    /* 0x000000: Unmapped Null Guard */
    if (addr == 0x000000UL)
        return 0ULL;

    /* 0x001000..0x004FFF: L2 Page Tables */
    if (addr >= PML4_ADDR && addr < PML4_ADDR + 4UL * KVM_PAGE_SIZE)
        return rw_kern;

    /* 0x005000..0x006FFF: GDT/TSS + IDT */
    if (addr == GDT_ADDR || addr == IDT_ADDR)
        return rw_kern;

    /* 0x007000: VM_HSAVE_PA, 0x008000: VMCB */
    if (addr == VM_HSAVE_ADDR || addr == VMCB_ADDR)
        return rw_kern;

    /* 0x009000..0x00CFFF: L2->L3 Nested Page Tables */
    if (addr >= NPT_PML4_ADDR && addr < NPT_PML4_ADDR + 4UL * KVM_PAGE_SIZE)
        return rw_kern;

    /* 0x00D000: RING0_PERCPU_ADDR */
    if (addr == RING0_PERCPU_ADDR)
        return rw_kern;

    /* Ring 0: Text 0x010000..0x013FFF, Data 0x014000..0x015FFF, Guard 0x016000,
     * Stack 0x017000..0x018FFF, Guard 0x019000, IST1 Guard 0x01A000, IST1 Stack 0x01B000, Guard 0x01C000 */
    if (addr >= RING0_TEXT_ADDR && addr < RING0_DATA_ADDR)
        return rx_kern;
    if (addr >= RING0_DATA_ADDR && addr < RING0_GUARD_LO)
        return rw_kern;
    if (addr >= RING0_STACK_BOT && addr < RING0_STACK_TOP)
        return rw_kern;
    if (addr >= RING0_IST1_BOT && addr < RING0_IST1_TOP)
        return rw_kern;

    /* Ring 1: Text 0x020000..0x021FFF, Data 0x022000..0x023FFF, Guard 0x024000, Stack 0x025000..0x026FFF, Guard 0x027000 */
    if (addr >= RING1_TEXT_ADDR && addr < RING1_DATA_ADDR)
        return rx_kern;
    if (addr >= RING1_DATA_ADDR && addr < RING1_GUARD_LO)
        return rw_kern;
    if (addr >= RING1_STACK_BOT && addr < RING1_STACK_TOP)
        return rw_kern;

    /* Ring 2: Text 0x030000..0x031FFF, Data 0x032000..0x033FFF, Guard 0x034000, Stack 0x035000..0x036FFF, Guard 0x037000 */
    if (addr >= RING2_TEXT_ADDR && addr < RING2_DATA_ADDR)
        return rx_kern;
    if (addr >= RING2_DATA_ADDR && addr < RING2_GUARD_LO)
        return rw_kern;
    if (addr >= RING2_STACK_BOT && addr < RING2_STACK_TOP)
        return rw_kern;

    /* RingFS Image: 0x040000..0x047FFF (RW-, U=0, NX) */
    if (addr >= RINGFS_BASE_ADDR && addr < RINGFS_BASE_ADDR + 0x8000UL)
        return rw_kern;

    /* Supervisor Staging Area: 0x050000..0x051FFF (RW-, U=0, NX) */
    if (addr >= SUPERVISOR_STAGE_ADDR && addr < SUPERVISOR_STAGE_ADDR + 0x2000UL)
        return rw_kern;

    /* Ring 3: Text 0x060000..0x061FFF (R-X, U=1), Mailbox 0x062000..0x062FFF (RW-, U=1, NX),
     * Guard 0x063000 (P=0), Stack 0x064000..0x065FFF (RW-, U=1, NX), Guard 0x066000 (P=0),
     * Heap 0x067000..0x068FFF (RW-, U=1, NX), Guard 0x069000 (P=0) */
    if (addr >= RING3_TEXT_ADDR && addr < RING3_MAILBOX_ADDR)
        return rx_user;
    if (addr >= RING3_MAILBOX_ADDR && addr < RING3_GUARD_LO)
        return rw_user;
    if (addr >= RING3_STACK_BOT && addr < RING3_STACK_TOP)
        return rw_user;
    if (addr >= RING3_HEAP_ADDR && addr < RING3_HEAP_END)
        return rw_user;

    /* L3 Nested Guest: Text 0x070000..0x070FFF (R-X, U=0), Mailbox 0x071000..0x071FFF (RW-, U=0, NX),
     * Stack 0x072000..0x073FFF (RW-, U=0, NX), AI L3 Payload 0x075000..0x075FFF (RW-, U=0, NX initially) */
    if (addr >= L3_TEXT_ADDR && addr < L3_MAILBOX_ADDR)
        return rx_kern;
    if (addr >= L3_MAILBOX_ADDR && addr < L3_STACK_BOT)
        return rw_kern;
    if (addr >= L3_STACK_BOT && addr < L3_STACK_TOP)
        return rw_kern;
    if (addr == VMM_AI_L3_ADDR)
        return rw_kern;

    /* PMM Pool: 0x080000..0x0FFFFF (128 x 4 KiB frames, RW-, U=0, NX) */
    if (addr >= PMM_POOL_BASE && addr < PMM_POOL_BASE + ((uint64_t)PMM_POOL_FRAMES * KVM_PAGE_SIZE))
        return rw_kern;

    /* VMM_DYN_BASE (0x100000), VMM_AI_EXEC_ADDR (0x102000), and remaining pages start unmapped (P=0) */
    return 0ULL;
}

int kvm_mmu_init_tables(uint8_t *guest_mem, size_t mem_size)
{
    uint64_t *pml4, *pdpt, *pd, *pt;
    uint64_t *npt_pml4, *npt_pdpt, *npt_pd, *npt_pt;
    size_t i;

    if (!guest_mem || mem_size < KVM_GUEST_MEM_SIZE)
        return -1;

    /* L2 4-level identity-mapped page tables covering 2 MiB (512 x 4 KiB) */
    pml4 = (uint64_t *)(guest_mem + PML4_ADDR);
    pdpt = (uint64_t *)(guest_mem + PDPT_ADDR);
    pd = (uint64_t *)(guest_mem + PD_ADDR);
    pt = (uint64_t *)(guest_mem + PT_ADDR);

    memset(pml4, 0, KVM_PAGE_SIZE);
    memset(pdpt, 0, KVM_PAGE_SIZE);
    memset(pd, 0, KVM_PAGE_SIZE);
    memset(pt, 0, KVM_PAGE_SIZE);

    pml4[0] = PDPT_ADDR | KVM_PTE_PRESENT | KVM_PTE_WRITABLE | KVM_PTE_USER;
    pdpt[0] = PD_ADDR | KVM_PTE_PRESENT | KVM_PTE_WRITABLE | KVM_PTE_USER;
    pd[0] = PT_ADDR | KVM_PTE_PRESENT | KVM_PTE_WRITABLE | KVM_PTE_USER;

    for (i = 0; i < 512; ++i) {
        uint64_t addr = (uint64_t)i * KVM_PAGE_SIZE;
        uint64_t flags = l2_page_flags(addr);
        pt[i] = (flags & KVM_PTE_PRESENT) ? (addr | flags) : 0ULL;
    }

    /* L2->L3 4-level Nested Page Tables mapping 0x001000..0x0FFFFF with P|W|U */
    npt_pml4 = (uint64_t *)(guest_mem + NPT_PML4_ADDR);
    npt_pdpt = (uint64_t *)(guest_mem + NPT_PDPT_ADDR);
    npt_pd = (uint64_t *)(guest_mem + NPT_PD_ADDR);
    npt_pt = (uint64_t *)(guest_mem + NPT_PT_ADDR);

    memset(npt_pml4, 0, KVM_PAGE_SIZE);
    memset(npt_pdpt, 0, KVM_PAGE_SIZE);
    memset(npt_pd, 0, KVM_PAGE_SIZE);
    memset(npt_pt, 0, KVM_PAGE_SIZE);

    npt_pml4[0] = NPT_PDPT_ADDR | KVM_PTE_PRESENT | KVM_PTE_WRITABLE | KVM_PTE_USER;
    npt_pdpt[0] = NPT_PD_ADDR | KVM_PTE_PRESENT | KVM_PTE_WRITABLE | KVM_PTE_USER;
    npt_pd[0] = NPT_PT_ADDR | KVM_PTE_PRESENT | KVM_PTE_WRITABLE | KVM_PTE_USER;

    for (i = 1; i < 256; ++i) {
        uint64_t addr = (uint64_t)i * KVM_PAGE_SIZE;
        npt_pt[i] = addr | KVM_PTE_PRESENT | KVM_PTE_WRITABLE | KVM_PTE_USER;
    }

    init_gdt_and_tss(guest_mem);
    return 0;
}

uint64_t kvm_mmu_get_pte(const uint8_t *guest_mem, uint64_t gpa)
{
    size_t idx = (size_t)(gpa / KVM_PAGE_SIZE);
    const uint64_t *pt;
    if (!guest_mem || idx >= 512)
        return 0ULL;
    pt = (const uint64_t *)(guest_mem + PT_ADDR);
    return pt[idx];
}

uint64_t kvm_mmu_get_npt_pte(const uint8_t *guest_mem, uint64_t gpa)
{
    size_t idx = (size_t)(gpa / KVM_PAGE_SIZE);
    const uint64_t *npt_pt;
    if (!guest_mem || idx >= 512)
        return 0ULL;
    npt_pt = (const uint64_t *)(guest_mem + NPT_PT_ADDR);
    return npt_pt[idx];
}
