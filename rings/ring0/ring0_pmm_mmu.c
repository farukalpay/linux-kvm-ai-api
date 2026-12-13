/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "rings/ring_abi.h"

#define PTE_PRESENT  (1ULL << 0)
#define PTE_WRITABLE (1ULL << 1)
#define PTE_USER     (1ULL << 2)
#define PTE_NX       (1ULL << 63)

struct __attribute__((packed)) ex_table_entry {
    uint64_t fault_rip;
    uint64_t fixup_rip;
};

extern const struct ex_table_entry __start_ex_table[];
extern const struct ex_table_entry __stop_ex_table[];

static uint64_t pmm_bitmap[2]; /* 128 frames */
static uint32_t pmm_free_count = PMM_POOL_FRAMES;
static uint32_t tlb_invlpg_count = 0U;
static uint32_t wp_extable_caught = 0U;

static inline void invlpg_addr(uint64_t va)
{
    __asm__ volatile("invlpg (%0)" : : "r"(va) : "memory");
    tlb_invlpg_count++;
}

void ring0_pmm_init(void)
{
    pmm_bitmap[0] = 0ULL;
    pmm_bitmap[1] = 0ULL;
    pmm_free_count = PMM_POOL_FRAMES;
    tlb_invlpg_count = 0U;
    wp_extable_caught = 0U;
}

uint64_t ring0_pmm_alloc_frame(void)
{
    unsigned int w, b;
    for (w = 0; w < 2U; ++w) {
        if (pmm_bitmap[w] != ~0ULL) {
            for (b = 0; b < 64U; ++b) {
                if (!(pmm_bitmap[w] & (1ULL << b))) {
                    pmm_bitmap[w] |= (1ULL << b);
                    pmm_free_count--;
                    return PMM_POOL_BASE + ((uint64_t)((w * 64U) + b) * 0x1000ULL);
                }
            }
        }
    }
    return 0ULL;
}

void ring0_pmm_free_frame(uint64_t pa)
{
    uint64_t idx;
    if (pa < PMM_POOL_BASE)
        return;
    idx = (pa - PMM_POOL_BASE) >> 12;
    if (idx >= PMM_POOL_FRAMES)
        return;
    if (pmm_bitmap[idx >> 6] & (1ULL << (idx & 63U))) {
        pmm_bitmap[idx >> 6] &= ~(1ULL << (idx & 63U));
        pmm_free_count++;
    }
}

void ring0_mmu_map_page(uint64_t va, uint64_t pa, uint64_t flags)
{
    volatile uint64_t *pt = (volatile uint64_t *)(uintptr_t)PT_ADDR;
    uint64_t idx = va >> 12;
    if (idx >= 512ULL)
        return;
    pt[idx] = (pa & ~0xFFFULL) | flags | PTE_PRESENT;
    invlpg_addr(va);
}

void ring0_mmu_unmap_page(uint64_t va)
{
    volatile uint64_t *pt = (volatile uint64_t *)(uintptr_t)PT_ADDR;
    uint64_t idx = va >> 12;
    if (idx >= 512ULL)
        return;
    pt[idx] = 0ULL;
    invlpg_addr(va);
}

static void ring0_test_wp_write(uint64_t va)
{
    __asm__ volatile(
        "1: movq %0, (%1)\n\t"
        "2:\n\t"
        ".pushsection __ex_table, \"a\"\n\t"
        ".align 8\n\t"
        ".quad 1b, 2b\n\t"
        ".popsection\n\t"
        :
        : "r"(0xCAFEBABEDEADBEEFULL), "r"(va)
        : "memory");
}

uint64_t ring0_try_extable(uint64_t vector, uint64_t error_code, uint64_t rip)
{
    const struct ex_table_entry *e;
    (void)error_code;
    if (vector != 14ULL)
        return 0ULL;
    for (e = __start_ex_table; e < __stop_ex_table; ++e) {
        if (e->fault_rip == rip) {
            wp_extable_caught++;
            return e->fixup_rip;
        }
    }
    return 0ULL;
}

void ring0_pmm_mmu_exercise(void)
{
    uint64_t frame = ring0_pmm_alloc_frame();
    volatile uint64_t *dyn;
    if (!frame)
        return;

    /* 1. Map writable + NX at VMM_DYN_BASE (0x100000) and invlpg */
    ring0_mmu_map_page(VMM_DYN_BASE, frame, PTE_WRITABLE | PTE_NX);
    dyn = (volatile uint64_t *)(uintptr_t)VMM_DYN_BASE;
    *dyn = 0x1122334455667788ULL;

    /* 2. Remap read-only (W=0, NX=1) and invlpg */
    ring0_mmu_map_page(VMM_DYN_BASE, frame, PTE_NX);

    /* 3. Attempt write under CR0.WP=1 -> #PF caught by __ex_table fixup */
    ring0_test_wp_write(VMM_DYN_BASE);

    /* 4. Unmap dynamic page + invlpg, free frame back to PMM */
    ring0_mmu_unmap_page(VMM_DYN_BASE);
    ring0_pmm_free_frame(frame);
}

uint32_t ring0_pmm_get_free_frames(void)
{
    return pmm_free_count;
}

uint32_t ring0_get_invlpg_count(void)
{
    return tlb_invlpg_count;
}

uint32_t ring0_get_wp_extable_caught(void)
{
    return wp_extable_caught;
}
