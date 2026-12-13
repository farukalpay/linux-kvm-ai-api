/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "core/decision_gates.h"
#include "rings/ring_abi.h"

#define PTE_PRESENT  (1ULL << 0)
#define PTE_WRITABLE (1ULL << 1)
#define PTE_USER     (1ULL << 2)
#define PTE_NX       (1ULL << 63)

struct r1_tcb {
    uint32_t pid;
    uint32_t quantum_rem;
    uint64_t last_enter_tsc;
    uint64_t total_residency_tsc;
};

static struct r1_tcb current_tcb = {
    .pid = 1001U,
    .quantum_rem = 16U,
    .last_enter_tsc = 0ULL,
    .total_residency_tsc = 0ULL,
};

static inline uint64_t r1_sched_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

void ring1_sched_enter(uint32_t *out_pid, uint32_t *out_quantum)
{
    current_tcb.last_enter_tsc = r1_sched_rdtsc();
    if (current_tcb.quantum_rem > 0U)
        current_tcb.quantum_rem--;
    *out_pid = current_tcb.pid;
    *out_quantum = current_tcb.quantum_rem;
}

void ring1_sched_exit(void)
{
    uint64_t now = r1_sched_rdtsc();
    if (now >= current_tcb.last_enter_tsc)
        current_tcb.total_residency_tsc += (now - current_tcb.last_enter_tsc);
}

void ring1_audit_page_tables(struct ring1_exec_telemetry *r1)
{
    const volatile uint64_t *pml4 = (const volatile uint64_t *)(uintptr_t)PML4_ADDR;
    const volatile uint64_t *pdpt;
    const volatile uint64_t *pd;
    const volatile uint64_t *pt;
    uint64_t pml4e, pdpte, pde;
    uint32_t scanned = 0U, wx_violations = 0U, guard_pages = 0U;
    uint64_t digest = 0xcbf29ce484222325ULL;
    unsigned int i;

    r1->pte_scanned = 0U;
    r1->pte_wx_violations = 0U;
    r1->pte_guard_pages = 0U;
    r1->mmu_layout_digest = 0ULL;

    pml4e = pml4[0];
    if (!(pml4e & PTE_PRESENT))
        return;
    pdpt = (const volatile uint64_t *)(uintptr_t)(pml4e & ~0xFFFULL & ~(1ULL << 63));
    pdpte = pdpt[0];
    if (!(pdpte & PTE_PRESENT))
        return;
    pd = (const volatile uint64_t *)(uintptr_t)(pdpte & ~0xFFFULL & ~(1ULL << 63));
    pde = pd[0];
    if (!(pde & PTE_PRESENT))
        return;
    pt = (const volatile uint64_t *)(uintptr_t)(pde & ~0xFFFULL & ~(1ULL << 63));

    for (i = 0; i < 512U; ++i) {
        uint64_t pte = pt[i];
        uint32_t words[2];
        scanned++;
        if (!(pte & PTE_PRESENT)) {
            guard_pages++;
        } else if ((pte & PTE_WRITABLE) && !(pte & PTE_NX)) {
            wx_violations++;
        }
        words[0] = (uint32_t)pte;
        words[1] = (uint32_t)(pte >> 32);
        digest ^= dg_fnv1a64_words(words, 2U);
        digest *= 0x100000001b3ULL;
    }

    r1->pte_scanned = scanned;
    r1->pte_wx_violations = wx_violations;
    r1->pte_guard_pages = guard_pages;
    r1->mmu_layout_digest = digest;
}
