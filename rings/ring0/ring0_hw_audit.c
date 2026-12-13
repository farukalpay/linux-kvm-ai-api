/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "rings/ring_abi.h"

#define MSR_EFER           0xC0000080U
#define MSR_GS_BASE        0xC0000101U
#define MSR_KERNEL_GS_BASE 0xC0000102U

struct ticket_spinlock {
    uint32_t next_ticket;
    uint32_t now_serving;
};

struct __attribute__((packed)) desc_ptr64 {
    uint16_t limit;
    uint64_t base;
};

static struct ticket_spinlock r0_lock = {0U, 0U};
static uint32_t spinlock_acquires = 0U;

extern uint32_t ring0_pmm_get_free_frames(void);
extern uint32_t ring0_get_invlpg_count(void);
extern uint32_t ring0_get_wp_extable_caught(void);

static inline uint64_t r0_read_cr0(void)
{
    uint64_t v;
    __asm__ volatile("mov %%cr0, %0" : "=r"(v));
    return v;
}

static inline uint64_t r0_read_cr3_hw(void)
{
    uint64_t v;
    __asm__ volatile("mov %%cr3, %0" : "=r"(v));
    return v;
}

static inline uint64_t r0_read_cr4(void)
{
    uint64_t v;
    __asm__ volatile("mov %%cr4, %0" : "=r"(v));
    return v;
}

static inline uint64_t r0_rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void r0_cpuid_1(uint32_t *ecx)
{
    uint32_t a = 1U, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(a), "c"(0U));
    *ecx = c;
}

uint64_t ring0_irqsave_lock(void)
{
    uint64_t flags;
    uint32_t my_ticket;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) : : "memory");
    my_ticket = __sync_fetch_and_add(&r0_lock.next_ticket, 1U);
    while (__atomic_load_n(&r0_lock.now_serving, __ATOMIC_ACQUIRE) != my_ticket)
        __asm__ volatile("pause");
    spinlock_acquires++;
    return flags;
}

void ring0_irqrestore_unlock(uint64_t flags)
{
    __atomic_store_n(&r0_lock.now_serving, r0_lock.now_serving + 1U, __ATOMIC_RELEASE);
    if (flags & (1ULL << 9))
        __asm__ volatile("sti" : : : "memory");
}

uint64_t ring0_crc32c_u64_words(const uint64_t *words, unsigned int count)
{
    uint32_t ecx = 0U;
    uint64_t crc = 0xFFFFFFFFULL;
    unsigned int i;

    r0_cpuid_1(&ecx);
    if (ecx & (1U << 20)) {
        for (i = 0; i < count; ++i)
            __asm__ volatile("crc32q %1, %0" : "+r"(crc) : "r"(words[i]));
        return crc ^ 0xFFFFFFFFULL;
    }

    /* Software Castagnoli CRC32C fallback */
    for (i = 0; i < count; ++i) {
        uint64_t v = words[i];
        unsigned int b, bit;
        uint32_t c = (uint32_t)crc;
        for (b = 0; b < 8U; ++b) {
            c ^= (uint32_t)(v & 0xFFU);
            for (bit = 0; bit < 8U; ++bit)
                c = (c & 1U) ? ((c >> 1) ^ 0x82F63B78U) : (c >> 1);
            v >>= 8;
        }
        crc = (uint64_t)c;
    }
    return crc ^ 0xFFFFFFFFULL;
}

void ring0_populate_hw_telemetry(struct ring0_hw_telemetry *r0, uint64_t receipt_hash,
                                 const uint32_t c_out[4])
{
    struct desc_ptr64 gdtr, idtr;
    uint16_t tr_sel = 0;
    uint64_t gs_base, kgs_base;
    uint64_t seal_words[4];
    volatile uint64_t *tss_ist1 = (volatile uint64_t *)(uintptr_t)(TSS_ADDR + 0x24UL);

    __asm__ volatile("sgdt %0" : "=m"(gdtr));
    __asm__ volatile("sidt %0" : "=m"(idtr));
    __asm__ volatile("str %0" : "=r"(tr_sel));

    gs_base = r0_rdmsr(MSR_GS_BASE);
    kgs_base = r0_rdmsr(MSR_KERNEL_GS_BASE);

    r0->cr0 = r0_read_cr0();
    r0->cr3 = r0_read_cr3_hw();
    r0->cr4 = r0_read_cr4();
    r0->efer = r0_rdmsr(MSR_EFER);
    r0->gs_percpu_base = gs_base ? gs_base : kgs_base;
    r0->ist1_rsp = *tss_ist1;
    r0->gdtr_limit = (uint32_t)gdtr.limit;
    r0->idtr_limit = (uint32_t)idtr.limit;
    r0->tr_sel = (uint32_t)tr_sel;
    r0->pmm_total_frames = PMM_POOL_FRAMES;
    r0->pmm_free_frames = ring0_pmm_get_free_frames();
    r0->tlb_invlpg_count = ring0_get_invlpg_count();
    r0->wp_extable_caught = ring0_get_wp_extable_caught();
    r0->spinlock_acquires = spinlock_acquires;

    seal_words[0] = receipt_hash;
    seal_words[1] = ((uint64_t)c_out[1] << 32) | c_out[0];
    seal_words[2] = ((uint64_t)c_out[3] << 32) | c_out[2];
    seal_words[3] = r0->cr0 ^ r0->cr3 ^ r0->efer;
    r0->crc32c_hw_seal = ring0_crc32c_u64_words(seal_words, 4U);
}
