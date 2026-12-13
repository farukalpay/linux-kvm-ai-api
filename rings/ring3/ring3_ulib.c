/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "rings/ring_abi.h"

#define R3_HEAP_CANARY 0xC0DEC0DEU

extern uint64_t r3_fast_syscall(uint64_t nr, uint64_t arg0);

struct r3_heap_state {
    uint32_t magic;
    uint32_t next_off;
    uint32_t alloc_bytes;
    uint32_t fd_bitmap;
};

struct r3_blk_hdr {
    uint32_t magic;
    uint32_t size;
    uint32_t in_use;
    uint32_t reserved;
};

static inline uint64_t r3_ulib_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static void r3_heap_init(void)
{
    volatile struct r3_heap_state *hs =
        (volatile struct r3_heap_state *)(uintptr_t)RING3_HEAP_ADDR;
    hs->magic = R3_HEAP_CANARY;
    hs->next_off = (uint32_t)sizeof(struct r3_heap_state);
    hs->alloc_bytes = 0U;
    hs->fd_bitmap = 0x7U; /* stdin(0), stdout(1), ring_ctl(2) */
}

static void *r3_malloc(uint32_t size)
{
    volatile struct r3_heap_state *hs =
        (volatile struct r3_heap_state *)(uintptr_t)RING3_HEAP_ADDR;
    uint32_t aligned = (size + 7U) & ~7U;
    uint32_t total = (uint32_t)sizeof(struct r3_blk_hdr) + aligned + 4U;
    uint32_t off;
    volatile struct r3_blk_hdr *hdr;
    volatile uint32_t *ftr;

    if (hs->magic != R3_HEAP_CANARY || !aligned)
        return (void *)0;
    if ((uint64_t)RING3_HEAP_ADDR + hs->next_off + total > RING3_HEAP_END)
        return (void *)0;

    off = hs->next_off;
    hdr = (volatile struct r3_blk_hdr *)(uintptr_t)(RING3_HEAP_ADDR + off);
    hdr->magic = R3_HEAP_CANARY;
    hdr->size = aligned;
    hdr->in_use = 1U;
    hdr->reserved = 0U;

    ftr = (volatile uint32_t *)(uintptr_t)(RING3_HEAP_ADDR + off +
                                           (uint32_t)sizeof(struct r3_blk_hdr) + aligned);
    *ftr = R3_HEAP_CANARY;

    hs->next_off = off + total;
    hs->alloc_bytes += aligned;
    return (void *)(uintptr_t)(RING3_HEAP_ADDR + off + (uint32_t)sizeof(struct r3_blk_hdr));
}

static void r3_free(void *ptr)
{
    volatile struct r3_heap_state *hs =
        (volatile struct r3_heap_state *)(uintptr_t)RING3_HEAP_ADDR;
    volatile struct r3_blk_hdr *hdr;
    volatile uint32_t *ftr;
    uint64_t addr = (uint64_t)(uintptr_t)ptr;

    if (!ptr || addr < RING3_HEAP_ADDR + sizeof(struct r3_heap_state) + sizeof(struct r3_blk_hdr))
        return;
    hdr = (volatile struct r3_blk_hdr *)(uintptr_t)(addr - sizeof(struct r3_blk_hdr));
    if (hdr->magic != R3_HEAP_CANARY || !hdr->in_use)
        return;
    ftr = (volatile uint32_t *)(uintptr_t)(addr + hdr->size);
    if (*ftr != R3_HEAP_CANARY)
        return;
    hdr->in_use = 0U;
    if (hs->alloc_bytes >= hdr->size)
        hs->alloc_bytes -= hdr->size;
}

static uint32_t r3_heap_verify_canaries(void)
{
    volatile struct r3_heap_state *hs =
        (volatile struct r3_heap_state *)(uintptr_t)RING3_HEAP_ADDR;
    uint32_t off = (uint32_t)sizeof(struct r3_heap_state);

    if (hs->magic != R3_HEAP_CANARY)
        return 0U;
    while (off < hs->next_off) {
        volatile struct r3_blk_hdr *hdr =
            (volatile struct r3_blk_hdr *)(uintptr_t)(RING3_HEAP_ADDR + off);
        volatile uint32_t *ftr;
        if (hdr->magic != R3_HEAP_CANARY)
            return 0U;
        ftr = (volatile uint32_t *)(uintptr_t)(RING3_HEAP_ADDR + off +
                                               (uint32_t)sizeof(struct r3_blk_hdr) + hdr->size);
        if (*ftr != R3_HEAP_CANARY)
            return 0U;
        off += (uint32_t)sizeof(struct r3_blk_hdr) + hdr->size + 4U;
    }
    return (off == hs->next_off) ? 1U : 0U;
}

static uint32_t r3_count_open_fds(void)
{
    volatile struct r3_heap_state *hs =
        (volatile struct r3_heap_state *)(uintptr_t)RING3_HEAP_ADDR;
    uint32_t bm = hs->fd_bitmap;
    uint32_t cnt = 0U;
    while (bm) {
        cnt += (bm & 1U);
        bm >>= 1;
    }
    return cnt;
}

void ring3_run_ulib(struct ring3_user_telemetry *r3)
{
    volatile struct r3_heap_state *hs =
        (volatile struct r3_heap_state *)(uintptr_t)RING3_HEAP_ADDR;
    volatile uint32_t *p1, *p2;
    uint64_t t0, t1, sc_ret;

    r3_heap_init();
    p1 = (volatile uint32_t *)r3_malloc(128U);
    p2 = (volatile uint32_t *)r3_malloc(256U);
    if (p1)
        p1[0] = 0xA5A55A5AU;
    if (p2)
        p2[0] = 0x5A5AA5A5U;
    r3_free((void *)(uintptr_t)p1);

    r3->heap_alloc_bytes = hs->alloc_bytes;
    r3->heap_canary_ok = r3_heap_verify_canaries();
    r3->open_fds = r3_count_open_fds();

    t0 = r3_ulib_rdtsc();
    sc_ret = r3_fast_syscall(1ULL, 0x42ULL);
    t1 = r3_ulib_rdtsc();

    r3->syscall_fast_ret = sc_ret;
    r3->syscall_fast_tsc = t1 - t0;
    r3->syscall_fast_ok = ((sc_ret & 0x1ULL) == 1ULL &&
                           (sc_ret >> 32) == (uint64_t)PMM_POOL_FRAMES) ? 1U : 0U;
}
