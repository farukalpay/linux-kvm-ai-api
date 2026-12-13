/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "rings/ring_abi.h"

extern void ring3_call_ring2(void);
extern void ring3_exit_done(void);
extern void ring3_run_ulib(struct ring3_user_telemetry *r3);

static inline uint32_t r3_read_cpl(void)
{
    uint16_t cs;
    __asm__ volatile("mov %%cs, %0" : "=r"(cs));
    return (uint32_t)(cs & 3U);
}

static inline uint64_t r3_read_rsp(void)
{
    uint64_t rsp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    return rsp;
}

static inline uint64_t r3_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

void ring3_main(void)
{
    volatile struct ring3_mailbox *mb =
        (volatile struct ring3_mailbox *)RING3_MAILBOX_ADDR;
    struct ring3_user_telemetry r3_local;
    uint32_t idx;

    if (mb->magic != RING3_MAILBOX_MAGIC) {
        mb->status = 0xDEAD0003U;
        ring3_exit_done();
        return;
    }

    if (mb->test_mode == RING_TEST_ILLEGAL_GATE) {
        /* Must trap #GP (vector 13) because IDT gate 0x90 has DPL=1 */
        __asm__ volatile("int $0x90" ::: "memory");
        mb->status = 0xBAD00090U;
        ring3_exit_done();
        return;
    }

    if (mb->test_mode == RING_TEST_ILLEGAL_SUPERVISOR_READ) {
        /* Must trap #PF (vector 14, CR2=0x040000) because RingFS is U=0 */
        volatile uint32_t *sup = (volatile uint32_t *)RINGFS_BASE_ADDR;
        uint32_t val = *sup;
        (void)val;
        mb->status = 0xBAD00040U;
        ring3_exit_done();
        return;
    }

    if (mb->test_mode == RING_TEST_PRIVILEGED_INSN) {
        /* Must trap #GP (vector 13) because cli is privileged (CPL=0 / IOPL=0) */
        __asm__ volatile("cli" ::: "memory");
        mb->status = 0xBAD000C1U;
        ring3_exit_done();
        return;
    }

    if (mb->test_mode == RING_TEST_USER_NX_EXEC) {
        /* Must trap #PF (vector 14, CR2=0x067000) because RING3_HEAP_ADDR is NX=1 */
        volatile uint8_t *nx_page = (volatile uint8_t *)(uintptr_t)RING3_HEAP_ADDR;
        void (*fn)(void) = (void (*)(void))(uintptr_t)RING3_HEAP_ADDR;
        *nx_page = 0xC3U; /* ret */
        fn();
        mb->status = 0xBAD00067U;
        ring3_exit_done();
        return;
    }

    /* Normal 4-ring evaluation flow (and RING_TEST_AI_EXEC): exercise Ring 3 heap/FDs + fast SYSCALL */
    ring3_run_ulib(&r3_local);
    mb->r3 = r3_local;

    /* Record hop 0 (CPL=3) */
    mb->hop_count = 0U;
    mb->hops[0].step = 0U;
    mb->hops[0].cpl = r3_read_cpl();
    mb->hops[0].rsp = r3_read_rsp();
    mb->hops[0].tsc = r3_rdtsc();
    mb->hop_count = 1U;

    ring3_call_ring2();

    /* Record final hop 6 (CPL=3) upon return from Ring 2 */
    idx = mb->hop_count;
    if (idx < 8U) {
        mb->hops[idx].step = idx;
        mb->hops[idx].cpl = r3_read_cpl();
        mb->hops[idx].rsp = r3_read_rsp();
        mb->hops[idx].tsc = r3_rdtsc();
        mb->hop_count = idx + 1U;
    }

    ring3_exit_done();
}
