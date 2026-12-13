/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "core/decision_gates.h"
#include "rings/ring_abi.h"

extern void ring1_call_ring0(void);
extern uint32_t ring1_cap_verify_and_attenuate(uint32_t cap_id, uint32_t req_rights,
                                                 uint32_t *out_rights);
extern uint32_t ring1_cap_escalate_ai(uint32_t requested_caps);
extern void ring1_sched_enter(uint32_t *out_pid, uint32_t *out_quantum);
extern void ring1_sched_exit(void);
extern void ring1_audit_page_tables(struct ring1_exec_telemetry *r1);

static inline uint32_t r1_read_cpl(void)
{
    uint16_t cs;
    __asm__ volatile("mov %%cs, %0" : "=r"(cs));
    return (uint32_t)(cs & 3U);
}

static inline uint64_t r1_read_rsp(void)
{
    uint64_t rsp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    return rsp;
}

static inline uint64_t r1_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

void ring1_service(void)
{
    volatile struct ring_supervisor_frame *sf =
        (volatile struct ring_supervisor_frame *)SUPERVISOR_STAGE_ADDR;
    volatile struct ringfs_image *fs =
        (volatile struct ringfs_image *)RINGFS_BASE_ADDR;
    struct ring1_exec_telemetry r1_local;
    uint32_t gate_r2_r1, gate_r1_r0;
    uint32_t cap_rights = 0U, cap_ok, pid = 0U, quantum = 0U;
    uint32_t words[14];
    uint32_t h;
    unsigned int i;

    ring1_sched_enter(&pid, &quantum);
    cap_ok = ring1_cap_verify_and_attenuate(1U, 0x0FU, &cap_rights);
    ring1_audit_page_tables(&r1_local);

    if (sf->ai_req.enabled)
        sf->ai_exec.cap_minted_rights = ring1_cap_escalate_ai(sf->ai_req.requested_caps);

    r1_local.cap_id = 1U;
    r1_local.cap_rights = cap_rights;
    r1_local.cap_verified = cap_ok;
    r1_local.tcb_pid = pid;
    r1_local.tcb_quantum_rem = quantum;
    sf->r1 = r1_local;

    gate_r2_r1 = dg_ring_transition_c(2U, 1U, GATE_VEC_R2_TO_R1, 0x03U);
    gate_r1_r0 = dg_ring_transition_c(1U, 0U, GATE_VEC_R1_TO_R0, 0x03U);

    words[0] = sf->op;
    words[1] = sf->inode_id;
    words[2] = sf->ringfs_tx_seq;
    words[3] = sf->ring2_quota_rem;
    words[4] = gate_r2_r1;
    words[5] = gate_r1_r0;
    for (i = 0; i < 8U; ++i)
        words[6U + i] = sf->args[i];

    if (fs->sb.magic == RINGFS_MAGIC &&
        fs->sb.tx_seq == sf->ringfs_tx_seq &&
        gate_r2_r1 == 2U &&
        gate_r1_r0 == 3U &&
        cap_ok == 1U &&
        r1_local.pte_wx_violations == 0U) {
        sf->ring1_policy_digest = dg_fnv1a64_words(words, 14U);
    } else {
        sf->ring1_policy_digest = 0ULL;
    }

    /* Record hop 2 (CPL=1) */
    h = sf->hop_count;
    if (h < 8U) {
        sf->hops[h].step = h;
        sf->hops[h].cpl = r1_read_cpl();
        sf->hops[h].rsp = r1_read_rsp();
        sf->hops[h].tsc = r1_rdtsc();
        sf->hop_count = h + 1U;
    }

    /* Transition Ring 1 -> Ring 0 */
    ring1_call_ring0();

    /* Record hop 4 (CPL=1) on unwind */
    h = sf->hop_count;
    if (h < 8U) {
        sf->hops[h].step = h;
        sf->hops[h].cpl = r1_read_cpl();
        sf->hops[h].rsp = r1_read_rsp();
        sf->hops[h].tsc = r1_rdtsc();
        sf->hop_count = h + 1U;
    }

    ring1_sched_exit();
}
