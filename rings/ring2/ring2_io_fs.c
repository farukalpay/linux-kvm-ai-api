/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "core/decision_gates.h"
#include "rings/ring_abi.h"

#define RING_OP_COUNT          18U
#define RING_STATUS_OK         (1U << 0)
#define RING_STATUS_ASM_PARITY (1U << 1)
#define RING_STATUS_NESTED_CAP (1U << 3)

extern void ring2_call_ring1(void);
extern uint32_t r2_validate_user_range(uint64_t va, uint64_t len);
extern uint32_t r2_alloc_data_block(volatile struct ringfs_image *fs);
extern void r2_bcache_write_and_flush(volatile struct ringfs_image *fs,
                                      uint32_t block_no, uint32_t tx_seq,
                                      uint32_t op, uint32_t inode_id,
                                      uint32_t *out_crc);
extern uint32_t r2_wal_prepare(volatile struct ringfs_image *fs);
extern uint32_t r2_wal_commit_and_fsck(volatile struct ringfs_image *fs,
                                       uint32_t block_no, uint32_t expected_crc);
extern void r2_fill_bcache_stats(struct ring2_driver_telemetry *r2);

static inline uint32_t r2_read_cpl(void)
{
    uint16_t cs;
    __asm__ volatile("mov %%cs, %0" : "=r"(cs));
    return (uint32_t)(cs & 3U);
}

static inline uint64_t r2_read_rsp(void)
{
    uint64_t rsp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    return rsp;
}

static inline uint64_t r2_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

void ring2_service(void)
{
    volatile struct ring3_mailbox *mb =
        (volatile struct ring3_mailbox *)RING3_MAILBOX_ADDR;
    volatile struct ringfs_image *fs =
        (volatile struct ringfs_image *)RINGFS_BASE_ADDR;
    volatile struct ring_supervisor_frame *sf =
        (volatile struct ring_supervisor_frame *)SUPERVISOR_STAGE_ADDR;
    struct ring2_driver_telemetry r2_local;
    uint32_t quota_out[4] = {0U, 0U, 0U, 0U};
    uint32_t req_blocks = 1U;
    uint32_t user_ok, alloc_blk = 0U, block_crc = 0U;
    uint32_t h;
    unsigned int i;

    user_ok = r2_validate_user_range(RING3_MAILBOX_ADDR, sizeof(struct ring3_mailbox));
    if (!user_ok || mb->magic != RING3_MAILBOX_MAGIC || mb->op >= RING_OP_COUNT) {
        mb->status = 0xBAD00002U;
        return;
    }

    if (fs->sb.magic != RINGFS_MAGIC) {
        mb->status = 0xBAD0F502U;
        return;
    }

    /* Check RingFS quota via scalar gate op 14 */
    dg_fs_quota_gate_c(fs->sb.fs_flags,
                       fs->sb.inode_count,
                       fs->sb.inode_max,
                       fs->sb.blocks_used,
                       fs->sb.blocks_max,
                       req_blocks,
                       quota_out);

    if (quota_out[0] == 5U) {
        uint32_t jidx = fs->sb.journal_head & (RINGFS_MAX_JOURNAL - 1U);
        uint32_t iidx = mb->inode_id & (RINGFS_MAX_INODES - 1U);
        uint64_t now_tsc = r2_rdtsc();

        fs->sb.tx_seq += 1U;
        fs->sb.blocks_used += req_blocks;
        fs->sb.journal_head += 1U;
        fs->sb.last_tsc = now_tsc;

        fs->journal[jidx].tx_seq = fs->sb.tx_seq;
        fs->journal[jidx].op = mb->op;
        fs->journal[jidx].inode_id = mb->inode_id;
        fs->journal[jidx].req_blocks = req_blocks;
        fs->journal[jidx].quota_verdict = quota_out[0];
        fs->journal[jidx].reserved = 0U;
        fs->journal[jidx].tsc = now_tsc;

        alloc_blk = r2_alloc_data_block(fs);
        r2_bcache_write_and_flush(fs, alloc_blk, fs->sb.tx_seq, mb->op, mb->inode_id, &block_crc);

        fs->inodes[iidx].inode_id = mb->inode_id;
        fs->inodes[iidx].block_offset = alloc_blk;
        fs->inodes[iidx].block_count += req_blocks;
        fs->inodes[iidx].size_bytes += fs->sb.block_size;
        fs->inodes[iidx].digest = block_crc;
    }

    /* 2-phase WAL prepare before Ring 1 / Ring 0 call */
    r2_local.user_ptr_checked = user_ok;
    r2_local.wal_state = r2_wal_prepare(fs);
    r2_local.alloc_block_no = alloc_blk;
    r2_local.block_crc32c = block_crc;
    r2_local.fsck_ok = 0U;
    r2_fill_bcache_stats(&r2_local);

    /* Populate Supervisor Staging Frame at 0x050000 */
    sf->op = mb->op;
    sf->inode_id = mb->inode_id;
    for (i = 0; i < 8U; ++i)
        sf->args[i] = mb->args[i];
    sf->ring2_quota_rem = quota_out[3];
    sf->ringfs_tx_seq = fs->sb.tx_seq;
    for (i = 0; i < 4U; ++i) {
        sf->ring0_c_out[i] = 0U;
        sf->ring0_asm_out[i] = 0U;
    }
    sf->ring0_asm_parity = 0U;
    sf->ring1_policy_digest = 0ULL;
    sf->ring0_receipt_hash = 0ULL;
    sf->r2 = r2_local;

    /* Forward AI execution request from Ring 3 mailbox to supervisor staging frame */
    sf->ai_req.enabled = mb->ai_req.enabled;
    sf->ai_req.target_cpl = mb->ai_req.target_cpl;
    sf->ai_req.requested_caps = mb->ai_req.requested_caps;
    sf->ai_req.run_l3_payload = mb->ai_req.run_l3_payload;
    sf->ai_req.code_len = mb->ai_req.code_len;
    sf->ai_req.l3_code_len = mb->ai_req.l3_code_len;
    sf->ai_req.initial_rdi = mb->ai_req.initial_rdi;
    sf->ai_req.initial_rsi = mb->ai_req.initial_rsi;
    for (i = 0; i < AI_MAX_CODE_BYTES; ++i)
        sf->ai_req.code[i] = mb->ai_req.code[i];
    for (i = 0; i < AI_MAX_L3_CODE_BYTES; ++i)
        sf->ai_req.l3_code[i] = mb->ai_req.l3_code[i];

    sf->ai_exec.executed = 0U;
    sf->ai_exec.escalated_from_cpl = 0U;
    sf->ai_exec.executed_at_cpl = 0U;
    sf->ai_exec.cap_minted_rights = 0U;
    sf->ai_exec.ret_rax = 0ULL;
    sf->ai_exec.ret_rdx = 0ULL;
    sf->ai_exec.exec_tsc_cycles = 0ULL;
    sf->ai_exec.exec_va = 0ULL;
    sf->ai_exec.l3_ai_executed = 0U;
    sf->ai_exec.l3_vmexit_code = 0U;
    sf->ai_exec.l3_ret_rax = 0ULL;

    /* Copy hop 0 from Ring 3 mailbox */
    sf->hop_count = mb->hop_count;
    if (sf->hop_count > 8U)
        sf->hop_count = 8U;
    for (i = 0; i < sf->hop_count; ++i)
        sf->hops[i] = mb->hops[i];

    /* Record hop 1 (CPL=2) */
    h = sf->hop_count;
    if (h < 8U) {
        sf->hops[h].step = h;
        sf->hops[h].cpl = r2_read_cpl();
        sf->hops[h].rsp = r2_read_rsp();
        sf->hops[h].tsc = r2_rdtsc();
        sf->hop_count = h + 1U;
    }

    /* Transition Ring 2 -> Ring 1 */
    ring2_call_ring1();

    /* 2-phase WAL commit + fsck on unwind */
    r2_local.fsck_ok = r2_wal_commit_and_fsck(fs, alloc_blk, block_crc);
    r2_local.wal_state = fs->sb.wal_state;
    r2_fill_bcache_stats(&r2_local);
    sf->r2 = r2_local;

    /* Record hop 5 (CPL=2) on unwind */
    h = sf->hop_count;
    if (h < 8U) {
        sf->hops[h].step = h;
        sf->hops[h].cpl = r2_read_cpl();
        sf->hops[h].rsp = r2_read_rsp();
        sf->hops[h].tsc = r2_rdtsc();
        sf->hop_count = h + 1U;
    }

    /* Copy validated results back to Ring 3 mailbox */
    for (i = 0; i < 4U; ++i) {
        mb->c_out[i] = sf->ring0_c_out[i];
        mb->asm_out[i] = sf->ring0_asm_out[i];
    }
    mb->asm_parity = sf->ring0_asm_parity;
    mb->ring2_quota_rem = sf->ring2_quota_rem;
    mb->ringfs_tx_seq = sf->ringfs_tx_seq;
    mb->ring1_policy_digest = sf->ring1_policy_digest;
    mb->ring0_receipt_hash = sf->ring0_receipt_hash;
    mb->hop_count = sf->hop_count;
    for (i = 0; i < 8U; ++i)
        mb->hops[i] = sf->hops[i];
    mb->nested = sf->nested_l3;
    mb->r2 = sf->r2;
    mb->r1 = sf->r1;
    mb->r0 = sf->r0;
    mb->ai_exec = sf->ai_exec;

    mb->status = RING_STATUS_OK |
                 (sf->ring0_asm_parity ? RING_STATUS_ASM_PARITY : 0U) |
                 (sf->nested_l3.nested_executed ? RING_STATUS_NESTED_CAP : 0U);
}
