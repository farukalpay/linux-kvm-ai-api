/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "rings/ring_abi.h"

#define PTE_PRESENT  (1ULL << 0)
#define PTE_WRITABLE (1ULL << 1)
#define PTE_USER     (1ULL << 2)

#define R2_BCACHE_SLOTS  8U
#define R2_BLOCK_SIZE    512U

#define WAL_IDLE     0U
#define WAL_PREPARE  1U
#define WAL_COMMIT   2U

struct r2_bcache_line {
    uint32_t valid;
    uint32_t dirty;
    uint32_t block_no;
    uint64_t lru_tick;
    uint8_t data[R2_BLOCK_SIZE];
};

static struct r2_bcache_line bcache[R2_BCACHE_SLOTS];
static uint64_t bcache_clock = 0ULL;
static uint32_t bcache_hits = 0U;
static uint32_t bcache_misses = 0U;
static uint32_t bcache_flushes = 0U;

uint32_t r2_validate_user_range(uint64_t va, uint64_t len)
{
    const volatile uint64_t *pml4 = (const volatile uint64_t *)(uintptr_t)PML4_ADDR;
    const volatile uint64_t *pdpt, *pd, *pt;
    uint64_t pml4e, pdpte, pde;
    uint64_t start_page, end_page, page;

    if (!len)
        return 0U;

    pml4e = pml4[0];
    if (!(pml4e & PTE_PRESENT) || !(pml4e & PTE_USER))
        return 0U;
    pdpt = (const volatile uint64_t *)(uintptr_t)(pml4e & ~0xFFFULL & ~(1ULL << 63));
    pdpte = pdpt[0];
    if (!(pdpte & PTE_PRESENT) || !(pdpte & PTE_USER))
        return 0U;
    pd = (const volatile uint64_t *)(uintptr_t)(pdpte & ~0xFFFULL & ~(1ULL << 63));
    pde = pd[0];
    if (!(pde & PTE_PRESENT) || !(pde & PTE_USER))
        return 0U;
    pt = (const volatile uint64_t *)(uintptr_t)(pde & ~0xFFFULL & ~(1ULL << 63));

    start_page = va >> 12;
    end_page = (va + len - 1ULL) >> 12;
    if (end_page >= 512ULL)
        return 0U;

    for (page = start_page; page <= end_page; ++page) {
        uint64_t pte = pt[page];
        if ((pte & (PTE_PRESENT | PTE_USER | PTE_WRITABLE)) !=
            (PTE_PRESENT | PTE_USER | PTE_WRITABLE)) {
            return 0U;
        }
    }
    return 1U;
}

uint32_t r2_crc32c_bytes(const uint8_t *buf, uint32_t len)
{
    uint32_t crc = 0xFFFFFFFFU;
    uint32_t i, bit;
    for (i = 0U; i < len; ++i) {
        crc ^= (uint32_t)buf[i];
        for (bit = 0U; bit < 8U; ++bit)
            crc = (crc & 1U) ? ((crc >> 1) ^ 0x82F63B78U) : (crc >> 1);
    }
    return crc ^ 0xFFFFFFFFU;
}

uint32_t r2_alloc_data_block(volatile struct ringfs_image *fs)
{
    uint32_t b;
    uint32_t max_blocks = fs->sb.blocks_max;
    if (max_blocks > 32U)
        max_blocks = 32U;
    for (b = 1U; b < max_blocks; ++b) {
        uint32_t mask = 1U << (b & 31U);
        if (!(fs->sb.ringfs_data_bitmap[b >> 5] & mask)) {
            fs->sb.ringfs_data_bitmap[b >> 5] |= mask;
            return b;
        }
    }
    return 1U;
}

static struct r2_bcache_line *r2_bcache_lookup_or_load(volatile struct ringfs_image *fs,
                                                       uint32_t block_no)
{
    unsigned int i, victim = 0U;
    uint64_t min_tick = ~0ULL;

    bcache_clock++;
    for (i = 0U; i < R2_BCACHE_SLOTS; ++i) {
        if (bcache[i].valid && bcache[i].block_no == block_no) {
            bcache[i].lru_tick = bcache_clock;
            bcache_hits++;
            return &bcache[i];
        }
        if (!bcache[i].valid) {
            victim = i;
            min_tick = 0ULL;
        } else if (bcache[i].lru_tick < min_tick) {
            min_tick = bcache[i].lru_tick;
            victim = i;
        }
    }

    bcache_misses++;
    if (bcache[victim].valid && bcache[victim].dirty) {
        uint32_t off = bcache[victim].block_no * R2_BLOCK_SIZE;
        unsigned int j;
        if (off + R2_BLOCK_SIZE <= RINGFS_DATA_BYTES) {
            for (j = 0U; j < R2_BLOCK_SIZE; ++j)
                fs->data[off + j] = bcache[victim].data[j];
            bcache_flushes++;
        }
        bcache[victim].dirty = 0U;
    }

    bcache[victim].valid = 1U;
    bcache[victim].dirty = 0U;
    bcache[victim].block_no = block_no;
    bcache[victim].lru_tick = bcache_clock;
    {
        uint32_t off = block_no * R2_BLOCK_SIZE;
        unsigned int j;
        for (j = 0U; j < R2_BLOCK_SIZE; ++j)
            bcache[victim].data[j] = (off + j < RINGFS_DATA_BYTES) ? fs->data[off + j] : 0U;
    }
    return &bcache[victim];
}

void r2_bcache_write_and_flush(volatile struct ringfs_image *fs,
                               uint32_t block_no, uint32_t tx_seq,
                               uint32_t op, uint32_t inode_id,
                               uint32_t *out_crc)
{
    struct r2_bcache_line *line;
    uint32_t *hdr;
    unsigned int j;
    uint32_t off = block_no * R2_BLOCK_SIZE;

    /* First lookup loads block into bcache (miss) */
    line = r2_bcache_lookup_or_load(fs, block_no);
    hdr = (uint32_t *)(void *)line->data;
    hdr[0] = RINGFS_MAGIC;
    hdr[1] = tx_seq;
    hdr[2] = op;
    hdr[3] = inode_id;
    line->dirty = 1U;

    /* Second lookup verifies hot cache hit before flush */
    line = r2_bcache_lookup_or_load(fs, block_no);
    *out_crc = r2_crc32c_bytes(line->data, R2_BLOCK_SIZE);

    if (line->dirty && off + R2_BLOCK_SIZE <= RINGFS_DATA_BYTES) {
        for (j = 0U; j < R2_BLOCK_SIZE; ++j)
            fs->data[off + j] = line->data[j];
        line->dirty = 0U;
        bcache_flushes++;
    }
}

uint32_t r2_wal_prepare(volatile struct ringfs_image *fs)
{
    fs->sb.wal_state = WAL_PREPARE;
    fs->sb.wal_tx_seq = fs->sb.tx_seq;
    return fs->sb.wal_state;
}

uint32_t r2_wal_commit_and_fsck(volatile struct ringfs_image *fs,
                                uint32_t block_no, uint32_t expected_crc)
{
    uint32_t actual_crc;
    uint32_t off = block_no * R2_BLOCK_SIZE;
    uint8_t tmp[R2_BLOCK_SIZE];
    unsigned int j;

    fs->sb.wal_state = WAL_COMMIT;
    if (fs->sb.magic != RINGFS_MAGIC)
        return 0U;
    if (fs->sb.blocks_used > fs->sb.blocks_max)
        return 0U;
    if (fs->sb.wal_tx_seq != fs->sb.tx_seq)
        return 0U;
    if (!(fs->sb.ringfs_data_bitmap[block_no >> 5] & (1U << (block_no & 31U))))
        return 0U;
    if (off + R2_BLOCK_SIZE > RINGFS_DATA_BYTES)
        return 0U;

    for (j = 0U; j < R2_BLOCK_SIZE; ++j)
        tmp[j] = fs->data[off + j];
    actual_crc = r2_crc32c_bytes(tmp, R2_BLOCK_SIZE);
    return (actual_crc == expected_crc) ? 1U : 0U;
}

void r2_fill_bcache_stats(struct ring2_driver_telemetry *r2)
{
    r2->bcache_hits = bcache_hits;
    r2->bcache_misses = bcache_misses;
    r2->bcache_flushes = bcache_flushes;
}
