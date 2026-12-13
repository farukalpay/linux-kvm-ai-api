/* SPDX-License-Identifier: GPL-2.0 */
#ifndef DG_RING_ABI_H
#define DG_RING_ABI_H

#if defined(__ASSEMBLER__) || defined(__ASSEMBLY__)
#define _RABI_U(x)  x
#define _RABI_UL(x) x
#else
#define _RABI_U(x)  x##U
#define _RABI_UL(x) x##UL
#endif

#define KVM_GUEST_MEM_SIZE (_RABI_U(2) * _RABI_U(1024) * _RABI_U(1024))

/* Page tables & system tables */
#define PML4_ADDR  _RABI_UL(0x001000)
#define PDPT_ADDR  _RABI_UL(0x002000)
#define PD_ADDR    _RABI_UL(0x003000)
#define PT_ADDR    _RABI_UL(0x004000)
#define GDT_ADDR   _RABI_UL(0x005000)
#define TSS_ADDR   _RABI_UL(0x005100)
#define IDT_ADDR   _RABI_UL(0x006000)

/* Nested SVM / NPT pages */
#define VM_HSAVE_ADDR _RABI_UL(0x007000)
#define VMCB_ADDR     _RABI_UL(0x008000)
#define NPT_PML4_ADDR _RABI_UL(0x009000)
#define NPT_PDPT_ADDR _RABI_UL(0x00A000)
#define NPT_PD_ADDR       _RABI_UL(0x00B000)
#define NPT_PT_ADDR       _RABI_UL(0x00C000)
#define RING0_PERCPU_ADDR _RABI_UL(0x00D000)

/* Ring regions */
#define RING0_TEXT_ADDR       _RABI_UL(0x010000)
#define RING0_DATA_ADDR       _RABI_UL(0x014000)
#define RING0_GUARD_LO        _RABI_UL(0x016000)
#define RING0_STACK_BOT       _RABI_UL(0x017000)
#define RING0_STACK_TOP       _RABI_UL(0x019000)
#define RING0_GUARD_HI        _RABI_UL(0x019000)
#define RING0_IST1_GUARD_LO   _RABI_UL(0x01A000)
#define RING0_IST1_BOT        _RABI_UL(0x01B000)
#define RING0_IST1_TOP        _RABI_UL(0x01C000)
#define RING0_IST1_GUARD_HI   _RABI_UL(0x01C000)

#define RING1_TEXT_ADDR _RABI_UL(0x020000)
#define RING1_DATA_ADDR _RABI_UL(0x022000)
#define RING1_GUARD_LO  _RABI_UL(0x024000)
#define RING1_STACK_BOT _RABI_UL(0x025000)
#define RING1_STACK_TOP _RABI_UL(0x027000)
#define RING1_GUARD_HI  _RABI_UL(0x027000)

#define RING2_TEXT_ADDR _RABI_UL(0x030000)
#define RING2_DATA_ADDR _RABI_UL(0x032000)
#define RING2_GUARD_LO  _RABI_UL(0x034000)
#define RING2_STACK_BOT _RABI_UL(0x035000)
#define RING2_STACK_TOP _RABI_UL(0x037000)
#define RING2_GUARD_HI  _RABI_UL(0x037000)

#define RINGFS_BASE_ADDR      _RABI_UL(0x040000)
#define SUPERVISOR_STAGE_ADDR _RABI_UL(0x050000)

#define RING3_TEXT_ADDR     _RABI_UL(0x060000)
#define RING3_MAILBOX_ADDR  _RABI_UL(0x062000)
#define RING3_GUARD_LO      _RABI_UL(0x063000)
#define RING3_STACK_BOT     _RABI_UL(0x064000)
#define RING3_STACK_TOP     _RABI_UL(0x066000)
#define RING3_GUARD_HI      _RABI_UL(0x066000)
#define RING3_HEAP_ADDR     _RABI_UL(0x067000)
#define RING3_HEAP_END      _RABI_UL(0x069000)
#define RING3_HEAP_GUARD_HI _RABI_UL(0x069000)

#define L3_TEXT_ADDR    _RABI_UL(0x070000)
#define L3_MAILBOX_ADDR _RABI_UL(0x071000)
#define L3_STACK_BOT    _RABI_UL(0x072000)
#define L3_STACK_TOP    _RABI_UL(0x074000)

/* Physical memory pool & dynamic VMM base */
#define PMM_POOL_BASE   _RABI_UL(0x080000)
#define PMM_POOL_FRAMES _RABI_U(128)
#define VMM_DYN_BASE    _RABI_UL(0x100000)
#define VMM_AI_EXEC_ADDR _RABI_UL(0x102000)
#define VMM_AI_L3_ADDR   _RABI_UL(0x075000)

/* Segment Selectors */
#define RING0_CS        0x08
#define RING0_DS        0x10
#define RING1_CS        0x19
#define RING1_DS        0x21
#define RING2_CS        0x2A
#define RING2_DS        0x32
#define RING3_CS        0x3B
#define RING3_DS        0x43
#define TSS_SEL         0x48
#define USER32_DUMMY_CS 0x58
#define RING3_SYSRET_DS 0x63
#define RING3_SYSRET_CS 0x6B
#define GDT_LIMIT       0x6F

/* IDT Gate vectors & I/O ports */
#define GATE_VEC_R3_TO_R2 0x92
#define GATE_VEC_R2_TO_R1 0x91
#define GATE_VEC_R1_TO_R0 0x90
#define GATE_VEC_AI_RET   0x9E
#define GATE_VEC_R3_EXIT  0x9F

#define KVM_PORT_DONE  0xF4
#define KVM_PORT_FAULT 0xF5
#define KVM_PORT_DIAG  0xE9

/* Magics & test modes */
#define RING3_MAILBOX_MAGIC _RABI_U(0x34524E47)
#define RINGFS_MAGIC        _RABI_U(0x52474653)

#define RING_TEST_EVAL                    _RABI_U(0)
#define RING_TEST_ILLEGAL_GATE            _RABI_U(1)
#define RING_TEST_ILLEGAL_SUPERVISOR_READ _RABI_U(2)
#define RING_TEST_PRIVILEGED_INSN         _RABI_U(3)
#define RING_TEST_USER_NX_EXEC            _RABI_U(4)
#define RING_TEST_AI_EXEC                 _RABI_U(5)

#define AI_MAX_CODE_BYTES    _RABI_U(256)
#define AI_MAX_L3_CODE_BYTES _RABI_U(128)

#define RINGFS_MAX_INODES  _RABI_U(16)
#define RINGFS_MAX_JOURNAL _RABI_U(32)
#define RINGFS_DATA_BYTES  _RABI_U(16384)

#if !defined(__ASSEMBLER__) && !defined(__ASSEMBLY__)
#include <stdint.h>

struct ring_trace_hop {
	uint32_t step;
	uint32_t cpl;
	uint64_t rsp;
	uint64_t tsc;
};

struct nested_l3_telemetry {
	uint32_t nested_executed;
	uint32_t virt_vendor;
	uint32_t npt_enabled;
	uint32_t guest_asid;
	uint64_t vmexit_code;
	uint64_t vmrun_tsc_cycles;
	uint64_t l3_attestation_hash;
	uint64_t l3_rip_after_exit;
};

struct l3_nested_mailbox {
	uint32_t magic;
	uint32_t executed;
	uint64_t input_seed;
	uint64_t l3_tsc;
	uint64_t attestation_hash;
};

struct ringfs_superblock {
	uint32_t magic;
	uint32_t version;
	uint32_t inode_count;
	uint32_t inode_max;
	uint32_t block_size;
	uint32_t blocks_used;
	uint32_t blocks_max;
	uint32_t tx_seq;
	uint32_t fs_flags;
	uint32_t journal_head;
	uint32_t wal_state;
	uint32_t wal_tx_seq;
	uint32_t ringfs_data_bitmap[16];
	uint64_t last_tsc;
	uint64_t reserved[2];
};

struct ring3_user_telemetry {
	uint32_t heap_alloc_bytes;
	uint32_t heap_canary_ok;
	uint32_t open_fds;
	uint32_t syscall_fast_ok;
	uint64_t syscall_fast_ret;
	uint64_t syscall_fast_tsc;
};

struct ring2_driver_telemetry {
	uint32_t user_ptr_checked;
	uint32_t bcache_hits;
	uint32_t bcache_misses;
	uint32_t bcache_flushes;
	uint32_t wal_state;
	uint32_t alloc_block_no;
	uint32_t block_crc32c;
	uint32_t fsck_ok;
};

struct ring1_exec_telemetry {
	uint32_t cap_id;
	uint32_t cap_rights;
	uint32_t cap_verified;
	uint32_t tcb_pid;
	uint32_t tcb_quantum_rem;
	uint32_t pte_scanned;
	uint32_t pte_wx_violations;
	uint32_t pte_guard_pages;
	uint64_t mmu_layout_digest;
};

struct ring0_hw_telemetry {
	uint64_t cr0;
	uint64_t cr3;
	uint64_t cr4;
	uint64_t efer;
	uint64_t gs_percpu_base;
	uint64_t ist1_rsp;
	uint32_t gdtr_limit;
	uint32_t idtr_limit;
	uint32_t tr_sel;
	uint32_t pmm_total_frames;
	uint32_t pmm_free_frames;
	uint32_t tlb_invlpg_count;
	uint32_t wp_extable_caught;
	uint32_t spinlock_acquires;
	uint64_t crc32c_hw_seal;
};

struct ai_exec_request {
	uint32_t enabled;
	uint32_t target_cpl;
	uint32_t requested_caps;
	uint32_t run_l3_payload;
	uint32_t code_len;
	uint32_t l3_code_len;
	uint64_t initial_rdi;
	uint64_t initial_rsi;
	uint8_t  code[256];
	uint8_t  l3_code[128];
};

struct ai_exec_telemetry {
	uint32_t executed;
	uint32_t escalated_from_cpl;
	uint32_t executed_at_cpl;
	uint32_t cap_minted_rights;
	uint64_t ret_rax;
	uint64_t ret_rdx;
	uint64_t exec_tsc_cycles;
	uint64_t exec_va;
	uint32_t l3_ai_executed;
	uint32_t l3_vmexit_code;
	uint64_t l3_ret_rax;
};

struct ringfs_inode {
	uint32_t inode_id;
	uint32_t mode;
	uint32_t size_bytes;
	uint32_t block_offset;
	uint32_t block_count;
	uint32_t flags;
	uint64_t digest;
};

struct ringfs_journal_entry {
	uint32_t tx_seq;
	uint32_t op;
	uint32_t inode_id;
	uint32_t req_blocks;
	uint32_t quota_verdict;
	uint32_t reserved;
	uint64_t tsc;
};

/* Fits within 32 KiB at RINGFS_BASE_ADDR (0x040000..0x047FFF) */
struct ringfs_image {
	struct ringfs_superblock sb;
	struct ringfs_inode inodes[RINGFS_MAX_INODES];
	struct ringfs_journal_entry journal[RINGFS_MAX_JOURNAL];
	uint8_t data[RINGFS_DATA_BYTES];
};

/* Staged at SUPERVISOR_STAGE_ADDR (0x050000) */
struct ring_supervisor_frame {
	uint32_t op;
	uint32_t inode_id;
	uint32_t args[8];
	uint32_t ring2_quota_rem;
	uint32_t ringfs_tx_seq;
	uint32_t ring0_c_out[4];
	uint32_t ring0_asm_out[4];
	uint32_t ring0_asm_parity;
	uint32_t hop_count;
	uint64_t ring1_policy_digest;
	uint64_t ring0_receipt_hash;
	struct ring_trace_hop hops[8];
	struct nested_l3_telemetry nested_l3;
	struct ring2_driver_telemetry r2;
	struct ring1_exec_telemetry r1;
	struct ring0_hw_telemetry r0;
	struct ai_exec_request ai_req;
	struct ai_exec_telemetry ai_exec;
};

/* Staged at RING3_MAILBOX_ADDR (0x062000) */
struct ring3_mailbox {
	uint32_t magic;
	uint32_t test_mode;
	uint32_t op;
	uint32_t inode_id;
	uint32_t args[8];
	uint32_t status;
	uint32_t c_out[4];
	uint32_t asm_out[4];
	uint32_t asm_parity;
	uint32_t ring2_quota_rem;
	uint32_t ringfs_tx_seq;
	uint32_t hop_count;
	uint32_t reserved;
	uint64_t cr3_observed;
	uint64_t ring1_policy_digest;
	uint64_t ring0_receipt_hash;
	struct ring_trace_hop hops[8];
	struct nested_l3_telemetry nested;
	uint32_t fault_vector;
	uint32_t fault_error_code;
	uint64_t fault_rip;
	uint64_t fault_cr2;
	struct ring3_user_telemetry r3;
	struct ring2_driver_telemetry r2;
	struct ring1_exec_telemetry r1;
	struct ring0_hw_telemetry r0;
	struct ai_exec_request ai_req;
	struct ai_exec_telemetry ai_exec;
};

#endif
#endif
