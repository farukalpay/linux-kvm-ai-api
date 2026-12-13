/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef DG_GATE_UAPI_H
#define DG_GATE_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
#if defined(__linux__)
#include <linux/types.h>
#else
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif
#endif

#define DG_ABI_VERSION        1U
#define DG_ABI_VERSION_V2     2U
#define DG_DEVICE_PATH        "/dev/kernel_decision_gates"
#define KVMAIFS_FS_NAME       "kvmaifs"
#define KVMAIFS_DEFAULT_MOUNT "/sys/kernel/kvmaifs"
#define KVMAIFS_MAGIC         0x4B564149U

enum dg_operation {
	DG_OP_INFO = 0,
	DG_OP_BUILD_QUEUE = 1,
	DG_OP_OUTPUT_SPAN = 2,
	DG_OP_WORKFLOW_ADMISSION = 3,
	DG_OP_APPROVED_PLAN = 4,
	DG_OP_RESEARCH_CYCLE = 5,
	DG_OP_VALIDATION_ADMISSION = 6,
	DG_OP_VALIDATION_CYCLE = 7,
	DG_OP_FORK_PLAN = 8,
	DG_OP_RELEASE_ROUTE = 9,
	DG_OP_EFFORT_GATE = 10,
	DG_OP_WORKFLOW_VIEW = 11,
	DG_OP_WORKFLOW_INTERVAL = 12,
	DG_OP_MM_PRESSURE = 13,
	DG_OP_FS_QUOTA_GATE = 14,
	DG_OP_RING_TRANSITION = 15,
	DG_OP_AI_CONTEXT_BUDGET = 16,
	DG_OP_NESTED_VIRT_GATE = 17,
	DG_OP_COUNT = 18
};

/* Feature flags */
#define DG_FEAT_SCALAR_V1       (1U << 0)
#define DG_FEAT_ASM_X86_64      (1U << 1)
#define DG_FEAT_MMAP_SPSC_RING  (1U << 2)
#define DG_FEAT_KVMAIFS         (1U << 3)
#define DG_FEAT_EXTENDED_GATES  (1U << 4)
#define DG_FEAT_NESTED_VIRT     (1U << 5)
#define DG_FEAT_AI_AUTONOMOUS   (1U << 6)

#define DG_AI_POLICY_READ       0U
#define DG_AI_POLICY_WRITE      1U

/* Request v2 flags & status */
#define DG_REQ_FLAG_VERIFY_ASM    (1U << 0)
#define DG_REQ_FLAG_RECORD_AUDIT  (1U << 1)

#define DG_STATUS_OK              (1U << 0)
#define DG_STATUS_ASM_PARITY      (1U << 1)
#define DG_STATUS_AUDIT_LOGGED    (1U << 2)
#define DG_STATUS_NESTED_CAPABLE  (1U << 3)

/* Nested virt_flags bits for dg_nested_info */
#define DG_VIRT_HYPERVISOR  (1U << 0)
#define DG_VIRT_SVM         (1U << 1)
#define DG_VIRT_VMX         (1U << 2)
#define DG_VIRT_NPT_EPT     (1U << 3)
#define DG_VIRT_NRIPS       (1U << 4)
#define DG_VIRT_VMMCALL     (1U << 5)

/* 64 bytes, no pointers or architecture-dependent padding. */
struct dg_gate_request {
	__u32 abi;
	__u32 op;
	__u32 args[8];
	__u32 out[4];
	__u32 cpl;
	__u32 reserved;
};

/* 128 bytes, no pointers or architecture-dependent padding. */
struct dg_gate_request_v2 {
	__u32 abi;
	__u32 op;
	__u32 flags;
	__u32 inode_hint;
	__u32 args[8];
	__u32 out[4];
	__u32 asm_out[4];
	__u32 cpl;
	__u32 status;
	__u64 tsc_cycles;
	__u64 receipt_hash;
	__u64 session_seq;
	__u64 reserved[2];
};

/* 64 bytes, no pointers or architecture-dependent padding. */
struct dg_mm_info {
	__u32 abi;
	__u32 shm_order;
	__u64 shm_bytes;
	__u64 active_sessions;
	__u64 total_alloc_pages;
	__u64 slab_session_objs;
	__u64 slab_audit_objs;
	__u64 ring_submissions;
	__u64 reserved;
};

/* 64 bytes, no pointers or architecture-dependent padding. */
struct dg_nested_info {
	__u32 abi;
	__u32 virt_flags;
	__u32 max_asid;
	__u32 cpl;
	char hv_signature[16];
	char cpu_vendor[16];
	__u64 efer_snapshot;
	__u64 reserved;
};

/* 128 bytes, no pointers or architecture-dependent padding. */
struct dg_ring0_hw_info {
	__u32 abi;
	__u32 cpu_id;
	__u32 cpl;
	__u32 tr_selector;
	__u64 cr0;
	__u64 cr4;
	__u64 efer;
	__u64 pat_msr;
	__u32 gdtr_limit;
	__u32 idtr_limit;
	__u64 shm_pfn_base;
	__u64 shm_pte_flags;
	__u32 shm_pages_verified;
	__u32 irqs_enabled;
	__u64 tsc_khz_est;
	__u64 percpu_evals;
	__u64 reserved[4];
};

/* 64 bytes, no pointers or architecture-dependent padding. */
struct dg_ai_policy {
	__u32 abi;
	__u32 cmd;
	__u32 authority_mask;
	__u32 escalated_cpl;
	__u32 cap_rights;
	__u32 gate_override_op;
	__u64 policy_seq;
	__u64 ai_model_tag;
	__u64 last_exec_rax;
	__u64 last_mutation_tsc;
	__u64 reserved;
};

/* Shared mmap SPSC ring */
#define DG_SHM_RING_MAGIC  0x4B564D41U
#define DG_SHM_SLOTS       64U
#define DG_SHM_BYTES       (64U * 1024U)

/* 80 bytes */
struct dg_shm_slot {
	__u32 op;
	__u32 flags;
	__u32 args[8];
	__u32 out[4];
	__u32 cpl;
	__u32 status;
	__u64 tsc_cycles;
	__u64 receipt_hash;
};

struct dg_shm_ring {
	__u32 magic;
	__u32 capacity;
	__u32 head;
	__u32 tail;
	__u64 produced_total;
	__u64 consumed_total;
	__u64 last_tsc;
	__u64 reserved[3];
	struct dg_shm_slot slots[DG_SHM_SLOTS];
};

#define DG_IOCTL_EVAL        _IOWR('L', 0x40, struct dg_gate_request)
#define DG_IOCTL_EVAL_V2     _IOWR('L', 0x41, struct dg_gate_request_v2)
#define DG_IOCTL_MM_INFO     _IOR('L',  0x42, struct dg_mm_info)
#define DG_IOCTL_RING_KICK   _IOWR('L', 0x43, __u32)
#define DG_IOCTL_NESTED_INFO _IOR('L',  0x44, struct dg_nested_info)
#define DG_IOCTL_RING0_HW    _IOR('L',  0x45, struct dg_ring0_hw_info)
#define DG_IOCTL_AI_POLICY   _IOWR('L', 0x46, struct dg_ai_policy)

#endif
