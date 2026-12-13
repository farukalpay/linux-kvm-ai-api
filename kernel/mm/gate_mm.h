/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVMAI_GATE_MM_H
#define KVMAI_GATE_MM_H

#include <linux/types.h>
#include <linux/mm_types.h>
#include <linux/seq_file.h>
#include <linux/atomic.h>
#include "uapi/gate_uapi.h"

#define KVMAI_AUDIT_RING_SIZE 256U

struct kvmai_session {
	struct dg_shm_ring *ring;
	atomic64_t seq;
	u64 session_id;
};

struct kvmai_audit_entry {
	u64 seq;
	u64 tsc_cycles;
	u64 receipt_hash;
	u32 op;
	u32 cpl;
	u32 inode_hint;
	u32 status;
	u32 out[4];
};

int kvmai_mm_init(void);
void kvmai_mm_exit(void);

struct kvmai_session *kvmai_session_create(void);
void kvmai_session_destroy(struct kvmai_session *s);
struct dg_shm_ring *kvmai_session_ring(struct kvmai_session *s);
u64 kvmai_session_next_seq(struct kvmai_session *s);

int kvmai_mmap_ring(struct kvmai_session *s, struct vm_area_struct *vma);
int kvmai_ring_kick(struct kvmai_session *s, __u32 *processed);

void kvmai_record_audit(u32 op, u32 cpl, u32 inode_hint, u32 status,
			u64 tsc_cycles, u64 receipt_hash, const u32 out[4]);
void kvmai_record_eval(void);
void kvmai_get_mm_info(struct dg_mm_info *info);
void kvmai_reset_stats(void);
void kvmai_clear_audit(void);

void kvmai_format_mm_stats(struct seq_file *m);
void kvmai_format_audit_ring(struct seq_file *m);

int kvmai_ai_policy_rw(struct dg_ai_policy *p);
void kvmai_reset_ai_policy(void);
void kvmai_format_ai_policy(struct seq_file *m);

u32 kvmai_current_cpl(void);
void kvmai_query_nested_info(struct dg_nested_info *info);
u64 kvmai_total_evals(void);

#endif /* KVMAI_GATE_MM_H */
