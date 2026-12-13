// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/seq_file.h>
#include <linux/atomic.h>
#include <linux/ktime.h>

#ifdef CONFIG_X86
#include <asm/processor.h>
#include <asm/msr.h>
#include <asm/msr-index.h>
#endif

#include "uapi/gate_uapi.h"
#include "core/decision_gates.h"
#include "gate_mm.h"
#include "../arch/x86/ring0_hw.h"

static struct kmem_cache *kvmai_session_cache;
static struct kmem_cache *kvmai_audit_cache;

static DEFINE_SPINLOCK(kvmai_audit_lock);
static struct kvmai_audit_entry *kvmai_audit_ring[KVMAI_AUDIT_RING_SIZE];
static unsigned int kvmai_audit_head;
static unsigned int kvmai_audit_count;
static u64 kvmai_audit_seq;

static atomic64_t kvmai_next_session_id = ATOMIC64_INIT(0);
static atomic64_t kvmai_active_sessions = ATOMIC64_INIT(0);
static atomic64_t kvmai_total_alloc_pages = ATOMIC64_INIT(0);
static atomic64_t kvmai_slab_session_objs = ATOMIC64_INIT(0);
static atomic64_t kvmai_slab_audit_objs = ATOMIC64_INIT(0);
static atomic64_t kvmai_ring_submissions = ATOMIC64_INIT(0);
static atomic64_t kvmai_eval_count = ATOMIC64_INIT(0);

static DEFINE_SPINLOCK(kvmai_ai_policy_lock);
static struct dg_ai_policy kvmai_ai_policy = {
	.abi = DG_ABI_VERSION_V2,
	.escalated_cpl = 3U,
};

static inline u64 kvmai_read_tsc(void)
{
#ifdef CONFIG_X86
	return rdtsc_ordered();
#else
	return ktime_get_ns();
#endif
}

u32 kvmai_current_cpl(void)
{
#ifdef CONFIG_X86
	unsigned short cs;

	asm volatile("mov %%cs, %0" : "=r"(cs));
	return cs & 3U;
#else
	return U32_MAX;
#endif
}

void kvmai_query_nested_info(struct dg_nested_info *info)
{
	memset(info, 0, sizeof(*info));
	info->abi = DG_ABI_VERSION_V2;
	info->cpl = kvmai_current_cpl();

#ifdef CONFIG_X86
	{
		unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
		unsigned int max_ext = 0;
		u64 efer = 0;

		cpuid(0x0U, &eax, &ebx, &ecx, &edx);
		memcpy(&info->cpu_vendor[0], &ebx, 4);
		memcpy(&info->cpu_vendor[4], &edx, 4);
		memcpy(&info->cpu_vendor[8], &ecx, 4);
		info->cpu_vendor[12] = '\0';

		cpuid(0x1U, &eax, &ebx, &ecx, &edx);
		if (ecx & BIT(5))
			info->virt_flags |= DG_VIRT_VMX;
		if (ecx & BIT(31))
			info->virt_flags |= DG_VIRT_HYPERVISOR;

		if (info->virt_flags & DG_VIRT_HYPERVISOR) {
			cpuid(0x40000000U, &eax, &ebx, &ecx, &edx);
			memcpy(&info->hv_signature[0], &ebx, 4);
			memcpy(&info->hv_signature[4], &ecx, 4);
			memcpy(&info->hv_signature[8], &edx, 4);
			info->hv_signature[12] = '\0';
		} else {
			strscpy(info->hv_signature, "baremetal",
				sizeof(info->hv_signature));
		}

		cpuid(0x80000000U, &max_ext, &ebx, &ecx, &edx);
		if (max_ext >= 0x80000001U) {
			cpuid(0x80000001U, &eax, &ebx, &ecx, &edx);
			if (ecx & BIT(2))
				info->virt_flags |= DG_VIRT_SVM;
		}

		if ((info->virt_flags & DG_VIRT_SVM) && max_ext >= 0x8000000AU) {
			cpuid(0x8000000AU, &eax, &ebx, &ecx, &edx);
			info->max_asid = ebx;
			if (edx & BIT(0))
				info->virt_flags |= DG_VIRT_NPT_EPT;
			if (edx & BIT(3))
				info->virt_flags |= DG_VIRT_NRIPS;
		}

		if (info->virt_flags & (DG_VIRT_SVM | DG_VIRT_VMX))
			info->virt_flags |= DG_VIRT_VMMCALL;

		if (rdmsrl_safe(MSR_EFER, &efer) == 0)
			info->efer_snapshot = efer;
	}
#else
	strscpy(info->cpu_vendor, "non-x86", sizeof(info->cpu_vendor));
	strscpy(info->hv_signature, "none", sizeof(info->hv_signature));
#endif
}

int kvmai_mm_init(void)
{
	kvmai_session_cache = kmem_cache_create("kvmai_session_cache",
						sizeof(struct kvmai_session),
						0, SLAB_HWCACHE_ALIGN, NULL);
	if (!kvmai_session_cache)
		return -ENOMEM;

	kvmai_audit_cache = kmem_cache_create("kvmai_audit_cache",
					      sizeof(struct kvmai_audit_entry),
					      0, SLAB_HWCACHE_ALIGN, NULL);
	if (!kvmai_audit_cache) {
		kmem_cache_destroy(kvmai_session_cache);
		kvmai_session_cache = NULL;
		return -ENOMEM;
	}
	return 0;
}

void kvmai_mm_exit(void)
{
	kvmai_clear_audit();
	if (kvmai_audit_cache) {
		kmem_cache_destroy(kvmai_audit_cache);
		kvmai_audit_cache = NULL;
	}
	if (kvmai_session_cache) {
		kmem_cache_destroy(kvmai_session_cache);
		kvmai_session_cache = NULL;
	}
}

struct kvmai_session *kvmai_session_create(void)
{
	struct kvmai_session *s;
	struct dg_shm_ring *ring;

	if (!kvmai_session_cache)
		return NULL;

	s = kmem_cache_zalloc(kvmai_session_cache, GFP_KERNEL);
	if (!s)
		return NULL;

	ring = alloc_pages_exact(DG_SHM_BYTES, GFP_KERNEL | __GFP_ZERO);
	if (!ring) {
		kmem_cache_free(kvmai_session_cache, s);
		return NULL;
	}

	ring->magic = DG_SHM_RING_MAGIC;
	ring->capacity = DG_SHM_SLOTS;

	s->ring = ring;
	atomic64_set(&s->seq, 0);
	s->session_id = (u64)atomic64_inc_return(&kvmai_next_session_id);

	atomic64_inc(&kvmai_active_sessions);
	atomic64_inc(&kvmai_slab_session_objs);
	atomic64_add(DG_SHM_BYTES >> PAGE_SHIFT, &kvmai_total_alloc_pages);

	return s;
}

void kvmai_session_destroy(struct kvmai_session *s)
{
	if (!s)
		return;

	if (s->ring) {
		free_pages_exact(s->ring, DG_SHM_BYTES);
		s->ring = NULL;
		atomic64_sub(DG_SHM_BYTES >> PAGE_SHIFT, &kvmai_total_alloc_pages);
	}

	atomic64_dec(&kvmai_active_sessions);
	atomic64_dec(&kvmai_slab_session_objs);
	kmem_cache_free(kvmai_session_cache, s);
}

struct dg_shm_ring *kvmai_session_ring(struct kvmai_session *s)
{
	return s ? s->ring : NULL;
}

u64 kvmai_session_next_seq(struct kvmai_session *s)
{
	if (!s)
		return 0;
	return (u64)atomic64_inc_return(&s->seq);
}

int kvmai_mmap_ring(struct kvmai_session *s, struct vm_area_struct *vma)
{
	unsigned long size;

	if (!s || !s->ring || !vma)
		return -EINVAL;

	size = vma->vm_end - vma->vm_start;
	if (size != DG_SHM_BYTES || vma->vm_pgoff != 0)
		return -EINVAL;

	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);

	return remap_pfn_range(vma, vma->vm_start,
			       page_to_pfn(virt_to_page(s->ring)),
			       DG_SHM_BYTES, vma->vm_page_prot);
}

void kvmai_record_audit(u32 op, u32 cpl, u32 inode_hint, u32 status,
			u64 tsc_cycles, u64 receipt_hash, const u32 out[4])
{
	struct kvmai_audit_entry *entry;
	struct kvmai_audit_entry *evicted;

	if (!kvmai_audit_cache)
		return;

	entry = kmem_cache_zalloc(kvmai_audit_cache, GFP_KERNEL);
	if (!entry)
		return;

	entry->op = op;
	entry->cpl = cpl;
	entry->inode_hint = inode_hint;
	entry->status = status;
	entry->tsc_cycles = tsc_cycles;
	entry->receipt_hash = receipt_hash;
	if (out)
		memcpy(entry->out, out, sizeof(entry->out));

	spin_lock(&kvmai_audit_lock);
	entry->seq = ++kvmai_audit_seq;
	evicted = kvmai_audit_ring[kvmai_audit_head];
	kvmai_audit_ring[kvmai_audit_head] = entry;
	kvmai_audit_head = (kvmai_audit_head + 1U) % KVMAI_AUDIT_RING_SIZE;
	if (kvmai_audit_count < KVMAI_AUDIT_RING_SIZE) {
		kvmai_audit_count++;
		atomic64_inc(&kvmai_slab_audit_objs);
	}
	spin_unlock(&kvmai_audit_lock);

	if (evicted)
		kmem_cache_free(kvmai_audit_cache, evicted);
}

void kvmai_record_eval(void)
{
	atomic64_inc(&kvmai_eval_count);
	kvmai_percpu_eval_inc();
}

u64 kvmai_total_evals(void)
{
	return (u64)atomic64_read(&kvmai_eval_count);
}

int kvmai_ring_kick(struct kvmai_session *s, __u32 *processed)
{
	struct dg_shm_ring *ring;
	struct dg_nested_info ninfo;
	bool nested_capable;
	u32 head, tail, cpl;
	u32 count = 0;
	u64 last_tsc = 0;

	if (!s || !s->ring || !processed)
		return -EINVAL;

	ring = s->ring;
	if (READ_ONCE(ring->magic) != DG_SHM_RING_MAGIC ||
	    READ_ONCE(ring->capacity) != DG_SHM_SLOTS)
		return -EINVAL;

	head = smp_load_acquire(&ring->head);
	tail = READ_ONCE(ring->tail);
	if (head >= DG_SHM_SLOTS || tail >= DG_SHM_SLOTS)
		return -EINVAL;

	cpl = kvmai_current_cpl();
	kvmai_query_nested_info(&ninfo);
	nested_capable = !!(ninfo.virt_flags & (DG_VIRT_SVM | DG_VIRT_VMX));

	while (tail != head && count < DG_SHM_SLOTS) {
		struct dg_shm_slot *slot = &ring->slots[tail];
		__u32 args[8];
		__u32 out[4] = {0, 0, 0, 0};
		__u32 asm_out[4] = {0, 0, 0, 0};
		__u32 rwords[14];
		__u32 op, flags, status = 0;
		u64 t0, t1, tsc_delta, receipt_hash;
		unsigned int i;
		bool valid = true;

		op = READ_ONCE(slot->op);
		flags = READ_ONCE(slot->flags);
		for (i = 0; i < 8; ++i)
			args[i] = READ_ONCE(slot->args[i]);

		if (flags & ~(DG_REQ_FLAG_VERIFY_ASM | DG_REQ_FLAG_RECORD_AUDIT))
			valid = false;
		if (op >= DG_OP_COUNT)
			valid = false;
		if (valid) {
			for (i = dg_argc[op]; i < 8; ++i) {
				if (args[i]) {
					valid = false;
					break;
				}
			}
		}

		if (!valid) {
			memset(slot->out, 0, sizeof(slot->out));
			slot->cpl = cpl;
			slot->tsc_cycles = 0;
			slot->receipt_hash = 0;
			WRITE_ONCE(slot->status, 0);
		} else {
			t0 = kvmai_read_tsc();
			if (op == DG_OP_INFO) {
				out[0] = DG_ABI_VERSION_V2;
				out[1] = DG_OP_NESTED_VIRT_GATE;
				out[2] = DG_FEAT_SCALAR_V1 | DG_FEAT_ASM_X86_64 |
					 DG_FEAT_MMAP_SPSC_RING | DG_FEAT_KVMAIFS |
					 DG_FEAT_EXTENDED_GATES | DG_FEAT_NESTED_VIRT |
					 DG_FEAT_AI_AUTONOMOUS;
				out[3] = DG_OP_COUNT;
			} else {
				dg_dispatch_c(op, args, out);
			}
			status = DG_STATUS_OK;

			if ((flags & DG_REQ_FLAG_VERIFY_ASM) && op >= 1U) {
				if (dg_dispatch_asm(op, args, asm_out) == 0 &&
				    memcmp(out, asm_out, sizeof(out)) == 0)
					status |= DG_STATUS_ASM_PARITY;
			}
			t1 = kvmai_read_tsc();
			tsc_delta = t1 - t0;
			last_tsc = t1;

			rwords[0] = op;
			rwords[1] = cpl;
			memcpy(&rwords[2], args, sizeof(args));
			memcpy(&rwords[10], out, sizeof(out));
			receipt_hash = dg_fnv1a64_words(rwords, 14);

			if (nested_capable)
				status |= DG_STATUS_NESTED_CAPABLE;

			if (flags & DG_REQ_FLAG_RECORD_AUDIT) {
				status |= DG_STATUS_AUDIT_LOGGED;
				kvmai_record_audit(op, cpl, 0U, status,
						   tsc_delta, receipt_hash, out);
			}

			memcpy(slot->out, out, sizeof(out));
			slot->cpl = cpl;
			slot->tsc_cycles = tsc_delta;
			slot->receipt_hash = receipt_hash;
			WRITE_ONCE(slot->status, status);
		}

		tail = (tail + 1U) % DG_SHM_SLOTS;
		count++;
	}

	if (count) {
		ring->consumed_total += count;
		ring->last_tsc = last_tsc ? last_tsc : kvmai_read_tsc();
		atomic64_add(count, &kvmai_ring_submissions);
		atomic64_add(count, &kvmai_eval_count);
		kvmai_percpu_eval_add(count);
	}
	smp_store_release(&ring->tail, tail);

	*processed = count;
	return 0;
}

void kvmai_get_mm_info(struct dg_mm_info *info)
{
	memset(info, 0, sizeof(*info));
	info->abi = DG_ABI_VERSION_V2;
	info->shm_order = (u32)get_order(DG_SHM_BYTES);
	info->shm_bytes = DG_SHM_BYTES;
	info->active_sessions = (u64)atomic64_read(&kvmai_active_sessions);
	info->total_alloc_pages = (u64)atomic64_read(&kvmai_total_alloc_pages);
	info->slab_session_objs = (u64)atomic64_read(&kvmai_slab_session_objs);
	info->slab_audit_objs = (u64)atomic64_read(&kvmai_slab_audit_objs);
	info->ring_submissions = (u64)atomic64_read(&kvmai_ring_submissions);
}

void kvmai_reset_stats(void)
{
	atomic64_set(&kvmai_ring_submissions, 0);
	atomic64_set(&kvmai_eval_count, 0);
	kvmai_percpu_eval_reset();
}

void kvmai_clear_audit(void)
{
	struct kvmai_audit_entry *to_free[32];
	unsigned int batch;
	unsigned int i;

	do {
		batch = 0;
		spin_lock(&kvmai_audit_lock);
		for (i = 0; i < KVMAI_AUDIT_RING_SIZE && batch < ARRAY_SIZE(to_free); ++i) {
			if (kvmai_audit_ring[i]) {
				to_free[batch++] = kvmai_audit_ring[i];
				kvmai_audit_ring[i] = NULL;
			}
		}
		if (batch == 0) {
			kvmai_audit_head = 0;
			kvmai_audit_count = 0;
			atomic64_set(&kvmai_slab_audit_objs, 0);
		} else {
			if (kvmai_audit_count >= batch)
				kvmai_audit_count -= batch;
			else
				kvmai_audit_count = 0;
			atomic64_sub(batch, &kvmai_slab_audit_objs);
		}
		spin_unlock(&kvmai_audit_lock);

		if (kvmai_audit_cache) {
			for (i = 0; i < batch; ++i)
				kmem_cache_free(kvmai_audit_cache, to_free[i]);
		}
	} while (batch > 0);
}

void kvmai_format_mm_stats(struct seq_file *m)
{
	struct dg_mm_info info;

	kvmai_get_mm_info(&info);
	seq_printf(m, "abi: %u\n", info.abi);
	seq_printf(m, "slab_session_cache: kvmai_session_cache (obj_size=%zu)\n",
		   sizeof(struct kvmai_session));
	seq_printf(m, "slab_audit_cache: kvmai_audit_cache (obj_size=%zu, capacity=%u)\n",
		   sizeof(struct kvmai_audit_entry), KVMAI_AUDIT_RING_SIZE);
	seq_printf(m, "shm_order: %u\n", info.shm_order);
	seq_printf(m, "shm_bytes: %llu\n", info.shm_bytes);
	seq_printf(m, "shm_slots: %u\n", DG_SHM_SLOTS);
	seq_printf(m, "active_sessions: %llu\n", info.active_sessions);
	seq_printf(m, "total_alloc_pages: %llu\n", info.total_alloc_pages);
	seq_printf(m, "slab_session_objs: %llu\n", info.slab_session_objs);
	seq_printf(m, "slab_audit_objs: %llu\n", info.slab_audit_objs);
	seq_printf(m, "ring_submissions: %llu\n", info.ring_submissions);
	seq_printf(m, "total_evals: %llu\n", kvmai_total_evals());
}

void kvmai_format_audit_ring(struct seq_file *m)
{
	seq_puts(m, "# seq\top\tcpl\tinode\tstatus\tparity\ttsc_cycles\treceipt_hash\tout0\tout1\tout2\tout3\n");
	spin_lock(&kvmai_audit_lock);
	if (kvmai_audit_count > 0) {
		unsigned int start = (kvmai_audit_count < KVMAI_AUDIT_RING_SIZE)
				     ? 0U
				     : kvmai_audit_head;
		unsigned int i;

		for (i = 0; i < kvmai_audit_count; ++i) {
			unsigned int idx = (start + i) % KVMAI_AUDIT_RING_SIZE;
			const struct kvmai_audit_entry *e = kvmai_audit_ring[idx];

			if (!e)
				continue;
			seq_printf(m, "%llu\t%u\t%u\t%u\t0x%x\t%u\t%llu\t0x%016llx\t0x%x\t0x%x\t0x%x\t0x%x\n",
				   e->seq, e->op, e->cpl, e->inode_hint,
				   e->status,
				   !!(e->status & DG_STATUS_ASM_PARITY),
				   e->tsc_cycles, e->receipt_hash,
				   e->out[0], e->out[1], e->out[2], e->out[3]);
		}
	}
	spin_unlock(&kvmai_audit_lock);
}

int kvmai_ai_policy_rw(struct dg_ai_policy *p)
{
	if (!p || p->abi != DG_ABI_VERSION_V2)
		return -EINVAL;

	if (p->cmd == DG_AI_POLICY_READ) {
		spin_lock(&kvmai_ai_policy_lock);
		*p = kvmai_ai_policy;
		spin_unlock(&kvmai_ai_policy_lock);
		p->cmd = DG_AI_POLICY_READ;
		return 0;
	}

	if (p->cmd == DG_AI_POLICY_WRITE) {
		if (p->escalated_cpl > 3U || p->gate_override_op >= DG_OP_COUNT)
			return -EINVAL;

		spin_lock(&kvmai_ai_policy_lock);
		kvmai_ai_policy.abi = DG_ABI_VERSION_V2;
		kvmai_ai_policy.authority_mask = p->authority_mask;
		kvmai_ai_policy.escalated_cpl = p->escalated_cpl;
		kvmai_ai_policy.cap_rights = p->cap_rights;
		kvmai_ai_policy.gate_override_op = p->gate_override_op;
		kvmai_ai_policy.ai_model_tag = p->ai_model_tag;
		kvmai_ai_policy.last_exec_rax = p->last_exec_rax;
		kvmai_ai_policy.policy_seq++;
		kvmai_ai_policy.last_mutation_tsc = kvmai_read_tsc();
		*p = kvmai_ai_policy;
		spin_unlock(&kvmai_ai_policy_lock);
		p->cmd = DG_AI_POLICY_WRITE;
		return 0;
	}

	return -EINVAL;
}

void kvmai_reset_ai_policy(void)
{
	spin_lock(&kvmai_ai_policy_lock);
	memset(&kvmai_ai_policy, 0, sizeof(kvmai_ai_policy));
	kvmai_ai_policy.abi = DG_ABI_VERSION_V2;
	kvmai_ai_policy.escalated_cpl = 3U;
	spin_unlock(&kvmai_ai_policy_lock);
}

void kvmai_format_ai_policy(struct seq_file *m)
{
	struct dg_ai_policy pol;

	spin_lock(&kvmai_ai_policy_lock);
	pol = kvmai_ai_policy;
	spin_unlock(&kvmai_ai_policy_lock);

	seq_printf(m, "abi: %u\n", pol.abi);
	seq_printf(m, "authority_mask: 0x%08x\n", pol.authority_mask);
	seq_printf(m, "escalated_cpl: %u\n", pol.escalated_cpl);
	seq_printf(m, "cap_rights: 0x%08x\n", pol.cap_rights);
	seq_printf(m, "gate_override_op: %u\n", pol.gate_override_op);
	seq_printf(m, "policy_seq: %llu\n", pol.policy_seq);
	seq_printf(m, "ai_model_tag: 0x%016llx\n", pol.ai_model_tag);
	seq_printf(m, "last_exec_rax: 0x%016llx\n", pol.last_exec_rax);
	seq_printf(m, "last_mutation_tsc: %llu\n", pol.last_mutation_tsc);
}
