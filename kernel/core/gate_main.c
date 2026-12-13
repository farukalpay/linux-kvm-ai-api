// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/build_bug.h>

#ifdef CONFIG_X86
#include <asm/msr.h>
#endif

#include "uapi/gate_uapi.h"
#include "core/decision_gates.h"
#include "../arch/x86/ring0_hw.h"
#include "../mm/gate_mm.h"
#include "../fs/kvmaifs.h"

/*
 * Host Ring-0 scalar decision gate device (/dev/kernel_decision_gates):
 * evaluates pure integer C & x86-64 ASM decision gates, manages per-FD
 * 64 KiB zero-copy SPSC rings, records Ring-0 audit logs, and exposes
 * Ring-0 CPUID/MSR nested virtualization telemetry.
 */

static_assert(sizeof(struct dg_gate_request) == 64);
static_assert(sizeof(struct dg_gate_request_v2) == 128);
static_assert(sizeof(struct dg_mm_info) == 64);
static_assert(sizeof(struct dg_nested_info) == 64);
static_assert(sizeof(struct dg_ring0_hw_info) == 128);
static_assert(sizeof(struct dg_ai_policy) == 64);
static_assert(sizeof(struct dg_shm_slot) == 80);
static_assert(sizeof(struct dg_shm_ring) <= DG_SHM_BYTES);

static inline u64 dg_read_tsc(void)
{
#ifdef CONFIG_X86
	return rdtsc_ordered();
#else
	return 0;
#endif
}

static int dg_eval_v1(struct dg_gate_request *r)
{
	const __u32 *a = r->args;
	__u32 *o = r->out;
	unsigned int i;

	if (r->abi != DG_ABI_VERSION || r->reserved)
		return -EINVAL;
	if (r->op >= DG_OP_COUNT)
		return -EINVAL;
	for (i = dg_argc[r->op]; i < ARRAY_SIZE(r->args); ++i) {
		if (a[i])
			return -EINVAL;
	}

	memset(o, 0, sizeof(r->out));
	r->cpl = kvmai_current_cpl();

	if (r->op == DG_OP_INFO) {
		o[0] = DG_ABI_VERSION;
		o[1] = DG_OP_NESTED_VIRT_GATE;
	} else {
		if (dg_dispatch_c(r->op, a, o) != 0)
			return -EINVAL;
	}

	kvmai_record_eval();
	return 0;
}

static int dg_eval_v2(struct kvmai_session *s, struct dg_gate_request_v2 *r)
{
	const __u32 *a = r->args;
	__u32 *o = r->out;
	__u32 rwords[14];
	struct dg_nested_info ninfo;
	u64 t0, t1;
	unsigned int i;

	if (r->abi != DG_ABI_VERSION_V2)
		return -EINVAL;
	if (r->reserved[0] || r->reserved[1])
		return -EINVAL;
	if (r->flags & ~(DG_REQ_FLAG_VERIFY_ASM | DG_REQ_FLAG_RECORD_AUDIT))
		return -EINVAL;
	if (r->op >= DG_OP_COUNT)
		return -EINVAL;
	for (i = dg_argc[r->op]; i < ARRAY_SIZE(r->args); ++i) {
		if (a[i])
			return -EINVAL;
	}

	memset(o, 0, sizeof(r->out));
	memset(r->asm_out, 0, sizeof(r->asm_out));
	r->cpl = kvmai_current_cpl();
	r->status = 0;

	t0 = dg_read_tsc();
	if (r->op == DG_OP_INFO) {
		o[0] = DG_ABI_VERSION_V2;
		o[1] = DG_OP_NESTED_VIRT_GATE;
		o[2] = DG_FEAT_SCALAR_V1 | DG_FEAT_ASM_X86_64 |
		       DG_FEAT_MMAP_SPSC_RING | DG_FEAT_KVMAIFS |
		       DG_FEAT_EXTENDED_GATES | DG_FEAT_NESTED_VIRT |
		       DG_FEAT_AI_AUTONOMOUS;
		o[3] = DG_OP_COUNT;
	} else {
		if (dg_dispatch_c(r->op, a, o) != 0)
			return -EINVAL;
	}
	r->status |= DG_STATUS_OK;

	if ((r->flags & DG_REQ_FLAG_VERIFY_ASM) && r->op >= 1U) {
		if (dg_dispatch_asm(r->op, a, r->asm_out) == 0 &&
		    memcmp(o, r->asm_out, sizeof(r->out)) == 0)
			r->status |= DG_STATUS_ASM_PARITY;
	}
	t1 = dg_read_tsc();
	r->tsc_cycles = t1 - t0;

	rwords[0] = r->op;
	rwords[1] = r->cpl;
	memcpy(&rwords[2], r->args, sizeof(r->args));
	memcpy(&rwords[10], r->out, sizeof(r->out));
	r->receipt_hash = dg_fnv1a64_words(rwords, 14);
	r->session_seq = kvmai_session_next_seq(s);

	kvmai_query_nested_info(&ninfo);
	if (ninfo.virt_flags & (DG_VIRT_SVM | DG_VIRT_VMX))
		r->status |= DG_STATUS_NESTED_CAPABLE;

	if (r->flags & DG_REQ_FLAG_RECORD_AUDIT) {
		r->status |= DG_STATUS_AUDIT_LOGGED;
		kvmai_record_audit(r->op, r->cpl, r->inode_hint, r->status,
				   r->tsc_cycles, r->receipt_hash, r->out);
	}

	kvmai_record_eval();
	return 0;
}

static int dg_open(struct inode *inode, struct file *file)
{
	struct kvmai_session *s;
	int rc;

	rc = nonseekable_open(inode, file);
	if (rc)
		return rc;

	s = kvmai_session_create();
	if (!s)
		return -ENOMEM;

	file->private_data = s;
	return 0;
}

static int dg_release(struct inode *inode, struct file *file)
{
	struct kvmai_session *s = file->private_data;

	file->private_data = NULL;
	kvmai_session_destroy(s);
	return 0;
}

static int dg_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct kvmai_session *s = file->private_data;

	return kvmai_mmap_ring(s, vma);
}

static long dg_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct kvmai_session *s = file->private_data;
	void __user *p = (void __user *)arg;
	int rc;

	switch (cmd) {
	case DG_IOCTL_EVAL: {
		struct dg_gate_request r;

		if (copy_from_user(&r, p, sizeof(r)))
			return -EFAULT;
		rc = dg_eval_v1(&r);
		if (rc)
			return rc;
		if (copy_to_user(p, &r, sizeof(r)))
			return -EFAULT;
		return 0;
	}
	case DG_IOCTL_EVAL_V2: {
		struct dg_gate_request_v2 r2;

		if (copy_from_user(&r2, p, sizeof(r2)))
			return -EFAULT;
		rc = dg_eval_v2(s, &r2);
		if (rc)
			return rc;
		if (copy_to_user(p, &r2, sizeof(r2)))
			return -EFAULT;
		return 0;
	}
	case DG_IOCTL_MM_INFO: {
		struct dg_mm_info minfo;

		kvmai_get_mm_info(&minfo);
		if (copy_to_user(p, &minfo, sizeof(minfo)))
			return -EFAULT;
		return 0;
	}
	case DG_IOCTL_RING_KICK: {
		__u32 processed = 0;

		if (copy_from_user(&processed, p, sizeof(processed)))
			return -EFAULT;
		rc = kvmai_ring_kick(s, &processed);
		if (rc)
			return rc;
		if (copy_to_user(p, &processed, sizeof(processed)))
			return -EFAULT;
		return 0;
	}
	case DG_IOCTL_NESTED_INFO: {
		struct dg_nested_info ninfo;

		kvmai_query_nested_info(&ninfo);
		if (copy_to_user(p, &ninfo, sizeof(ninfo)))
			return -EFAULT;
		return 0;
	}
	case DG_IOCTL_RING0_HW: {
		struct dg_ring0_hw_info hw;

		kvmai_query_ring0_hw(s, &hw);
		if (copy_to_user(p, &hw, sizeof(hw)))
			return -EFAULT;
		return 0;
	}
	case DG_IOCTL_AI_POLICY: {
		struct dg_ai_policy pol;

		if (copy_from_user(&pol, p, sizeof(pol)))
			return -EFAULT;
		rc = kvmai_ai_policy_rw(&pol);
		if (rc)
			return rc;
		if (copy_to_user(p, &pol, sizeof(pol)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations dg_fops = {
	.owner          = THIS_MODULE,
	.open           = dg_open,
	.release        = dg_release,
	.unlocked_ioctl = dg_ioctl,
	.mmap           = dg_mmap,
};

static struct miscdevice dg_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "kernel_decision_gates",
	.fops  = &dg_fops,
	.mode  = 0600,
};

static int __init dg_init(void)
{
	int rc;

	rc = kvmai_mm_init();
	if (rc)
		return rc;

	rc = misc_register(&dg_device);
	if (rc) {
		kvmai_mm_exit();
		return rc;
	}

	rc = kvmaifs_init();
	if (rc) {
		misc_deregister(&dg_device);
		kvmai_mm_exit();
		return rc;
	}

	pr_info("kernel_decision_gates: ABI v1/v2 CPL=%u kvmaifs=/sys/kernel/%s\n",
		kvmai_current_cpl(), KVMAIFS_FS_NAME);
	return 0;
}

static void __exit dg_exit(void)
{
	kvmaifs_exit();
	misc_deregister(&dg_device);
	kvmai_mm_exit();
	pr_info("kernel_decision_gates: unloaded\n");
}

module_init(dg_init);
module_exit(dg_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("linux-kvm-ai-api");
MODULE_DESCRIPTION("Host Ring-0 C/ASM scalar decision gates, SPSC mmap ring, kvmaifs, and nested virt telemetry");
