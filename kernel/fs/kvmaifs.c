// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/seq_file.h>
#include <linux/sysfs.h>
#include <linux/kobject.h>
#include <linux/uaccess.h>
#include <linux/capability.h>
#include <linux/string.h>
#include <linux/kstrtox.h>
#include <linux/errno.h>

#include "uapi/gate_uapi.h"
#include "core/decision_gates.h"
#include "kvmaifs.h"
#include "../arch/x86/ring0_hw.h"
#include "../mm/gate_mm.h"

static bool kvmaifs_mountpoint_created;
static bool kvmaifs_fs_registered;

static const char *const kvmaifs_gate_names[DG_OP_COUNT] = {
	[DG_OP_INFO]                 = "info",
	[DG_OP_BUILD_QUEUE]          = "build-queue",
	[DG_OP_OUTPUT_SPAN]          = "output-span",
	[DG_OP_WORKFLOW_ADMISSION]   = "workflow-admission",
	[DG_OP_APPROVED_PLAN]        = "approved-plan",
	[DG_OP_RESEARCH_CYCLE]       = "research-cycle",
	[DG_OP_VALIDATION_ADMISSION] = "validation-admission",
	[DG_OP_VALIDATION_CYCLE]     = "validation-cycle",
	[DG_OP_FORK_PLAN]            = "fork-plan",
	[DG_OP_RELEASE_ROUTE]        = "release-route",
	[DG_OP_EFFORT_GATE]          = "effort-gate",
	[DG_OP_WORKFLOW_VIEW]        = "workflow-view",
	[DG_OP_WORKFLOW_INTERVAL]    = "workflow-interval",
	[DG_OP_MM_PRESSURE]          = "mm-pressure",
	[DG_OP_FS_QUOTA_GATE]        = "fs-quota-gate",
	[DG_OP_RING_TRANSITION]      = "ring-transition",
	[DG_OP_AI_CONTEXT_BUDGET]    = "ai-context-budget",
	[DG_OP_NESTED_VIRT_GATE]     = "nested-virt-gate",
};

static u32 kvmaifs_feature_mask(void)
{
	return DG_FEAT_SCALAR_V1 |
	       DG_FEAT_ASM_X86_64 |
	       DG_FEAT_MMAP_SPSC_RING |
	       DG_FEAT_KVMAIFS |
	       DG_FEAT_EXTENDED_GATES |
	       DG_FEAT_NESTED_VIRT |
	       DG_FEAT_AI_AUTONOMOUS;
}

static int kvmaifs_status_show(struct seq_file *m, void *v)
{
	struct dg_nested_info ninfo;
	u32 feats = kvmaifs_feature_mask();

	kvmai_query_nested_info(&ninfo);
	seq_printf(m, "module: kernel_decision_gates\n");
	seq_printf(m, "abi_v1: %u\n", DG_ABI_VERSION);
	seq_printf(m, "abi_v2: %u\n", DG_ABI_VERSION_V2);
	seq_printf(m, "op_count: %u\n", DG_OP_COUNT);
	seq_printf(m, "ring0_cpl: %u\n", kvmai_current_cpl());
	seq_printf(m, "features_hex: 0x%08x\n", feats);
	seq_printf(m, "features: scalar_v1 asm_x86_64 mmap_spsc_ring kvmaifs extended_gates nested_virt ai_autonomous\n");
	seq_printf(m, "total_evals: %llu\n", kvmai_total_evals());
	seq_printf(m, "cpu_vendor: %s\n", ninfo.cpu_vendor);
	seq_printf(m, "hv_signature: %s\n", ninfo.hv_signature);
	seq_printf(m, "kvm_guest: %s\n",
		   (ninfo.virt_flags & DG_VIRT_HYPERVISOR) ? "yes" : "no");
	seq_printf(m, "nested_capable: %s\n",
		   (ninfo.virt_flags & (DG_VIRT_SVM | DG_VIRT_VMX)) ? "yes" : "no");
	seq_printf(m, "virt_flags: 0x%08x\n", ninfo.virt_flags);
	return 0;
}

static int kvmaifs_status_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvmaifs_status_show, NULL);
}

static const struct file_operations kvmaifs_status_fops = {
	.open    = kvmaifs_status_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int kvmaifs_mm_stats_show(struct seq_file *m, void *v)
{
	kvmai_format_mm_stats(m);
	return 0;
}

static int kvmaifs_mm_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvmaifs_mm_stats_show, NULL);
}

static const struct file_operations kvmaifs_mm_stats_fops = {
	.open    = kvmaifs_mm_stats_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int kvmaifs_gates_show(struct seq_file *m, void *v)
{
	unsigned int i;

	seq_printf(m, "# id\targc\tname\n");
	for (i = 0; i < DG_OP_COUNT; ++i)
		seq_printf(m, "%u\t%u\t%s\n", i, (unsigned int)dg_argc[i],
			   kvmaifs_gate_names[i]);
	return 0;
}

static int kvmaifs_gates_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvmaifs_gates_show, NULL);
}

static const struct file_operations kvmaifs_gates_fops = {
	.open    = kvmaifs_gates_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int kvmaifs_audit_ring_show(struct seq_file *m, void *v)
{
	kvmai_format_audit_ring(m);
	return 0;
}

static int kvmaifs_audit_ring_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvmaifs_audit_ring_show, NULL);
}

static const struct file_operations kvmaifs_audit_ring_fops = {
	.open    = kvmaifs_audit_ring_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int kvmaifs_ring_topology_show(struct seq_file *m, void *v)
{
	seq_puts(m, "host_ring0: /dev/kernel_decision_gates (CPL=0, C + x86_64 ASM parity, 64KiB SPSC mmap ring)\n");
	seq_puts(m, "host_vfs: /sys/kernel/kvmaifs (magic=0x4B564149, kmem_cache session+audit)\n");
	seq_puts(m, "kvm_l2_ring3: CPL=3 user_mailbox@0x062000 -> int 0x92 -> CPL=2\n");
	seq_puts(m, "kvm_l2_ring2: CPL=2 ringfs@0x040000 quota+journal -> int 0x91 -> CPL=1\n");
	seq_puts(m, "kvm_l2_ring1: CPL=1 supervisor@0x050000 policy -> int 0x90 -> CPL=0\n");
	seq_puts(m, "kvm_l2_ring0: CPL=0 dg_dispatch_c + dg_dispatch_asm + SVM VMRUN -> L3\n");
	seq_puts(m, "kvm_l3_nested: L3@0x070000 mailbox@0x071000 -> VMMCALL #VMEXIT(0x81) -> L2 Ring 0\n");
	return 0;
}

static int kvmaifs_ring_topology_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvmaifs_ring_topology_show, NULL);
}

static const struct file_operations kvmaifs_ring_topology_fops = {
	.open    = kvmaifs_ring_topology_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int kvmaifs_nested_virt_show(struct seq_file *m, void *v)
{
	struct dg_nested_info ninfo;

	kvmai_query_nested_info(&ninfo);
	seq_printf(m, "abi: %u\n", ninfo.abi);
	seq_printf(m, "cpl: %u\n", ninfo.cpl);
	seq_printf(m, "cpu_vendor: %s\n", ninfo.cpu_vendor);
	seq_printf(m, "hv_signature: %s\n", ninfo.hv_signature);
	seq_printf(m, "virt_flags: 0x%08x\n", ninfo.virt_flags);
	seq_printf(m, "hypervisor: %u\n", !!(ninfo.virt_flags & DG_VIRT_HYPERVISOR));
	seq_printf(m, "svm: %u\n", !!(ninfo.virt_flags & DG_VIRT_SVM));
	seq_printf(m, "vmx: %u\n", !!(ninfo.virt_flags & DG_VIRT_VMX));
	seq_printf(m, "npt_ept: %u\n", !!(ninfo.virt_flags & DG_VIRT_NPT_EPT));
	seq_printf(m, "nrips: %u\n", !!(ninfo.virt_flags & DG_VIRT_NRIPS));
	seq_printf(m, "vmmcall: %u\n", !!(ninfo.virt_flags & DG_VIRT_VMMCALL));
	seq_printf(m, "max_asid: %u\n", ninfo.max_asid);
	seq_printf(m, "msr_efer: 0x%016llx\n", ninfo.efer_snapshot);
	return 0;
}

static int kvmaifs_nested_virt_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvmaifs_nested_virt_show, NULL);
}

static const struct file_operations kvmaifs_nested_virt_fops = {
	.open    = kvmaifs_nested_virt_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int kvmaifs_ring0_hw_show(struct seq_file *m, void *v)
{
	kvmai_format_ring0_hw(m);
	return 0;
}

static int kvmaifs_ring0_hw_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvmaifs_ring0_hw_show, NULL);
}

static const struct file_operations kvmaifs_ring0_hw_fops = {
	.open    = kvmaifs_ring0_hw_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int kvmaifs_ai_policy_show(struct seq_file *m, void *v)
{
	kvmai_format_ai_policy(m);
	return 0;
}

static int kvmaifs_ai_policy_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvmaifs_ai_policy_show, NULL);
}

static ssize_t kvmaifs_ai_policy_write(struct file *file, const char __user *buf,
				       size_t len, loff_t *ppos)
{
	char kbuf[64];
	char *p, *tok;
	u32 vals[3];
	struct dg_ai_policy pol;
	size_t n;
	int idx, rc;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!len || len >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	n = len;
	while (n > 0 && (kbuf[n - 1] == '\n' || kbuf[n - 1] == '\r'))
		kbuf[--n] = '\0';

	if (strcmp(kbuf, "reset") == 0) {
		kvmai_reset_ai_policy();
		return (ssize_t)len;
	}

	p = kbuf;
	for (idx = 0; idx < 3; ++idx) {
		tok = strsep(&p, ",");
		if (!tok || !*tok)
			return -EINVAL;
		rc = kstrtou32(tok, 0, &vals[idx]);
		if (rc)
			return rc;
	}
	if (p != NULL)
		return -EINVAL;

	memset(&pol, 0, sizeof(pol));
	pol.abi = DG_ABI_VERSION_V2;
	pol.cmd = DG_AI_POLICY_READ;
	rc = kvmai_ai_policy_rw(&pol);
	if (rc)
		return rc;

	pol.cmd = DG_AI_POLICY_WRITE;
	pol.authority_mask = vals[0];
	pol.escalated_cpl = vals[1];
	pol.cap_rights = vals[2];
	rc = kvmai_ai_policy_rw(&pol);
	if (rc)
		return rc;

	return (ssize_t)len;
}

static const struct file_operations kvmaifs_ai_policy_fops = {
	.open    = kvmaifs_ai_policy_open,
	.read    = seq_read,
	.write   = kvmaifs_ai_policy_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int kvmaifs_control_show(struct seq_file *m, void *v)
{
	seq_puts(m, "commands: reset_stats clear_audit clear_ai_policy\n");
	return 0;
}

static int kvmaifs_control_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvmaifs_control_show, NULL);
}

static ssize_t kvmaifs_control_write(struct file *file, const char __user *buf,
				     size_t len, loff_t *ppos)
{
	char kbuf[64];
	size_t n;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!len || len >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	n = len;
	while (n > 0 && (kbuf[n - 1] == '\n' || kbuf[n - 1] == '\r'))
		kbuf[--n] = '\0';

	if (strcmp(kbuf, "reset_stats") == 0)
		kvmai_reset_stats();
	else if (strcmp(kbuf, "clear_audit") == 0)
		kvmai_clear_audit();
	else if (strcmp(kbuf, "clear_ai_policy") == 0)
		kvmai_reset_ai_policy();
	else
		return -EINVAL;

	return (ssize_t)len;
}

static const struct file_operations kvmaifs_control_fops = {
	.open    = kvmaifs_control_open,
	.read    = seq_read,
	.write   = kvmaifs_control_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

/*
 * Linux simple_fill_super() iterates while (!files->name || files->name[0]):
 * NULL name entries at indices 0 and 1 are skipped (preserving inode 1 for root),
 * real files start at index 2, and {"", NULL, 0} terminates the loop.
 */
static const struct tree_descr kvmaifs_files[] = {
	[0] = { NULL, NULL, 0 },
	[1] = { NULL, NULL, 0 },
	[2] = { "status",        &kvmaifs_status_fops,        0444 },
	[3] = { "mm_stats",      &kvmaifs_mm_stats_fops,      0444 },
	[4] = { "gates",         &kvmaifs_gates_fops,         0444 },
	[5] = { "audit_ring",    &kvmaifs_audit_ring_fops,    0444 },
	[6] = { "ring_topology", &kvmaifs_ring_topology_fops, 0444 },
	[7] = { "nested_virt",   &kvmaifs_nested_virt_fops,   0444 },
	[8] = { "control",       &kvmaifs_control_fops,       0644 },
	[9] = { "ring0_hw",      &kvmaifs_ring0_hw_fops,      0444 },
	[10] = { "ai_policy",    &kvmaifs_ai_policy_fops,     0644 },
	{ "", NULL, 0 },
};

static int kvmaifs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	return simple_fill_super(sb, KVMAIFS_MAGIC, kvmaifs_files);
}

static int kvmaifs_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, kvmaifs_fill_super);
}

static const struct fs_context_operations kvmaifs_context_ops = {
	.get_tree = kvmaifs_get_tree,
};

static int kvmaifs_init_fs_context(struct fs_context *fc)
{
	fc->ops = &kvmaifs_context_ops;
	return 0;
}

static struct file_system_type kvmaifs_fs_type = {
	.owner           = THIS_MODULE,
	.name            = KVMAIFS_FS_NAME,
	.init_fs_context = kvmaifs_init_fs_context,
	.kill_sb         = kill_litter_super,
};

int kvmaifs_init(void)
{
	int rc;

	rc = sysfs_create_mount_point(kernel_kobj, KVMAIFS_FS_NAME);
	if (rc)
		return rc;
	kvmaifs_mountpoint_created = true;

	rc = register_filesystem(&kvmaifs_fs_type);
	if (rc) {
		sysfs_remove_mount_point(kernel_kobj, KVMAIFS_FS_NAME);
		kvmaifs_mountpoint_created = false;
		return rc;
	}
	kvmaifs_fs_registered = true;
	return 0;
}

void kvmaifs_exit(void)
{
	if (kvmaifs_fs_registered) {
		unregister_filesystem(&kvmaifs_fs_type);
		kvmaifs_fs_registered = false;
	}
	if (kvmaifs_mountpoint_created) {
		sysfs_remove_mount_point(kernel_kobj, KVMAIFS_FS_NAME);
		kvmaifs_mountpoint_created = false;
	}
}
