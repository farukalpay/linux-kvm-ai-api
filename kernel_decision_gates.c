// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/build_bug.h>
#include "gate_uapi.h"
#include "decision_gates.h"

/* This driver evaluates scalar functions only. No shell, memory access,
 * device control, user-selected code execution, or mutable policy state. */
static_assert(sizeof(struct dg_gate_request) == 64);
static const unsigned char dg_argc[] = {0, 5, 5, 3, 1, 4, 2, 7, 1, 1, 5, 4, 4};

static __u32 dg_current_cpl(void)
{
#ifdef CONFIG_X86
    unsigned short cs;
    asm volatile("mov %%cs, %0" : "=r"(cs));
    return cs & 3U;
#else
    return U32_MAX; /* x86 CPL is not defined on other architectures. */
#endif
}

static void dg_store64(__u32 *out, __u64 v)
{
    out[0] = (__u32)v;
    out[1] = (__u32)(v >> 32);
}

static int dg_eval(struct dg_gate_request *r)
{
    const __u32 *a = r->args;
    __u32 *o = r->out;
    unsigned int i;
    if (r->abi != DG_ABI_VERSION || r->reserved)
        return -EINVAL;
    if (r->op >= ARRAY_SIZE(dg_argc))
        return -EINVAL;
    for (i = dg_argc[r->op]; i < ARRAY_SIZE(r->args); ++i)
        if (a[i])
            return -EINVAL;
    memset(o, 0, sizeof(r->out));
    r->cpl = dg_current_cpl();
    switch (r->op) {
    case DG_OP_INFO:
        o[0] = DG_ABI_VERSION;
        o[1] = DG_OP_WORKFLOW_INTERVAL;
        break;
    case DG_OP_BUILD_QUEUE:
        dg_build_queue_c(a[0], a[1], a[2], a[3], a[4], o);
        break;
    case DG_OP_OUTPUT_SPAN:
        dg_store64(o, dg_output_span_c(a[0], a[1], a[2], a[3], a[4]));
        break;
    case DG_OP_WORKFLOW_ADMISSION:
        o[0] = dg_workflow_admission_c(a[0], a[1], a[2]);
        break;
    case DG_OP_APPROVED_PLAN:
        o[0] = dg_approved_plan_c(a[0]);
        break;
    case DG_OP_RESEARCH_CYCLE:
        dg_store64(o, dg_research_cycle_c(a[0], a[1], a[2], a[3]));
        break;
    case DG_OP_VALIDATION_ADMISSION:
        o[0] = dg_validation_admission_c(a[0], a[1]);
        break;
    case DG_OP_VALIDATION_CYCLE:
        o[0] = dg_validation_cycle_c(a[0], &a[1]);
        break;
    case DG_OP_FORK_PLAN:
        o[0] = dg_fork_plan_c(a[0]);
        break;
    case DG_OP_RELEASE_ROUTE:
        o[0] = dg_release_route_c(a[0]);
        break;
    case DG_OP_EFFORT_GATE:
        o[0] = dg_effort_gate_c(a[0], a[1], a[2], a[3], a[4]);
        break;
    case DG_OP_WORKFLOW_VIEW:
        o[0] = dg_workflow_view_c(a[0], a[1], a[2], a[3], &o[1]);
        break;
    case DG_OP_WORKFLOW_INTERVAL:
        dg_store64(o, dg_workflow_interval_c(a[0], a[1], a[2], a[3]));
        break;
    default:
        return -EINVAL;
    }
    return 0;
}

static long dg_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    struct dg_gate_request r;
    void __user *p = (void __user *)arg;
    int rc;
    if (cmd != DG_IOCTL_EVAL)
        return -ENOTTY;
    if (copy_from_user(&r, p, sizeof(r)))
        return -EFAULT;
    rc = dg_eval(&r);
    if (rc)
        return rc;
    if (copy_to_user(p, &r, sizeof(r)))
        return -EFAULT;
    return 0;
}

static const struct file_operations dg_fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = dg_ioctl,
    .open = nonseekable_open,
};
static struct miscdevice dg_device = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "kernel_decision_gates",
    .fops = &dg_fops,
    .mode = 0600,
};
static int __init dg_init(void)
{
    int rc = misc_register(&dg_device);
    if (!rc)
        pr_info("kernel_decision_gates: ABI=%u CPL=%u\n", DG_ABI_VERSION, dg_current_cpl());
    return rc;
}
static void __exit dg_exit(void)
{
    misc_deregister(&dg_device);
    pr_info("kernel_decision_gates: unloaded\n");
}
module_init(dg_init);
module_exit(dg_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kernel scalar decision gates, kernel evaluation only");
