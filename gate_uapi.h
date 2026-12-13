/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef DG_GATE_UAPI_H
#define DG_GATE_UAPI_H
#include <linux/types.h>
#include <linux/ioctl.h>
#define DG_ABI_VERSION 1U
#define DG_DEVICE_PATH "/dev/kernel_decision_gates"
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
    DG_OP_WORKFLOW_INTERVAL = 12
};
/* 64 bytes, no pointers or architecture-dependent padding. */
struct dg_gate_request {
    __u32 abi;
    __u32 op;
    __u32 args[8];
    __u32 out[4];
    __u32 cpl;
    __u32 reserved;
};
#define DG_IOCTL_EVAL _IOWR('L', 0x40, struct dg_gate_request)
#endif
