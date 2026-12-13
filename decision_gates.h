/* SPDX-License-Identifier: GPL-2.0 */
/* Shared freestanding source for Ring 0 Workflow, build, span and validation
 * gates. No OS services, user pointers across ioctl, or FP/SIMD state. */
#ifndef DG_WORKFLOW_GATES_H
#define DG_WORKFLOW_GATES_H

/* Build queue sentinel (positions 0..31 are valid work lanes). */
#define DG_QUEUE_END          32

/* UTF-8 byte span bounds. Zero is reserved for refusal / unbound span. */
#define DG_SPAN_MAX_TEXT      120000
#define DG_SPAN_MAX_QUOTE     4096
#define DG_SPAN_MAX_TOKEN     512

/* Workflow boundary & progress admission (10 boolean bits + two u32 masks). */
#define DG_WORKFLOW_CANDIDATE      0x001
#define DG_WORKFLOW_INTENT_MASK    0x00f
#define DG_WORKFLOW_TECH_ONLY      0x005
#define DG_WORKFLOW_PROGRESS_MASK  0x3f0
#define DG_WORKFLOW_CAN_BUILD      0x210
#define DG_WORKFLOW_ALL_FLAGS      0x3ff
#define DG_WORKFLOW_BOUNDARY       1
#define DG_WORKFLOW_PROGRESS       2

/* Approved plan retention & draft obligation (9 boolean bits). */
#define DG_PLAN_AUTHORITY     0x003
#define DG_PLAN_DOCUMENT      0x004
#define DG_PLAN_HAS_DRAFT     0x008
#define DG_PLAN_EVIDENCE      0x010
#define DG_PLAN_LIMIT         0x020
#define DG_PLAN_ATTEMPT       0x040
#define DG_PLAN_STOPPED       0x080
#define DG_PLAN_BLOCKED       0x100
#define DG_PLAN_ALL_FLAGS     0x1ff
#define DG_PLAN_VETO          (DG_PLAN_HAS_DRAFT | DG_PLAN_STOPPED | DG_PLAN_BLOCKED)
#define DG_PLAN_RESEARCHED    (DG_PLAN_ATTEMPT | DG_PLAN_EVIDENCE)
#define DG_PLAN_REQUIRE       1
#define DG_PLAN_RETAIN        2

/* Research cycle scheduler (10 boolean bits + attempts + 16-bit masks). */
#define DG_RC_FLAGS           0x3ff
#define DG_RC_ACCESS          0x007
#define DG_RC_AUTHORIZED      0x001
#define DG_RC_CONSENT         0x018
#define DG_RC_REQUIRED        0x008
#define DG_RC_PLANNED         0x020
#define DG_RC_DRAFTED         0x040
#define DG_RC_EXECUTED        0x080
#define DG_RC_CHECKS          0x300
#define DG_RC_LIMIT           3

#define DG_RC_OFF             0
#define DG_RC_PLAN            1
#define DG_RC_APPROVAL        2
#define DG_RC_ACQUIRE         3
#define DG_RC_DRAFT           4
#define DG_RC_RUN             5
#define DG_RC_VERIFY          6
#define DG_RC_EXTEND          7
#define DG_RC_READY           8
#define DG_RC_CHECKPOINT      9

/* Source validation admission & cycle gates. */
#define DG_VALIDATE_ACTIVE    3
#define DG_VALIDATE_SCOPE     15
#define DG_VALIDATE_PLANNED   16
#define DG_VALIDATE_ALL_FLAGS 0x1f
#define DG_VALIDATE_COMMANDS  12
#define DG_VALIDATE_STALL     3
#define DG_VALIDATE_MISSING   1
#define DG_VALIDATE_PLAN      2
#define DG_VALIDATE_READ      3
#define DG_VALIDATE_VERIFY    4
#define DG_VALIDATE_HOLD      5
#define DG_VALIDATE_READY     6

#define DG_VA_SCOPE           0xff
#define DG_VA_REQUIRED        0x1f
#define DG_VA_AUTHORITY       0x300
#define DG_VA_PLAN            0x400
#define DG_VA_ALL_FLAGS       0x7ff
#define DG_VA_MIN             2
#define DG_VA_MAX             32
#define DG_VA_SOURCES         1
#define DG_VA_WAIT            2
#define DG_VA_IMPLEMENT       4

/* Fork plan preview & private snapshot approval (12 boolean bits). */
#define DG_FORK_PUBLISHED     0x007
#define DG_FORK_OPEN          0x018
#define DG_FORK_SETTLED       0x020
#define DG_FORK_SNAPSHOT      0xfc0
#define DG_FORK_FLAGS         0xfff
#define DG_FORK_PREVIEW       1
#define DG_FORK_APPROVE       2

/* Release route selection (11 boolean bits). */
#define DG_RR_AUTHORIZED      0x001
#define DG_RR_STOPPED         0x002
#define DG_RR_PROHIBITED      0x004
#define DG_RR_PROPOSAL        0x008
#define DG_RR_COMPLETE        0x010
#define DG_RR_VERIFIED        0x020
#define DG_RR_ORIGINALS       0x040
#define DG_RR_GENERATED       0x080
#define DG_RR_EXCLUSIVE       0x100
#define DG_RR_STUDY           0x200
#define DG_RR_REQUESTED       0x400
#define DG_RR_FLAGS           0x7ff
#define DG_RR_REQUIRED        (DG_RR_COMPLETE | DG_RR_VERIFIED)
#define DG_RR_VETO            (DG_RR_STOPPED | DG_RR_PROHIBITED | DG_RR_PROPOSAL | DG_RR_ORIGINALS | DG_RR_EXCLUSIVE | DG_RR_STUDY)
#define DG_RR_NONE            0
#define DG_RR_MEASURE         1
#define DG_RR_OFFER           2

/* Effort gate (6 boolean bits + four u16 counters). */
#define DG_EFFORT_ACTION      1
#define DG_EFFORT_COMPUTATION 2
#define DG_EFFORT_EVIDENCE    4
#define DG_EFFORT_RESTRICTED  8
#define DG_EFFORT_STOPPED     16
#define DG_EFFORT_COMPUTED    32
#define DG_EFFORT_ALL_FLAGS   0x3f
#define DG_EFFORT_VETO        (DG_EFFORT_RESTRICTED | DG_EFFORT_STOPPED)
#define DG_EFFORT_READY       (DG_EFFORT_ACTION | DG_EFFORT_COMPUTATION)
#define DG_EFFORT_COMPUTE     1
#define DG_EFFORT_STOP        2

/* Read-only Workflow plan/diff view partitioning. */
#define DG_VIEW_PLAN          1
#define DG_VIEW_DIFF          2
#define DG_VIEW_BOUND         0x1f
#define DG_VIEW_OWNER         0x20
#define DG_VIEW_FROZEN        0x40
#define DG_VIEW_ALL           0x7f
#define DG_VIEW_CARD          1
#define DG_VIEW_FOLD          2
#define DG_VIEW_TEXT          4

#if defined(__ASSEMBLER__) || defined(__ASSEMBLY__)
#ifndef DG_OPERATOR_RET
#define DG_OPERATOR_RET ret
#endif
#else
#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/limits.h>
#define DG_GATE_INVALID32 U32_MAX
#define DG_GATE_INVALID64 U64_MAX
#else
#include <stdint.h>
#define DG_GATE_INVALID32 UINT32_MAX
#define DG_GATE_INVALID64 UINT64_MAX
#endif

#ifdef DG_WORKFLOW_ADMISSION_ASM
extern void dg_build_queue_asm(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t *);
extern uint64_t dg_output_span_asm(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
extern uint32_t dg_workflow_admission_asm(uint32_t, uint32_t, uint32_t);
extern uint32_t dg_approved_plan_asm(uint32_t);
extern uint64_t dg_research_cycle_asm(uint32_t, uint32_t, uint32_t, uint32_t);
extern uint32_t dg_validation_admission_asm(uint32_t, uint32_t);
extern uint32_t dg_validation_cycle_asm(uint32_t, const uint32_t *);
extern uint32_t dg_fork_plan_asm(uint32_t);
extern uint32_t dg_release_route_asm(uint32_t);
extern uint32_t dg_effort_gate_asm(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
extern uint32_t dg_workflow_view_asm(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t *);
extern uint64_t dg_workflow_interval_asm(uint32_t, uint32_t, uint32_t, uint32_t);
#endif

/* Pure scalar bit helpers so freestanding builds never call libgcc/compiler-rt. */
static inline uint32_t dg_gate_ctz32(uint32_t v) {
    uint32_t n = 0;
    if (!v) return 32U;
    while (!(v & 1U)) {
        ++n;
        v >>= 1;
    }
    return n;
}

static inline uint32_t dg_gate_pop16(uint32_t v) {
    v -= (v >> 1) & 0x5555U;
    v = (v & 0x3333U) + ((v >> 2) & 0x3333U);
    v = (v + (v >> 4)) & 0x0f0fU;
    return (v + (v >> 8)) & 31U;
}

static inline void dg_build_queue_c(uint32_t expected, uint32_t present, uint32_t changed,
        uint32_t attempted, uint32_t verified, uint32_t out[4]) {
    const uint32_t missing = expected & ~present;
    const uint32_t dirty = expected & present & (changed | ~verified | ~attempted);
    const uint32_t first = missing ? missing : dirty;
    out[0] = missing;
    out[1] = dirty;
    out[2] = (expected != 0U && first == 0U) ? 1U : 0U;
    out[3] = first ? dg_gate_ctz32(first) : DG_QUEUE_END;
}

static inline uint64_t dg_output_span_c(uint32_t bytes, uint32_t start,
        uint32_t width, uint32_t token, uint32_t length) {
    const uint64_t end = (uint64_t)start + width;
    const uint64_t limit = (uint64_t)token + length;
    if (bytes > DG_SPAN_MAX_TEXT || !width || width > DG_SPAN_MAX_QUOTE ||
        !length || length > DG_SPAN_MAX_TOKEN || end > bytes ||
        token < start || limit > end) return 0;
    return (limit << 32) | token;
}

static inline uint32_t dg_workflow_admission_c(uint32_t flags, uint32_t candidates, uint32_t technical) {
    if ((flags & DG_WORKFLOW_CANDIDATE) && ((flags & DG_WORKFLOW_INTENT_MASK) != DG_WORKFLOW_TECH_ONLY ||
        !candidates || technical != candidates)) return DG_WORKFLOW_BOUNDARY;
    return (flags & DG_WORKFLOW_PROGRESS_MASK) == DG_WORKFLOW_CAN_BUILD ? DG_WORKFLOW_PROGRESS : 0U;
}

static inline uint32_t dg_approved_plan_c(uint32_t flags) {
    int ready, require;
    if ((flags & DG_PLAN_AUTHORITY) != DG_PLAN_AUTHORITY) return 0U;
    ready = (flags & DG_PLAN_LIMIT) || ((flags & DG_PLAN_ATTEMPT) && (flags & DG_PLAN_EVIDENCE));
    require = ready && (flags & DG_PLAN_DOCUMENT) && !(flags & DG_PLAN_VETO);
    return DG_PLAN_RETAIN | (require ? DG_PLAN_REQUIRE : 0U);
}

static inline uint64_t dg_research_cycle_c(uint32_t flags, uint32_t attempts,
        uint32_t expected, uint32_t observed) {
    uint32_t pending, phase = DG_RC_OFF, next = 0, quantum = 0, schedule;
    if (flags > DG_RC_FLAGS || attempts > 0xffffU || !expected || expected > 0xffffU ||
        (observed & ~expected)) return DG_GATE_INVALID64;
    pending = expected & ~observed;
    if ((flags & DG_RC_ACCESS) == DG_RC_AUTHORIZED) {
        if ((flags & DG_RC_CONSENT) == DG_RC_REQUIRED)
            phase = (flags & DG_RC_PLANNED) ? DG_RC_APPROVAL : DG_RC_PLAN;
        else if (!observed) phase = DG_RC_ACQUIRE;
        else if (!(flags & DG_RC_DRAFTED)) phase = DG_RC_DRAFT;
        else if (!(flags & DG_RC_EXECUTED)) phase = DG_RC_RUN;
        else if ((flags & DG_RC_CHECKS) != DG_RC_CHECKS) phase = DG_RC_VERIFY;
        else phase = pending ? DG_RC_EXTEND : DG_RC_READY;

        if (phase != DG_RC_APPROVAL && phase != DG_RC_READY) {
            if (attempts >= DG_RC_LIMIT) phase = DG_RC_CHECKPOINT;
            else quantum = DG_RC_LIMIT - attempts;
        }
        if (pending && (phase == DG_RC_ACQUIRE || phase == DG_RC_VERIFY || phase == DG_RC_EXTEND))
            next = dg_gate_ctz32(pending) + 1U;
    }
    schedule = phase | (next << 4) | (quantum << 9);
    return pending | ((uint64_t)dg_gate_pop16(observed) << 16)
        | ((uint64_t)dg_gate_pop16(pending) << 32) | ((uint64_t)schedule << 48);
}

static inline uint32_t dg_validation_admission_c(uint32_t flags, uint32_t refs) {
    if ((flags & DG_VA_SCOPE) != DG_VA_REQUIRED || refs < DG_VA_MIN || refs > DG_VA_MAX) return 0U;
    if (!(flags & DG_VA_AUTHORITY)) return DG_VA_SOURCES | DG_VA_WAIT;
    return DG_VA_SOURCES | ((flags & DG_VA_PLAN) ? DG_VA_IMPLEMENT : 0U);
}

static inline uint32_t dg_validation_cycle_c(uint32_t flags, const uint32_t *n) {
    const uint32_t expected = n[0], present = n[1], read = n[2], verified = n[3];
    if ((flags & DG_VALIDATE_SCOPE) != DG_VALIDATE_ACTIVE || !expected) return 0U;
    if (expected != present) return DG_VALIDATE_MISSING;
    if ((flags & DG_VALIDATE_PLANNED) && read == expected && verified == expected) return DG_VALIDATE_READY;
    if (n[4] >= DG_VALIDATE_COMMANDS || n[5] >= DG_VALIDATE_STALL) return DG_VALIDATE_HOLD;
    if (!(flags & DG_VALIDATE_PLANNED)) return DG_VALIDATE_PLAN;
    return read == expected ? DG_VALIDATE_VERIFY : DG_VALIDATE_READ;
}

static inline uint32_t dg_fork_plan_c(uint32_t flags) {
    if (flags > DG_FORK_FLAGS) return DG_GATE_INVALID32;
    if ((flags & (DG_FORK_OPEN | DG_FORK_SETTLED)) != DG_FORK_OPEN) return 0U;
    return ((flags & DG_FORK_PUBLISHED) == DG_FORK_PUBLISHED ? DG_FORK_PREVIEW : 0U)
         | ((flags & DG_FORK_SNAPSHOT) == DG_FORK_SNAPSHOT ? DG_FORK_APPROVE : 0U);
}

static inline uint32_t dg_release_route_c(uint32_t flags) {
    if (flags > DG_RR_FLAGS) return DG_GATE_INVALID32;
    if ((flags & DG_RR_REQUIRED) != DG_RR_REQUIRED || (flags & DG_RR_VETO)) return DG_RR_NONE;
    if ((flags & DG_RR_AUTHORIZED) && (!(flags & DG_RR_GENERATED) || (flags & DG_RR_REQUESTED)))
        return DG_RR_MEASURE;
    return (flags & DG_RR_REQUESTED) ? DG_RR_NONE : DG_RR_OFFER;
}

static inline uint32_t dg_effort_gate_c(uint32_t flags, uint32_t attempts,
        uint32_t admitted, uint32_t stagnant, uint32_t limit) {
    int compute, stop;
    if (flags & DG_EFFORT_VETO) return DG_EFFORT_STOP;
    compute = (flags & DG_EFFORT_READY) == DG_EFFORT_READY && !(flags & DG_EFFORT_COMPUTED);
    stop = !(flags & DG_EFFORT_EVIDENCE) || attempts >= limit
        || (admitted >= 2 && attempts && (stagnant || (flags & DG_EFFORT_COMPUTED)))
        || (stagnant >= 2 && attempts >= 2);
    return (compute ? DG_EFFORT_COMPUTE : 0U) | (stop ? DG_EFFORT_STOP : 0U);
}

static inline uint32_t dg_workflow_view_c(uint32_t opcode, uint32_t facts,
        uint32_t total, uint32_t limit, uint32_t out[3]) {
    out[0] = out[1] = out[2] = 0U;
    if (opcode == DG_VIEW_PLAN) {
        if (facts > DG_VIEW_ALL || total || limit) return 0U;
        if ((facts & DG_VIEW_BOUND) == DG_VIEW_BOUND) {
            out[0] = DG_VIEW_CARD | DG_VIEW_FOLD;
            if ((facts & (DG_VIEW_OWNER | DG_VIEW_FROZEN)) == (DG_VIEW_OWNER | DG_VIEW_FROZEN))
                out[0] |= DG_VIEW_TEXT;
        }
    } else if (opcode == DG_VIEW_DIFF && !facts) {
        if (total <= limit) out[1] = total;
        else {
            out[1] = limit >> 1;
            out[2] = limit - out[1];
        }
    } else return 0U;
    return 1U;
}

static inline uint64_t dg_workflow_interval_c(uint32_t kind, uint32_t a, uint32_t b, uint32_t limit) {
    uint32_t lo = a < b ? a : b, hi = a < b ? b : a;
    if (kind == 1) {
        if (!lo || !limit) return 0;
        if (hi > limit) hi = limit;
        if (lo > limit) lo = limit;
    } else if (kind != 2 || limit != 10000 || hi > limit || hi == lo) return 0;
    return ((uint64_t)hi << 32) | lo;
}

#endif
#endif
