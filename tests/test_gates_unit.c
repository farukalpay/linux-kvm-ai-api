#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/decision_gates.h"
#include "uapi/gate_uapi.h"

static unsigned long g_checks = 0;
static unsigned long g_failures = 0;

static void check_vector(const char *label, uint32_t op, const uint32_t args[8],
                         int expect_rc, const uint32_t *expect_out)
{
    uint32_t c_out[4];
    uint32_t asm_out[4];
    int c_rc;
    int asm_rc;

    memset(c_out, 0xA5, sizeof(c_out));
    memset(asm_out, 0x5A, sizeof(asm_out));

    c_rc = dg_dispatch_c(op, args, c_out);
    asm_rc = dg_dispatch_asm(op, args, asm_out);
    g_checks++;

    if (c_rc != expect_rc || asm_rc != expect_rc) {
        fprintf(stderr, "FAIL [%s] op=%u rc mismatch: c=%d asm=%d expected=%d\n",
                label, op, c_rc, asm_rc, expect_rc);
        g_failures++;
        return;
    }

    if (memcmp(c_out, asm_out, sizeof(c_out)) != 0) {
        fprintf(stderr,
                "FAIL [%s] op=%u C vs ASM parity mismatch:\n"
                "  args=[%u,%u,%u,%u,%u,%u,%u,%u]\n"
                "  c  =[0x%08x, 0x%08x, 0x%08x, 0x%08x]\n"
                "  asm=[0x%08x, 0x%08x, 0x%08x, 0x%08x]\n",
                label, op,
                args[0], args[1], args[2], args[3],
                args[4], args[5], args[6], args[7],
                c_out[0], c_out[1], c_out[2], c_out[3],
                asm_out[0], asm_out[1], asm_out[2], asm_out[3]);
        g_failures++;
        return;
    }

    if (expect_out != NULL && memcmp(c_out, expect_out, sizeof(c_out)) != 0) {
        fprintf(stderr,
                "FAIL [%s] op=%u expected output mismatch:\n"
                "  got=[0x%08x, 0x%08x, 0x%08x, 0x%08x]\n"
                "  exp=[0x%08x, 0x%08x, 0x%08x, 0x%08x]\n",
                label, op,
                c_out[0], c_out[1], c_out[2], c_out[3],
                expect_out[0], expect_out[1], expect_out[2], expect_out[3]);
        g_failures++;
    }
}

static uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static uint64_t ref_fnv1a64_words(const uint32_t *w, unsigned int n)
{
    uint64_t h = 14695981039346656037ULL;
    unsigned int i, b;
    for (i = 0; i < n; ++i) {
        uint32_t v = w[i];
        for (b = 0; b < 4; ++b) {
            h ^= (uint64_t)((v >> (b * 8U)) & 0xffU);
            h *= 1099511628211ULL;
        }
    }
    return h;
}

static void test_fnv1a64(void)
{
    const uint32_t w0[1] = { 0x00000000U };
    const uint32_t w1[4] = { 0x11223344U, 0x55667788U, 0x99AABBCCU, 0xDDEEFF00U };
    const uint32_t w1_flip[4] = { 0x11223345U, 0x55667788U, 0x99AABBCCU, 0xDDEEFF00U };
    const uint32_t w1_swap[4] = { 0x55667788U, 0x11223344U, 0x99AABBCCU, 0xDDEEFF00U };

    uint64_t h_empty = dg_fnv1a64_words(w0, 0);
    uint64_t h_zero = dg_fnv1a64_words(w0, 1);
    uint64_t h_w1 = dg_fnv1a64_words(w1, 4);
    uint64_t h_flip = dg_fnv1a64_words(w1_flip, 4);
    uint64_t h_swap = dg_fnv1a64_words(w1_swap, 4);

    g_checks++;
    if (h_empty != 14695981039346656037ULL ||
        h_zero != ref_fnv1a64_words(w0, 1) ||
        h_w1 != ref_fnv1a64_words(w1, 4) ||
        h_w1 == h_flip || h_w1 == h_swap) {
        fprintf(stderr, "FAIL [dg_fnv1a64_words] sanity check failed\n");
        g_failures++;
    }
}

static void test_all_ops_targeted(void)
{
    /* Invalid opcodes must return -1 and zero out[0..3]. */
    {
        const uint32_t z[4] = {0, 0, 0, 0};
        const uint32_t a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        check_vector("invalid_op_0", 0, a, -1, z);
        check_vector("invalid_op_18", 18, a, -1, z);
        check_vector("invalid_op_max", 0xffffffffU, a, -1, z);
    }

    /* Op 1: build-queue */
    {
        const uint32_t norm_a[8] = {0x0f, 0x0f, 0x00, 0x0f, 0x0f, 0, 0, 0};
        const uint32_t norm_e[4] = {0, 0, 1, DG_QUEUE_END};
        const uint32_t miss_a[8] = {0x1c, 0x10, 0x00, 0x10, 0x10, 0, 0, 0};
        const uint32_t miss_e[4] = {0x0c, 0, 0, 2};
        const uint32_t dirty_a[8] = {0x0f, 0x0f, 0x04, 0x0f, 0x07, 0, 0, 0};
        const uint32_t dirty_e[4] = {0, 0x0c, 0, 2};
        const uint32_t zero_a[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t zero_e[4] = {0, 0, 0, DG_QUEUE_END};
        check_vector("op1_clean", DG_OP_BUILD_QUEUE, norm_a, 0, norm_e);
        check_vector("op1_missing", DG_OP_BUILD_QUEUE, miss_a, 0, miss_e);
        check_vector("op1_dirty", DG_OP_BUILD_QUEUE, dirty_a, 0, dirty_e);
        check_vector("op1_empty_expected", DG_OP_BUILD_QUEUE, zero_a, 0, zero_e);
    }

    /* Op 2: output-span */
    {
        const uint32_t ok_a[8] = {1000, 100, 200, 120, 30, 0, 0, 0};
        const uint32_t ok_e[4] = {120, 150, 0, 0};
        const uint32_t max_a[8] = {DG_SPAN_MAX_TEXT, 100000, DG_SPAN_MAX_QUOTE, 100000, DG_SPAN_MAX_TOKEN, 0, 0, 0};
        const uint32_t bad_bytes_a[8] = {DG_SPAN_MAX_TEXT + 1, 0, 10, 0, 5, 0, 0, 0};
        const uint32_t bad_e[4] = {0, 0, 0, 0};
        const uint32_t bad_ovf_a[8] = {1000, 0xffffffffU, 10, 0xffffffffU, 5, 0, 0, 0};
        check_vector("op2_normal", DG_OP_OUTPUT_SPAN, ok_a, 0, ok_e);
        check_vector("op2_boundary_max", DG_OP_OUTPUT_SPAN, max_a, 0, NULL);
        check_vector("op2_invalid_bytes", DG_OP_OUTPUT_SPAN, bad_bytes_a, 0, bad_e);
        check_vector("op2_u32_overflow_guard", DG_OP_OUTPUT_SPAN, bad_ovf_a, 0, bad_e);
    }

    /* Op 3: workflow-admission */
    {
        const uint32_t a1[8] = {DG_WORKFLOW_CAN_BUILD | DG_WORKFLOW_TECH_ONLY, 3, 3, 0, 0, 0, 0, 0};
        const uint32_t e1[4] = {DG_WORKFLOW_PROGRESS, 0, 0, 0};
        const uint32_t a2[8] = {DG_WORKFLOW_CANDIDATE, 3, 2, 0, 0, 0, 0, 0};
        const uint32_t e2[4] = {DG_WORKFLOW_BOUNDARY, 0, 0, 0};
        const uint32_t a3[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e3[4] = {0, 0, 0, 0};
        check_vector("op3_progress", DG_OP_WORKFLOW_ADMISSION, a1, 0, e1);
        check_vector("op3_veto_boundary", DG_OP_WORKFLOW_ADMISSION, a2, 0, e2);
        check_vector("op3_zero", DG_OP_WORKFLOW_ADMISSION, a3, 0, e3);
    }

    /* Op 4: approved-plan */
    {
        const uint32_t a1[8] = {DG_PLAN_AUTHORITY | DG_PLAN_DOCUMENT | DG_PLAN_LIMIT, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e1[4] = {DG_PLAN_RETAIN | DG_PLAN_REQUIRE, 0, 0, 0};
        const uint32_t a2[8] = {DG_PLAN_AUTHORITY | DG_PLAN_DOCUMENT | DG_PLAN_LIMIT | DG_PLAN_STOPPED, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e2[4] = {DG_PLAN_RETAIN, 0, 0, 0};
        const uint32_t a3[8] = {0x1, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e3[4] = {0, 0, 0, 0};
        check_vector("op4_require", DG_OP_APPROVED_PLAN, a1, 0, e1);
        check_vector("op4_veto_stopped", DG_OP_APPROVED_PLAN, a2, 0, e2);
        check_vector("op4_no_auth", DG_OP_APPROVED_PLAN, a3, 0, e3);
    }

    /* Op 5: research-cycle */
    {
        const uint32_t a1[8] = {0x001, 0, 0x003, 0x001, 0, 0, 0, 0};
        const uint32_t a2[8] = {0x3e1, 2, 0xffff, 0xffff, 0, 0, 0, 0};
        const uint32_t a3[8] = {0x001, 3, 0x003, 0x001, 0, 0, 0, 0}; /* checkpoint */
        const uint32_t bad[8] = {0x400, 0, 0x003, 0x001, 0, 0, 0, 0}; /* flags > 0x3ff */
        const uint32_t bad_e[4] = {DG_GATE_INVALID32, DG_GATE_INVALID32, 0, 0};
        const uint32_t bad_obs[8] = {0x001, 0, 0x003, 0x004, 0, 0, 0, 0};
        check_vector("op5_draft", DG_OP_RESEARCH_CYCLE, a1, 0, NULL);
        check_vector("op5_ready", DG_OP_RESEARCH_CYCLE, a2, 0, NULL);
        check_vector("op5_checkpoint", DG_OP_RESEARCH_CYCLE, a3, 0, NULL);
        check_vector("op5_invalid_flags", DG_OP_RESEARCH_CYCLE, bad, 0, bad_e);
        check_vector("op5_invalid_obs", DG_OP_RESEARCH_CYCLE, bad_obs, 0, bad_e);
    }

    /* Op 6: validation-admission */
    {
        const uint32_t a1[8] = {DG_VA_REQUIRED | 0x100 | DG_VA_PLAN, DG_VA_MIN, 0, 0, 0, 0, 0, 0};
        const uint32_t e1[4] = {DG_VA_SOURCES | DG_VA_IMPLEMENT, 0, 0, 0};
        const uint32_t a2[8] = {DG_VA_REQUIRED, DG_VA_MAX, 0, 0, 0, 0, 0, 0};
        const uint32_t e2[4] = {DG_VA_SOURCES | DG_VA_WAIT, 0, 0, 0};
        const uint32_t a3[8] = {DG_VA_REQUIRED, DG_VA_MIN - 1, 0, 0, 0, 0, 0, 0};
        const uint32_t e3[4] = {0, 0, 0, 0};
        check_vector("op6_implement", DG_OP_VALIDATION_ADMISSION, a1, 0, e1);
        check_vector("op6_wait", DG_OP_VALIDATION_ADMISSION, a2, 0, e2);
        check_vector("op6_invalid_refs", DG_OP_VALIDATION_ADMISSION, a3, 0, e3);
    }

    /* Op 7: validation-cycle */
    {
        const uint32_t a_ready[8] = {DG_VALIDATE_ACTIVE | DG_VALIDATE_PLANNED, 4, 4, 4, 4, 0, 0, 0};
        const uint32_t e_ready[4] = {DG_VALIDATE_READY, 0, 0, 0};
        const uint32_t a_hold[8] = {DG_VALIDATE_ACTIVE | DG_VALIDATE_PLANNED, 4, 4, 2, 1, DG_VALIDATE_COMMANDS, 0, 0};
        const uint32_t e_hold[4] = {DG_VALIDATE_HOLD, 0, 0, 0};
        const uint32_t a_miss[8] = {DG_VALIDATE_ACTIVE, 4, 3, 0, 0, 0, 0, 0};
        const uint32_t e_miss[4] = {DG_VALIDATE_MISSING, 0, 0, 0};
        const uint32_t a_bad[8] = {0, 4, 4, 4, 4, 0, 0, 0};
        const uint32_t e_bad[4] = {0, 0, 0, 0};
        check_vector("op7_ready", DG_OP_VALIDATION_CYCLE, a_ready, 0, e_ready);
        check_vector("op7_hold", DG_OP_VALIDATION_CYCLE, a_hold, 0, e_hold);
        check_vector("op7_missing", DG_OP_VALIDATION_CYCLE, a_miss, 0, e_miss);
        check_vector("op7_inactive", DG_OP_VALIDATION_CYCLE, a_bad, 0, e_bad);
    }

    /* Op 8: fork-plan */
    {
        const uint32_t a1[8] = {DG_FORK_OPEN | DG_FORK_PUBLISHED | DG_FORK_SNAPSHOT, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e1[4] = {DG_FORK_PREVIEW | DG_FORK_APPROVE, 0, 0, 0};
        const uint32_t a2[8] = {DG_FORK_OPEN | DG_FORK_SETTLED | DG_FORK_PUBLISHED, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e2[4] = {0, 0, 0, 0};
        const uint32_t a3[8] = {DG_FORK_FLAGS + 1, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e3[4] = {DG_GATE_INVALID32, 0, 0, 0};
        check_vector("op8_both", DG_OP_FORK_PLAN, a1, 0, e1);
        check_vector("op8_settled_veto", DG_OP_FORK_PLAN, a2, 0, e2);
        check_vector("op8_invalid", DG_OP_FORK_PLAN, a3, 0, e3);
    }

    /* Op 9: release-route */
    {
        const uint32_t a1[8] = {DG_RR_REQUIRED | DG_RR_AUTHORIZED, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e1[4] = {DG_RR_MEASURE, 0, 0, 0};
        const uint32_t a2[8] = {DG_RR_REQUIRED, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e2[4] = {DG_RR_OFFER, 0, 0, 0};
        const uint32_t a3[8] = {DG_RR_REQUIRED | DG_RR_STOPPED, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e3[4] = {DG_RR_NONE, 0, 0, 0};
        const uint32_t a4[8] = {DG_RR_FLAGS + 1, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e4[4] = {DG_GATE_INVALID32, 0, 0, 0};
        check_vector("op9_measure", DG_OP_RELEASE_ROUTE, a1, 0, e1);
        check_vector("op9_offer", DG_OP_RELEASE_ROUTE, a2, 0, e2);
        check_vector("op9_veto", DG_OP_RELEASE_ROUTE, a3, 0, e3);
        check_vector("op9_invalid", DG_OP_RELEASE_ROUTE, a4, 0, e4);
    }

    /* Op 10: effort-gate */
    {
        const uint32_t a1[8] = {DG_EFFORT_READY | DG_EFFORT_EVIDENCE, 0, 1, 0, 3, 0, 0, 0};
        const uint32_t e1[4] = {DG_EFFORT_COMPUTE, 0, 0, 0};
        const uint32_t a2[8] = {DG_EFFORT_READY | DG_EFFORT_RESTRICTED, 0, 0, 0, 5, 0, 0, 0};
        const uint32_t e2[4] = {DG_EFFORT_STOP, 0, 0, 0};
        const uint32_t a3[8] = {DG_EFFORT_READY, 0, 0, 0, 5, 0, 0, 0}; /* both compute & stop */
        const uint32_t e3[4] = {DG_EFFORT_COMPUTE | DG_EFFORT_STOP, 0, 0, 0};
        check_vector("op10_compute", DG_OP_EFFORT_GATE, a1, 0, e1);
        check_vector("op10_veto", DG_OP_EFFORT_GATE, a2, 0, e2);
        check_vector("op10_both", DG_OP_EFFORT_GATE, a3, 0, e3);
    }

    /* Op 11: workflow-view */
    {
        const uint32_t a1[8] = {DG_VIEW_PLAN, DG_VIEW_ALL, 0, 0, 0, 0, 0, 0};
        const uint32_t e1[4] = {1, DG_VIEW_CARD | DG_VIEW_FOLD | DG_VIEW_TEXT, 0, 0};
        const uint32_t a2[8] = {DG_VIEW_DIFF, 0, 100, 25, 0, 0, 0, 0};
        const uint32_t e2[4] = {1, 0, 12, 13};
        const uint32_t a3[8] = {DG_VIEW_PLAN, DG_VIEW_ALL + 1, 0, 0, 0, 0, 0, 0};
        const uint32_t e3[4] = {0, 0, 0, 0};
        check_vector("op11_plan", DG_OP_WORKFLOW_VIEW, a1, 0, e1);
        check_vector("op11_diff", DG_OP_WORKFLOW_VIEW, a2, 0, e2);
        check_vector("op11_invalid", DG_OP_WORKFLOW_VIEW, a3, 0, e3);
    }

    /* Op 12: workflow-interval */
    {
        const uint32_t a1[8] = {1, 200, 50, 120, 0, 0, 0, 0};
        const uint32_t e1[4] = {50, 120, 0, 0};
        const uint32_t a2[8] = {2, 500, 100, 10000, 0, 0, 0, 0};
        const uint32_t e2[4] = {100, 500, 0, 0};
        const uint32_t a3[8] = {2, 500, 500, 10000, 0, 0, 0, 0}; /* hi == lo invalid */
        const uint32_t e3[4] = {0, 0, 0, 0};
        check_vector("op12_kind1_clamp", DG_OP_WORKFLOW_INTERVAL, a1, 0, e1);
        check_vector("op12_kind2_ok", DG_OP_WORKFLOW_INTERVAL, a2, 0, e2);
        check_vector("op12_kind2_eq_invalid", DG_OP_WORKFLOW_INTERVAL, a3, 0, e3);
    }

    /* Op 13: mm-pressure */
    {
        const uint32_t a_norm[8] = {1024, 512, 64, 32, 0x1, 0, 0, 0};
        const uint32_t e_norm[4] = {DG_MM_NORMAL, 16, 1, 448};
        const uint32_t a_low[8] = {1024, 256, 64, 32, 0x0, 0, 0, 0};
        const uint32_t e_low[4] = {DG_MM_LOW_RECLAIM, 16, 1, 192};
        const uint32_t a_high[8] = {1024, 128, 64, 300, 0x0, 0, 0, 0};
        const uint32_t e_high[4] = {DG_MM_HIGH_THROTTLE, 128, 0, 64};
        const uint32_t a_oom[8] = {1024, 64, 64, 32, 0x1, 0, 0, 0};
        const uint32_t e_oom[4] = {DG_MM_OOM_VETO, 192, 0, 0};
        const uint32_t a_veto[8] = {1024, 900, 10, 10, 0x4, 0, 0, 0};
        const uint32_t a_bad[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        const uint32_t e_bad[4] = {DG_GATE_INVALID32, 0, 0, 0};
        check_vector("op13_normal", DG_OP_MM_PRESSURE, a_norm, 0, e_norm);
        check_vector("op13_low", DG_OP_MM_PRESSURE, a_low, 0, e_low);
        check_vector("op13_high", DG_OP_MM_PRESSURE, a_high, 0, e_high);
        check_vector("op13_oom", DG_OP_MM_PRESSURE, a_oom, 0, e_oom);
        check_vector("op13_veto_flag", DG_OP_MM_PRESSURE, a_veto, 0, NULL);
        check_vector("op13_invalid_zero", DG_OP_MM_PRESSURE, a_bad, 0, e_bad);
    }

    /* Op 14: fs-quota-gate */
    {
        const uint32_t a_admit[8] = {0x7, 10, 64, 100, 1024, 16, 0, 0};
        const uint32_t e_admit[4] = {5, 54, 924, 908};
        const uint32_t a_ro_ok[8] = {0x1, 10, 64, 100, 1024, 0, 0, 0};
        const uint32_t e_ro_ok[4] = {1, 54, 924, 924};
        const uint32_t a_ro_deny[8] = {0x1, 10, 64, 100, 1024, 1, 0, 0};
        const uint32_t e_ro_deny[4] = {2, 54, 924, 924};
        const uint32_t a_no_q[8] = {0x3, 10, 64, 100, 1024, 1, 0, 0};
        const uint32_t e_no_q[4] = {3, 54, 924, 924};
        const uint32_t a_over[8] = {0x7, 64, 64, 100, 1024, 1, 0, 0};
        const uint32_t e_over[4] = {4, 0, 924, 924};
        const uint32_t a_veto[8] = {0xF, 10, 64, 100, 1024, 1, 0, 0};
        const uint32_t e_veto[4] = {0, 54, 924, 924};
        const uint32_t a_bad[8] = {0x10, 10, 64, 100, 1024, 1, 0, 0};
        const uint32_t e_bad[4] = {DG_GATE_INVALID32, 0, 0, 0};
        check_vector("op14_admit", DG_OP_FS_QUOTA_GATE, a_admit, 0, e_admit);
        check_vector("op14_ro_stat", DG_OP_FS_QUOTA_GATE, a_ro_ok, 0, e_ro_ok);
        check_vector("op14_ro_write", DG_OP_FS_QUOTA_GATE, a_ro_deny, 0, e_ro_deny);
        check_vector("op14_no_quota", DG_OP_FS_QUOTA_GATE, a_no_q, 0, e_no_q);
        check_vector("op14_inode_exhausted", DG_OP_FS_QUOTA_GATE, a_over, 0, e_over);
        check_vector("op14_veto", DG_OP_FS_QUOTA_GATE, a_veto, 0, e_veto);
        check_vector("op14_invalid", DG_OP_FS_QUOTA_GATE, a_bad, 0, e_bad);
    }

    /* Op 15: ring-transition */
    {
        const uint32_t a_32[8] = {3, 2, 0x92, 0x3, 0, 0, 0, 0};
        const uint32_t e_32[4] = {1, 0, 0, 0};
        const uint32_t a_21[8] = {2, 1, 0x91, 0x3, 0, 0, 0, 0};
        const uint32_t e_21[4] = {2, 0, 0, 0};
        const uint32_t a_10[8] = {1, 0, 0x90, 0x3, 0, 0, 0, 0};
        const uint32_t e_10[4] = {3, 0, 0, 0};
        const uint32_t a_30[8] = {3, 0, 0x9F, 0x3, 0, 0, 0, 0};
        const uint32_t e_30[4] = {4, 0, 0, 0};
        const uint32_t a_iret[8] = {0, 3, 0xCF, 0x5, 0, 0, 0, 0};
        const uint32_t e_iret[4] = {5, 0, 0, 0};
        const uint32_t a_nx_veto[8] = {3, 2, 0x92, 0xB, 0, 0, 0, 0}; /* W^X violation */
        const uint32_t e_zero[4] = {0, 0, 0, 0};
        const uint32_t a_bad[8] = {4, 0, 0x90, 0x1, 0, 0, 0, 0};
        const uint32_t e_bad[4] = {DG_GATE_INVALID32, 0, 0, 0};
        check_vector("op15_3_to_2", DG_OP_RING_TRANSITION, a_32, 0, e_32);
        check_vector("op15_2_to_1", DG_OP_RING_TRANSITION, a_21, 0, e_21);
        check_vector("op15_1_to_0", DG_OP_RING_TRANSITION, a_10, 0, e_10);
        check_vector("op15_3_to_0_exit", DG_OP_RING_TRANSITION, a_30, 0, e_30);
        check_vector("op15_iret_0_to_3", DG_OP_RING_TRANSITION, a_iret, 0, e_iret);
        check_vector("op15_wx_veto", DG_OP_RING_TRANSITION, a_nx_veto, 0, e_zero);
        check_vector("op15_invalid_cpl", DG_OP_RING_TRANSITION, a_bad, 0, e_bad);
    }

    /* Op 16: ai-context-budget */
    {
        const uint32_t a_ok[8] = {0x7, 1000, 4096, 0, 0, 0, 0, 0};
        const uint32_t e_ok[4] = {1, 0, 4096, DG_AI_CTX_MAX - 1000 - 4096};
        const uint32_t a_t2[8] = {0xf, 1000, 65536, 7000, 0, 0, 0, 0};
        const uint32_t e_t2[4] = {1, 2, DG_AI_OUT_MAX, DG_AI_CTX_MAX - 1000 - DG_AI_OUT_MAX};
        const uint32_t a_t3[8] = {0xf, DG_AI_CTX_MAX - 100, 500, 20000, 0, 0, 0, 0};
        const uint32_t e_t3[4] = {1, 3, 100, 0};
        const uint32_t a_veto[8] = {0x17, 1000, 500, 0, 0, 0, 0, 0};
        const uint32_t e_veto[4] = {0, 0, 0, DG_AI_CTX_MAX - 1000};
        const uint32_t a_bad[8] = {0x20, 1000, 500, 0, 0, 0, 0, 0};
        const uint32_t e_bad[4] = {DG_GATE_INVALID32, 0, 0, 0};
        check_vector("op16_tier0", DG_OP_AI_CONTEXT_BUDGET, a_ok, 0, e_ok);
        check_vector("op16_tier2_clamp", DG_OP_AI_CONTEXT_BUDGET, a_t2, 0, e_t2);
        check_vector("op16_tier3_avail_clamp", DG_OP_AI_CONTEXT_BUDGET, a_t3, 0, e_t3);
        check_vector("op16_veto", DG_OP_AI_CONTEXT_BUDGET, a_veto, 0, e_veto);
        check_vector("op16_invalid", DG_OP_AI_CONTEXT_BUDGET, a_bad, 0, e_bad);
    }

    /* Op 17: nested-virt-gate */
    {
        const uint32_t a_svm[8] = {0x1B, 64, 2, 8, 500, 0, 0, 0};
        const uint32_t e_svm[4] = {DG_NESTED_SVM_NPT_ADMIT, 1, 63, 500};
        const uint32_t a_vmx[8] = {0x1C, 16, 1, 4, 9000, 0, 0, 0};
        const uint32_t e_vmx[4] = {DG_NESTED_VMX_EPT_ADMIT, 1, 15, 4096};
        const uint32_t a_shd[8] = {0x12, 8, 1, 2, 100, 0, 0, 0};
        const uint32_t e_shd[4] = {DG_NESTED_SHADOW_ONLY, 1, 7, 100};
        const uint32_t a_veto[8] = {0x32, 8, 1, 8, 100, 0, 0, 0};
        const uint32_t e_veto[4] = {DG_NESTED_DENIED, 0, 7, 0};
        const uint32_t a_bad[8] = {0x16, 8, 1, 8, 100, 0, 0, 0}; /* SVM+VMX invalid */
        const uint32_t e_bad[4] = {DG_GATE_INVALID32, 0, 0, 0};
        check_vector("op17_svm_npt", DG_OP_NESTED_VIRT_GATE, a_svm, 0, e_svm);
        check_vector("op17_vmx_ept_clamp", DG_OP_NESTED_VIRT_GATE, a_vmx, 0, e_vmx);
        check_vector("op17_shadow_only", DG_OP_NESTED_VIRT_GATE, a_shd, 0, e_shd);
        check_vector("op17_veto_bit5", DG_OP_NESTED_VIRT_GATE, a_veto, 0, e_veto);
        check_vector("op17_invalid_both", DG_OP_NESTED_VIRT_GATE, a_bad, 0, e_bad);
    }
}

static void test_fuzz_parity(void)
{
    uint32_t rng = 0xCAFEBABEU;
    uint32_t op;
    int iter;

    for (op = 1; op <= 17; ++op) {
        for (iter = 0; iter < 500; ++iter) {
            uint32_t args[8];
            int i;
            for (i = 0; i < 8; ++i) {
                uint32_t r = xorshift32(&rng);
                /* Mix small bounded values and full 32-bit edge values. */
                switch (iter & 3) {
                case 0: args[i] = r & 0x3ffU; break;
                case 1: args[i] = r & 0xffffU; break;
                case 2: args[i] = r & 0x1fU; break;
                default: args[i] = r; break;
                }
            }
            check_vector("fuzz_parity", op, args, 0, NULL);
        }
    }
}

int main(void)
{
    test_fnv1a64();
    test_all_ops_targeted();
    test_fuzz_parity();

    if (g_failures > 0) {
        fprintf(stderr, "FAILED %lu / %lu checks\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: %lu checks across ops 1..17 (C == ASM bit-for-bit + FNV-1a)\n", g_checks);
    return 0;
}
