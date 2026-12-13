/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Pure x86-64 scalar decision gate dispatcher (ops 1..17).
 * Compiles in both Linux 6.12 kernel (__KERNEL__ with IBT/RETHUNK/SLS/OBJTOOL/ORC)
 * and userspace/freestanding builds (!__KERNEL__).
 *
 * Signature: int dg_dispatch_asm(uint32_t op, const uint32_t *args, uint32_t *out)
 *   %edi = op
 *   %rsi = args[8]
 *   %rdx = out[4]
 */

#ifdef __KERNEL__
#include <linux/linkage.h>
#include <asm/nospec-branch.h>
#define DG_ASM_START(name) SYM_FUNC_START(name)
#define DG_ASM_END(name)   SYM_FUNC_END(name)
#define DG_ASM_RET         RET
#else
#define DG_ASM_START(name) .globl name; .type name, @function; name:
#define DG_ASM_END(name)   .size name, .-name
#define DG_ASM_RET         ret
#endif

	.text

DG_ASM_START(dg_dispatch_asm)
	movq	%rdx, %r11
	movl	$0, (%r11)
	movl	$0, 4(%r11)
	movl	$0, 8(%r11)
	movl	$0, 12(%r11)

	cmpl	$1, %edi
	je	.Lop_build_queue
	cmpl	$2, %edi
	je	.Lop_output_span
	cmpl	$3, %edi
	je	.Lop_workflow_admission
	cmpl	$4, %edi
	je	.Lop_approved_plan
	cmpl	$5, %edi
	je	.Lop_research_cycle
	cmpl	$6, %edi
	je	.Lop_validation_admission
	cmpl	$7, %edi
	je	.Lop_validation_cycle
	cmpl	$8, %edi
	je	.Lop_fork_plan
	cmpl	$9, %edi
	je	.Lop_release_route
	cmpl	$10, %edi
	je	.Lop_effort_gate
	cmpl	$11, %edi
	je	.Lop_workflow_view
	cmpl	$12, %edi
	je	.Lop_workflow_interval
	cmpl	$13, %edi
	je	.Lop_mm_pressure
	cmpl	$14, %edi
	je	.Lop_fs_quota_gate
	cmpl	$15, %edi
	je	.Lop_ring_transition
	cmpl	$16, %edi
	je	.Lop_ai_context_budget
	cmpl	$17, %edi
	je	.Lop_nested_virt_gate

	movl	$-1, %eax
	DG_ASM_RET

.Lret_ok:
	xorl	%eax, %eax
	DG_ASM_RET

/* Op 1: dg_build_queue_c(expected, present, changed, attempted, verified, out) */
.Lop_build_queue:
	movl	(%rsi), %eax		/* expected */
	movl	4(%rsi), %ecx		/* present */
	movl	%ecx, %edx
	notl	%edx
	andl	%eax, %edx		/* missing = expected & ~present */
	movl	12(%rsi), %r8d		/* attempted */
	notl	%r8d
	movl	16(%rsi), %r9d		/* verified */
	notl	%r9d
	orl	%r9d, %r8d
	orl	8(%rsi), %r8d		/* changed | ~verified | ~attempted */
	andl	%eax, %r8d
	andl	%ecx, %r8d		/* dirty */
	movl	%edx, (%r11)		/* out[0] = missing */
	movl	%r8d, 4(%r11)		/* out[1] = dirty */
	movl	%edx, %ecx		/* first = missing */
	testl	%ecx, %ecx
	cmovzl	%r8d, %ecx		/* first = missing ? missing : dirty */
	xorl	%r9d, %r9d
	testl	%eax, %eax
	jz	1f
	testl	%ecx, %ecx
	jnz	1f
	movl	$1, %r9d
1:
	movl	%r9d, 8(%r11)		/* out[2] */
	movl	$32, %eax		/* DG_QUEUE_END */
	testl	%ecx, %ecx
	jz	2f
	bsfl	%ecx, %eax
2:
	movl	%eax, 12(%r11)		/* out[3] */
	jmp	.Lret_ok

/* Op 2: dg_output_span_c(bytes, start, width, token, length) */
.Lop_output_span:
	movl	(%rsi), %eax		/* (uint64_t)bytes */
	cmpl	$120000, %eax		/* DG_SPAN_MAX_TEXT */
	ja	.Lret_ok
	movl	8(%rsi), %ecx		/* (uint64_t)width */
	testl	%ecx, %ecx
	jz	.Lret_ok
	cmpl	$4096, %ecx		/* DG_SPAN_MAX_QUOTE */
	ja	.Lret_ok
	movl	16(%rsi), %edx		/* (uint64_t)length */
	testl	%edx, %edx
	jz	.Lret_ok
	cmpl	$512, %edx		/* DG_SPAN_MAX_TOKEN */
	ja	.Lret_ok
	movl	4(%rsi), %r8d		/* (uint64_t)start */
	movl	12(%rsi), %r9d		/* (uint64_t)token */
	cmpl	%r8d, %r9d		/* token < start */
	jb	.Lret_ok
	addq	%r8, %rcx		/* end = (uint64_t)start + width */
	cmpq	%rax, %rcx		/* end > bytes */
	ja	.Lret_ok
	addq	%r9, %rdx		/* limit = (uint64_t)token + length */
	cmpq	%rcx, %rdx		/* limit > end */
	ja	.Lret_ok
	movl	%r9d, (%r11)		/* out[0] = token */
	movl	%edx, 4(%r11)		/* out[1] = (uint32_t)limit */
	jmp	.Lret_ok

/* Op 3: dg_workflow_admission_c(flags, candidates, technical) */
.Lop_workflow_admission:
	movl	(%rsi), %eax		/* flags */
	testl	$0x001, %eax		/* DG_WORKFLOW_CANDIDATE */
	jz	1f
	movl	%eax, %ecx
	andl	$0x00f, %ecx		/* DG_WORKFLOW_INTENT_MASK */
	cmpl	$0x005, %ecx		/* DG_WORKFLOW_TECH_ONLY */
	jne	2f
	movl	4(%rsi), %ecx		/* candidates */
	testl	%ecx, %ecx
	jz	2f
	cmpl	8(%rsi), %ecx		/* technical != candidates */
	jne	2f
1:
	andl	$0x3f0, %eax		/* DG_WORKFLOW_PROGRESS_MASK */
	cmpl	$0x210, %eax		/* DG_WORKFLOW_CAN_BUILD */
	jne	.Lret_ok
	movl	$2, (%r11)		/* DG_WORKFLOW_PROGRESS */
	jmp	.Lret_ok
2:
	movl	$1, (%r11)		/* DG_WORKFLOW_BOUNDARY */
	jmp	.Lret_ok

/* Op 4: dg_approved_plan_c(flags) */
.Lop_approved_plan:
	movl	(%rsi), %eax		/* flags */
	movl	%eax, %ecx
	andl	$0x003, %ecx		/* DG_PLAN_AUTHORITY */
	cmpl	$0x003, %ecx
	jne	.Lret_ok
	xorl	%edx, %edx		/* ready = 0 */
	testl	$0x020, %eax		/* DG_PLAN_LIMIT */
	jnz	1f
	movl	%eax, %ecx
	andl	$0x050, %ecx		/* DG_PLAN_ATTEMPT | DG_PLAN_EVIDENCE */
	cmpl	$0x050, %ecx
	jne	2f
1:
	movl	$1, %edx
2:
	movl	$2, %r8d		/* DG_PLAN_RETAIN */
	testl	%edx, %edx
	jz	3f
	testl	$0x004, %eax		/* DG_PLAN_DOCUMENT */
	jz	3f
	testl	$0x188, %eax		/* DG_PLAN_VETO */
	jnz	3f
	orl	$1, %r8d		/* DG_PLAN_REQUIRE */
3:
	movl	%r8d, (%r11)
	jmp	.Lret_ok

/* Op 5: dg_research_cycle_c(flags, attempts, expected, observed) */
.Lop_research_cycle:
	movl	(%rsi), %eax		/* flags */
	movl	4(%rsi), %ecx		/* attempts */
	movl	8(%rsi), %edx		/* expected */
	movl	12(%rsi), %r8d		/* observed */
	cmpl	$0x3ff, %eax		/* DG_RC_FLAGS */
	ja	.Lrc_invalid
	cmpl	$0xffff, %ecx
	ja	.Lrc_invalid
	testl	%edx, %edx
	jz	.Lrc_invalid
	cmpl	$0xffff, %edx
	ja	.Lrc_invalid
	movl	%edx, %r9d
	notl	%r9d
	testl	%r8d, %r9d		/* observed & ~expected */
	jnz	.Lrc_invalid

	movl	%r8d, %r9d
	notl	%r9d
	andl	%edx, %r9d		/* r9d = pending = expected & ~observed */
	xorl	%r10d, %r10d		/* r10d = phase = DG_RC_OFF */

	movl	%eax, %edx
	andl	$0x007, %edx		/* DG_RC_ACCESS */
	cmpl	$0x001, %edx		/* DG_RC_AUTHORIZED */
	jne	.Lrc_pack

	movl	%eax, %edx
	andl	$0x018, %edx		/* DG_RC_CONSENT */
	cmpl	$0x008, %edx		/* DG_RC_REQUIRED */
	jne	1f
	movl	$1, %r10d		/* DG_RC_PLAN */
	testl	$0x020, %eax		/* DG_RC_PLANNED */
	jz	.Lrc_quantum
	movl	$2, %r10d		/* DG_RC_APPROVAL */
	jmp	.Lrc_quantum
1:
	testl	%r8d, %r8d
	jnz	2f
	movl	$3, %r10d		/* DG_RC_ACQUIRE */
	jmp	.Lrc_quantum
2:
	testl	$0x040, %eax		/* DG_RC_DRAFTED */
	jnz	3f
	movl	$4, %r10d		/* DG_RC_DRAFT */
	jmp	.Lrc_quantum
3:
	testl	$0x080, %eax		/* DG_RC_EXECUTED */
	jnz	4f
	movl	$5, %r10d		/* DG_RC_RUN */
	jmp	.Lrc_quantum
4:
	movl	%eax, %edx
	andl	$0x300, %edx		/* DG_RC_CHECKS */
	cmpl	$0x300, %edx
	je	5f
	movl	$6, %r10d		/* DG_RC_VERIFY */
	jmp	.Lrc_quantum
5:
	movl	$8, %r10d		/* DG_RC_READY */
	testl	%r9d, %r9d
	jz	.Lrc_quantum
	movl	$7, %r10d		/* DG_RC_EXTEND */

.Lrc_quantum:
	xorl	%eax, %eax		/* quantum = 0 */
	cmpl	$2, %r10d		/* DG_RC_APPROVAL */
	je	6f
	cmpl	$8, %r10d		/* DG_RC_READY */
	je	6f
	cmpl	$3, %ecx		/* attempts >= DG_RC_LIMIT */
	jb	7f
	movl	$9, %r10d		/* DG_RC_CHECKPOINT */
	jmp	6f
7:
	movl	$3, %eax
	subl	%ecx, %eax		/* quantum = 3 - attempts */
6:
	xorl	%edx, %edx		/* next = 0 */
	testl	%r9d, %r9d
	jz	8f
	cmpl	$3, %r10d		/* DG_RC_ACQUIRE */
	je	9f
	cmpl	$6, %r10d		/* DG_RC_VERIFY */
	je	9f
	cmpl	$7, %r10d		/* DG_RC_EXTEND */
	jne	8f
9:
	bsfl	%r9d, %edx
	addl	$1, %edx		/* next = ctz32(pending) + 1 */
8:
	shll	$4, %edx
	shll	$9, %eax
	orl	%edx, %r10d
	orl	%eax, %r10d		/* schedule = phase | (next << 4) | (quantum << 9) */

.Lrc_pack:
	/* pop16(observed) -> %eax */
	movl	%r8d, %eax
	shrl	$1, %eax
	andl	$0x5555, %eax
	subl	%eax, %r8d
	movl	%r8d, %eax
	andl	$0x3333, %eax
	shrl	$2, %r8d
	andl	$0x3333, %r8d
	addl	%r8d, %eax
	movl	%eax, %ecx
	shrl	$4, %ecx
	addl	%ecx, %eax
	andl	$0x0f0f, %eax
	movl	%eax, %ecx
	shrl	$8, %ecx
	addl	%ecx, %eax
	andl	$31, %eax
	shll	$16, %eax
	orl	%r9d, %eax
	movl	%eax, (%r11)		/* out[0] = pending | (pop16(observed) << 16) */

	/* pop16(pending) -> %eax */
	movl	%r9d, %eax
	shrl	$1, %eax
	andl	$0x5555, %eax
	subl	%eax, %r9d
	movl	%r9d, %eax
	andl	$0x3333, %eax
	shrl	$2, %r9d
	andl	$0x3333, %r9d
	addl	%r9d, %eax
	movl	%eax, %ecx
	shrl	$4, %ecx
	addl	%ecx, %eax
	andl	$0x0f0f, %eax
	movl	%eax, %ecx
	shrl	$8, %ecx
	addl	%ecx, %eax
	andl	$31, %eax
	shll	$16, %r10d
	orl	%r10d, %eax
	movl	%eax, 4(%r11)		/* out[1] = pop16(pending) | (schedule << 16) */
	jmp	.Lret_ok

.Lrc_invalid:
	movl	$-1, (%r11)
	movl	$-1, 4(%r11)
	jmp	.Lret_ok

/* Op 6: dg_validation_admission_c(flags, refs) */
.Lop_validation_admission:
	movl	(%rsi), %eax		/* flags */
	movl	4(%rsi), %ecx		/* refs */
	movl	%eax, %edx
	andl	$0xff, %edx		/* DG_VA_SCOPE */
	cmpl	$0x1f, %edx		/* DG_VA_REQUIRED */
	jne	.Lret_ok
	cmpl	$2, %ecx		/* DG_VA_MIN */
	jb	.Lret_ok
	cmpl	$32, %ecx		/* DG_VA_MAX */
	ja	.Lret_ok
	testl	$0x300, %eax		/* DG_VA_AUTHORITY */
	jnz	1f
	movl	$3, (%r11)		/* DG_VA_SOURCES | DG_VA_WAIT */
	jmp	.Lret_ok
1:
	movl	$1, %edx		/* DG_VA_SOURCES */
	testl	$0x400, %eax		/* DG_VA_PLAN */
	jz	2f
	orl	$4, %edx		/* DG_VA_IMPLEMENT */
2:
	movl	%edx, (%r11)
	jmp	.Lret_ok

/* Op 7: dg_validation_cycle_c(flags, &args[1]) */
.Lop_validation_cycle:
	movl	(%rsi), %eax		/* flags */
	movl	%eax, %ecx
	andl	$15, %ecx		/* DG_VALIDATE_SCOPE */
	cmpl	$3, %ecx		/* DG_VALIDATE_ACTIVE */
	jne	.Lret_ok
	movl	4(%rsi), %ecx		/* expected = n[0] */
	testl	%ecx, %ecx
	jz	.Lret_ok
	cmpl	8(%rsi), %ecx		/* present = n[1] */
	je	1f
	movl	$1, (%r11)		/* DG_VALIDATE_MISSING */
	jmp	.Lret_ok
1:
	movl	12(%rsi), %edx		/* read = n[2] */
	testl	$16, %eax		/* DG_VALIDATE_PLANNED */
	jz	2f
	cmpl	%ecx, %edx
	jne	2f
	cmpl	16(%rsi), %ecx		/* verified = n[3] */
	jne	2f
	movl	$6, (%r11)		/* DG_VALIDATE_READY */
	jmp	.Lret_ok
2:
	cmpl	$12, 20(%rsi)		/* n[4] >= DG_VALIDATE_COMMANDS */
	jae	3f
	cmpl	$3, 24(%rsi)		/* n[5] >= DG_VALIDATE_STALL */
	jb	4f
3:
	movl	$5, (%r11)		/* DG_VALIDATE_HOLD */
	jmp	.Lret_ok
4:
	testl	$16, %eax
	jnz	5f
	movl	$2, (%r11)		/* DG_VALIDATE_PLAN */
	jmp	.Lret_ok
5:
	movl	$3, %eax		/* DG_VALIDATE_READ */
	cmpl	%ecx, %edx
	jne	6f
	movl	$4, %eax		/* DG_VALIDATE_VERIFY */
6:
	movl	%eax, (%r11)
	jmp	.Lret_ok

/* Op 8: dg_fork_plan_c(flags) */
.Lop_fork_plan:
	movl	(%rsi), %eax
	cmpl	$0xfff, %eax
	jbe	1f
	movl	$-1, (%r11)
	jmp	.Lret_ok
1:
	movl	%eax, %ecx
	andl	$0x038, %ecx		/* DG_FORK_OPEN | DG_FORK_SETTLED */
	cmpl	$0x018, %ecx		/* DG_FORK_OPEN */
	jne	.Lret_ok
	xorl	%edx, %edx
	movl	%eax, %ecx
	andl	$0x007, %ecx		/* DG_FORK_PUBLISHED */
	cmpl	$0x007, %ecx
	jne	2f
	orl	$1, %edx		/* DG_FORK_PREVIEW */
2:
	andl	$0xfc0, %eax		/* DG_FORK_SNAPSHOT */
	cmpl	$0xfc0, %eax
	jne	3f
	orl	$2, %edx		/* DG_FORK_APPROVE */
3:
	movl	%edx, (%r11)
	jmp	.Lret_ok

/* Op 9: dg_release_route_c(flags) */
.Lop_release_route:
	movl	(%rsi), %eax
	cmpl	$0x7ff, %eax
	jbe	1f
	movl	$-1, (%r11)
	jmp	.Lret_ok
1:
	movl	%eax, %ecx
	andl	$0x030, %ecx		/* DG_RR_REQUIRED */
	cmpl	$0x030, %ecx
	jne	.Lret_ok
	testl	$0x34e, %eax		/* DG_RR_VETO */
	jnz	.Lret_ok
	testl	$0x001, %eax		/* DG_RR_AUTHORIZED */
	jz	2f
	testl	$0x080, %eax		/* DG_RR_GENERATED */
	jz	3f
	testl	$0x400, %eax		/* DG_RR_REQUESTED */
	jz	2f
3:
	movl	$1, (%r11)		/* DG_RR_MEASURE */
	jmp	.Lret_ok
2:
	testl	$0x400, %eax		/* DG_RR_REQUESTED */
	jnz	.Lret_ok
	movl	$2, (%r11)		/* DG_RR_OFFER */
	jmp	.Lret_ok

/* Op 10: dg_effort_gate_c(flags, attempts, admitted, stagnant, limit) */
.Lop_effort_gate:
	movl	(%rsi), %eax		/* flags */
	testl	$0x18, %eax		/* DG_EFFORT_VETO */
	jz	1f
	movl	$2, (%r11)		/* DG_EFFORT_STOP */
	jmp	.Lret_ok
1:
	xorl	%r8d, %r8d
	movl	%eax, %ecx
	andl	$0x23, %ecx		/* DG_EFFORT_READY | DG_EFFORT_COMPUTED */
	cmpl	$0x03, %ecx
	jne	2f
	orl	$1, %r8d		/* DG_EFFORT_COMPUTE */
2:
	testl	$0x04, %eax		/* DG_EFFORT_EVIDENCE */
	jz	3f
	movl	4(%rsi), %ecx		/* attempts */
	cmpl	16(%rsi), %ecx		/* attempts >= limit */
	jae	3f
	movl	12(%rsi), %edx		/* stagnant */
	cmpl	$2, 8(%rsi)		/* admitted >= 2 */
	jb	4f
	testl	%ecx, %ecx
	jz	4f
	testl	%edx, %edx
	jnz	3f
	testl	$0x20, %eax
	jnz	3f
4:
	cmpl	$2, %edx		/* stagnant >= 2 */
	jb	5f
	cmpl	$2, %ecx		/* attempts >= 2 */
	jb	5f
3:
	orl	$2, %r8d		/* DG_EFFORT_STOP */
5:
	movl	%r8d, (%r11)
	jmp	.Lret_ok

/* Op 11: dg_workflow_view_c(opcode, facts, total, limit, &out[1]) */
.Lop_workflow_view:
	movl	(%rsi), %eax		/* opcode */
	movl	4(%rsi), %ecx		/* facts */
	movl	8(%rsi), %edx		/* total */
	movl	12(%rsi), %r8d		/* limit */
	cmpl	$1, %eax		/* DG_VIEW_PLAN */
	jne	2f
	cmpl	$0x7f, %ecx		/* DG_VIEW_ALL */
	ja	.Lret_ok
	testl	%edx, %edx
	jnz	.Lret_ok
	testl	%r8d, %r8d
	jnz	.Lret_ok
	movl	%ecx, %edx
	andl	$0x1f, %edx		/* DG_VIEW_BOUND */
	cmpl	$0x1f, %edx
	jne	1f
	movl	$3, %r9d		/* DG_VIEW_CARD | DG_VIEW_FOLD */
	andl	$0x60, %ecx		/* DG_VIEW_OWNER | DG_VIEW_FROZEN */
	cmpl	$0x60, %ecx
	jne	0f
	orl	$4, %r9d		/* DG_VIEW_TEXT */
0:
	movl	%r9d, 4(%r11)		/* out[1] = view_out[0] */
1:
	movl	$1, (%r11)		/* out[0] = 1 */
	jmp	.Lret_ok
2:
	cmpl	$2, %eax		/* DG_VIEW_DIFF */
	jne	.Lret_ok
	testl	%ecx, %ecx
	jnz	.Lret_ok
	cmpl	%r8d, %edx		/* total <= limit */
	ja	3f
	movl	%edx, 8(%r11)		/* out[2] = view_out[1] */
	jmp	4f
3:
	movl	%r8d, %eax
	shrl	$1, %eax
	subl	%eax, %r8d
	movl	%eax, 8(%r11)		/* out[2] = view_out[1] */
	movl	%r8d, 12(%r11)		/* out[3] = view_out[2] */
4:
	movl	$1, (%r11)		/* out[0] = 1 */
	jmp	.Lret_ok

/* Op 12: dg_workflow_interval_c(kind, a, b, limit) */
.Lop_workflow_interval:
	movl	(%rsi), %eax		/* kind */
	movl	4(%rsi), %ecx		/* a -> lo */
	movl	8(%rsi), %edx		/* b -> hi */
	movl	12(%rsi), %r8d		/* limit */
	cmpl	%edx, %ecx
	jbe	1f
	xchgl	%ecx, %edx
1:
	cmpl	$1, %eax
	jne	2f
	testl	%ecx, %ecx
	jz	.Lret_ok
	testl	%r8d, %r8d
	jz	.Lret_ok
	cmpl	%r8d, %edx
	cmoval	%r8d, %edx
	cmpl	%r8d, %ecx
	cmoval	%r8d, %ecx
	jmp	3f
2:
	cmpl	$2, %eax
	jne	.Lret_ok
	cmpl	$10000, %r8d
	jne	.Lret_ok
	cmpl	%r8d, %edx
	ja	.Lret_ok
	cmpl	%ecx, %edx
	je	.Lret_ok
3:
	movl	%ecx, (%r11)		/* out[0] = lo */
	movl	%edx, 4(%r11)		/* out[1] = hi */
	jmp	.Lret_ok

/* Op 13: dg_mm_pressure_c(total_pages, free_pages, slab_pages, dirty_pages, flags, out) */
.Lop_mm_pressure:
	movl	(%rsi), %eax		/* total_pages */
	movl	4(%rsi), %ecx		/* free_pages */
	movl	8(%rsi), %edx		/* slab_pages */
	movl	12(%rsi), %r8d		/* dirty_pages */
	movl	16(%rsi), %r9d		/* flags */
	testl	%eax, %eax
	jz	.Lmm_invalid
	cmpl	%eax, %ecx
	ja	.Lmm_invalid
	cmpl	%eax, %edx
	ja	.Lmm_invalid
	cmpl	%eax, %r8d
	ja	.Lmm_invalid
	testl	$~0x7, %r9d
	jnz	.Lmm_invalid

	movl	%eax, %edx
	shrl	$4, %edx		/* total >> 4 */
	testl	$0x4, %r9d
	jnz	1f
	cmpl	%edx, %ecx		/* free <= (total >> 4) */
	jbe	1f
	movl	%eax, %edx
	shrl	$3, %edx		/* total >> 3 */
	cmpl	%edx, %ecx		/* free <= (total >> 3) */
	jbe	2f
	movl	%eax, %edx
	shrl	$2, %edx		/* total >> 2 */
	cmpl	%edx, %r8d		/* dirty > (total >> 2) */
	ja	2f
	cmpl	%edx, %ecx		/* free <= (total >> 2) */
	jbe	3f
	cmpl	%edx, 8(%rsi)		/* slab > (total >> 2) */
	ja	3f
	xorl	%r10d, %r10d		/* DG_MM_NORMAL (0) */
	jmp	4f
1:
	movl	$3, %r10d		/* DG_MM_OOM_VETO (3) */
	jmp	4f
2:
	movl	$2, %r10d		/* DG_MM_HIGH_THROTTLE (2) */
	jmp	4f
3:
	movl	$1, %r10d		/* DG_MM_LOW_RECLAIM (1) */
4:
	movl	%r10d, (%r11)		/* out[0] = tier */

	movl	%eax, %edx
	shrl	$2, %edx		/* total >> 2 */
	cmpl	$2, %r10d
	jb	5f
	cmpl	%ecx, %edx		/* (total >> 2) > free */
	jbe	5f
	subl	%ecx, %edx
	jmp	6f
5:
	movl	%r8d, %edx
	shrl	$1, %edx		/* dirty >> 1 */
6:
	movl	%edx, 4(%r11)		/* out[1] */

	xorl	%edx, %edx
	cmpl	$3, %r10d
	jae	7f
	testl	$0x1, %r9d
	jnz	61f
	cmpl	$1, %r10d
	ja	7f
61:
	movl	$1, %edx
7:
	movl	%edx, 8(%r11)		/* out[2] */

	shrl	$4, %eax		/* total >> 4 */
	xorl	%edx, %edx
	cmpl	%eax, %ecx
	jbe	8f
	movl	%ecx, %edx
	subl	%eax, %edx
8:
	movl	%edx, 12(%r11)		/* out[3] */
	jmp	.Lret_ok

.Lmm_invalid:
	movl	$-1, (%r11)
	jmp	.Lret_ok

/* Op 14: dg_fs_quota_gate_c(fs_flags, inodes_used, inodes_max, blocks_used, blocks_max, req_blocks, out) */
.Lop_fs_quota_gate:
	movl	(%rsi), %eax		/* fs_flags */
	testl	$~0x0f, %eax
	jnz	.Lfs_invalid
	movl	4(%rsi), %ecx		/* inodes_used */
	movl	8(%rsi), %edx		/* inodes_max */
	testl	%edx, %edx
	jz	.Lfs_invalid
	cmpl	%edx, %ecx
	ja	.Lfs_invalid
	movl	12(%rsi), %r8d		/* blocks_used */
	movl	16(%rsi), %r9d		/* blocks_max */
	testl	%r9d, %r9d
	jz	.Lfs_invalid
	cmpl	%r9d, %r8d
	ja	.Lfs_invalid

	subl	%ecx, %edx		/* edx = rem_i */
	subl	%r8d, %r9d		/* r9d = rem_b */
	movl	20(%rsi), %r8d		/* r8d = req_blocks */

	xorl	%r10d, %r10d		/* verdict = 0 */
	testl	$0x8, %eax
	jnz	.Lfs_store
	testl	$0x1, %eax
	jz	.Lfs_store
	testl	$0x2, %eax
	jnz	1f
	movl	$2, %r10d
	testl	%r8d, %r8d
	jnz	.Lfs_store
	movl	$1, %r10d
	jmp	.Lfs_store
1:
	testl	$0x4, %eax
	jnz	2f
	movl	$3, %r10d
	jmp	.Lfs_store
2:
	movl	$4, %r10d
	testl	%r8d, %r8d
	jz	3f
	testl	%edx, %edx
	jz	.Lfs_store
3:
	cmpl	%r9d, %r8d
	ja	.Lfs_store
	movl	$5, %r10d
.Lfs_store:
	movl	%r10d, (%r11)		/* out[0] = verdict */
	movl	%edx, 4(%r11)		/* out[1] = rem_i */
	movl	%r9d, 8(%r11)		/* out[2] = rem_b */
	cmpl	$5, %r10d
	jne	4f
	subl	%r8d, %r9d
4:
	movl	%r9d, 12(%r11)		/* out[3] */
	jmp	.Lret_ok

.Lfs_invalid:
	movl	$-1, (%r11)
	jmp	.Lret_ok

/* Op 15: dg_ring_transition_c(from_cpl, to_cpl, vector, page_flags) */
.Lop_ring_transition:
	movl	(%rsi), %eax		/* from_cpl */
	movl	4(%rsi), %ecx		/* to_cpl */
	movl	8(%rsi), %edx		/* vector */
	movl	12(%rsi), %r8d		/* page_flags */
	cmpl	$3, %eax
	ja	.Lrt_invalid
	cmpl	$3, %ecx
	ja	.Lrt_invalid
	cmpl	$0xff, %edx
	ja	.Lrt_invalid
	cmpl	$0x0f, %r8d
	ja	.Lrt_invalid

	testl	$0x1, %r8d
	jz	.Lret_ok
	movl	%r8d, %r9d
	andl	$0xA, %r9d
	cmpl	$0xA, %r9d
	je	.Lret_ok
	cmpl	$3, %ecx
	jne	1f
	testl	$0x4, %r8d
	jz	.Lret_ok
	jmp	2f
1:
	movl	%r8d, %r9d
	andl	$0xC, %r9d
	cmpl	$0xC, %r9d
	je	.Lret_ok
2:
	cmpl	$3, %eax
	jne	3f
	cmpl	$2, %ecx
	jne	3f
	cmpl	$0x92, %edx
	jne	3f
	movl	$1, (%r11)
	jmp	.Lret_ok
3:
	cmpl	$2, %eax
	jne	4f
	cmpl	$1, %ecx
	jne	4f
	cmpl	$0x91, %edx
	jne	4f
	movl	$2, (%r11)
	jmp	.Lret_ok
4:
	cmpl	$1, %eax
	jne	5f
	testl	%ecx, %ecx
	jnz	5f
	cmpl	$0x90, %edx
	jne	5f
	movl	$3, (%r11)
	jmp	.Lret_ok
5:
	cmpl	$3, %eax
	jne	6f
	testl	%ecx, %ecx
	jnz	6f
	cmpl	$0x80, %edx
	je	51f
	cmpl	$0x9F, %edx
	jne	6f
51:
	movl	$4, (%r11)
	jmp	.Lret_ok
6:
	cmpl	$0xCF, %edx
	jne	.Lret_ok
	cmpl	%ecx, %eax		/* from_cpl < to_cpl */
	jae	.Lret_ok
	movl	%ecx, %r9d
	subl	%eax, %r9d
	cmpl	$1, %r9d
	je	61f
	testl	%eax, %eax
	jnz	.Lret_ok
	cmpl	$3, %ecx
	jne	.Lret_ok
61:
	movl	$5, (%r11)
	jmp	.Lret_ok

.Lrt_invalid:
	movl	$-1, (%r11)
	jmp	.Lret_ok

/* Op 16: dg_ai_context_budget_c(flags, prompt_tokens, max_out_tokens, latency_ms, out) */
.Lop_ai_context_budget:
	movl	(%rsi), %eax		/* flags */
	movl	4(%rsi), %ecx		/* prompt_tokens */
	movl	8(%rsi), %edx		/* max_out_tokens */
	movl	12(%rsi), %r8d		/* latency_ms */
	testl	$~0x1f, %eax
	jnz	.Lai_invalid
	testl	%ecx, %ecx
	jz	.Lai_invalid
	cmpl	$1048576, %ecx		/* DG_AI_CTX_MAX */
	jae	.Lai_invalid
	testl	%edx, %edx
	jz	.Lai_invalid

	movl	$1048576, %r9d
	subl	%ecx, %r9d		/* avail */

	testl	$0x10, %eax
	jnz	1f
	movl	%eax, %ecx
	andl	$0x7, %ecx
	cmpl	$0x7, %ecx
	je	2f
1:
	movl	%r9d, 12(%r11)		/* out[3] = avail */
	jmp	.Lret_ok
2:
	movl	$32768, %ecx		/* DG_AI_OUT_MAX */
	cmpl	%ecx, %edx
	cmoval	%ecx, %edx		/* clamped */
	cmpl	%r9d, %edx
	cmoval	%r9d, %edx

	xorl	%ecx, %ecx		/* tier = 0 */
	testl	$0x8, %eax
	jz	3f
	cmpl	$1500, %r8d
	jb	3f
	movl	$1, %ecx
	cmpl	$5000, %r8d
	jb	3f
	movl	$2, %ecx
	cmpl	$15000, %r8d
	jb	3f
	movl	$3, %ecx
3:
	movl	$1, (%r11)		/* out[0] = 1 */
	movl	%ecx, 4(%r11)		/* out[1] = tier */
	movl	%edx, 8(%r11)		/* out[2] = clamped */
	subl	%edx, %r9d
	movl	%r9d, 12(%r11)		/* out[3] = avail - clamped */
	jmp	.Lret_ok

.Lai_invalid:
	movl	$-1, (%r11)
	jmp	.Lret_ok

/* Op 17: dg_nested_virt_gate_c(virt_flags, max_asid, nested_depth, npt_pages, vmexit_budget, out) */
.Lop_nested_virt_gate:
	movl	(%rsi), %eax		/* virt_flags */
	movl	4(%rsi), %ecx		/* max_asid */
	movl	8(%rsi), %edx		/* nested_depth */
	movl	12(%rsi), %r8d		/* npt_pages */
	movl	16(%rsi), %r9d		/* vmexit_budget */
	testl	$~0x3f, %eax
	jnz	.Lnv_invalid
	testl	%edx, %edx
	jz	.Lnv_invalid
	cmpl	$8, %edx
	ja	.Lnv_invalid
	movl	%eax, %r10d
	andl	$0x6, %r10d
	cmpl	$0x6, %r10d
	je	.Lnv_invalid

	testl	$0x20, %eax
	jnz	1f
	testl	$0x6, %eax
	jz	1f
	testl	$0x10, %eax
	jz	1f
	cmpl	$2, %ecx
	jb	1f
	cmpl	$3, %edx		/* DG_NESTED_MAX_DEPTH */
	ja	1f
	testl	%r9d, %r9d
	jnz	2f
1:
	xorl	%edx, %edx
	cmpl	$1, %ecx
	jbe	11f
	leal	-1(%rcx), %edx
11:
	movl	%edx, 8(%r11)		/* out[2] */
	jmp	.Lret_ok
2:
	movl	$1, %edx		/* DG_NESTED_SHADOW_ONLY */
	testl	$0x8, %eax
	jz	3f
	cmpl	$4, %r8d		/* DG_NESTED_MIN_NPT_PAGES */
	jb	3f
	movl	$3, %edx		/* DG_NESTED_VMX_EPT_ADMIT */
	testl	$0x2, %eax
	jz	3f
	movl	$2, %edx		/* DG_NESTED_SVM_NPT_ADMIT */
3:
	movl	$4096, %r10d
	cmpl	%r10d, %r9d
	cmoval	%r10d, %r9d
	subl	$1, %ecx
	movl	%edx, (%r11)		/* out[0] = mode */
	movl	$1, 4(%r11)		/* out[1] = 1 */
	movl	%ecx, 8(%r11)		/* out[2] = max_asid - 1 */
	movl	%r9d, 12(%r11)		/* out[3] = clamped_exits */
	jmp	.Lret_ok

.Lnv_invalid:
	movl	$-1, (%r11)
	jmp	.Lret_ok

DG_ASM_END(dg_dispatch_asm)

#ifndef __KERNEL__
	.section .note.GNU-stack,"",@progbits
#endif
