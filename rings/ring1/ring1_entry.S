/* SPDX-License-Identifier: GPL-2.0 */
#include "rings/ring_abi.h"

.section .text.ring1.entry, "ax"
.globl ring1_gate_entry
.type ring1_gate_entry, @function
ring1_gate_entry:
    /* CRITICAL: x86-64 sets SS=0 on inter-ring IDT interrupt.
     * Restore valid Ring 1 SS/DS/ES BEFORE calling C or int $0x90!
     */
    pushq %rax
    mov $RING1_DS, %ax
    mov %ax, %ss
    mov %ax, %ds
    mov %ax, %es
    popq %rax

    /* Hardware pushed 5 qwords (RSP % 16 == 8). Push 15 GPRs -> RSP % 16 == 0. */
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    call ring1_service

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    iretq
.size ring1_gate_entry, .-ring1_gate_entry

.globl ring1_call_ring0
.type ring1_call_ring0, @function
ring1_call_ring0:
    int $GATE_VEC_R1_TO_R0
    mov $RING1_DS, %ax
    mov %ax, %ds
    mov %ax, %es
    ret
.size ring1_call_ring0, .-ring1_call_ring0
