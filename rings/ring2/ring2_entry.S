/* SPDX-License-Identifier: GPL-2.0 */
#include "rings/ring_abi.h"

.section .text.ring2.entry, "ax"
.globl ring2_gate_entry
.type ring2_gate_entry, @function
ring2_gate_entry:
    /* CRITICAL: x86-64 sets SS=0 on inter-ring IDT interrupt.
     * Restore valid Ring 2 SS/DS/ES BEFORE calling C or int $0x91!
     */
    pushq %rax
    mov $RING2_DS, %ax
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

    call ring2_service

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
.size ring2_gate_entry, .-ring2_gate_entry

.globl ring2_call_ring1
.type ring2_call_ring1, @function
ring2_call_ring1:
    int $GATE_VEC_R2_TO_R1
    mov $RING2_DS, %ax
    mov %ax, %ds
    mov %ax, %es
    ret
.size ring2_call_ring1, .-ring2_call_ring1
