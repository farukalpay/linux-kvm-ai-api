/* SPDX-License-Identifier: GPL-2.0 */
#include "rings/ring_abi.h"

.section .text.ring3.entry, "ax"
.globl ring3_entry
.type ring3_entry, @function
ring3_entry:
    mov $RING3_DS, %ax
    mov %ax, %ds
    mov %ax, %es
    call ring3_main
    int $GATE_VEC_R3_EXIT
1:
    pause
    jmp 1b
.size ring3_entry, .-ring3_entry

.globl ring3_call_ring2
.type ring3_call_ring2, @function
ring3_call_ring2:
    int $GATE_VEC_R3_TO_R2
    mov $RING3_DS, %ax
    mov %ax, %ds
    mov %ax, %es
    ret
.size ring3_call_ring2, .-ring3_call_ring2

/* uint64_t r3_fast_syscall(uint64_t nr, uint64_t arg0) */
.globl r3_fast_syscall
.type r3_fast_syscall, @function
r3_fast_syscall:
    syscall
    mov $RING3_DS, %dx
    mov %dx, %ds
    mov %dx, %es
    ret
.size r3_fast_syscall, .-r3_fast_syscall

.globl ring3_exit_done
.type ring3_exit_done, @function
ring3_exit_done:
    int $GATE_VEC_R3_EXIT
1:
    pause
    jmp 1b
.size ring3_exit_done, .-ring3_exit_done
