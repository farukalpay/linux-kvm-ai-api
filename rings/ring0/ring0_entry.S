/* SPDX-License-Identifier: GPL-2.0 */
#include "rings/ring_abi.h"

.section .text.ring0.boot, "ax"
.globl ring0_boot_entry
.type ring0_boot_entry, @function
ring0_boot_entry:
    cli
    movabs $RING0_STACK_TOP, %rsp

    /* Build full 112-byte GDT at GDT_ADDR (0x005000) */
    movabs $GDT_ADDR, %rdi
    xor %rax, %rax
    mov $512, %rcx
    rep stosq

    movabs $GDT_ADDR, %rdi
    movabs $0x0000000000000000, %rax
    movq %rax, 0x00(%rdi)           /* Null */
    movabs $0x00AF9A000000FFFF, %rax
    movq %rax, 0x08(%rdi)           /* RING0_CS */
    movabs $0x00CF92000000FFFF, %rax
    movq %rax, 0x10(%rdi)           /* RING0_DS */
    movabs $0x00AFBA000000FFFF, %rax
    movq %rax, 0x18(%rdi)           /* RING1_CS (0x19) */
    movabs $0x00CFB2000000FFFF, %rax
    movq %rax, 0x20(%rdi)           /* RING1_DS (0x21) */
    movabs $0x00AFDA000000FFFF, %rax
    movq %rax, 0x28(%rdi)           /* RING2_CS (0x2A) */
    movabs $0x00CFD2000000FFFF, %rax
    movq %rax, 0x30(%rdi)           /* RING2_DS (0x32) */
    movabs $0x00AFFA000000FFFF, %rax
    movq %rax, 0x38(%rdi)           /* RING3_CS (0x3B) */
    movabs $0x00CFF2000000FFFF, %rax
    movq %rax, 0x40(%rdi)           /* RING3_DS (0x43) */
    movabs $0x0000890051000067, %rax
    movq %rax, 0x48(%rdi)           /* TSS_SEL low (Available 64-bit TSS @ 0x005100, lim=103) */
    xor %rax, %rax
    movq %rax, 0x50(%rdi)           /* TSS_SEL high */
    movabs $0x00CFFA000000FFFF, %rax
    movq %rax, 0x58(%rdi)           /* USER32_DUMMY_CS */
    movabs $0x00CFF2000000FFFF, %rax
    movq %rax, 0x60(%rdi)           /* RING3_SYSRET_DS (0x63) */
    movabs $0x00AFFA000000FFFF, %rax
    movq %rax, 0x68(%rdi)           /* RING3_SYSRET_CS (0x6B) */

    /* Build 104-byte TSS at TSS_ADDR (0x005100) */
    movabs $TSS_ADDR, %rdi
    xor %rax, %rax
    mov $13, %rcx
    rep stosq

    movabs $TSS_ADDR, %rdi
    movabs $RING0_STACK_TOP, %rax
    movq %rax, 0x04(%rdi)           /* RSP0 */
    movabs $RING1_STACK_TOP, %rax
    movq %rax, 0x0C(%rdi)           /* RSP1 */
    movabs $RING2_STACK_TOP, %rax
    movq %rax, 0x14(%rdi)           /* RSP2 */
    movabs $RING0_IST1_TOP, %rax
    movq %rax, 0x24(%rdi)           /* IST1 */
    movw $104, 0x66(%rdi)           /* iomap_base */

    /* Load GDTR, reload CS via lretq, reload data segments, and load TR */
    movabs $gdtr_desc, %rax
    lgdt (%rax)

    pushq $RING0_CS
    movabs $.L_cs_reloaded, %rax
    pushq %rax
    lretq
.L_cs_reloaded:
    mov $RING0_DS, %ax
    mov %ax, %ss
    mov %ax, %ds
    mov %ax, %es
    xor %ax, %ax
    mov %ax, %fs
    mov %ax, %gs
    mov $TSS_SEL, %ax
    ltr %ax

    /* Zero 4 KiB IDT at IDT_ADDR */
    movabs $IDT_ADDR, %rdi
    xor %rax, %rax
    mov $512, %rcx
    rep stosq

    /* Install vectors 0..31 (DPL=0, type=0x8E, selector=RING0_CS, IST1 for #NMI(2) & #DF(8)) */
    xor %r12d, %r12d
    movabs $exc_stub_table, %r13
.L_idt_exc_loop:
    movq %r12, %rdi
    shlq $4, %rdi
    movabs $IDT_ADDR, %rax
    addq %rax, %rdi
    movq (%r13, %r12, 8), %rsi
    mov $RING0_CS, %edx
    mov $0x8E, %ecx
    xor %r8d, %r8d
    cmpl $2, %r12d
    je .L_use_ist1
    cmpl $8, %r12d
    jne .L_set_exc
.L_use_ist1:
    mov $1, %r8d
.L_set_exc:
    call set_idt_gate
    inc %r12d
    cmp $32, %r12d
    jl .L_idt_exc_loop

    /* Vector 0x92: Ring 3 -> Ring 2 (DPL=3, type=0xEE, selector=RING2_CS, ist=0) */
    movabs $(IDT_ADDR + GATE_VEC_R3_TO_R2 * 16), %rdi
    movabs $ring2_gate_entry, %rsi
    mov $RING2_CS, %edx
    mov $0xEE, %ecx
    xor %r8d, %r8d
    call set_idt_gate

    /* Vector 0x91: Ring 2 -> Ring 1 (DPL=2, type=0xCE, selector=RING1_CS, ist=0) */
    movabs $(IDT_ADDR + GATE_VEC_R2_TO_R1 * 16), %rdi
    movabs $ring1_gate_entry, %rsi
    mov $RING1_CS, %edx
    mov $0xCE, %ecx
    xor %r8d, %r8d
    call set_idt_gate

    /* Vector 0x90: Ring 1 -> Ring 0 (DPL=1, type=0xAE, selector=RING0_CS, ist=0) */
    movabs $(IDT_ADDR + GATE_VEC_R1_TO_R0 * 16), %rdi
    movabs $ring0_gate_entry, %rsi
    mov $RING0_CS, %edx
    mov $0xAE, %ecx
    xor %r8d, %r8d
    call set_idt_gate

    /* Vector 0x9F: Ring 3 -> Ring 0 exit (DPL=3, type=0xEE, selector=RING0_CS, ist=0) */
    movabs $(IDT_ADDR + GATE_VEC_R3_EXIT * 16), %rdi
    movabs $ring0_exit_gate, %rsi
    mov $RING0_CS, %edx
    mov $0xEE, %ecx
    xor %r8d, %r8d
    call set_idt_gate

    /* Vector 0x9E: AI trampoline return -> Ring 0 (DPL=3, type=0xEE, selector=RING0_CS, ist=0) */
    movabs $(IDT_ADDR + GATE_VEC_AI_RET * 16), %rdi
    movabs $ring0_ai_ret_gate, %rsi
    mov $RING0_CS, %edx
    mov $0xEE, %ecx
    xor %r8d, %r8d
    call set_idt_gate

    /* Load IDTR */
    movabs $idtr_desc, %rax
    lidt (%rax)

    /* Initialize Ring 0 subsystems (per-CPU SWAPGS/SYSCALL MSRs, PMM) */
    call ring0_init_subsystems

    /* Transition down to Ring 3 via iretq */
    mov $RING3_DS, %ax
    mov %ax, %ds
    mov %ax, %es
    pushq $RING3_DS
    movabs $RING3_STACK_TOP, %rax
    pushq %rax
    pushq $0x2
    pushq $RING3_CS
    movabs $ring3_entry, %rax
    pushq %rax
    iretq
.size ring0_boot_entry, .-ring0_boot_entry

.section .text.ring0, "ax"

/* void set_idt_gate(void *slot, uint64_t handler, uint16_t sel, uint8_t attr, uint8_t ist) */
set_idt_gate:
    movw %si, 0(%rdi)
    movw %dx, 2(%rdi)
    movb %r8b, 4(%rdi)
    movb %cl, 5(%rdi)
    movq %rsi, %rax
    shrq $16, %rax
    movw %ax, 6(%rdi)
    shrq $16, %rax
    movl %eax, 8(%rdi)
    movl $0, 12(%rdi)
    ret

/* Fast SYSCALL entry (MSR_LSTAR):
 *   %rcx = user RIP, %r11 = user RFLAGS, %rdi = nr, %rsi = arg0
 *   %gs:0 = RING0_STACK_TOP - 0x800, %gs:8 = scratch user RSP, %gs:16 = syscall_count
 */
.globl ring0_syscall_entry
.type ring0_syscall_entry, @function
ring0_syscall_entry:
    swapgs
    movq %rsp, %gs:8
    movq %gs:0, %rsp
    incq %gs:16

    pushq %gs:8             /* user RSP */
    pushq %rcx              /* user RIP */
    pushq %r11              /* user RFLAGS */
    subq $8, %rsp           /* align to 16 bytes for System V call */

    call ring0_fast_syscall

    addq $8, %rsp
    popq %r11
    popq %rcx
    popq %rsp
    swapgs
    sysretq
.size ring0_syscall_entry, .-ring0_syscall_entry

.globl ring0_gate_entry
.type ring0_gate_entry, @function
ring0_gate_entry:
    pushq %rax
    mov $RING0_DS, %ax
    mov %ax, %ss
    mov %ax, %ds
    mov %ax, %es
    popq %rax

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

    call ring0_service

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
.size ring0_gate_entry, .-ring0_gate_entry

.globl ring0_exit_gate
.type ring0_exit_gate, @function
ring0_exit_gate:
    mov $RING0_DS, %ax
    mov %ax, %ss
    mov %ax, %ds
    mov %ax, %es
    xor %al, %al
    outb %al, $KVM_PORT_DONE
1:
    hlt
    jmp 1b
.size ring0_exit_gate, .-ring0_exit_gate

/* Exception stubs for vectors 0..31 */
.macro EXC_NOERR vec
exc_stub_\vec:
    pushq $0
    pushq $\vec
    jmp exc_common_stub
.endm

.macro EXC_ERR vec
exc_stub_\vec:
    pushq $\vec
    jmp exc_common_stub
.endm

EXC_NOERR 0
EXC_NOERR 1
EXC_NOERR 2
EXC_NOERR 3
EXC_NOERR 4
EXC_NOERR 5
EXC_NOERR 6
EXC_NOERR 7
EXC_ERR   8
EXC_NOERR 9
EXC_ERR   10
EXC_ERR   11
EXC_ERR   12
EXC_ERR   13
EXC_ERR   14
EXC_NOERR 15
EXC_NOERR 16
EXC_ERR   17
EXC_NOERR 18
EXC_NOERR 19
EXC_NOERR 20
EXC_ERR   21
EXC_NOERR 22
EXC_NOERR 23
EXC_NOERR 24
EXC_NOERR 25
EXC_NOERR 26
EXC_NOERR 27
EXC_NOERR 28
EXC_ERR   29
EXC_ERR   30
EXC_NOERR 31

exc_common_stub:
    pushq %rax
    mov $RING0_DS, %ax
    mov %ax, %ss
    mov %ax, %ds
    mov %ax, %es
    popq %rax

    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11

    movq 72(%rsp), %rdi     /* vector */
    movq 80(%rsp), %rsi     /* error_code */
    movq 88(%rsp), %rdx     /* rip */
    call ring0_try_extable
    testq %rax, %rax
    jz .L_real_exception

    movq %rax, 88(%rsp)     /* patch saved RIP to fixup_rip */
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    addq $16, %rsp
    iretq

.L_real_exception:
    movq 72(%rsp), %rdi     /* vector */
    movq 80(%rsp), %rsi     /* error_code */
    movq 88(%rsp), %rdx     /* rip */
    movq %cr2, %rcx         /* cr2 */
    andq $-16, %rsp
    call ring0_handle_exception
    mov $0xFF, %al
    outb %al, $KVM_PORT_FAULT
1:
    hlt
    jmp 1b

/* void svm_launch_l3(uint64_t guest_vmcb_pa, uint64_t host_vmcb_pa) */
.globl svm_launch_l3
.type svm_launch_l3, @function
svm_launch_l3:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    pushq %rsi

    movq %rsi, %rax
    vmsave %rax

    movq %rdi, %rax
    vmload %rax
    vmrun %rax
    vmsave %rax

    popq %rax
    vmload %rax

    movabs $gdtr_desc, %rax
    lgdt (%rax)

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.size svm_launch_l3, .-svm_launch_l3

/* void ring0_exec_at_cpl(uint64_t code_va, uint64_t trampoline_va, uint32_t target_cpl,
 *                        uint64_t rdi_arg, uint64_t rsi_arg, struct ai_exec_telemetry *out)
 */
.globl ring0_exec_at_cpl
.type ring0_exec_at_cpl, @function
ring0_exec_at_cpl:
    cmpl $0, %edx
    jne .L_ai_non_ring0
    pushq %rbx
    movq %r9, %rbx
    movq %rdi, %rax
    movq %rcx, %rdi
    movq %r8, %rsi
    call *%rax
    movq %rax, 16(%rbx)
    movq %rdx, 24(%rbx)
    movl $0, 8(%rbx)
    popq %rbx
    ret

.L_ai_non_ring0:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    movabs $ai_saved_rsp, %rax
    movq %rsp, (%rax)
    movabs $ai_out_ptr, %rax
    movq %r9, (%rax)

    cmpl $1, %edx
    je .L_ai_cpl1
    cmpl $2, %edx
    je .L_ai_cpl2

    movq $RING3_CS, %rax
    movq $RING3_DS, %r10
    movabs $0x065800, %r11
    jmp .L_ai_do_iret
.L_ai_cpl1:
    movq $RING1_CS, %rax
    movq $RING1_DS, %r10
    movabs $0x026800, %r11
    jmp .L_ai_do_iret
.L_ai_cpl2:
    movq $RING2_CS, %rax
    movq $RING2_DS, %r10
    movabs $0x036800, %r11

.L_ai_do_iret:
    movl %r10d, %ebx
    movw %bx, %ds
    movw %bx, %es
    pushq %r10
    pushq %r11
    pushq $0x2
    pushq %rax
    pushq %rsi

    movq %rcx, %rdi
    movq %r8, %rsi
    xorq %rax, %rax
    xorq %rdx, %rdx
    iretq
.size ring0_exec_at_cpl, .-ring0_exec_at_cpl

.globl ring0_ai_ret_gate
.type ring0_ai_ret_gate, @function
ring0_ai_ret_gate:
    mov $RING0_DS, %cx
    mov %cx, %ss
    mov %cx, %ds
    mov %cx, %es

    movabs $ai_out_ptr, %rsi
    movq (%rsi), %rsi
    movq %rax, 16(%rsi)
    movq %rdx, 24(%rsi)
    movq 8(%rsp), %rcx
    andl $3, %ecx
    movl %ecx, 8(%rsi)

    movabs $ai_saved_rsp, %rax
    movq (%rax), %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.size ring0_ai_ret_gate, .-ring0_ai_ret_gate

.section .bss.ring0, "aw"
.align 8
ai_saved_rsp:
    .quad 0
ai_out_ptr:
    .quad 0

.section .rodata.ring0, "a"
.align 8
gdtr_desc:
    .word GDT_LIMIT
    .quad GDT_ADDR

.align 8
idtr_desc:
    .word 0x0FFF
    .quad IDT_ADDR

.align 8
exc_stub_table:
    .quad exc_stub_0,  exc_stub_1,  exc_stub_2,  exc_stub_3
    .quad exc_stub_4,  exc_stub_5,  exc_stub_6,  exc_stub_7
    .quad exc_stub_8,  exc_stub_9,  exc_stub_10, exc_stub_11
    .quad exc_stub_12, exc_stub_13, exc_stub_14, exc_stub_15
    .quad exc_stub_16, exc_stub_17, exc_stub_18, exc_stub_19
    .quad exc_stub_20, exc_stub_21, exc_stub_22, exc_stub_23
    .quad exc_stub_24, exc_stub_25, exc_stub_26, exc_stub_27
    .quad exc_stub_28, exc_stub_29, exc_stub_30, exc_stub_31

/* L3 Nested Guest entry placed in .text.l3guest at 0x070000 */
.section .text.l3guest, "ax"
.globl l3_guest_entry
.type l3_guest_entry, @function
l3_guest_entry:
    movabs $L3_STACK_TOP, %rsp
    movq %rax, %rdi                /* input_seed = receipt_hash */
    rdtsc
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, %rsi                /* l3_tsc */
    movabs $0x4C33564D52554E21, %rcx
    movq %rdi, %rax
    xorq %rcx, %rax
    addq %rsi, %rax
    movabs $0x00000100000001b3, %r8
    imulq %r8, %rax
    xorq %rcx, %rax                /* attestation_hash */

    movabs $L3_MAILBOX_ADDR, %r9
    movl $0x4C334D42, 0(%r9)       /* magic */
    movl $1, 4(%r9)                /* executed */
    movq %rdi, 8(%r9)              /* input_seed */
    movq %rsi, 16(%r9)             /* l3_tsc */
    movq %rax, 24(%r9)             /* attestation_hash */

    vmmcall
1:
    hlt
    jmp 1b
.size l3_guest_entry, .-l3_guest_entry
