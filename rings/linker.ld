/* SPDX-License-Identifier: GPL-2.0 */
/* Linker script for 4-ring + L3 nested SVM guest firmware inside 2 MiB KVM guest RAM.
 * Physical & virtual addresses are identity-mapped (VA == PA).
 */
OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)
ENTRY(ring0_boot_entry)

SECTIONS
{
    /* Ring 0 (CPL=0): Text 0x010000..0x013FFF (R-X, U=0) */
    . = 0x010000;
    .text.ring0 ALIGN(0x1000) : AT(0x010000) {
        *(.text.ring0.boot)
        *(.text.ring0)
        *ring0_pmm_mmu*(.text .text.*)
        *ring0_hw_audit*(.text .text.*)
        *ring0_kernel*(.text .text.*)
        *nested_svm*(.text .text.*)
        *decision_gates_asm*(.text .text.*)
    }
    ASSERT(. <= 0x014000, "Ring 0 .text overflowed 0x014000")

    /* Ring 0 Data + __ex_table: 0x014000..0x015FFF (RW-, U=0, NX) */
    . = 0x014000;
    .data.ring0 ALIGN(0x1000) : AT(0x014000) {
        *(.data.ring0)
        *(.rodata.ring0 .rodata.ring0.*)
        *ring0_pmm_mmu*(.rodata .rodata.* .data .data.*)
        *ring0_hw_audit*(.rodata .rodata.* .data .data.*)
        *ring0_kernel*(.rodata .rodata.* .data .data.*)
        *nested_svm*(.rodata .rodata.* .data .data.*)
        *decision_gates_asm*(.rodata .rodata.* .data .data.*)
        . = ALIGN(8);
        __start_ex_table = .;
        KEEP(*(__ex_table))
        __stop_ex_table = .;
        *(.bss.ring0)
        *ring0_pmm_mmu*(.bss .bss.* COMMON)
        *ring0_hw_audit*(.bss .bss.* COMMON)
        *ring0_kernel*(.bss .bss.* COMMON)
        *nested_svm*(.bss .bss.* COMMON)
    }
    ASSERT(. <= 0x016000, "Ring 0 .data overflowed 0x016000")

    /* Ring 1 (CPL=1): Text 0x020000..0x021FFF (R-X, U=0) */
    . = 0x020000;
    .text.ring1 ALIGN(0x1000) : AT(0x020000) {
        *(.text.ring1.entry)
        *(.text.ring1)
        *ring1_capabilities*(.text .text.*)
        *ring1_sched_vm*(.text .text.*)
        *ring1_supervisor*(.text .text.*)
    }
    ASSERT(. <= 0x022000, "Ring 1 .text overflowed 0x022000")

    /* Ring 1 Data: 0x022000..0x023FFF (RW-, U=0, NX) */
    . = 0x022000;
    .data.ring1 ALIGN(0x1000) : AT(0x022000) {
        *(.data.ring1)
        *(.rodata.ring1 .rodata.ring1.*)
        *ring1_capabilities*(.rodata .rodata.* .data .data.* .bss .bss.* COMMON)
        *ring1_sched_vm*(.rodata .rodata.* .data .data.* .bss .bss.* COMMON)
        *ring1_supervisor*(.rodata .rodata.* .data .data.* .bss .bss.* COMMON)
    }
    ASSERT(. <= 0x024000, "Ring 1 .data overflowed 0x024000")

    /* Ring 2 (CPL=2): Text 0x030000..0x031FFF (R-X, U=0) */
    . = 0x030000;
    .text.ring2 ALIGN(0x1000) : AT(0x030000) {
        *(.text.ring2.entry)
        *(.text.ring2)
        *ring2_bcache_fs*(.text .text.*)
        *ring2_io_fs*(.text .text.*)
    }
    ASSERT(. <= 0x032000, "Ring 2 .text overflowed 0x032000")

    /* Ring 2 Data: 0x032000..0x033FFF (RW-, U=0, NX) */
    . = 0x032000;
    .data.ring2 ALIGN(0x1000) : AT(0x032000) {
        *(.data.ring2)
        *(.rodata.ring2 .rodata.ring2.*)
        *ring2_bcache_fs*(.rodata .rodata.* .data .data.* .bss .bss.* COMMON)
        *ring2_io_fs*(.rodata .rodata.* .data .data.* .bss .bss.* COMMON)
    }
    ASSERT(. <= 0x034000, "Ring 2 .data overflowed 0x034000")

    /* Ring 3 (CPL=3): Text 0x060000..0x061FFF (R-X, U=1).
     * Keep 0x062000 mailbox initialized by VMM untouched.
     */
    . = 0x060000;
    .text.ring3 ALIGN(0x1000) : AT(0x060000) {
        *(.text.ring3.entry)
        *(.text.ring3)
        *ring3_ulib*(.text .text.*)
        *ring3_user*(.text .text.*)
        *(.rodata.ring3 .rodata.ring3.*)
        *ring3_ulib*(.rodata .rodata.*)
        *ring3_user*(.rodata .rodata.*)
    }
    ASSERT(. <= 0x062000, "Ring 3 .text overflowed 0x062000")

    /* L3 Nested Guest: Text 0x070000..0x070FFF (R-X, U=0) */
    . = 0x070000;
    .text.l3guest ALIGN(0x1000) : AT(0x070000) {
        *(.text.l3guest)
    }
    ASSERT(. <= 0x071000, "L3 guest .text overflowed 0x071000")

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
    }
}
