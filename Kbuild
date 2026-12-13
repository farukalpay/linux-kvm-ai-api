obj-m := kernel_decision_gates.o
kernel_decision_gates-y := \
	kernel/core/gate_main.o \
	kernel/arch/x86/decision_gates_asm.o \
	kernel/arch/x86/ring0_hw.o \
	kernel/mm/gate_mm.o \
	kernel/fs/kvmaifs.o

ccflags-y := -I$(src)/include
asflags-y := -I$(src)/include
