KDIR ?= /lib/modules/$(shell uname -r)/build
CC ?= gcc
LD ?= ld
OBJCOPY ?= objcopy
PYTHON ?= python3

RING_CFLAGS := -m64 -O2 -ffreestanding -fno-PIE -fno-pic -fno-stack-protector \
	-fno-asynchronous-unwind-tables -mno-red-zone -mno-sse -mno-mmx \
	-fcf-protection=none -Iinclude
RING_ASFLAGS := $(RING_CFLAGS)

RING_OBJS := \
	build/rings/ring0/ring0_entry.o \
	build/rings/ring0/ring0_pmm_mmu.o \
	build/rings/ring0/ring0_hw_audit.o \
	build/rings/ring0/ring0_kernel.o \
	build/rings/ring0/nested_svm.o \
	build/rings/ring1/ring1_entry.o \
	build/rings/ring1/ring1_capabilities.o \
	build/rings/ring1/ring1_sched_vm.o \
	build/rings/ring1/ring1_supervisor.o \
	build/rings/ring2/ring2_entry.o \
	build/rings/ring2/ring2_bcache_fs.o \
	build/rings/ring2/ring2_io_fs.o \
	build/rings/ring3/ring3_entry.o \
	build/rings/ring3/ring3_ulib.o \
	build/rings/ring3/ring3_user.o \
	build/rings/decision_gates_asm.o

.PHONY: all kmod kvm-rings tools preflight test clean

all: kmod kvm-rings tools

kmod:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

build/rings/decision_gates_asm.o: kernel/arch/x86/decision_gates_asm.S
	@mkdir -p $(dir $@)
	$(CC) $(RING_ASFLAGS) -c $< -o $@

build/rings/%.o: rings/%.S
	@mkdir -p $(dir $@)
	$(CC) $(RING_ASFLAGS) -c $< -o $@

build/rings/%.o: rings/%.c
	@mkdir -p $(dir $@)
	$(CC) $(RING_CFLAGS) -c $< -o $@

build/rings_firmware.elf: $(RING_OBJS) rings/linker.ld
	@mkdir -p $(dir $@)
	$(LD) -nostdlib -T rings/linker.ld -o $@ $(RING_OBJS)

build/rings_firmware.bin: build/rings_firmware.elf
	$(OBJCOPY) -O binary $< $@

kvm-rings: build/rings_firmware.bin

build/kvm_ring_runner: kvm/kvm_mmu.c kvm/kvm_ring_runner.c
	@mkdir -p $(dir $@)
	$(CC) -O2 -Wall -Wextra -Iinclude kvm/kvm_mmu.c kvm/kvm_ring_runner.c -o $@

build/test_gates_unit: tests/test_gates_unit.c kernel/arch/x86/decision_gates_asm.S
	@mkdir -p $(dir $@)
	$(CC) -O2 -Wall -Wextra -Iinclude tests/test_gates_unit.c kernel/arch/x86/decision_gates_asm.S -o $@

tools: build/kvm_ring_runner build/test_gates_unit

preflight:
	$(PYTHON) kvm/kvm_preflight.py

test: kvm-rings tools
	./build/test_gates_unit
	$(PYTHON) tests/test_full_stack.py

clean:
	rm -rf build
	@if [ -d "$(KDIR)" ]; then $(MAKE) -C $(KDIR) M=$(CURDIR) clean; fi
