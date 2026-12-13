obj-m := kernel_decision_gates.o
KDIR ?= /lib/modules/$(shell uname -r)/build
.PHONY: all clean preflight
all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
preflight:
	python3 kvm_preflight.py
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
