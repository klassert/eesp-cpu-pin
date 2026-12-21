# SPDX-License-Identifier: GPL-2.0
#
# The test helpers for eesp_cpu_pin.
#
CLANG ?= clang
LLVM_STRIP ?= llvm-strip
CC ?= gcc

MULTIARCH := $(shell $(CC) -print-multiarch 2>/dev/null)
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(shell uname -m | sed 's/x86_64/x86/') \
	      -I/usr/include/$(MULTIARCH) -I/usr/include

all: probe

probe.bpf.o: probe.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

probe: probe.c probe.bpf.o
	$(CC) -O2 -g -Wall -I/usr/include $< -lbpf -lelf -lz -o $@

clean:
	rm -f probe probe.bpf.o

.PHONY: all clean
