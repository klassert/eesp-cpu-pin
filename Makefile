# SPDX-License-Identifier: GPL-2.0
CLANG ?= clang
LLVM_STRIP ?= llvm-strip
CC ?= gcc

# The kernel tree with the uapi headers.
SRC ?= /home/ai/steffen-ai/git/linux-stk
# The build tree with the generated uapi headers (asm/types.h).
BUILD ?= /home/ai/steffen-ai/git/build/linux-stk
LIBBPF_INC ?= /usr/include

ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/; \
				     s/ppc64le/powerpc/; s/mips.*/mips/; \
				     s/riscv64/riscv/; s/loongarch64/loongarch/')

CFLAGS ?= -O2 -g -Wall
# The uapi headers of the C library and the bpf helpers of libbpf.
# The kernel tree is not needed here, the program only uses the uapi
# headers and the helper ids of libbpf.
MULTIARCH := $(shell $(CC) -print-multiarch 2>/dev/null)
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
	      -I/usr/include/$(MULTIARCH) -I$(LIBBPF_INC)

all: eesp_cpu_pin.bpf.o eesp_cpu_pin

eesp_cpu_pin.bpf.o: eesp_cpu_pin.bpf.c eesp_hash.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

eesp_cpu_pin: eesp_cpu_pin.c eesp_hash.h
	$(CC) $(CFLAGS) -I$(LIBBPF_INC) $< -lbpf -lelf -lz -o $@

clean:
	rm -f eesp_cpu_pin eesp_cpu_pin.bpf.o

.PHONY: all clean
