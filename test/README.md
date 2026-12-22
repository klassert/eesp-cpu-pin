# The tests for eesp_cpu_pin

## The end to end test

	./e2e-test.sh [sender cpu] [session id] [session id]

The test creates a veth pair, attaches the XDP program to the receiving
side and the probe program as an observer. The probe counts the packets per
CPU at the tc ingress hook, so it shows on which CPU the packet is processed
by the stack.

Without the XDP program the packets are processed on the CPU that received
them, with the XDP program they are processed on the CPU the hash of the
destination address, the SPI, the protocol and the session id selects:

	=== with-xdp (xdp=yes, sender cpu=2, session ids 3/7, spis ...) ===
	  probe (packets per CPU at the tc ingress hook):
	    cpu counters: ...
	  xdp program (packets per target CPU):
	    target cpu ... = 20
	    target cpu ... = 20

The test needs root, it creates and deletes the veth pair.

## The helpers

- `send_eesp.py` sends EESP test packets on an interface:

	./send_eesp.py <ifname> <session id> [count] [spi]

- `probe.bpf.c` / `probe.c` are the observer. The probe program counts the
  packets per CPU at the tc ingress hook and records the software hash of
  the last packet. It does not need an RPS mask, so it can be used while
  the XDP program is attached.

Build the helpers with the Makefile that the top-level configure script
generates:

	cd .. && ./configure && cd test && make
