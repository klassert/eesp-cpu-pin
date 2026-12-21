#!/bin/bash
#
# End to end test of the EESP CPU pinning.
#
#   ./e2e-test.sh <sender cpu> <session id> <session id>
#
# It creates a veth pair, attaches the XDP program to the receiving side and
# the probe program as an observer. The probe counts the packets per CPU at
# the tc ingress hook, so it shows on which CPU the packet is processed by
# the stack.
#
# The XDP program redirects the packets to the CPU selected by the hash of
# the destination address, the SPI, the protocol and the session id before
# they enter the stack. Without it the packets are processed on the CPU
# that received them.
#
# The RPS must be off, it would move the packets to another CPU after the
# XDP redirect.
#
# The test needs root and the veth and the probe program.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL=$(dirname "$HERE")
SENDER_CPU=${1:-2}
SESSION1=${2:-3}
SESSION2=${3:-7}
SPI1=0xdeadbeef
SPI2=0x12345678
RX=veth0
TX=veth1

cd "$TOOL" || exit 1

cleanup() {
	tc filter del dev $RX ingress pref 1 handle 1 bpf 2>/dev/null
	ip link del $RX 2>/dev/null
}

if [ "$(id -u)" != "0" ]; then
	echo "the test needs root"
	exit 1
fi

cleanup
ip link add $RX type veth peer name $TX
ip link set $RX up
ip link set $TX up

# The RPS must be off.
echo 0 > /sys/class/net/$RX/queues/rx-0/rps_cpus

run_test() {
	local xdp=$1
	local tag=$2

	cd "$HERE"
	./probe $RX 12 > /tmp/probe-$tag.log 2>&1 &
	local probe_pid=$!
	sleep 1

	if [ "$xdp" = "yes" ]; then
		cd "$TOOL"
		./eesp_cpu_pin xdp $RX > /tmp/xdp-$tag.log 2>&1 &
		local xdp_pid=$!
		sleep 1
	fi

	taskset -c $SENDER_CPU python3 "$HERE/send_eesp.py" $TX $SESSION1 20 $SPI1 > /dev/null
	taskset -c $SENDER_CPU python3 "$HERE/send_eesp.py" $TX $SESSION2 20 $SPI2 > /dev/null
	sleep 2

	[ -n "${xdp_pid:-}" ] && kill $xdp_pid 2>/dev/null
	kill $probe_pid 2>/dev/null
	sleep 1
	tc filter del dev $RX ingress pref 1 handle 1 bpf 2>/dev/null

	echo "=== $tag (xdp=$xdp, sender cpu=$SENDER_CPU, session ids $SESSION1/$SESSION2, spis $SPI1/$SPI2) ==="
	echo "  probe (packets per CPU at the tc ingress hook):"
	grep 'cpu counters' /tmp/probe-$tag.log | tail -1 | sed 's/^/  /'
	if [ "$xdp" = "yes" ]; then
		echo "  xdp program (packets per target CPU):"
		awk '/^cpu    packets/{f=1;next} f&&/^[0-9]+ /{if($2+0>0) print "    target cpu " $1 " = " $2} f&&/total/{f=0}' /tmp/xdp-$tag.log | tail -4
		echo "  xdp program (CPU it ran on):"
		awk '/^cpu    cpu/{f=1;next} f&&/^[0-9]+ /{if($2+0>0) print "    ran on cpu " $1 " = " $2} f&&/total/{f=0}' /tmp/xdp-$tag.log | tail -4
	fi
}

run_test no without-xdp
run_test yes with-xdp

cleanup
