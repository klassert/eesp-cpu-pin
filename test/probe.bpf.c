// SPDX-License-Identifier: GPL-2.0
/*
 * probe - test helper for eesp_cpu_pin.
 *
 * It counts the packets per CPU at the tc ingress hook and records the
 * software hash of the last packet. It does not need an RPS mask, so it can
 * be used as an observer while the XDP program is attached.
 */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>

/* The packets per CPU. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u64);
} cpu_stats SEC(".maps");

/* The hash of the last packet. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} last SEC(".maps");

SEC("tc")
int probe(struct __sk_buff *skb)
{
	__u32 key;
	__u64 *v;

	key = bpf_get_smp_processor_id();
	v = bpf_map_lookup_elem(&cpu_stats, &key);
	if (v)
		*v += 1;

	key = 0;
	v = bpf_map_lookup_elem(&last, &key);
	if (v)
		*v = skb->hash;

	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
