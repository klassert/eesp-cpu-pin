// SPDX-License-Identifier: GPL-2.0
/*
 * eesp_cpu_pin - XDP RSS++ steering for the EESP forwarding gateway.
 *
 * Two XDP programs share one object:
 *
 *  - eesp_black_xdp runs on the black (encrypted) interface.  It parses the
 *    EESP or ESP header (including UDP encapsulated ESP) and steers by
 *    (destination address, SPI, protocol, session id) to a black CPU.  The
 *    mapping is looked up in the session map; if it is not present the key
 *    is hashed over the black CPU pool and inserted into the map.  The
 *    session id is only present for EESP, it is zero for ESP.
 *
 *  - eesp_red_xdp runs on the red (plaintext) interface.  It parses the
 *    inner IPv4/IPv6 flow (TCP, UDP, ICMP and SCTP) and steers by a flow
 *    key to a red CPU.  A flow map can override the default jhash.
 *
 * The red/black CPU pools are configurable at load time.  When
 * cfg->separated is zero both programs use the all-CPU list; this is the
 * comparison mode.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/types.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "eesp_hash.h"

/* From include/uapi/linux/in.h. Not in every libc/asm header yet. */
#ifndef IPPROTO_EESP
#define IPPROTO_EESP	49
#endif
#ifndef IPPROTO_ESP
#define IPPROTO_ESP	50
#endif
#ifndef IPPROTO_HOPOPTS
#define IPPROTO_HOPOPTS		0
#endif
#ifndef IPPROTO_ROUTING
#define IPPROTO_ROUTING		43
#endif
#ifndef IPPROTO_FRAGMENT
#define IPPROTO_FRAGMENT	44
#endif
#ifndef IPPROTO_AH
#define IPPROTO_AH		51
#endif
#ifndef IPPROTO_DSTOPTS
#define IPPROTO_DSTOPTS		60
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6		58
#endif
#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP		132
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP	17
#endif

/* From include/uapi/linux/ip.h. */
struct ip_eesp_hdr {
	__u8	flags;
	__u8	optlen;
	__be16	session_id;
	__be32	spi;
};

struct ip_udp_hdr_min {
	__be16	sport;
	__be16	dport;
	__be16	len;
	__be16	check;
};

/* UDP port of UDP encapsulated ESP (RFC 3948). */
#define NAT_T_PORT	4500

/* From include/linux/if_vlan.h. Not in the uapi headers. */
struct vlan_hdr {
	__be16	h_vlan_TCI;
	__be16	h_vlan_encapsulated_proto;
};

struct ipv6_opt_hdr_min {
	__u8	nexthdr;
	__u8	hdrlen;
};

struct frag_hdr_min {
	__u8	nexthdr;
	__u8	reserved;
	__be16	frag_off;
	__be32	identification;
};

struct ip_auth_hdr_min {
	__u8	nexthdr;
	__u8	hdrlen;
	__be16	reserved;
	__be32	spi;
	__be32	seq_no;
};

struct ipv4_ports {
	__be16	sport;
	__be16	dport;
};

struct icmp_hdr_min {
	__u8	type;
	__u8	code;
	__be16	checksum;
	__be16	id;
	__be16	seq;
};

#define FLOW_WORDS	10

struct flow_key {
	__u32	w[FLOW_WORDS];
	__u32	ifindex;
};

struct flow_value {
	__u32	cpu;
	__u32	flags;
	__u64	packets;
	__u64	last_seen;
};

struct session_key {
	__u32	daddr[4];
	__u32	spi;
	__u16	session_id;
	__u8	proto;
	__u8	pad;
	__u32	ifindex;
};

struct rss_config {
	__u32	separated;
	__u32	nr_all;
	__u32	nr_red;
	__u32	nr_black;
};

/*
 * The number of usable CPUs (all online CPUs) is in the config map.  The
 * old rodata variable is kept only for compatibility with the loader's
 * rodata filling; it is not used for the CPU selection anymore.
 */
const volatile __u32 nr_usable_cpus = 1;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rss_config);
} config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u32);
} all_cpus SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u32);
} red_cpus SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u32);
} black_cpus SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} cpu_stats SEC(".maps");

/* Per-role target CPU counters.  The dynamic RSS controllers must only
 * look at the load of their own program; with the unified CPU pool both
 * programs share the target CPUs, so the combined stats map would make
 * the red controller react to black traffic and vice versa.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} red_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} black_stats SEC(".maps");

/* Black session map: SA key -> black CPU and packet count. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct session_key);
	__type(value, struct flow_value);
} session_map SEC(".maps");

/* Red flow map: flow key -> red CPU and packet count. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct flow_key);
	__type(value, struct flow_value);
} flow_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_CPUMAP);
	__uint(max_entries, 0);
	__type(key, __u32);
	__type(value, struct bpf_cpumap_val);
} cpu_map SEC(".maps");

static __always_inline int is_vlan(__be16 proto)
{
	return proto == bpf_htons(ETH_P_8021Q) ||
	       proto == bpf_htons(ETH_P_8021AD);
}

static __always_inline void count_packet(__u32 target_cpu, int red)
{
	__u64 *cnt;
	__u32 here;

	cnt = bpf_map_lookup_elem(&stats, &target_cpu);
	if (cnt)
		*cnt += 1;

	if (red)
		cnt = bpf_map_lookup_elem(&red_stats, &target_cpu);
	else
		cnt = bpf_map_lookup_elem(&black_stats, &target_cpu);
	if (cnt)
		*cnt += 1;

	here = bpf_get_smp_processor_id();
	cnt = bpf_map_lookup_elem(&cpu_stats, &here);
	if (cnt)
		*cnt += 1;
}

static __always_inline int redirect_cpu(__u32 cpu, int red)
{
	count_packet(cpu, red);
	return bpf_redirect_map(&cpu_map, cpu, XDP_PASS);
}

/* The list index and count for a CPU role, honouring the separation knob. */
static __always_inline int pick_cpu_index(__u32 index, int red_or_black,
					  struct rss_config *cfg)
{
	__u32 *cpu;

	if (cfg->separated) {
		if (red_or_black) {
			if (index >= cfg->nr_red)
				return -1;
			cpu = bpf_map_lookup_elem(&red_cpus, &index);
		} else {
			if (index >= cfg->nr_black)
				return -1;
			cpu = bpf_map_lookup_elem(&black_cpus, &index);
		}
	} else {
		if (index >= cfg->nr_all)
			return -1;
		cpu = bpf_map_lookup_elem(&all_cpus, &index);
	}

	if (!cpu)
		return -1;

	return *cpu;
}

/* ---------------------------------------------------------------- red side */

/*
 * Parse the inner IPv4/IPv6 packet, build the flow key and return the
 * layer 4 protocol.  Return -1 if the packet is not IPv4/IPv6 or truncated.
 */
static __always_inline int parse_flow(void *data, void *data_end,
				      struct flow_key *key, __u32 *l4proto)
{
	struct ethhdr *eth = data;
	__be16 proto;
	__u32 off;
	__u8 nexthdr;
	int fragmented = 0;

	if ((void *)(eth + 1) > data_end)
		return -1;

	proto = eth->h_proto;
	off = sizeof(*eth);

#pragma unroll
	for (int i = 0; i < 2; i++) {
		struct vlan_hdr *vh;

		if (!is_vlan(proto))
			break;

		vh = data + off;
		if ((void *)(vh + 1) > data_end)
			return -1;

		proto = vh->h_vlan_encapsulated_proto;
		off += sizeof(*vh);
	}

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = data + off;
		__u32 ihl;

		if ((void *)(iph + 1) > data_end)
			return -1;

		ihl = (__u32)iph->ihl * 4;
		if (ihl < sizeof(*iph) || (void *)iph + ihl > data_end)
			return -1;

		if (iph->frag_off & bpf_htons(0x3fff))
			fragmented = 1;

		nexthdr = iph->protocol;
		key->w[0] = ((__u32)4 << 16) | nexthdr;
		key->w[1] = iph->saddr;
		key->w[2] = 0;
		key->w[3] = 0;
		key->w[4] = 0;
		key->w[5] = iph->daddr;
		key->w[6] = 0;
		key->w[7] = 0;
		key->w[8] = 0;
		key->w[9] = 0;
		off += ihl;
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6h = data + off;

		if ((void *)(ip6h + 1) > data_end)
			return -1;

		nexthdr = ip6h->nexthdr;
		key->w[0] = ((__u32)6 << 16) | nexthdr;
		__builtin_memcpy(&key->w[1], &ip6h->saddr, 16);
		__builtin_memcpy(&key->w[5], &ip6h->daddr, 16);
		key->w[9] = 0;
		off += sizeof(*ip6h);

#pragma unroll
		for (int i = 0; i < 8; i++) {
			if (nexthdr == IPPROTO_HOPOPTS ||
			    nexthdr == IPPROTO_ROUTING ||
			    nexthdr == IPPROTO_DSTOPTS) {
				struct ipv6_opt_hdr_min *h = data + off;
				__u32 hlen;

				if ((void *)(h + 1) > data_end)
					return -1;
				hlen = ((__u32)h->hdrlen + 1) * 8;
				if ((void *)h + hlen > data_end)
					return -1;
				nexthdr = h->nexthdr;
				off += hlen;
			} else if (nexthdr == IPPROTO_FRAGMENT) {
				struct frag_hdr_min *fh = data + off;

				if ((void *)(fh + 1) > data_end)
					return -1;
				if (fh->frag_off & bpf_htons(0xfff8))
					fragmented = 1;
				nexthdr = fh->nexthdr;
				off += sizeof(*fh);
			} else if (nexthdr == IPPROTO_AH) {
				struct ip_auth_hdr_min *ah = data + off;
				__u32 hlen;

				if ((void *)(ah + 1) > data_end)
					return -1;
				hlen = ((__u32)ah->hdrlen + 2) * 4;
				if ((void *)ah + hlen > data_end)
					return -1;
				nexthdr = ah->nexthdr;
				off += hlen;
			} else {
				break;
			}
		}
		key->w[0] = ((__u32)6 << 16) | nexthdr;
	} else {
		return -1;
	}

	*l4proto = nexthdr;

	if (fragmented)
		return 0;

	if (nexthdr == IPPROTO_TCP || nexthdr == IPPROTO_UDP ||
	    nexthdr == IPPROTO_SCTP) {
		struct ipv4_ports *p = data + off;

		if ((void *)(p + 1) > data_end)
			return -1;

		key->w[9] = ((__u32)bpf_ntohs(p->sport) << 16) |
			    bpf_ntohs(p->dport);
	} else if (nexthdr == IPPROTO_ICMP || nexthdr == IPPROTO_ICMPV6) {
		struct icmp_hdr_min *ic = data + off;

		if ((void *)(ic + 1) > data_end)
			return -1;

		key->w[9] = ((__u32)ic->type << 24) |
			    ((__u32)ic->code << 16) |
			    bpf_ntohs(ic->id);
	}

	return 0;
}

SEC("xdp")
int eesp_red_xdp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct rss_config *cfg;
	struct flow_key key = {};
	__u32 l4proto;
	__u32 cpu = 0;
	struct flow_value *fv;
	struct flow_value new_fv = {};
	__u32 zero = 0;
	__u32 index;
	int err;

	cfg = bpf_map_lookup_elem(&config_map, &zero);
	if (!cfg)
		return XDP_PASS;

	err = parse_flow(data, data_end, &key, &l4proto);
	if (err)
		return XDP_PASS;
	key.ifindex = ctx->ingress_ifindex;

	/* A configured flow entry overrides the default hash. */
	fv = bpf_map_lookup_elem(&flow_map, &key);
	if (fv) {
		cpu = fv->cpu;
		__sync_fetch_and_add(&fv->packets, 1);
		fv->last_seen = bpf_ktime_get_ns();
		return redirect_cpu(cpu, 1);
	}

	if (cfg->separated) {
		if (!cfg->nr_red)
			return XDP_PASS;
		index = eesp_hash_index(key.w, cfg->nr_red);
	} else {
		if (!cfg->nr_all)
			return XDP_PASS;
		index = eesp_hash_index(key.w, cfg->nr_all);
	}

	err = pick_cpu_index(index, 1, cfg);
	if (err < 0)
		return XDP_PASS;

	cpu = (__u32)err;
	new_fv.cpu = cpu;
	new_fv.last_seen = bpf_ktime_get_ns();
	bpf_map_update_elem(&flow_map, &key, &new_fv, BPF_NOEXIST);
	return redirect_cpu(cpu, 1);
}

/* -------------------------------------------------------------- black side */

/*
 * Parse the outer IPv4/IPv6 header and the EESP or ESP header.  ESP may be
 * UDP encapsulated (NAT-T, port 4500 with the non-ESP marker).  Non-first
 * fragments are skipped, they do not carry the ESP/EESP header.
 */
static __always_inline int parse_black(void *data, void *data_end,
				       struct session_key *skey)
{
	struct ethhdr *eth = data;
	__be16 proto;
	__u32 off;
	__u8 nexthdr;

	if ((void *)(eth + 1) > data_end)
		return -1;

	proto = eth->h_proto;
	off = sizeof(*eth);

#pragma unroll
	for (int i = 0; i < 2; i++) {
		struct vlan_hdr *vh;

		if (!is_vlan(proto))
			break;

		vh = data + off;
		if ((void *)(vh + 1) > data_end)
			return -1;

		proto = vh->h_vlan_encapsulated_proto;
		off += sizeof(*vh);
	}

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = data + off;
		__u32 ihl;

		if ((void *)(iph + 1) > data_end)
			return -1;
		/* Non-first fragment: no ESP/EESP header in this packet. */
		if (iph->frag_off & bpf_htons(0x1fff))
			return -1;

		ihl = (__u32)iph->ihl * 4;
		if (ihl < sizeof(*iph) || (void *)iph + ihl > data_end)
			return -1;

		skey->daddr[0] = (__u32)iph->daddr;
		skey->daddr[1] = 0;
		skey->daddr[2] = 0;
		skey->daddr[3] = 0;
		nexthdr = iph->protocol;
		off += ihl;
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6h = data + off;

		if ((void *)(ip6h + 1) > data_end)
			return -1;

		__builtin_memcpy(skey->daddr, &ip6h->daddr, 16);
		nexthdr = ip6h->nexthdr;
		off += sizeof(*ip6h);

#pragma unroll
		for (int i = 0; i < 8; i++) {
			if (nexthdr == IPPROTO_HOPOPTS ||
			    nexthdr == IPPROTO_ROUTING ||
			    nexthdr == IPPROTO_DSTOPTS) {
				struct ipv6_opt_hdr_min *h = data + off;
				__u32 hlen;

				if ((void *)(h + 1) > data_end)
					return -1;
				hlen = ((__u32)h->hdrlen + 1) * 8;
				if ((void *)h + hlen > data_end)
					return -1;
				nexthdr = h->nexthdr;
				off += hlen;
			} else if (nexthdr == IPPROTO_FRAGMENT) {
				struct frag_hdr_min *fh = data + off;

				if ((void *)(fh + 1) > data_end)
					return -1;
				/* Non-first fragment: no ESP/EESP header. */
				if (fh->frag_off & bpf_htons(0xfff8))
					return -1;
				nexthdr = fh->nexthdr;
				off += sizeof(*fh);
			} else if (nexthdr == IPPROTO_AH) {
				struct ip_auth_hdr_min *ah = data + off;
				__u32 hlen;

				if ((void *)(ah + 1) > data_end)
					return -1;
				hlen = ((__u32)ah->hdrlen + 2) * 4;
				if ((void *)ah + hlen > data_end)
					return -1;
				nexthdr = ah->nexthdr;
				off += hlen;
			} else {
				break;
			}
		}
	} else {
		return -1;
	}

	/* UDP encapsulated ESP (RFC 3948): port 4500, then a four byte
	 * non-ESP marker (zero) and the ESP header.  A non-zero marker is
	 * IKE, which is not ESP.
	 */
	if (nexthdr == IPPROTO_UDP) {
		struct ip_udp_hdr_min *uh = data + off;
		__be32 *marker;

		if ((void *)(uh + 1) > data_end)
			return -1;
		if (bpf_ntohs(uh->dport) != NAT_T_PORT)
			return -1;
		off += sizeof(*uh);

		marker = data + off;
		if ((void *)(marker + 1) > data_end)
			return -1;
		if (*marker)
			return -1;
		off += 4;
		nexthdr = IPPROTO_ESP;
	}

	if (nexthdr == IPPROTO_EESP) {
		struct ip_eesp_hdr *ee = data + off;

		if ((void *)(ee + 1) > data_end)
			return -1;
		skey->spi = bpf_ntohl(ee->spi);
		skey->session_id = bpf_ntohs(ee->session_id);
		skey->proto = IPPROTO_EESP;
	} else if (nexthdr == IPPROTO_ESP) {
		struct ip_esp_hdr *eh = data + off;

		if ((void *)(eh + 1) > data_end)
			return -1;
		skey->spi = bpf_ntohl(eh->spi);
		skey->session_id = 0;
		skey->proto = IPPROTO_ESP;
	} else {
		return -1;
	}

	skey->pad = 0;
	return 0;
}

SEC("xdp")
int eesp_black_xdp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct rss_config *cfg;
	struct session_key skey = {};
	struct flow_value *sv;
	struct flow_value new_sv = {};
	__u32 hkey[EESP_HASH_WORDS];
	__u32 cpu;
	__u32 zero = 0;
	__u32 index;

	cfg = bpf_map_lookup_elem(&config_map, &zero);
	if (!cfg)
		return XDP_PASS;

	if (parse_black(data, data_end, &skey))
		return XDP_PASS;
	skey.ifindex = ctx->ingress_ifindex;

	sv = bpf_map_lookup_elem(&session_map, &skey);
	if (sv) {
		cpu = sv->cpu;
		__sync_fetch_and_add(&sv->packets, 1);
		sv->last_seen = bpf_ktime_get_ns();
		return redirect_cpu(cpu, 0);
	}

	eesp_hash_key_dst(hkey, skey.daddr, skey.spi, skey.session_id,
			  skey.proto);

	if (cfg->separated) {
		if (!cfg->nr_black)
			return XDP_PASS;
		index = eesp_hash_index(hkey, cfg->nr_black);
	} else {
		if (!cfg->nr_all)
			return XDP_PASS;
		index = eesp_hash_index(hkey, cfg->nr_all);
	}

	{
		int picked = pick_cpu_index(index, 0, cfg);

		if (picked < 0)
			return XDP_PASS;
		cpu = (__u32)picked;
	}
	new_sv.cpu = cpu;
	new_sv.last_seen = bpf_ktime_get_ns();
	bpf_map_update_elem(&session_map, &skey, &new_sv, BPF_NOEXIST);
	return redirect_cpu(cpu, 0);
}
