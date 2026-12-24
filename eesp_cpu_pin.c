// SPDX-License-Identifier: GPL-2.0
/*
 * eesp_cpu_pin - XDP RSS++ steering for the EESP forwarding gateway.
 *
 * Two XDP programs are loaded from one object:
 *   black - EESP/ESP packets, steered by the SA hash to a black CPU
 *   red   - IPv4/IPv6 flows, steered by the inner 5-tuple to a red CPU
 *
 * Usage:
 *   eesp_cpu_pin [options] test <ifname>
 *   eesp_cpu_pin [options] black <ifname>
 *   eesp_cpu_pin [options] red <ifname>
 *   eesp_cpu_pin [options] xdp <ifname>       (alias for black)
 *   eesp_cpu_pin daemon [--foreground] <config>
 *
 * Options:
 *   --mode separated|unified   CPU pool separation (default: separated)
 *   --red-cpus <cpulist>       CPUs of the red pool (default: all online)
 *   --black-cpus <cpulist>     CPUs of the black pool (default: all online)
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_xdp.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <linux/capability.h>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <grp.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "eesp_hash.h"

#ifndef IPPROTO_EESP
#define IPPROTO_EESP	49
#endif
#ifndef IPPROTO_ESP
#define IPPROTO_ESP	50
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6	58
#endif
#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP	132
#endif

/* Newer than the libc headers. */
#ifndef XFRMA_SUB_SA
#define XFRMA_SUB_SA	42
struct xfrm_subsa_info {
	__u16	max;
	__u16	type;
};
#endif

#define OBJ_PATH "eesp_cpu_pin.bpf.o"
#ifndef BPF_OBJDIR
#define BPF_OBJDIR "/usr/local/libexec/eesp_cpu_pin"
#endif
static const char *bpf_obj_path = OBJ_PATH;
static char bpf_obj_path_buf[PATH_MAX];
static char bpf_pin_dir[PATH_MAX];

static int bpf_obj_readable(const char *path)
{
	return path && access(path, R_OK) == 0;
}

static int path_join(char *dst, size_t dstlen, const char *dir, const char *file)
{
	size_t dlen = strlen(dir);
	size_t flen = strlen(file);

	if (dlen + 1 + flen >= dstlen)
		return -1;
	memcpy(dst, dir, dlen);
	dst[dlen] = '/';
	memcpy(dst + dlen + 1, file, flen + 1);
	return 0;
}

/*
 * Pick the BPF object.  The order is $EESP_CPU_PIN_BPF_OBJ, the current
 * directory, the directory of the executable and the installation
 * directory that was configured with --with-bpf-objdir.  The relative
 * default is kept when nothing is found, so the error message names the
 * object.
 */
static void resolve_bpf_obj_path(void)
{
	const char *env = getenv("EESP_CPU_PIN_BPF_OBJ");
	char exe[PATH_MAX], candidate[PATH_MAX];
	ssize_t n;

	if (env && env[0]) {
		snprintf(bpf_obj_path_buf, sizeof(bpf_obj_path_buf), "%s", env);
		bpf_obj_path = bpf_obj_path_buf;
		return;
	}

	if (realpath(OBJ_PATH, bpf_obj_path_buf)) {
		bpf_obj_path = bpf_obj_path_buf;
		return;
	}

	n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (n > 0) {
		char *slash;

		exe[n] = '\0';
		slash = strrchr(exe, '/');
		if (slash) {
			*slash = '\0';
			if (!path_join(candidate, sizeof(candidate), exe, OBJ_PATH) &&
			    bpf_obj_readable(candidate)) {
				snprintf(bpf_obj_path_buf, sizeof(bpf_obj_path_buf),
					 "%s", candidate);
				bpf_obj_path = bpf_obj_path_buf;
				return;
			}
		}
	}

	if (!path_join(candidate, sizeof(candidate), BPF_OBJDIR, OBJ_PATH) &&
	    bpf_obj_readable(candidate)) {
		snprintf(bpf_obj_path_buf, sizeof(bpf_obj_path_buf), "%s", candidate);
		bpf_obj_path = bpf_obj_path_buf;
	}
}
#define BLACK_PROG "eesp_black_xdp"
#define RED_PROG "eesp_red_xdp"
#define STATS_MAP "stats"
#define CPU_STATS_MAP "cpu_stats"
#define RED_STATS_MAP "red_stats"
#define BLACK_STATS_MAP "black_stats"
#define CPU_MAP "cpu_map"
#define CONFIG_MAP "config_map"
#define ALL_CPUS_MAP "all_cpus"
#define RED_CPUS_MAP "red_cpus"
#define BLACK_CPUS_MAP "black_cpus"
#define SESSION_MAP "session_map"
#define FLOW_MAP "flow_map"

#define MAX_CPUS	1024
#define CPU_MAP_QSIZE	1024
#define FLOW_WORDS	10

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

struct rss_config {
	__u32	separated;
	__u32	nr_all;
	__u32	nr_red;
	__u32	nr_black;
};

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

struct cpu_set {
	unsigned int cpus[MAX_CPUS];
	unsigned int nr;
};

struct options {
	struct cpu_set all;
	struct cpu_set red;
	struct cpu_set black;
	int separated;
	int rss;
	unsigned int rss_interval_ms;
	double rss_threshold;
	int rebalance;
	unsigned int min_cpus;
	double load_threshold;
	unsigned int load_interval_ms;
	unsigned int load_dwell_s;
};

struct xdp_attach {
	int ifindex;
	__u32 flags;
	struct bpf_link *link;
	char link_path[PATH_MAX + 64];
};

static volatile sig_atomic_t stop;
static volatile sig_atomic_t reload_request;
static volatile sig_atomic_t stats_request;

/*
 * Logging.  In the foreground messages go to stderr (the journal when
 * started by systemd), with a logfile to the file and in the background
 * without a logfile to syslog.
 */
enum log_level {
	LL_DEBUG,
	LL_INFO,
	LL_WARN,
	LL_ERROR,
};

static int log_level = LL_INFO;
static FILE *log_fp;
static int log_syslog;

static const char *log_level_name(int level)
{
	switch (level) {
	case LL_DEBUG:	return "debug";
	case LL_INFO:	return "info";
	case LL_WARN:	return "warn";
	default:	return "error";
	}
}

static void log_vmsg(int level, const char *fmt, va_list ap)
{
	char msg[1024];

	if (level < log_level)
		return;
	vsnprintf(msg, sizeof(msg), fmt, ap);

	if (log_syslog) {
		int prio = LOG_INFO;

		switch (level) {
		case LL_DEBUG:	prio = LOG_DEBUG; break;
		case LL_INFO:	prio = LOG_INFO; break;
		case LL_WARN:	prio = LOG_WARNING; break;
		default:	prio = LOG_ERR; break;
		}
		syslog(prio, "%s", msg);
	} else {
		FILE *f = log_fp ? log_fp : stderr;
		char ts[32];
		struct tm tm;
		time_t t = time(NULL);

		localtime_r(&t, &tm);
		strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm);
		fprintf(f, "%s %s: %s\n", ts, log_level_name(level), msg);
		fflush(f);
	}
}

static void log_msg(int level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	log_vmsg(level, fmt, ap);
	va_end(ap);
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"usage: %s [--mode separated|unified] [--red-cpus LIST] "
		"[--black-cpus LIST] [--no-rss] [--rss-interval MS] "
		"[--rss-threshold PPS] <test|black|red|xdp> <ifname>\n"
		"       %s daemon [--foreground] <config>\n",
		prog, prog);
	exit(1);
}

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static void on_reload_signal(int sig)
{
	(void)sig;
	reload_request = 1;
}

static void on_stats_signal(int sig)
{
	(void)sig;
	stats_request = 1;
}

static int libbpf_log(enum libbpf_print_level level, const char *fmt,
		      va_list args)
{
	int lvl = LL_INFO;

	switch (level) {
	case LIBBPF_DEBUG:	lvl = LL_DEBUG; break;
	case LIBBPF_INFO:	lvl = LL_INFO; break;
	case LIBBPF_WARN:	lvl = LL_WARN; break;
	}
	log_vmsg(lvl, fmt, args);
	return 0;
}

static int parse_cpulist(const char *str, struct cpu_set *set)
{
	const char *p = str;

	set->nr = 0;
	while (*p) {
		char *end;
		unsigned long first, last;

		if (*p < '0' || *p > '9') {
			p++;
			continue;
		}
		first = strtoul(p, &end, 10);
		if (end == p)
			return -1;
		last = first;
		p = end;
		if (*p == '-') {
			p++;
			last = strtoul(p, &end, 10);
			if (end == p)
				return -1;
			p = end;
		}
		if (first > last || last >= MAX_CPUS)
			return -1;
		for (unsigned long cpu = first; cpu <= last; cpu++) {
			if (set->nr >= MAX_CPUS)
				return -1;
			set->cpus[set->nr++] = cpu;
		}
	}
	return set->nr ? 0 : -1;
}

static int read_online_cpus(struct cpu_set *set)
{
	char path[] = "/sys/devices/system/cpu/online";
	char buf[512];
	FILE *f;
	int err;

	f = fopen(path, "r");
	if (!f)
		return -1;
	if (!fgets(buf, sizeof(buf), f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	err = parse_cpulist(buf, set);
	return err;
}

static void print_cpu_set(const char *name, const struct cpu_set *set)
{
	printf("%s: %u CPU%s ", name, set->nr, set->nr == 1 ? "" : "s");
	for (unsigned int i = 0; i < set->nr; i++) {
		if (i)
			printf(",");
		printf("%u", set->cpus[i]);
	}
	printf("\n");
}

static int fill_cpu_list(struct bpf_object *obj, const char *name,
			 const struct cpu_set *set)
{
	struct bpf_map *map;
	int fd;

	map = bpf_object__find_map_by_name(obj, name);
	if (!map)
		return -1;
	fd = bpf_map__fd(map);
	for (unsigned int i = 0; i < set->nr; i++) {
		__u32 index = i;
		__u32 cpu = set->cpus[i];

		if (bpf_map_update_elem(fd, &index, &cpu, BPF_ANY))
			return -1;
	}
	return 0;
}

static int fill_rss_config(struct bpf_object *obj,
			   const struct options *opts)
{
	struct bpf_map *map;
	struct rss_config cfg;
	__u32 key = 0;

	map = bpf_object__find_map_by_name(obj, CONFIG_MAP);
	if (!map)
		return -1;

	cfg.separated = opts->separated ? 1 : 0;
	cfg.nr_all = opts->all.nr;
	cfg.nr_red = opts->red.nr;
	cfg.nr_black = opts->black.nr;
	return bpf_map_update_elem(bpf_map__fd(map), &key, &cfg, BPF_ANY);
}

static int fill_cpu_map(struct bpf_object *obj, const struct cpu_set *all)
{
	struct bpf_map *map;
	int fd;

	map = bpf_object__find_map_by_name(obj, CPU_MAP);
	if (!map)
		return -1;
	fd = bpf_map__fd(map);
	for (unsigned int i = 0; i < all->nr; i++) {
		struct bpf_cpumap_val val = {
			.qsize = CPU_MAP_QSIZE,
		};
		__u32 cpu = all->cpus[i];

		if (bpf_map_update_elem(fd, &cpu, &val, BPF_ANY))
			return -1;
	}
	return 0;
}

static int apply_pool_maps(struct bpf_object *obj, const struct options *opts)
{
	if (fill_cpu_list(obj, ALL_CPUS_MAP, &opts->all) ||
	    fill_cpu_list(obj, RED_CPUS_MAP, &opts->red) ||
	    fill_cpu_list(obj, BLACK_CPUS_MAP, &opts->black) ||
	    fill_cpu_map(obj, &opts->all) ||
	    fill_rss_config(obj, opts))
		return -1;
	return 0;
}

static struct bpf_object *load_bpf_object(const struct options *opts)
{
	struct bpf_object *obj;
	struct bpf_map *cpu_map;
	__u32 nr_all = opts->all.nr;
	unsigned int max_cpu = 0;
	int err;

	obj = bpf_object__open_file(bpf_obj_path, NULL);
	err = libbpf_get_error(obj);
	if (err) {
		log_msg(LL_ERROR, "cannot open %s: %s", bpf_obj_path,
			strerror(-err));
		return NULL;
	}

	for (unsigned int i = 0; i < opts->all.nr; i++)
		if (opts->all.cpus[i] > max_cpu)
			max_cpu = opts->all.cpus[i];

	cpu_map = bpf_object__find_map_by_name(obj, CPU_MAP);
	if (cpu_map)
		bpf_map__set_max_entries(cpu_map, max_cpu + 1);

	/* Fill the old rodata value too, it is harmless now. */
	{
		struct bpf_map *rodata;

		rodata = bpf_object__find_map_by_name(obj, ".rodata");
		if (rodata) {
			err = bpf_map__set_initial_value(rodata, &nr_all,
							 sizeof(nr_all));
			if (err)
				goto err_out;
		}
	}

	if (bpf_pin_dir[0]) {
		struct bpf_map *map;

		bpf_object__for_each_map(map, obj) {
			char path[PATH_MAX + 64];

			if (bpf_map__is_internal(map))
				continue;
			snprintf(path, sizeof(path), "%s/%s", bpf_pin_dir,
				 bpf_map__name(map));
			err = bpf_map__set_pin_path(map, path);
			if (err) {
				log_msg(LL_ERROR, "cannot set pin path %s: %s",
					path, strerror(-err));
				goto err_out;
			}
		}
	}

	err = bpf_object__load(obj);
	if (err) {
		log_msg(LL_ERROR, "cannot load the object: %s", strerror(-err));
		goto err_out;
	}

	if (fill_rss_config(obj, opts) ||
	    fill_cpu_list(obj, ALL_CPUS_MAP, &opts->all) ||
	    fill_cpu_list(obj, RED_CPUS_MAP, &opts->red) ||
	    fill_cpu_list(obj, BLACK_CPUS_MAP, &opts->black) ||
	    fill_cpu_map(obj, &opts->all)) {
		log_msg(LL_ERROR, "cannot fill the BPF maps");
		goto err_out;
	}

	return obj;

err_out:
	bpf_object__close(obj);
	return NULL;
}

static void unpin_maps(struct bpf_object *obj)
{
	struct bpf_map *map;

	if (!obj || !bpf_pin_dir[0])
		return;
	bpf_object__for_each_map(map, obj) {
		char path[PATH_MAX + 64];

		if (bpf_map__is_internal(map))
			continue;
		snprintf(path, sizeof(path), "%s/%s", bpf_pin_dir,
			 bpf_map__name(map));
		bpf_map__unpin(map, path);
	}
}

static void print_stats(const char *name, int map_fd, const struct cpu_set *set)
{
	unsigned long long total = 0;

	printf("\n%-6s %-12s\n", "cpu", name);
	for (unsigned int i = 0; i < set->nr; i++) {
		__u32 cpu = set->cpus[i];
		unsigned long long value = 0;

		if (bpf_map_lookup_elem(map_fd, &cpu, &value))
			value = 0;
		total += value;
		printf("%-6u %-12llu\n", cpu, value);
	}
	printf("total: %llu\n", total);
	fflush(stdout);
}

/*
 * Test packet helpers.
 */
/* The XDP test run uses the loopback device's rx queue. */
static __u32 test_ifindex;

struct test_packet {
	unsigned char buf[256];
	unsigned int len;
	struct ethhdr *eth;
	struct iphdr *iph;
	struct ipv6hdr *ip6h;
	struct ip_eesp_hdr *ee;
	int af;
};

static void fill_eth(struct test_packet *p, __be16 proto)
{
	memset(p, 0, sizeof(*p));
	p->eth = (struct ethhdr *)p->buf;
	p->eth->h_proto = proto;
	p->len = sizeof(*p->eth);
}

static void build_eesp4(struct test_packet *p, const void *src,
			const void *dst, __u16 session_id, __be32 spi)
{
	fill_eth(p, htons(ETH_P_IP));
	p->af = 4;
	p->iph = (struct iphdr *)(p->buf + sizeof(*p->eth));
	p->ee = (struct ip_eesp_hdr *)(p->buf + sizeof(*p->eth) +
				       sizeof(*p->iph));
	p->iph->version = 4;
	p->iph->ihl = 5;
	p->iph->protocol = IPPROTO_EESP;
	p->iph->ttl = 64;
	p->iph->tot_len = htons(sizeof(*p->iph) + sizeof(*p->ee));
	memcpy(&p->iph->saddr, src, 4);
	memcpy(&p->iph->daddr, dst, 4);
	p->ee->flags = 0x80;
	p->ee->optlen = 0;
	p->ee->session_id = htons(session_id);
	p->ee->spi = spi;
	p->len = sizeof(*p->eth) + sizeof(*p->iph) + sizeof(*p->ee);
}

static void build_eesp6(struct test_packet *p, const void *src,
			const void *dst, __u16 session_id, __be32 spi)
{
	fill_eth(p, htons(ETH_P_IPV6));
	p->af = 6;
	p->ip6h = (struct ipv6hdr *)(p->buf + sizeof(*p->eth));
	p->ee = (struct ip_eesp_hdr *)(p->buf + sizeof(*p->eth) +
				       sizeof(*p->ip6h));
	p->ip6h->version = 6;
	p->ip6h->payload_len = htons(sizeof(*p->ee));
	p->ip6h->nexthdr = IPPROTO_EESP;
	p->ip6h->hop_limit = 64;
	memcpy(&p->ip6h->saddr, src, 16);
	memcpy(&p->ip6h->daddr, dst, 16);
	p->ee->flags = 0x80;
	p->ee->optlen = 0;
	p->ee->session_id = htons(session_id);
	p->ee->spi = spi;
	p->len = sizeof(*p->eth) + sizeof(*p->ip6h) + sizeof(*p->ee);
}

static void build_esp4(struct test_packet *p, const void *src,
		       const void *dst, __be32 spi)
{
	struct ip_esp_hdr *eh;

	fill_eth(p, htons(ETH_P_IP));
	p->af = 4;
	p->iph = (struct iphdr *)(p->buf + sizeof(*p->eth));
	eh = (struct ip_esp_hdr *)(p->buf + sizeof(*p->eth) + sizeof(*p->iph));
	p->iph->version = 4;
	p->iph->ihl = 5;
	p->iph->protocol = IPPROTO_ESP;
	p->iph->ttl = 64;
	p->iph->tot_len = htons(sizeof(*p->iph) + sizeof(*eh));
	memcpy(&p->iph->saddr, src, 4);
	memcpy(&p->iph->daddr, dst, 4);
	eh->spi = spi;
	eh->seq_no = htonl(1);
	p->len = sizeof(*p->eth) + sizeof(*p->iph) + sizeof(*eh);
}

static void build_esp6(struct test_packet *p, const void *src,
		       const void *dst, __be32 spi)
{
	struct ip_esp_hdr *eh;

	fill_eth(p, htons(ETH_P_IPV6));
	p->af = 6;
	p->ip6h = (struct ipv6hdr *)(p->buf + sizeof(*p->eth));
	eh = (struct ip_esp_hdr *)(p->buf + sizeof(*p->eth) + sizeof(*p->ip6h));
	p->ip6h->version = 6;
	p->ip6h->payload_len = htons(sizeof(*eh));
	p->ip6h->nexthdr = IPPROTO_ESP;
	p->ip6h->hop_limit = 64;
	memcpy(&p->ip6h->saddr, src, 16);
	memcpy(&p->ip6h->daddr, dst, 16);
	eh->spi = spi;
	eh->seq_no = htonl(1);
	p->len = sizeof(*p->eth) + sizeof(*p->ip6h) + sizeof(*eh);
}

/* UDP encapsulated ESP (NAT-T).  ike != 0 builds an IKE packet with a
 * non-zero non-ESP marker, which must not be treated as ESP.
 */
static void build_espnatt4(struct test_packet *p, const void *src,
			   const void *dst, __be32 spi, int ike)
{
	struct ip_udp_hdr_min *uh;
	__be32 *marker;
	struct ip_esp_hdr *eh;
	unsigned char *q;

	fill_eth(p, htons(ETH_P_IP));
	p->af = 4;
	p->iph = (struct iphdr *)(p->buf + sizeof(*p->eth));
	q = p->buf + sizeof(*p->eth) + sizeof(*p->iph);
	uh = (struct ip_udp_hdr_min *)q;
	marker = (__be32 *)(q + sizeof(*uh));
	eh = (struct ip_esp_hdr *)(q + sizeof(*uh) + 4);

	p->iph->version = 4;
	p->iph->ihl = 5;
	p->iph->protocol = IPPROTO_UDP;
	p->iph->ttl = 64;
	memcpy(&p->iph->saddr, src, 4);
	memcpy(&p->iph->daddr, dst, 4);
	uh->sport = htons(4500);
	uh->dport = htons(4500);
	uh->len = htons(sizeof(*uh) + 4 + sizeof(*eh));
	*marker = ike ? htonl(0xdeadbeef) : 0;
	eh->spi = spi;
	eh->seq_no = htonl(1);
	p->iph->tot_len = htons(sizeof(*p->iph) + sizeof(*uh) + 4 +
				sizeof(*eh));
	p->len = sizeof(*p->eth) + sizeof(*p->iph) + sizeof(*uh) + 4 +
		 sizeof(*eh);
}

static void build_red4(struct test_packet *p, const void *src,
		       const void *dst, __u8 proto, __be16 sport,
		       __be16 dport, __u8 icmp_type)
{
	fill_eth(p, htons(ETH_P_IP));
	p->af = 4;
	p->iph = (struct iphdr *)(p->buf + sizeof(*p->eth));
	p->iph->version = 4;
	p->iph->ihl = 5;
	p->iph->protocol = proto;
	p->iph->ttl = 64;
	memcpy(&p->iph->saddr, src, 4);
	memcpy(&p->iph->daddr, dst, 4);

	unsigned char *l4 = (unsigned char *)p->buf + sizeof(*p->eth) + sizeof(*p->iph);

	if (proto == IPPROTO_TCP) {
		memcpy(l4, &sport, 2);
		memcpy(l4 + 2, &dport, 2);
		p->len = sizeof(*p->eth) + sizeof(*p->iph) + 20;
	} else if (proto == IPPROTO_UDP) {
		memcpy(l4, &sport, 2);
		memcpy(l4 + 2, &dport, 2);
		p->len = sizeof(*p->eth) + sizeof(*p->iph) + 8;
	} else if (proto == IPPROTO_ICMP) {
		l4[0] = icmp_type;
		l4[1] = 0;
		l4[4] = 0x12;
		l4[5] = 0x34;
		p->len = sizeof(*p->eth) + sizeof(*p->iph) + 8;
	} else {
		p->len = sizeof(*p->eth) + sizeof(*p->iph) + 8;
	}
	p->iph->tot_len = htons(p->len - sizeof(*p->eth));
}

static void build_red6(struct test_packet *p, const void *src,
		       const void *dst, __u8 proto, __be16 sport,
		       __be16 dport, __u8 icmp_type)
{
	fill_eth(p, htons(ETH_P_IPV6));
	p->af = 6;
	p->ip6h = (struct ipv6hdr *)(p->buf + sizeof(*p->eth));
	p->ip6h->version = 6;
	p->ip6h->nexthdr = proto;
	p->ip6h->hop_limit = 64;
	memcpy(&p->ip6h->saddr, src, 16);
	memcpy(&p->ip6h->daddr, dst, 16);

	unsigned char *l4 = (unsigned char *)p->buf + sizeof(*p->eth) + sizeof(*p->ip6h);

	if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
		memcpy(l4, &sport, 2);
		memcpy(l4 + 2, &dport, 2);
		p->len = sizeof(*p->eth) + sizeof(*p->ip6h) +
			 (proto == IPPROTO_TCP ? 20 : 8);
	} else if (proto == IPPROTO_ICMPV6) {
		l4[0] = icmp_type;
		l4[1] = 0;
		l4[4] = 0x12;
		l4[5] = 0x34;
		p->len = sizeof(*p->eth) + sizeof(*p->ip6h) + 8;
	} else {
		p->len = sizeof(*p->eth) + sizeof(*p->ip6h) + 8;
	}
	p->ip6h->payload_len = htons(p->len - sizeof(*p->eth) -
				     sizeof(*p->ip6h));
}

/* Build the same flow key as the red XDP program. */
static void flow_key4(struct flow_key *key, const struct test_packet *p)
{
	unsigned char *l4 = (unsigned char *)p->buf + sizeof(*p->eth) + sizeof(*p->iph);
	__u32 sport = 0, dport = 0, extra = 0;

	memset(key, 0, sizeof(*key));
	key->ifindex = test_ifindex;
	key->w[0] = ((__u32)4 << 16) | p->iph->protocol;
	key->w[1] = p->iph->saddr;
	key->w[5] = p->iph->daddr;

	if (p->iph->protocol == IPPROTO_TCP || p->iph->protocol == IPPROTO_UDP) {
		memcpy(&sport, l4, 2);
		memcpy(&dport, l4 + 2, 2);
		key->w[9] = ((__u32)ntohs(sport) << 16) | ntohs(dport);
	} else if (p->iph->protocol == IPPROTO_ICMP) {
		key->w[9] = ((__u32)l4[0] << 24) | ((__u32)l4[1] << 16) |
			    ((__u32)l4[4] << 8) | l4[5];
	}
	(void)extra;
}

static void flow_key6(struct flow_key *key, const struct test_packet *p)
{
	unsigned char *l4 = (unsigned char *)p->buf + sizeof(*p->eth) + sizeof(*p->ip6h);
	__u32 sport = 0, dport = 0;

	memset(key, 0, sizeof(*key));
	key->ifindex = test_ifindex;
	key->w[0] = ((__u32)6 << 16) | p->ip6h->nexthdr;
	memcpy(&key->w[1], &p->ip6h->saddr, 16);
	memcpy(&key->w[5], &p->ip6h->daddr, 16);

	if (p->ip6h->nexthdr == IPPROTO_TCP || p->ip6h->nexthdr == IPPROTO_UDP) {
		memcpy(&sport, l4, 2);
		memcpy(&dport, l4 + 2, 2);
		key->w[9] = ((__u32)ntohs(sport) << 16) | ntohs(dport);
	} else if (p->ip6h->nexthdr == IPPROTO_ICMPV6) {
		key->w[9] = ((__u32)l4[0] << 24) | ((__u32)l4[1] << 16) |
			    ((__u32)l4[4] << 8) | l4[5];
	}
}

static void fill_black_key(struct session_key *skey, int af, const void *dst,
			   __be32 spi_be, __u16 session_id, __u8 proto)
{
	memset(skey, 0, sizeof(*skey));
	if (af == 4)
		memcpy(&skey->daddr[0], dst, 4);
	else
		memcpy(skey->daddr, dst, 16);
	skey->spi = ntohl(spi_be);
	skey->session_id = session_id;
	skey->proto = proto;
	skey->ifindex = test_ifindex;
}

static int expected_black_cpu(const struct options *opts,
			      const struct session_key *skey)
{
	__u32 hkey[EESP_HASH_WORDS];
	unsigned int idx, nr;
	const struct cpu_set *set;

	if (opts->separated) {
		nr = opts->black.nr;
		set = &opts->black;
	} else {
		nr = opts->all.nr;
		set = &opts->all;
	}
	if (!nr)
		return -1;
	eesp_hash_key_dst(hkey, skey->daddr, skey->spi, skey->session_id,
			  skey->proto);
	idx = eesp_hash_index(hkey, nr);
	return set->cpus[idx];
}

static int expected_red_cpu(const struct options *opts, const struct flow_key *key)
{
	unsigned int idx, nr;
	const struct cpu_set *set;

	if (opts->separated) {
		nr = opts->red.nr;
		set = &opts->red;
	} else {
		nr = opts->all.nr;
		set = &opts->all;
	}
	if (!nr)
		return -1;
	idx = eesp_hash_index(key->w, nr);
	return set->cpus[idx];
}

static int run_prog_packet(struct bpf_program *prog, int stats_fd,
			   const struct test_packet *p, int expected_cpu,
			   const char *label)
{
	struct xdp_md xdp_ctx = {};
	LIBBPF_OPTS(bpf_test_run_opts, opts, .sz = sizeof(opts),
		    .data_in = p->buf, .data_size_in = p->len);
	unsigned long long before = 0, after = 0;
	__u32 cpu = expected_cpu;
	int err;

	if (bpf_map_lookup_elem(stats_fd, &cpu, &before))
		before = 0;

	xdp_ctx.data = 0;
	xdp_ctx.data_end = p->len;
	xdp_ctx.data_meta = 0;
	xdp_ctx.ingress_ifindex = 0;
	xdp_ctx.rx_queue_index = 0;
	opts.ctx_in = &xdp_ctx;
	opts.ctx_size_in = sizeof(xdp_ctx);

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (err) {
		fprintf(stderr, "%s: test run failed: %s\n", label,
			strerror(-err));
		return -1;
	}

	if (bpf_map_lookup_elem(stats_fd, &cpu, &after))
		after = 0;

	if (after != before + 1) {
		fprintf(stderr, "%s: expected CPU %d, counter %llu -> %llu\n",
			label, expected_cpu, before, after);
		return -1;
	}
	printf("%s -> CPU %d ok\n", label, expected_cpu);
	return 0;
}

static int run_ignored(struct bpf_program *prog, int stats_fd,
		       const struct test_packet *p, const struct cpu_set *set,
		       const char *label)
{
	struct xdp_md xdp_ctx = {};
	LIBBPF_OPTS(bpf_test_run_opts, opts, .sz = sizeof(opts),
		    .data_in = p->buf, .data_size_in = p->len);
	unsigned long long before[MAX_CPUS], after;
	int err;

	for (unsigned int i = 0; i < set->nr; i++) {
		__u32 cpu = set->cpus[i];

		if (bpf_map_lookup_elem(stats_fd, &cpu, &before[i]))
			before[i] = 0;
	}

	xdp_ctx.data = 0;
	xdp_ctx.data_end = p->len;
	xdp_ctx.data_meta = 0;
	xdp_ctx.ingress_ifindex = 0;
	xdp_ctx.rx_queue_index = 0;
	opts.ctx_in = &xdp_ctx;
	opts.ctx_size_in = sizeof(xdp_ctx);

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (err) {
		fprintf(stderr, "%s: test run failed: %s\n", label,
			strerror(-err));
		return -1;
	}

	for (unsigned int i = 0; i < set->nr; i++) {
		__u32 cpu = set->cpus[i];

		if (bpf_map_lookup_elem(stats_fd, &cpu, &after)) {
			fprintf(stderr, "%s: stats lookup failed\n", label);
			return -1;
		}
		if (after != before[i]) {
			fprintf(stderr, "%s: packet was not ignored\n", label);
			return -1;
		}
	}
	printf("%s ignored ok\n", label);
	return 0;
}

static int self_test(const struct options *opts)
{
	static const unsigned char v4_a[4] = { 192, 168, 77, 1 };
	static const unsigned char v4_b[4] = { 192, 168, 77, 2 };
	static const unsigned char v6_a[16] = {
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
	};
	static const unsigned char v6_b[16] = {
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
	};
	struct bpf_object *obj;
	struct bpf_program *black, *red;
	struct bpf_map *stats;
	struct test_packet p;
	struct flow_key key;
	char label[128];
	int stats_fd;
	int err = 0;

	test_ifindex = if_nametoindex("lo");
	obj = load_bpf_object(opts);
	if (!obj)
		return -1;

	black = bpf_object__find_program_by_name(obj, BLACK_PROG);
	red = bpf_object__find_program_by_name(obj, RED_PROG);
	stats = bpf_object__find_map_by_name(obj, STATS_MAP);
	if (!black || !red || !stats) {
		fprintf(stderr, "missing program or stats map\n");
		goto err_out;
	}
	stats_fd = bpf_map__fd(stats);

	/* Black side: the SA key (daddr, SPI, proto, session id) selects the
	 * black pool.  The source address must not influence the selection. */
	{
		static const unsigned char v4_c[4] = { 192, 168, 77, 3 };
		static const unsigned char v4_src2[4] = { 192, 168, 77, 10 };
		static const unsigned char v6_c[16] = {
			0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
			0, 0, 0, 0, 0, 0, 0, 3
		};
		const __u16 ids[] = { 0, 1, 3, 7, 0x1001 };
		const __be32 spis[] = { 0xdeadbeef, 0x12345678 };
		struct session_key skey;

		for (unsigned int i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
			for (unsigned int j = 0; j < sizeof(spis) / sizeof(spis[0]); j++) {
				__be32 spi = htonl(spis[j]);
				const void *dsts4[] = { v4_b, v4_c };
				const void *dsts6[] = { v6_b, v6_c };
				int cpu;

				for (unsigned int k = 0; k < 2; k++) {
					fill_black_key(&skey, 4, dsts4[k], spi,
						       ids[i], IPPROTO_EESP);
					cpu = expected_black_cpu(opts, &skey);
					build_eesp4(&p, v4_a, dsts4[k], ids[i],
						    spi);
					snprintf(label, sizeof(label),
						 "black ipv4 session 0x%04x spi 0x%08x dst %u",
						 ids[i], spis[j], k);
					err = run_prog_packet(black, stats_fd,
							      &p, cpu, label);
					if (err)
						goto err_out;

					fill_black_key(&skey, 6, dsts6[k], spi,
						       ids[i], IPPROTO_EESP);
					cpu = expected_black_cpu(opts, &skey);
					build_eesp6(&p, v6_a, dsts6[k], ids[i],
						    spi);
					snprintf(label, sizeof(label),
						 "black ipv6 session 0x%04x spi 0x%08x dst %u",
						 ids[i], spis[j], k);
					err = run_prog_packet(black, stats_fd,
							      &p, cpu, label);
					if (err)
						goto err_out;
				}
			}
		}

		/* A different source address, same key: must still select the
		 * same CPU as the v4_b case. */
		fill_black_key(&skey, 4, v4_b, htonl(0xdeadbeef), 0x1001,
			       IPPROTO_EESP);
		build_eesp4(&p, v4_src2, v4_b, 0x1001, htonl(0xdeadbeef));
		err = run_prog_packet(black, stats_fd, &p,
				      expected_black_cpu(opts, &skey),
				      "black ipv4 source ignored");
		if (err)
			goto err_out;
	}

	/* Standard ESP, plain and UDP encapsulated (NAT-T). */
	{
		static const unsigned char v4_c[4] = { 192, 168, 77, 3 };
		const __be32 spis[] = { 0x0badc0de, 0x12345678 };
		struct session_key skey;

		for (unsigned int i = 0; i < sizeof(spis) / sizeof(spis[0]); i++) {
			__be32 spi = htonl(spis[i]);
			int cpu;

			fill_black_key(&skey, 4, v4_b, spi, 0, IPPROTO_ESP);
			cpu = expected_black_cpu(opts, &skey);
			build_esp4(&p, v4_a, v4_b, spi);
			snprintf(label, sizeof(label),
				 "black esp ipv4 spi 0x%08x", spis[i]);
			err = run_prog_packet(black, stats_fd, &p, cpu, label);
			if (err)
				goto err_out;

			fill_black_key(&skey, 4, v4_c, spi, 0, IPPROTO_ESP);
			cpu = expected_black_cpu(opts, &skey);
			build_esp4(&p, v4_a, v4_c, spi);
			snprintf(label, sizeof(label),
				 "black esp ipv4 spi 0x%08x dst 3", spis[i]);
			err = run_prog_packet(black, stats_fd, &p, cpu, label);
			if (err)
				goto err_out;

			fill_black_key(&skey, 6, v6_b, spi, 0, IPPROTO_ESP);
			cpu = expected_black_cpu(opts, &skey);
			build_esp6(&p, v6_a, v6_b, spi);
			snprintf(label, sizeof(label),
				 "black esp ipv6 spi 0x%08x", spis[i]);
			err = run_prog_packet(black, stats_fd, &p, cpu, label);
			if (err)
				goto err_out;

			fill_black_key(&skey, 4, v4_b, spi, 0, IPPROTO_ESP);
			cpu = expected_black_cpu(opts, &skey);
			build_espnatt4(&p, v4_a, v4_b, spi, 0);
			snprintf(label, sizeof(label),
				 "black espnat-t ipv4 spi 0x%08x", spis[i]);
			err = run_prog_packet(black, stats_fd, &p, cpu, label);
			if (err)
				goto err_out;
		}
	}

	/* Red side: IPv4/IPv6 TCP, UDP and ICMP flows. */
	{
		struct {
			int af;
			__u8 proto;
			__be16 sport, dport;
			__u8 icmp_type;
			const char *name;
		} cases[] = {
			{ 4, IPPROTO_TCP, htons(1000), htons(80), 0, "red ipv4 tcp" },
			{ 4, IPPROTO_UDP, htons(2000), htons(53), 0, "red ipv4 udp" },
			{ 4, IPPROTO_ICMP, 0, 0, 8, "red ipv4 icmp" },
			{ 6, IPPROTO_TCP, htons(1001), htons(443), 0, "red ipv6 tcp" },
			{ 6, IPPROTO_UDP, htons(2001), htons(53), 0, "red ipv6 udp" },
			{ 6, IPPROTO_ICMPV6, 0, 0, 128, "red ipv6 icmp" },
		};

		for (unsigned int i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
			int cpu;

			if (cases[i].af == 4) {
				build_red4(&p, v4_a, v4_b, cases[i].proto,
					   cases[i].sport, cases[i].dport,
					   cases[i].icmp_type);
				flow_key4(&key, &p);
			} else {
				build_red6(&p, v6_a, v6_b, cases[i].proto,
					   cases[i].sport, cases[i].dport,
					   cases[i].icmp_type);
				flow_key6(&key, &p);
			}
			cpu = expected_red_cpu(opts, &key);
			err = run_prog_packet(red, stats_fd, &p, cpu,
					      cases[i].name);
			if (err)
				goto err_out;
		}
	}

	/* The maps can override the default static mapping. */
	{
		struct bpf_map *map;
		struct session_key skey;
		struct flow_value sv;
		int chosen, fd;

		fill_black_key(&skey, 4, v4_b, htonl(0xdeadbeef), 0x1001,
			       IPPROTO_EESP);
		build_eesp4(&p, v4_a, v4_b, skey.session_id, htonl(skey.spi));
		chosen = expected_black_cpu(opts, &skey);
		chosen = (chosen == (int)opts->black.cpus[0]) ?
			 (int)opts->black.cpus[opts->black.nr - 1] :
			 (int)opts->black.cpus[0];

		map = bpf_object__find_map_by_name(obj, SESSION_MAP);
		fd = map ? bpf_map__fd(map) : -1;
		sv.cpu = (__u32)chosen;
		sv.flags = RSS_VALUE_PINNED;
		sv.packets = 0;
		if (fd < 0 || bpf_map_update_elem(fd, &skey, &sv, BPF_ANY)) {
			fprintf(stderr, "cannot set the session map\n");
			goto err_out;
		}
		err = run_prog_packet(black, stats_fd, &p, chosen,
				      "black session map override");
		if (err)
			goto err_out;
		bpf_map_delete_elem(fd, &skey);
	}

	{
		struct bpf_map *map;
		int chosen, fd;

		build_red4(&p, v4_a, v4_b, IPPROTO_TCP, htons(1234),
			   htons(5678), 0);
		flow_key4(&key, &p);
		chosen = expected_red_cpu(opts, &key);
		chosen = (chosen == (int)opts->red.cpus[0]) ?
			 (int)opts->red.cpus[opts->red.nr - 1] :
			 (int)opts->red.cpus[0];

		map = bpf_object__find_map_by_name(obj, FLOW_MAP);
		fd = map ? bpf_map__fd(map) : -1;
		{
			struct flow_value fv = { .cpu = (__u32)chosen };

			if (fd < 0 ||
			    bpf_map_update_elem(fd, &key, &fv, BPF_ANY)) {
				fprintf(stderr, "cannot set the flow map\n");
				goto err_out;
			}
		}
		err = run_prog_packet(red, stats_fd, &p, chosen,
				      "red flow map override");
		if (err)
			goto err_out;
		bpf_map_delete_elem(fd, &key);
	}

	/* Packets that are neither EESP nor (UDP encapsulated) ESP must be
	 * ignored by the black program. */
	build_red4(&p, v4_a, v4_b, IPPROTO_UDP, htons(1), htons(2), 0);
	err = run_ignored(black, stats_fd, &p, &opts->all, "black non-ESP ipv4");
	if (err)
		goto err_out;

	/* IKE on port 4500 has a non-zero non-ESP marker. */
	build_espnatt4(&p, v4_a, v4_b, htonl(0x11111111), 1);
	err = run_ignored(black, stats_fd, &p, &opts->all, "black ike udp 4500");
	if (err)
		goto err_out;

	/* A non-first EESP fragment has no EESP header. */
	build_eesp4(&p, v4_a, v4_b, 0x1001, htonl(0xdeadbeef));
	p.iph->frag_off = htons(0x0010);
	err = run_ignored(black, stats_fd, &p, &opts->all,
			  "black non-first fragment");
	if (err)
		goto err_out;

	/* A non IP packet must be ignored by the red program. */
	fill_eth(&p, htons(ETH_P_ARP));
	p.len = sizeof(*p.eth) + 28;
	err = run_ignored(red, stats_fd, &p, &opts->all, "red non-IP");
	if (err)
		goto err_out;

	/* The per-role counters must only account packets of their own
	 * program; the RSS controllers rely on that. */
	{
		struct bpf_map *rmap, *bmap;
		struct session_key skey;
		unsigned long long r0, r1, b0, b1;
		__u32 cpu;
		int rfd, bfd;

		rmap = bpf_object__find_map_by_name(obj, RED_STATS_MAP);
		bmap = bpf_object__find_map_by_name(obj, BLACK_STATS_MAP);
		if (!rmap || !bmap) {
			fprintf(stderr, "missing per-role stats maps\n");
			goto err_out;
		}
		rfd = bpf_map__fd(rmap);
		bfd = bpf_map__fd(bmap);

		fill_black_key(&skey, 4, v4_b, htonl(0xdeadbeef), 0x1001,
			       IPPROTO_EESP);
		build_eesp4(&p, v4_a, v4_b, 0x1001, htonl(0xdeadbeef));
		cpu = expected_black_cpu(opts, &skey);
		if (bpf_map_lookup_elem(rfd, &cpu, &r0) ||
		    bpf_map_lookup_elem(bfd, &cpu, &b0)) {
			fprintf(stderr, "per-role stats lookup failed\n");
			goto err_out;
		}
		err = run_prog_packet(black, stats_fd, &p, cpu,
				      "black role stats");
		if (err)
			goto err_out;
		if (bpf_map_lookup_elem(rfd, &cpu, &r1) ||
		    bpf_map_lookup_elem(bfd, &cpu, &b1) ||
		    b1 != b0 + 1 || r1 != r0) {
			fprintf(stderr, "black role stats mismatch\n");
			goto err_out;
		}

		build_red4(&p, v4_a, v4_b, IPPROTO_TCP, htons(1234),
			   htons(5678), 0);
		flow_key4(&key, &p);
		cpu = expected_red_cpu(opts, &key);
		if (bpf_map_lookup_elem(rfd, &cpu, &r0) ||
		    bpf_map_lookup_elem(bfd, &cpu, &b0)) {
			fprintf(stderr, "per-role stats lookup failed\n");
			goto err_out;
		}
		err = run_prog_packet(red, stats_fd, &p, cpu,
				      "red role stats");
		if (err)
			goto err_out;
		if (bpf_map_lookup_elem(rfd, &cpu, &r1) ||
		    bpf_map_lookup_elem(bfd, &cpu, &b1) ||
		    r1 != r0 + 1 || b1 != b0) {
			fprintf(stderr, "red role stats mismatch\n");
			goto err_out;
		}
	}

	bpf_object__close(obj);
	return 0;

err_out:
	bpf_object__close(obj);
	return -1;
}

#define TRACK_BUCKETS	8192

struct rss_key {
	union {
		struct flow_key flow;
		struct session_key sess;
	};
};

struct flow_track {
	struct rss_key	key;
	__u64		packets;
	__u64		last_move;
	unsigned int	key_len;
	int		valid;
};

static __u64 monotonic_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static __u64 monotonic_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static unsigned int rss_key_hash(const void *key, unsigned int len)
{
	const unsigned char *p = key;
	unsigned int h = 2166136261u;

	for (unsigned int i = 0; i < len; i++) {
		h ^= p[i];
		h *= 16777619u;
	}
	return h & (TRACK_BUCKETS - 1);
}

static struct flow_track *track_find(struct flow_track *tracks,
				     const void *key, unsigned int len)
{
	unsigned int b = rss_key_hash(key, len);

	for (unsigned int i = 0; i < 64; i++) {
		struct flow_track *t = &tracks[(b + i) & (TRACK_BUCKETS - 1)];

		if (!t->valid) {
			t->valid = 1;
			memcpy(&t->key, key, len);
			t->key_len = len;
			t->packets = 0;
			t->last_move = 0;
			return t;
		}
		if (t->key_len == len && !memcmp(&t->key, key, len))
			return t;
	}
	return NULL;
}

static void rss_move_entry(int map_fd, const void *key, int black,
			   __u32 old_cpu, __u32 new_cpu, double rate)
{
	struct flow_value fv;
	__u32 cpu = new_cpu;

	if (bpf_map_lookup_elem(map_fd, key, &fv))
		return;
	if (fv.flags & RSS_VALUE_PINNED)
		return;
	if (fv.cpu != old_cpu)
		return;

	fv.cpu = cpu;
	if (bpf_map_update_elem(map_fd, key, &fv, BPF_ANY))
		return;

	log_msg(LL_INFO, "rss: move %s cpu %u -> %u (%.1f pps)",
		black ? "session" : "flow", old_cpu, new_cpu, rate);
}

struct rss_state {
	const struct options *opts;
	int stats_fd;
	int cpu_stats_fd;
	int map_fd;
	int black;
	unsigned int nr;
	__u64 *prev;
	__u64 *cur;
	struct flow_track *tracks;
	__u64 prev_time;
	__u64 last_print;
};

static const struct cpu_set *rss_cpu_set(const struct options *opts, int black)
{
	if (!opts->separated)
		return &opts->all;
	return black ? &opts->black : &opts->red;
}

static int rss_init(struct rss_state *st, const struct options *opts,
		    int stats_fd, int cpu_stats_fd, int map_fd, int black)
{
	const struct cpu_set *set = rss_cpu_set(opts, black);

	memset(st, 0, sizeof(*st));
	st->opts = opts;
	st->stats_fd = stats_fd;
	st->cpu_stats_fd = cpu_stats_fd;
	st->map_fd = map_fd;
	st->black = black;
	st->nr = set->nr;
	st->prev = calloc(st->nr, sizeof(*st->prev));
	st->cur = calloc(st->nr, sizeof(*st->cur));
	st->tracks = calloc(TRACK_BUCKETS, sizeof(*st->tracks));
	if (!st->prev || !st->cur || !st->tracks) {
		fprintf(stderr, "rss: out of memory\n");
		free(st->prev);
		free(st->cur);
		free(st->tracks);
		memset(st, 0, sizeof(*st));
		return -1;
	}
	st->prev_time = monotonic_ms();
	st->last_print = st->prev_time;
	return 0;
}

static void rss_free(struct rss_state *st)
{
	free(st->prev);
	free(st->cur);
	free(st->tracks);
	memset(st, 0, sizeof(*st));
}

static void rss_tick(struct rss_state *st, __u64 now)
{
	const struct options *opts = st->opts;
	const struct cpu_set *set = rss_cpu_set(opts, st->black);
	unsigned int nr = st->nr;
	unsigned int key_len = st->black ? sizeof(struct session_key) :
					   sizeof(struct flow_key);
	struct rss_key key = {}, next;
	int have_key = 0;
	int max_i = 0, min_i = 0;
	double max_rate = 0, min_rate = 1e18;
	double dt;

	if (now <= st->prev_time)
		return;
	dt = (now - st->prev_time) / 1000.0;
	st->prev_time = now;

	for (unsigned int i = 0; i < nr; i++) {
		__u32 cpu = set->cpus[i];
		__u64 val = 0;
		double rate;

		bpf_map_lookup_elem(st->stats_fd, &cpu, &val);
		st->cur[i] = val;
		rate = val >= st->prev[i] ? (val - st->prev[i]) / dt : 0;
		st->prev[i] = val;
		if (rate > max_rate) {
			max_rate = rate;
			max_i = i;
		}
		if (rate < min_rate) {
			min_rate = rate;
			min_i = i;
		}
	}

	if (max_rate - min_rate <= opts->rss_threshold || nr <= 1)
		return;

	{
		struct rss_key best = {};
		struct flow_track *best_track = NULL;
		double best_rate = 0;
		double deficit = max_rate - min_rate;

		while (1) {
			struct flow_value fv;
			struct flow_track *t;
			double rate;

			memset(&next, 0, sizeof(next));
			if (bpf_map_get_next_key(st->map_fd,
						 have_key ? &key : NULL,
						 &next))
				break;
			key = next;
			have_key = 1;

			if (bpf_map_lookup_elem(st->map_fd, &next, &fv))
				continue;

			t = track_find(st->tracks, &next, key_len);
			if (!t)
				continue;

			if (!t->packets) {
				t->packets = fv.packets;
				continue;
			}

			rate = fv.packets >= t->packets ?
				(fv.packets - t->packets) / dt : 0;
			t->packets = fv.packets;

			if (fv.flags & RSS_VALUE_PINNED)
				continue;
			if (fv.cpu != set->cpus[max_i] || rate <= 0)
				continue;
			if (now - t->last_move < 2000)
				continue;
			if (rate > deficit)
				continue;

			if (!best_track || rate > best_rate) {
				best = next;
				best_track = t;
				best_rate = rate;
			}
		}

		if (best_track) {
			rss_move_entry(st->map_fd, &best, st->black,
				       set->cpus[max_i], set->cpus[min_i],
				       best_rate);
			best_track->last_move = now;
		}
	}
}

static void run_rss_controller(const struct options *opts, int stats_fd,
			       int cpu_stats_fd, int map_fd, int black)
{
	struct rss_state st;

	if (rss_init(&st, opts, stats_fd, cpu_stats_fd, map_fd, black))
		return;

	while (!stop) {
		struct timespec ts = {
			.tv_sec = opts->rss_interval_ms / 1000,
			.tv_nsec = (opts->rss_interval_ms % 1000) * 1000000L,
		};
		__u64 now;

		nanosleep(&ts, NULL);
		if (stop)
			break;

		now = monotonic_ms();
		rss_tick(&st, now);

		if (now - st.last_print >= 2000) {
			print_stats("packets", stats_fd, &opts->all);
			if (cpu_stats_fd >= 0)
				print_stats("cpu", cpu_stats_fd, &opts->all);
			st.last_print = now;
		}
	}

	rss_free(&st);
}

static int xdp_attach_prog(struct bpf_program *prog, const char *ifname,
			   struct xdp_attach *out);
static void xdp_detach(struct xdp_attach *att);

static int load_xdp(const char *ifname, int red, const struct options *opts,
		    int *stats_fd, int *cpu_stats_fd)
{
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct bpf_map *stats;
	struct xdp_attach att = {};
	int flow_fd = -1;

	obj = load_bpf_object(opts);
	if (!obj)
		return -1;

	prog = bpf_object__find_program_by_name(obj,
						red ? RED_PROG : BLACK_PROG);
	if (!prog) {
		fprintf(stderr, "no program %s\n", red ? RED_PROG : BLACK_PROG);
		goto err_out;
	}

	stats = bpf_object__find_map_by_name(obj,
					     red ? RED_STATS_MAP :
						   BLACK_STATS_MAP);
	if (stats)
		*stats_fd = bpf_map__fd(stats);
	stats = bpf_object__find_map_by_name(obj, CPU_STATS_MAP);
	if (stats)
		*cpu_stats_fd = bpf_map__fd(stats);
	stats = bpf_object__find_map_by_name(obj,
					     red ? FLOW_MAP : SESSION_MAP);
	if (stats)
		flow_fd = bpf_map__fd(stats);

	if (xdp_attach_prog(prog, ifname, &att))
		goto err_out;

	if (opts->rss && flow_fd >= 0 && *stats_fd >= 0) {
		printf("rss: dynamic controller enabled (interval %u ms, threshold %.1f pps)\n",
		       opts->rss_interval_ms, opts->rss_threshold);
		run_rss_controller(opts, *stats_fd, *cpu_stats_fd, flow_fd,
				   !red);
	} else {
		while (!stop) {
			struct timespec ts = { .tv_sec = 2 };

			nanosleep(&ts, NULL);
			if (*stats_fd >= 0)
				print_stats("packets", *stats_fd, &opts->all);
			if (*cpu_stats_fd >= 0)
				print_stats("cpu", *cpu_stats_fd, &opts->all);
		}
	}

	xdp_detach(&att);
	bpf_object__close(obj);
	return 0;

err_out:
	bpf_object__close(obj);
	return -1;
}

/* ------------------------------------------------------------ daemon mode */

struct daemon_config {
	struct options opts;
	char red_if[IFNAMSIZ];
	char black_if[IFNAMSIZ];
	int foreground;
	char pidfile[PATH_MAX];
	char logfile[PATH_MAX];
	int log_level;
	unsigned int stats_interval_s;
	unsigned int map_ttl_s;
	unsigned int map_gc_interval_s;
	char pin_dir[PATH_MAX];
	char metrics[PATH_MAX];
	char user[64];
	char path[PATH_MAX];
};

static char *str_trim(char *s)
{
	char *e;

	while (isspace((unsigned char)*s))
		s++;
	e = s + strlen(s);
	while (e > s && isspace((unsigned char)e[-1]))
		*--e = '\0';
	return s;
}

static int parse_yes_no(const char *v, int *out)
{
	if (!strcasecmp(v, "yes") || !strcasecmp(v, "true") ||
	    !strcasecmp(v, "on") || !strcmp(v, "1")) {
		*out = 1;
		return 0;
	}
	if (!strcasecmp(v, "no") || !strcasecmp(v, "false") ||
	    !strcasecmp(v, "off") || !strcmp(v, "0")) {
		*out = 0;
		return 0;
	}
	return -1;
}

static int parse_log_level_str(const char *v, int *out)
{
	if (!strcasecmp(v, "debug"))
		*out = LL_DEBUG;
	else if (!strcasecmp(v, "info"))
		*out = LL_INFO;
	else if (!strcasecmp(v, "warn") || !strcasecmp(v, "warning"))
		*out = LL_WARN;
	else if (!strcasecmp(v, "error"))
		*out = LL_ERROR;
	else
		return -1;
	return 0;
}

static int cpu_set_contains(const struct cpu_set *set, unsigned int cpu)
{
	for (unsigned int i = 0; i < set->nr; i++)
		if (set->cpus[i] == cpu)
			return 1;
	return 0;
}

static int cpu_set_equal(const struct cpu_set *a, const struct cpu_set *b)
{
	if (a->nr != b->nr)
		return 0;
	for (unsigned int i = 0; i < a->nr; i++)
		if (a->cpus[i] != b->cpus[i])
			return 0;
	return 1;
}

static int cpu_sets_overlap(const struct cpu_set *a, const struct cpu_set *b)
{
	for (unsigned int i = 0; i < a->nr; i++)
		if (cpu_set_contains(b, a->cpus[i]))
			return 1;
	return 0;
}

static int config_load(const char *path, struct daemon_config *cfg)
{
	struct cpu_set online;
	char line[1024], section[32] = "";
	unsigned int lineno = 0;
	FILE *f;

	if (read_online_cpus(&online)) {
		log_msg(LL_ERROR, "cannot read the online CPUs");
		return -1;
	}

	memset(cfg, 0, sizeof(*cfg));
	cfg->opts.all = online;
	cfg->opts.separated = 1;
	cfg->opts.rss = 1;
	cfg->opts.rss_interval_ms = 1000;
	cfg->opts.rss_threshold = 5.0;
	cfg->opts.rebalance = 0;
	cfg->opts.min_cpus = 1;
	cfg->opts.load_threshold = 20.0;
	cfg->opts.load_interval_ms = 1000;
	cfg->opts.load_dwell_s = 60;
	cfg->log_level = LL_INFO;
	cfg->stats_interval_s = 2;
	cfg->map_ttl_s = 120;
	cfg->map_gc_interval_s = 5;
	snprintf(cfg->path, sizeof(cfg->path), "%s", path);

	f = fopen(path, "r");
	if (!f) {
		log_msg(LL_ERROR, "%s: %s", path, strerror(errno));
		return -1;
	}

	while (fgets(line, sizeof(line), f)) {
		char *s, *eq, *key, *val, *comment;

		lineno++;
		comment = strpbrk(line, "#;");
		if (comment)
			*comment = '\0';
		s = str_trim(line);
		if (!*s)
			continue;

		if (*s == '[') {
			char *end = strchr(s, ']');

			if (!end) {
				log_msg(LL_ERROR, "%s:%u: missing ']'", path, lineno);
				goto fail;
			}
			*end = '\0';
			snprintf(section, sizeof(section), "%s", str_trim(s + 1));
			continue;
		}

		eq = strchr(s, '=');
		if (!eq) {
			log_msg(LL_ERROR, "%s:%u: expected key = value", path,
				lineno);
			goto fail;
		}
		*eq = '\0';
		key = str_trim(s);
		val = str_trim(eq + 1);

		if (!strcasecmp(section, "daemon")) {
			if (!strcasecmp(key, "foreground")) {
				if (parse_yes_no(val, &cfg->foreground)) {
					log_msg(LL_ERROR, "%s:%u: bad boolean",
						path, lineno);
					goto fail;
				}
			} else if (!strcasecmp(key, "pidfile")) {
				snprintf(cfg->pidfile, sizeof(cfg->pidfile),
					 "%s", val);
			} else if (!strcasecmp(key, "logfile")) {
				snprintf(cfg->logfile, sizeof(cfg->logfile),
					 "%s", val);
			} else if (!strcasecmp(key, "pin_dir")) {
				snprintf(cfg->pin_dir, sizeof(cfg->pin_dir),
					 "%s", val);
			} else if (!strcasecmp(key, "metrics")) {
				snprintf(cfg->metrics, sizeof(cfg->metrics),
					 "%s", val);
			} else if (!strcasecmp(key, "user")) {
				snprintf(cfg->user, sizeof(cfg->user), "%s",
					 val);
			} else if (!strcasecmp(key, "log_level")) {
				if (parse_log_level_str(val, &cfg->log_level)) {
					log_msg(LL_ERROR, "%s:%u: bad log level",
						path, lineno);
					goto fail;
				}
			} else if (!strcasecmp(key, "stats_interval")) {
				unsigned long v;
				char *end;

				v = strtoul(val, &end, 10);
				if (*end || !v || v > 86400) {
					log_msg(LL_ERROR, "%s:%u: bad interval",
						path, lineno);
					goto fail;
				}
				cfg->stats_interval_s = (unsigned int)v;
			} else if (!strcasecmp(key, "map_ttl")) {
				unsigned long v;
				char *end;

				v = strtoul(val, &end, 10);
				if (*end || !v || v > 86400 * 7) {
					log_msg(LL_ERROR, "%s:%u: bad map ttl",
						path, lineno);
					goto fail;
				}
				cfg->map_ttl_s = (unsigned int)v;
			} else if (!strcasecmp(key, "map_gc_interval")) {
				unsigned long v;
				char *end;

				v = strtoul(val, &end, 10);
				if (*end || !v || v > 86400) {
					log_msg(LL_ERROR, "%s:%u: bad gc interval",
						path, lineno);
					goto fail;
				}
				cfg->map_gc_interval_s = (unsigned int)v;
			} else {
				log_msg(LL_ERROR, "%s:%u: unknown key '%s'",
					path, lineno, key);
				goto fail;
			}
		} else if (!strcasecmp(section, "interfaces")) {
			if (!strcasecmp(key, "red")) {
				snprintf(cfg->red_if, sizeof(cfg->red_if),
					 "%s", val);
			} else if (!strcasecmp(key, "black")) {
				snprintf(cfg->black_if, sizeof(cfg->black_if),
					 "%s", val);
			} else {
				log_msg(LL_ERROR, "%s:%u: unknown key '%s'",
					path, lineno, key);
				goto fail;
			}
		} else if (!strcasecmp(section, "pools")) {
			if (!strcasecmp(key, "mode")) {
				if (!strcasecmp(val, "separated"))
					cfg->opts.separated = 1;
				else if (!strcasecmp(val, "unified"))
					cfg->opts.separated = 0;
				else {
					log_msg(LL_ERROR, "%s:%u: bad mode",
						path, lineno);
					goto fail;
				}
			} else if (!strcasecmp(key, "red")) {
				if (parse_cpulist(val, &cfg->opts.red)) {
					log_msg(LL_ERROR, "%s:%u: bad cpu list",
						path, lineno);
					goto fail;
				}
			} else if (!strcasecmp(key, "black")) {
				if (parse_cpulist(val, &cfg->opts.black)) {
					log_msg(LL_ERROR, "%s:%u: bad cpu list",
						path, lineno);
					goto fail;
				}
			} else if (!strcasecmp(key, "rebalance")) {
				if (parse_yes_no(val, &cfg->opts.rebalance)) {
					log_msg(LL_ERROR, "%s:%u: bad boolean",
						path, lineno);
					goto fail;
				}
			} else if (!strcasecmp(key, "min_cpus")) {
				unsigned long v;
				char *end;

				v = strtoul(val, &end, 10);
				if (*end || !v || v > MAX_CPUS) {
					log_msg(LL_ERROR, "%s:%u: bad min_cpus",
						path, lineno);
					goto fail;
				}
				cfg->opts.min_cpus = (unsigned int)v;
			} else if (!strcasecmp(key, "load_threshold")) {
				char *end;
				double v = strtod(val, &end);

				if (*end || v < 0 || v > 100) {
					log_msg(LL_ERROR, "%s:%u: bad load threshold",
						path, lineno);
					goto fail;
				}
				cfg->opts.load_threshold = v;
			} else if (!strcasecmp(key, "load_interval_ms")) {
				unsigned long v;
				char *end;

				v = strtoul(val, &end, 10);
				if (*end || !v || v > 3600000) {
					log_msg(LL_ERROR, "%s:%u: bad interval",
						path, lineno);
					goto fail;
				}
				cfg->opts.load_interval_ms = (unsigned int)v;
			} else if (!strcasecmp(key, "load_dwell")) {
				unsigned long v;
				char *end;

				v = strtoul(val, &end, 10);
				if (*end || !v || v > 86400) {
					log_msg(LL_ERROR, "%s:%u: bad dwell",
						path, lineno);
					goto fail;
				}
				cfg->opts.load_dwell_s = (unsigned int)v;
			} else {
				log_msg(LL_ERROR, "%s:%u: unknown key '%s'",
					path, lineno, key);
				goto fail;
			}
		} else if (!strcasecmp(section, "rss")) {
			if (!strcasecmp(key, "enabled")) {
				if (parse_yes_no(val, &cfg->opts.rss)) {
					log_msg(LL_ERROR, "%s:%u: bad boolean",
						path, lineno);
					goto fail;
				}
			} else if (!strcasecmp(key, "interval_ms")) {
				unsigned long v;
				char *end;

				v = strtoul(val, &end, 10);
				if (*end || !v || v > 3600000) {
					log_msg(LL_ERROR, "%s:%u: bad interval",
						path, lineno);
					goto fail;
				}
				cfg->opts.rss_interval_ms = (unsigned int)v;
			} else if (!strcasecmp(key, "threshold")) {
				char *end;
				double v = strtod(val, &end);

				if (*end || v < 0) {
					log_msg(LL_ERROR, "%s:%u: bad threshold",
						path, lineno);
					goto fail;
				}
				cfg->opts.rss_threshold = v;
			} else {
				log_msg(LL_ERROR, "%s:%u: unknown key '%s'",
					path, lineno, key);
				goto fail;
			}
		} else {
			log_msg(LL_ERROR, "%s:%u: unknown section '%s'", path,
				lineno, section);
			goto fail;
		}
	}
	fclose(f);

	if (!cfg->opts.red.nr)
		cfg->opts.red = cfg->opts.all;
	if (!cfg->opts.black.nr)
		cfg->opts.black = cfg->opts.all;

	if (!cfg->red_if[0] && !cfg->black_if[0]) {
		log_msg(LL_ERROR, "%s: no interface configured", path);
		return -1;
	}
	if (cfg->opts.separated &&
	    cpu_sets_overlap(&cfg->opts.red, &cfg->opts.black))
		log_msg(LL_DEBUG, "%s: the red and black CPU pools overlap", path);
	return 0;

fail:
	fclose(f);
	return -1;
}

static int config_interfaces_equal(const struct daemon_config *a,
				   const struct daemon_config *b)
{
	return !strcmp(a->red_if, b->red_if) &&
	       !strcmp(a->black_if, b->black_if);
}

static int config_pools_equal(const struct daemon_config *a,
			      const struct daemon_config *b)
{
	if (a->opts.separated != b->opts.separated)
		return 0;
	if (!cpu_set_equal(&a->opts.all, &b->opts.all) ||
	    !cpu_set_equal(&a->opts.red, &b->opts.red) ||
	    !cpu_set_equal(&a->opts.black, &b->opts.black))
		return 0;
	return 1;
}

static int setup_logging(const struct daemon_config *cfg)
{
	log_level = cfg->log_level;
	if (cfg->logfile[0]) {
		log_fp = fopen(cfg->logfile, "a");
		if (!log_fp) {
			fprintf(stderr, "cannot open logfile %s: %s\n",
				cfg->logfile, strerror(errno));
			return -1;
		}
		setvbuf(log_fp, NULL, _IOLBF, 0);
	} else if (!cfg->foreground) {
		openlog("eesp_cpu_pin", LOG_PID | LOG_NDELAY, LOG_DAEMON);
		log_syslog = 1;
	}
	return 0;
}

static void daemonize(void)
{
	pid_t pid;
	int fd;

	pid = fork();
	if (pid < 0) {
		log_msg(LL_ERROR, "fork: %s", strerror(errno));
		exit(1);
	}
	if (pid > 0)
		_exit(0);
	if (setsid() < 0) {
		log_msg(LL_ERROR, "setsid: %s", strerror(errno));
		exit(1);
	}
	pid = fork();
	if (pid < 0) {
		log_msg(LL_ERROR, "fork: %s", strerror(errno));
		exit(1);
	}
	if (pid > 0)
		_exit(0);

	umask(0);
	if (chdir("/")) {
		/* not fatal */
	}
	fd = open("/dev/null", O_RDWR);
	if (fd >= 0) {
		dup2(fd, STDIN_FILENO);
		dup2(fd, STDOUT_FILENO);
		dup2(fd, STDERR_FILENO);
		if (fd > STDERR_FILENO)
			close(fd);
	}
}

static int pidfile_fd = -1;
static char pidfile_path[PATH_MAX];

static void pidfile_write_pid(void)
{
	char buf[32];
	int len;

	if (pidfile_fd < 0)
		return;
	len = snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
	if (ftruncate(pidfile_fd, 0) || lseek(pidfile_fd, 0, SEEK_SET) < 0 ||
	    write(pidfile_fd, buf, len) != len)
		log_msg(LL_WARN, "cannot write the pidfile %s: %s",
			pidfile_path, strerror(errno));
}

static int pidfile_open(const char *path)
{
	int fd;

	fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (fd < 0) {
		log_msg(LL_ERROR, "cannot open pidfile %s: %s", path,
			strerror(errno));
		return -1;
	}
	if (flock(fd, LOCK_EX | LOCK_NB)) {
		log_msg(LL_ERROR, "%s is locked (already running?)", path);
		close(fd);
		return -1;
	}
	pidfile_fd = fd;
	snprintf(pidfile_path, sizeof(pidfile_path), "%s", path);
	pidfile_write_pid();
	return 0;
}

static void pidfile_close(void)
{
	if (pidfile_fd < 0)
		return;
	close(pidfile_fd);
	pidfile_fd = -1;
	if (pidfile_path[0])
		unlink(pidfile_path);
	pidfile_path[0] = '\0';
}

static int notify_fd = -1;
static struct sockaddr_un notify_addr;
static socklen_t notify_addr_len;

static void notify_setup(void)
{
	const char *sock = getenv("NOTIFY_SOCKET");
	size_t len;

	if (!sock || !*sock)
		return;
	memset(&notify_addr, 0, sizeof(notify_addr));
	notify_addr.sun_family = AF_UNIX;
	len = strlen(sock);
	if (len >= sizeof(notify_addr.sun_path))
		return;
	if (sock[0] == '@') {
		notify_addr.sun_path[0] = '\0';
		memcpy(notify_addr.sun_path + 1, sock + 1, len - 1);
		notify_addr_len = offsetof(struct sockaddr_un, sun_path) + len;
	} else {
		memcpy(notify_addr.sun_path, sock, len + 1);
		notify_addr_len = offsetof(struct sockaddr_un, sun_path) + len + 1;
	}
	notify_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
}

static void notify_send(const char *state)
{
	if (notify_fd < 0)
		return;
	if (sendto(notify_fd, state, strlen(state), MSG_NOSIGNAL,
		   (struct sockaddr *)&notify_addr, notify_addr_len) < 0)
		log_msg(LL_DEBUG, "sd_notify: %s", strerror(errno));
}

static unsigned long long watchdog_setup(void)
{
	const char *s = getenv("WATCHDOG_USEC");
	const char *p = getenv("WATCHDOG_PID");
	unsigned long long usec = 0;

	if (s)
		usec = strtoull(s, NULL, 10);
	if (p && atoi(p) != (int)getpid())
		usec = 0;
	return usec;
}

static int xdp_attach_prog(struct bpf_program *prog, const char *ifname,
			   struct xdp_attach *out)
{
	int ifindex, err;
	__u32 flags;

	ifindex = if_nametoindex(ifname);
	if (!ifindex) {
		log_msg(LL_ERROR, "%s: no such interface", ifname);
		return -1;
	}
	out->ifindex = ifindex;
	if (bpf_pin_dir[0]) {
		struct bpf_link *link;
		char name[IFNAMSIZ];

		snprintf(name, sizeof(name), "%s", ifname);
		for (char *p = name; *p; p++)
			if (*p == '.' || *p == '/')
				*p = '_';
		snprintf(out->link_path, sizeof(out->link_path),
			 "%s/%s_link", bpf_pin_dir, name);
		if (access(out->link_path, F_OK) == 0) {
			link = bpf_link__open(out->link_path);
			err = libbpf_get_error(link);
			if (!err) {
				int upd = bpf_link__update_program(link, prog);

				if (!upd) {
					log_msg(LL_INFO,
						"%s: reusing pinned XDP link %s (program updated)",
						ifname, out->link_path);
					out->link = link;
					return 0;
				}
				log_msg(LL_WARN,
					"%s: cannot update pinned link %s: %s, reattaching",
					ifname, out->link_path,
					strerror(-upd));
				/* Drop the stale link and its pin; the code
				 * below attaches the current program.
				 */
				bpf_link__unpin(link);
				bpf_link__destroy(link);
			} else {
				log_msg(LL_WARN, "%s: cannot open pinned link %s: %s, attaching new",
					ifname, out->link_path, strerror(-err));
			}
		}
		link = bpf_program__attach_xdp(prog, ifindex);
		err = libbpf_get_error(link);
		if (!err) {
			int pin_err = bpf_link__pin(link, out->link_path);

			if (pin_err) {
				log_msg(LL_ERROR, "%s: cannot pin the XDP link %s: %s",
					ifname, out->link_path,
					strerror(-pin_err));
				bpf_link__destroy(link);
				return -1;
			}
			log_msg(LL_INFO, "%s: %s attached with pinned XDP link %s",
				ifname, bpf_program__name(prog),
				out->link_path);
			out->link = link;
			return 0;
		}
		log_msg(LL_WARN, "%s: XDP link attach failed: %s, trying legacy attach",
			ifname, strerror(-err));
	}
	flags = XDP_FLAGS_DRV_MODE;
	err = bpf_xdp_attach(ifindex, bpf_program__fd(prog), flags, NULL);
	if (err) {
		flags = XDP_FLAGS_SKB_MODE;
		err = bpf_xdp_attach(ifindex, bpf_program__fd(prog), flags,
				     NULL);
	}
	if (err) {
		log_msg(LL_ERROR, "%s: cannot attach the XDP program: %s",
			ifname, strerror(-err));
		return -1;
	}
	log_msg(LL_INFO, "%s: %s attached in %s mode", ifname,
		bpf_program__name(prog),
		flags == XDP_FLAGS_DRV_MODE ? "driver" : "skb");
	out->flags = flags;
	return 0;
}

static void xdp_detach(struct xdp_attach *att)
{
	if (!att->ifindex)
		return;
	if (att->link) {
		if (att->link_path[0] && bpf_link__unpin(att->link))
			unlink(att->link_path);
		bpf_link__destroy(att->link);
		att->link = NULL;
	} else {
		bpf_xdp_detach(att->ifindex, att->flags, NULL);
	}
}

static void log_stats_one(const char *label, int fd,
			  const struct cpu_set *set)
{
	char buf[2048];
	unsigned long long total = 0;
	int off = 0;

	if (fd < 0)
		return;
	for (unsigned int i = 0; i < set->nr; i++) {
		__u32 cpu = set->cpus[i];
		unsigned long long val = 0;

		if (bpf_map_lookup_elem(fd, &cpu, &val))
			val = 0;
		total += val;
		if (val && off < (int)sizeof(buf) - 32)
			off += snprintf(buf + off, sizeof(buf) - off,
					" cpu%u=%llu", cpu, val);
	}
	buf[off] = '\0';
	log_msg(LL_INFO, "stats %s: total=%llu%s", label, total, buf);
}

static void log_stats(const struct options *opts, int stats_fd,
		      int cpu_stats_fd)
{
	log_stats_one("packets", stats_fd, &opts->all);
	log_stats_one("ran", cpu_stats_fd, &opts->all);
}

static const char *cpu_pool_role(const struct options *opts, __u32 cpu)
{
	if (!opts->separated)
		return "all";
	if (cpu_set_contains(&opts->red, cpu))
		return "red";
	if (cpu_set_contains(&opts->black, cpu))
		return "black";
	return "none";
}

static unsigned int map_count_entries(int fd)
{
	struct rss_key key = {}, next;
	unsigned int count = 0;
	int have_key = 0;

	if (fd < 0)
		return 0;
	while (1) {
		memset(&next, 0, sizeof(next));
		if (bpf_map_get_next_key(fd, have_key ? &key : NULL, &next))
			break;
		key = next;
		have_key = 1;
		count++;
	}
	return count;
}

struct metrics_server {
	int fd;
	char path[PATH_MAX];
};

static int metrics_open(struct metrics_server *ms, const char *path)
{
	struct sockaddr_un addr = {};

	ms->fd = -1;
	if (!path[0])
		return 0;
	snprintf(ms->path, sizeof(ms->path), "%s", path);
	unlink(path);
	ms->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
			0);
	if (ms->fd < 0) {
		log_msg(LL_ERROR, "metrics: socket: %s", strerror(errno));
		return -1;
	}
	addr.sun_family = AF_UNIX;
	if (strlen(path) >= sizeof(addr.sun_path)) {
		log_msg(LL_ERROR, "metrics: path too long: %s", path);
		close(ms->fd);
		ms->fd = -1;
		return -1;
	}
	strcpy(addr.sun_path, path);
	if (bind(ms->fd, (struct sockaddr *)&addr, sizeof(addr)) ||
	    listen(ms->fd, 16)) {
		log_msg(LL_ERROR, "metrics: bind %s: %s", path, strerror(errno));
		close(ms->fd);
		ms->fd = -1;
		return -1;
	}
	chmod(path, 0660);
	return 0;
}

static void metrics_close(struct metrics_server *ms)
{
	if (ms->fd >= 0) {
		close(ms->fd);
		ms->fd = -1;
	}
	if (ms->path[0])
		unlink(ms->path);
}

static void metrics_serve(struct metrics_server *ms,
			  const struct options *opts, int stats_fd,
			  int cpu_stats_fd, int flow_fd, int session_fd)
{
	if (ms->fd < 0)
		return;

	for (;;) {
		int cfd = accept(ms->fd, NULL, NULL);

		if (cfd < 0)
			break;
		{
			const char *sep = opts->separated ? "1" : "0";
			unsigned int nr_red = opts->separated ?
					      opts->red.nr : opts->all.nr;
			unsigned int nr_black = opts->separated ?
						opts->black.nr : opts->all.nr;
			unsigned int flow_entries =
				map_count_entries(flow_fd);
			unsigned int session_entries =
				map_count_entries(session_fd);

			dprintf(cfd,
				"HTTP/1.0 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nConnection: close\r\n\r\n");
			dprintf(cfd, "# TYPE eesp_cpu_pin_mode_separated gauge\n");
			dprintf(cfd, "eesp_cpu_pin_mode_separated %s\n", sep);
			dprintf(cfd, "# TYPE eesp_cpu_pin_pool_cpus gauge\n");
			dprintf(cfd, "eesp_cpu_pin_pool_cpus{pool=\"red\"} %u\n",
				nr_red);
			dprintf(cfd, "eesp_cpu_pin_pool_cpus{pool=\"black\"} %u\n",
				nr_black);
			dprintf(cfd, "# TYPE eesp_cpu_pin_map_entries gauge\n");
			dprintf(cfd, "eesp_cpu_pin_map_entries{map=\"flow\"} %u\n",
				flow_entries);
			dprintf(cfd, "eesp_cpu_pin_map_entries{map=\"session\"} %u\n",
				session_entries);
			dprintf(cfd, "# TYPE eesp_cpu_pin_packets counter\n");
			for (unsigned int i = 0; i < opts->all.nr; i++) {
				__u32 cpu = opts->all.cpus[i];
				unsigned long long val = 0;

				if (stats_fd >= 0)
					bpf_map_lookup_elem(stats_fd, &cpu, &val);
				dprintf(cfd,
					"eesp_cpu_pin_packets{target_cpu=\"%u\",pool=\"%s\"} %llu\n",
					cpu, cpu_pool_role(opts, cpu), val);
			}
			dprintf(cfd, "# TYPE eesp_cpu_pin_processed counter\n");
			for (unsigned int i = 0; i < opts->all.nr; i++) {
				__u32 cpu = opts->all.cpus[i];
				unsigned long long val = 0;

				if (cpu_stats_fd >= 0)
					bpf_map_lookup_elem(cpu_stats_fd, &cpu,
							    &val);
				dprintf(cfd,
					"eesp_cpu_pin_processed{cpu=\"%u\"} %llu\n",
					cpu, val);
			}
		}
		close(cfd);
	}
}

static int drop_privileges(const struct daemon_config *cfg)
{
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
		.pid = 0,
	};
	struct __user_cap_data_struct data[2] = {};
	struct passwd *pw;

	if (!cfg->user[0])
		return 0;
	if (geteuid() != 0) {
		log_msg(LL_WARN, "not running as root, cannot switch to user %s",
			cfg->user);
		return 0;
	}
	pw = getpwnam(cfg->user);
	if (!pw) {
		log_msg(LL_ERROR, "user %s not found", cfg->user);
		return -1;
	}
	if (cfg->pin_dir[0])
		if (chown(cfg->pin_dir, pw->pw_uid, pw->pw_gid))
			log_msg(LL_DEBUG, "cannot chown pin dir %s: %s",
				cfg->pin_dir, strerror(errno));
	if (cfg->metrics[0])
		if (chown(cfg->metrics, pw->pw_uid, pw->pw_gid))
			log_msg(LL_DEBUG, "cannot chown metrics socket %s: %s",
				cfg->metrics, strerror(errno));

	if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) ||
	    initgroups(pw->pw_name, pw->pw_gid) ||
	    setgid(pw->pw_gid) || setuid(pw->pw_uid)) {
		log_msg(LL_ERROR, "cannot switch to user %s: %s", cfg->user,
			strerror(errno));
		return -1;
	}

	data[CAP_BPF / 32].permitted |= 1U << (CAP_BPF % 32);
	data[CAP_BPF / 32].effective |= 1U << (CAP_BPF % 32);
	data[CAP_NET_ADMIN / 32].permitted |= 1U << (CAP_NET_ADMIN % 32);
	data[CAP_NET_ADMIN / 32].effective |= 1U << (CAP_NET_ADMIN % 32);
	if (syscall(SYS_capset, &hdr, data)) {
		log_msg(LL_ERROR, "capset: %s", strerror(errno));
		return -1;
	}
	log_msg(LL_INFO, "dropped privileges to user %s (CAP_BPF, CAP_NET_ADMIN)",
		cfg->user);
	return 0;
}

static int clear_unpinned_map(int fd, int black)
{
	unsigned int max_entries = 4096;
	struct rss_key key = {}, next;
	struct rss_key *victims;
	unsigned int count = 0;
	int have_key = 0;

	if (fd < 0)
		return 0;
	victims = calloc(max_entries, sizeof(*victims));
	if (!victims)
		return -1;

	while (1) {
		struct flow_value fv;

		memset(&next, 0, sizeof(next));
		if (bpf_map_get_next_key(fd, have_key ? &key : NULL, &next))
			break;
		key = next;
		have_key = 1;
		if (bpf_map_lookup_elem(fd, &next, &fv))
			continue;
		if (fv.flags & RSS_VALUE_PINNED)
			continue;
		if (count < max_entries)
			victims[count++] = next;
	}

	for (unsigned int i = 0; i < count; i++)
		bpf_map_delete_elem(fd, &victims[i]);

	free(victims);
	(void)black;
	return (int)count;
}

static int map_gc_one(int fd, __u64 ttl_ns, __u64 now_ns)
{
	unsigned int max_entries = 4096;
	struct rss_key key = {}, next;
	struct rss_key *victims;
	unsigned int count = 0;
	int have_key = 0;

	if (fd < 0)
		return 0;
	victims = calloc(max_entries, sizeof(*victims));
	if (!victims)
		return -1;

	while (1) {
		struct flow_value fv;

		memset(&next, 0, sizeof(next));
		if (bpf_map_get_next_key(fd, have_key ? &key : NULL, &next))
			break;
		key = next;
		have_key = 1;
		if (bpf_map_lookup_elem(fd, &next, &fv))
			continue;
		if (fv.flags & RSS_VALUE_PINNED)
			continue;
		/* Keep entries that were seen within the TTL.  A last_seen
		 * newer than now_ns is not stale: the packet arrived while
		 * the GC was scanning (or the BPF fast clock is a little
		 * ahead of userspace CLOCK_MONOTONIC).
		 */
		if (fv.last_seen &&
		    (now_ns <= fv.last_seen ||
		     now_ns - fv.last_seen <= ttl_ns))
			continue;
		if (count < max_entries)
			victims[count++] = next;
	}

	for (unsigned int i = 0; i < count; i++)
		bpf_map_delete_elem(fd, &victims[i]);

	free(victims);
	return (int)count;
}

/* ------------------------------------------------------------- xfrm sync */

struct xfrm_sync {
	int fd;
	__u32 ifindex;
};

struct sa_ident {
	__u32 daddr[4];
	__u32 spi;
	__u8 proto;
};

static void session_key_from_sa(struct session_key *skey,
				const xfrm_address_t *daddr, __be32 spi,
				__u8 proto, __u16 session_id, __u16 family,
				__u32 ifindex)
{
	memset(skey, 0, sizeof(*skey));
	if (family == AF_INET)
		skey->daddr[0] = (__u32)daddr->a4;
	else if (family == AF_INET6)
		memcpy(skey->daddr, daddr->a6, 16);
	skey->spi = ntohl(spi);
	skey->session_id = session_id;
	skey->proto = proto;
	skey->ifindex = ifindex;
}

static int choose_black_cpu(const struct options *opts,
			    const struct session_key *skey)
{
	__u32 hkey[EESP_HASH_WORDS];
	const struct cpu_set *set;

	set = opts->separated ? &opts->black : &opts->all;
	if (!set->nr)
		return -1;
	eesp_hash_key_dst(hkey, skey->daddr, skey->spi, skey->session_id,
			  skey->proto);
	return set->cpus[eesp_hash_index(hkey, set->nr)];
}

static __u16 xfrm_sa_subsa_max(const struct nlmsghdr *nlh,
			       const struct xfrm_usersa_info *info)
{
	const char *p = (const char *)info + NLMSG_ALIGN(sizeof(*info));
	int rem = (int)nlh->nlmsg_len - NLMSG_HDRLEN -
		  (int)NLMSG_ALIGN(sizeof(*info));

	while (rem >= (int)sizeof(struct nlattr)) {
		const struct nlattr *a = (const struct nlattr *)p;

		if (a->nla_len < sizeof(*a) || a->nla_len > rem)
			break;
		if (a->nla_type == XFRMA_SUB_SA &&
		    a->nla_len >= NLA_HDRLEN + sizeof(struct xfrm_subsa_info)) {
			const struct xfrm_subsa_info *si =
				(const void *)((const char *)a + NLA_HDRLEN);

			return si->max;
		}
		p += NLA_ALIGN(a->nla_len);
		rem -= NLA_ALIGN(a->nla_len);
	}
	return 0;
}

static unsigned int xfrm_sync_add_sa(int session_fd, const struct options *opts,
				     const xfrm_address_t *daddr, __be32 spi,
				     __u8 proto, __u16 family, __u32 ifindex,
				     __u16 max)
{
	unsigned int count = 1, added = 0;

	if (proto == IPPROTO_EESP && max > 0)
		count = max;
	else if (proto != IPPROTO_EESP && proto != IPPROTO_ESP)
		return 0;

	for (unsigned int sid = 0; sid < count; sid++) {
		struct session_key skey;
		struct flow_value fv;
		int cpu;

		session_key_from_sa(&skey, daddr, spi, proto, (__u16)sid,
				    family, ifindex);
		if (!bpf_map_lookup_elem(session_fd, &skey, &fv))
			continue;
		cpu = choose_black_cpu(opts, &skey);
		if (cpu < 0)
			break;
		memset(&fv, 0, sizeof(fv));
		fv.cpu = (__u32)cpu;
		fv.last_seen = monotonic_ns();
		if (!bpf_map_update_elem(session_fd, &skey, &fv,
					 BPF_NOEXIST))
			added++;
	}
	return added;
}

static unsigned int xfrm_sync_remove_sa(int session_fd,
					const xfrm_address_t *daddr,
					__be32 spi, __u8 proto, __u16 family)
{
	struct session_key match;
	struct rss_key *victims;
	unsigned int max_entries = 4096, count = 0;
	struct rss_key key = {}, next;
	int have_key = 0;

	session_key_from_sa(&match, daddr, spi, proto, 0, family, 0);
	victims = calloc(max_entries, sizeof(*victims));
	if (!victims)
		return 0;

	while (1) {
		memset(&next, 0, sizeof(next));
		if (bpf_map_get_next_key(session_fd,
					 have_key ? &key : NULL, &next))
			break;
		key = next;
		have_key = 1;
		if (next.sess.spi != match.spi ||
		    next.sess.proto != match.proto ||
		    memcmp(next.sess.daddr, match.daddr, sizeof(match.daddr)))
			continue;
		if (count < max_entries)
			victims[count++] = next;
	}
	for (unsigned int i = 0; i < count; i++)
		bpf_map_delete_elem(session_fd, &victims[i]);
	free(victims);
	return count;
}

static int xfrm_sync_sa_ident(const struct xfrm_usersa_info *info,
			      struct sa_ident *id)
{
	memset(id, 0, sizeof(*id));
	if (info->family == AF_INET)
		id->daddr[0] = (__u32)info->id.daddr.a4;
	else if (info->family == AF_INET6)
		memcpy(id->daddr, info->id.daddr.a6, 16);
	else
		return -1;
	id->spi = ntohl(info->id.spi);
	id->proto = info->id.proto;
	return 0;
}

static void xfrm_sync_handle_sa(int session_fd, const struct options *opts,
				const struct nlmsghdr *nlh, __u32 ifindex,
				int add)
{
	const struct xfrm_usersa_info *info = NLMSG_DATA(nlh);

	if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*info)))
		return;
	if (add) {
		__u16 max = xfrm_sa_subsa_max(nlh, info);
		unsigned int added;

		if (info->id.proto != IPPROTO_EESP &&
		    info->id.proto != IPPROTO_ESP)
			return;
		added = xfrm_sync_add_sa(session_fd, opts, &info->id.daddr,
					 info->id.spi, info->id.proto,
					 info->family, ifindex, max);
		log_msg(LL_DEBUG, "xfrm sync: SA %s spi 0x%x proto %u max %u: added %u session entries",
			add ? "new" : "update", ntohl(info->id.spi),
			info->id.proto, max, added);
	} else {
		unsigned int removed;

		removed = xfrm_sync_remove_sa(session_fd, &info->id.daddr,
					      info->id.spi, info->id.proto,
					      info->family);
		log_msg(LL_DEBUG, "xfrm sync: SA spi 0x%x proto %u: removed %u session entries",
			ntohl(info->id.spi), info->id.proto, removed);
	}
}

static void xfrm_sync_process_buf(struct xfrm_sync *xs, char *buf, ssize_t len,
				  const struct options *opts, int session_fd,
				  struct sa_ident *sa_list, unsigned int *sa_count,
				  int dump)
{
	struct nlmsghdr *nlh;

	for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, len);
	     nlh = NLMSG_NEXT(nlh, len)) {
		if (nlh->nlmsg_type == NLMSG_DONE)
			return;
		if (nlh->nlmsg_type == NLMSG_ERROR)
			continue;
		if (nlh->nlmsg_type == XFRM_MSG_NEWSA ||
		    nlh->nlmsg_type == XFRM_MSG_UPDSA) {
			if (dump && sa_list && sa_count &&
			    *sa_count < 1024) {
				const struct xfrm_usersa_info *info =
					NLMSG_DATA(nlh);

				if (nlh->nlmsg_len >=
				    NLMSG_LENGTH(sizeof(*info)) &&
				    !xfrm_sync_sa_ident(info,
							&sa_list[*sa_count]))
					(*sa_count)++;
			}
			xfrm_sync_handle_sa(session_fd, opts, nlh, xs->ifindex, 1);
		} else if (nlh->nlmsg_type == XFRM_MSG_DELSA) {
			const struct xfrm_usersa_id *id = NLMSG_DATA(nlh);
			unsigned int removed;

			if (nlh->nlmsg_len <
			    NLMSG_LENGTH(sizeof(*id)))
				continue;
			removed = xfrm_sync_remove_sa(session_fd, &id->daddr,
						      id->spi, id->proto,
						      id->family);
			log_msg(LL_DEBUG, "xfrm sync: SA deleted spi 0x%x proto %u: removed %u session entries",
				ntohl(id->spi), id->proto, removed);
		} else if (nlh->nlmsg_type == XFRM_MSG_EXPIRE) {
			const struct xfrm_user_expire *ue = NLMSG_DATA(nlh);
			unsigned int removed;

			if (!ue->hard ||
			    nlh->nlmsg_len < NLMSG_LENGTH(sizeof(*ue)))
				continue;
			removed = xfrm_sync_remove_sa(session_fd,
						      &ue->state.id.daddr,
						      ue->state.id.spi,
						      ue->state.id.proto,
						      ue->state.family);
			log_msg(LL_DEBUG, "xfrm sync: SA expired spi 0x%x proto %u: removed %u session entries",
				ntohl(ue->state.id.spi),
				ue->state.id.proto, removed);
		}
	}
}

static int xfrm_sync_dump(struct xfrm_sync *xs, const struct options *opts,
			  int session_fd)
{
	struct {
		struct nlmsghdr nlh;
	} req = {};
	struct sockaddr_nl nladdr = { .nl_family = AF_NETLINK };
	struct sa_ident *sa_list = calloc(1024, sizeof(*sa_list));
	struct rss_key key = {}, next;
	unsigned int sa_count = 0, stale = 0;
	char buf[8192];
	int done = 0, have_key = 0;

	if (!sa_list)
		return -1;
	req.nlh.nlmsg_len = NLMSG_LENGTH(0);
	req.nlh.nlmsg_type = XFRM_MSG_GETSA;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nlh.nlmsg_seq = 1;

	if (sendto(xs->fd, &req, sizeof(req), 0,
		   (struct sockaddr *)&nladdr, sizeof(nladdr)) < 0) {
		free(sa_list);
		return -1;
	}

	while (!done) {
		struct pollfd pfd = { .fd = xs->fd, .events = POLLIN };
		ssize_t n;

		if (poll(&pfd, 1, 200) <= 0)
			break;
		n = recv(xs->fd, buf, sizeof(buf), 0);
		if (n <= 0)
			break;

		{
			struct nlmsghdr *nlh;
			ssize_t rem = n;

			for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, rem);
			     nlh = NLMSG_NEXT(nlh, rem)) {
				if (nlh->nlmsg_type == NLMSG_DONE) {
					done = 1;
					break;
				}
				if (nlh->nlmsg_type == NLMSG_ERROR)
					continue;
				if (nlh->nlmsg_type == XFRM_MSG_NEWSA ||
				    nlh->nlmsg_type == XFRM_MSG_UPDSA) {
					const struct xfrm_usersa_info *info =
						NLMSG_DATA(nlh);

					if (nlh->nlmsg_len >=
					    NLMSG_LENGTH(sizeof(*info)) &&
					    sa_count < 1024 &&
					    !xfrm_sync_sa_ident(info,
								&sa_list[sa_count]))
						sa_count++;
					xfrm_sync_handle_sa(session_fd, opts, nlh,
							    xs->ifindex, 1);
				}
			}
		}
	}

	/* Drop dynamic entries whose SA is gone. */
	while (done) {
		struct flow_value fv;
		int found = 0;

		memset(&next, 0, sizeof(next));
		if (bpf_map_get_next_key(session_fd,
					 have_key ? &key : NULL, &next))
			break;
		key = next;
		have_key = 1;
		if (bpf_map_lookup_elem(session_fd, &next, &fv))
			continue;
		if (fv.flags & RSS_VALUE_PINNED)
			continue;
		for (unsigned int i = 0; i < sa_count; i++) {
			if (next.sess.spi == sa_list[i].spi &&
			    next.sess.proto == sa_list[i].proto &&
			    !memcmp(next.sess.daddr, sa_list[i].daddr,
				    sizeof(sa_list[i].daddr))) {
				found = 1;
				break;
			}
		}
		if (!found && bpf_map_delete_elem(session_fd, &next) == 0)
			stale++;
	}
	free(sa_list);
	log_msg(LL_INFO, "xfrm sync: dumped %u SAs, removed %u stale entries",
		sa_count, stale);
	return 0;
}

static int xfrm_sync_open(struct xfrm_sync *xs, __u32 ifindex,
			  const struct options *opts, int session_fd)
{
	struct sockaddr_nl addr = {};
	unsigned int groups;

	memset(xs, 0, sizeof(*xs));
	xs->fd = -1;
	xs->ifindex = ifindex;
	xs->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
			NETLINK_XFRM);
	if (xs->fd < 0)
		return -1;
	addr.nl_family = AF_NETLINK;
	groups = (1U << (XFRMNLGRP_SA - 1)) |
		 (1U << (XFRMNLGRP_EXPIRE - 1));
	addr.nl_groups = groups;
	if (bind(xs->fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(xs->fd);
		xs->fd = -1;
		return -1;
	}
	xfrm_sync_dump(xs, opts, session_fd);
	return 0;
}

static void xfrm_sync_poll(struct xfrm_sync *xs, const struct options *opts,
			   int session_fd)
{
	char buf[8192];
	ssize_t n;

	if (xs->fd < 0)
		return;
	while ((n = recv(xs->fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0)
		xfrm_sync_process_buf(xs, buf, n, opts, session_fd, NULL,
				      NULL, 0);
}

struct load_sample {
	__u64 busy[MAX_CPUS];
	__u64 total[MAX_CPUS];
	__u8 seen[MAX_CPUS];
};

struct load_balancer {
	struct load_sample prev;
	struct load_sample cur;
	__u64 last_sample_ms;
	__u64 last_move_ms;
	int have_prev;
};

static int read_cpu_stat(struct load_sample *s)
{
	char line[256];
	FILE *f;

	f = fopen("/proc/stat", "r");
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		unsigned long long user, nice, system, idle, iowait, irq;
		unsigned long long softirq, steal;
		unsigned int cpu;

		if (sscanf(line, "cpu%u %llu %llu %llu %llu %llu %llu %llu %llu",
			   &cpu, &user, &nice, &system, &idle, &iowait, &irq,
			   &softirq, &steal) != 9)
			continue;
		if (cpu >= MAX_CPUS)
			continue;
		s->total[cpu] = user + nice + system + idle + iowait + irq +
				softirq + steal;
		s->busy[cpu] = s->total[cpu] - idle - iowait;
		s->seen[cpu] = 1;
	}
	fclose(f);
	return 0;
}

static double cpu_busy_pct(const struct load_sample *prev,
			   const struct load_sample *cur, unsigned int cpu)
{
	__u64 dt, db;

	if (!cur->seen[cpu] || !prev->seen[cpu])
		return -1;
	if (cur->total[cpu] <= prev->total[cpu])
		return -1;
	dt = cur->total[cpu] - prev->total[cpu];
	db = cur->busy[cpu] - prev->busy[cpu];
	return 100.0 * (double)db / (double)dt;
}

static double pool_avg_busy(const struct cpu_set *set,
			    const struct load_sample *prev,
			    const struct load_sample *cur)
{
	double sum = 0;
	unsigned int n = 0;

	for (unsigned int i = 0; i < set->nr; i++) {
		double pct = cpu_busy_pct(prev, cur, set->cpus[i]);

		if (pct < 0)
			continue;
		sum += pct;
		n++;
	}
	return n ? sum / n : -1;
}

static void cpu_set_remove(struct cpu_set *set, unsigned int cpu)
{
	for (unsigned int i = 0; i < set->nr; i++) {
		if (set->cpus[i] != cpu)
			continue;
		memmove(&set->cpus[i], &set->cpus[i + 1],
			(set->nr - i - 1) * sizeof(set->cpus[0]));
		set->nr--;
		return;
	}
}

static void cpu_set_add_sorted(struct cpu_set *set, unsigned int cpu)
{
	unsigned int i;

	if (cpu_set_contains(set, cpu) || set->nr >= MAX_CPUS)
		return;
	for (i = 0; i < set->nr && set->cpus[i] < cpu; i++)
		;
	memmove(&set->cpus[i + 1], &set->cpus[i],
		(set->nr - i) * sizeof(set->cpus[0]));
	set->cpus[i] = cpu;
	set->nr++;
}

static int load_rebalance(struct daemon_config *cfg, struct bpf_object *obj,
			  int flow_fd, int session_fd, struct load_balancer *lb,
			  __u64 now)
{
	struct options *opts = &cfg->opts;
	struct cpu_set *donor, *recipient;
	const char *donor_name, *recipient_name;
	double red_avg, black_avg, move_load = 101;
	unsigned int move_cpu = 0;
	int donor_is_red;

	if (!opts->rebalance || !opts->separated)
		return 0;
	if (!cfg->red_if[0] || !cfg->black_if[0])
		return 0;
	if (now - lb->last_sample_ms < opts->load_interval_ms)
		return 0;
	lb->last_sample_ms = now;

	memset(&lb->cur, 0, sizeof(lb->cur));
	if (read_cpu_stat(&lb->cur))
		return 0;
	if (!lb->have_prev) {
		lb->prev = lb->cur;
		lb->have_prev = 1;
		return 0;
	}

	red_avg = pool_avg_busy(&opts->red, &lb->prev, &lb->cur);
	black_avg = pool_avg_busy(&opts->black, &lb->prev, &lb->cur);
	if (red_avg < 0 || black_avg < 0 ||
	    now - lb->last_move_ms < (__u64)opts->load_dwell_s * 1000) {
		lb->prev = lb->cur;
		return 0;
	}

	if (red_avg > black_avg + opts->load_threshold) {
		donor = &opts->black;
		recipient = &opts->red;
		donor_name = "black";
		recipient_name = "red";
		donor_is_red = 0;
	} else if (black_avg > red_avg + opts->load_threshold) {
		donor = &opts->red;
		recipient = &opts->black;
		donor_name = "red";
		recipient_name = "black";
		donor_is_red = 1;
	} else {
		lb->prev = lb->cur;
		return 0;
	}

	if (donor->nr <= opts->min_cpus || recipient->nr == 0) {
		lb->prev = lb->cur;
		return 0;
	}

	for (unsigned int i = 0; i < donor->nr; i++) {
		unsigned int cpu = donor->cpus[i];
		double pct = cpu_busy_pct(&lb->prev, &lb->cur, cpu);

		if (pct >= 0 && pct < move_load) {
			move_load = pct;
			move_cpu = cpu;
		}
	}
	lb->prev = lb->cur;

	{
		struct options old = *opts;
		int red_cleared, black_cleared;

		cpu_set_remove(donor, move_cpu);
		cpu_set_add_sorted(recipient, move_cpu);
		if (apply_pool_maps(obj, opts)) {
			*opts = old;
			apply_pool_maps(obj, opts);
			log_msg(LL_ERROR, "rebalance: cannot update the CPU maps, keeping the old pools");
			return 0;
		}
		red_cleared = clear_unpinned_map(flow_fd, 0);
		black_cleared = clear_unpinned_map(session_fd, 1);
		lb->last_move_ms = now;
		log_msg(LL_INFO, "rebalance: moved cpu %u %s -> %s (red avg %.1f%%, black avg %.1f%%), cleared %d red and %d black entries",
			move_cpu, donor_name, recipient_name, red_avg,
			black_avg, red_cleared, black_cleared);
		(void)donor_is_red;
		return 1;
	}
}

static int daemon_reload(struct daemon_config *cfg, struct bpf_object *obj,
			 int flow_fd, int session_fd)
{
	struct daemon_config n;
	int pools_changed;

	if (config_load(cfg->path, &n)) {
		log_msg(LL_ERROR, "reload: config error, keeping the old configuration");
		return 0;
	}
	if (!config_interfaces_equal(cfg, &n)) {
		log_msg(LL_WARN, "reload: interface changes need a restart, keeping the old configuration");
		return 0;
	}
	if (strcmp(cfg->logfile, n.logfile) ||
	    strcmp(cfg->pidfile, n.pidfile) ||
	    strcmp(cfg->pin_dir, n.pin_dir) ||
	    strcmp(cfg->metrics, n.metrics) ||
	    strcmp(cfg->user, n.user))
		log_msg(LL_WARN, "reload: logfile, pidfile, pin_dir, metrics and user changes need a restart");

	pools_changed = !config_pools_equal(cfg, &n);
	if (pools_changed) {
		int red_cleared, black_cleared;

		if (apply_pool_maps(obj, &n.opts)) {
			log_msg(LL_ERROR, "reload: cannot update the CPU maps, keeping the old configuration");
			apply_pool_maps(obj, &cfg->opts);
			return 0;
		}
		/* Existing entries may point to a CPU that left the pool.
		 * Drop the dynamic ones; the next packet rehashes them into
		 * the new pool.  Pinned entries stay as configured.
		 */
		red_cleared = clear_unpinned_map(flow_fd, 0);
		black_cleared = clear_unpinned_map(session_fd, 1);
		log_msg(LL_INFO, "reload: updated CPU pools (mode=%s red=%u black=%u), cleared %d red and %d black entries",
			n.opts.separated ? "separated" : "unified",
			n.opts.red.nr, n.opts.black.nr,
			red_cleared, black_cleared);
		cfg->opts = n.opts;
	}

	cfg->log_level = n.log_level;
	log_level = n.log_level;
	cfg->stats_interval_s = n.stats_interval_s;
	cfg->map_ttl_s = n.map_ttl_s;
	cfg->map_gc_interval_s = n.map_gc_interval_s;
	if (!pools_changed) {
		cfg->opts.rss = n.opts.rss;
		cfg->opts.rss_interval_ms = n.opts.rss_interval_ms;
		cfg->opts.rss_threshold = n.opts.rss_threshold;
		cfg->opts.rebalance = n.opts.rebalance;
		cfg->opts.min_cpus = n.opts.min_cpus;
		cfg->opts.load_threshold = n.opts.load_threshold;
		cfg->opts.load_interval_ms = n.opts.load_interval_ms;
		cfg->opts.load_dwell_s = n.opts.load_dwell_s;
	}
	log_msg(LL_INFO, "reload: applied rss=%s interval=%u ms threshold=%.1f stats_interval=%u s",
		cfg->opts.rss ? "on" : "off", cfg->opts.rss_interval_ms,
		cfg->opts.rss_threshold, cfg->stats_interval_s);
	return pools_changed;
}

static int run_daemon(const char *config_path, int force_foreground)
{
	struct daemon_config cfg;
	struct bpf_object *obj = NULL;
	struct bpf_program *black_prog = NULL, *red_prog = NULL;
	struct bpf_map *map;
	struct xdp_attach red_att = {}, black_att = {};
	struct rss_state rss_red, rss_black;
	struct load_balancer lb = {};
	struct xfrm_sync xs = { .fd = -1 };
	struct metrics_server ms = { .fd = -1 };
	int stats_fd = -1, cpu_stats_fd = -1, flow_fd = -1, session_fd = -1;
	int red_stats_fd = -1, black_stats_fd = -1;
	int red_attached = 0, black_attached = 0;
	int rss_red_started = 0, rss_black_started = 0;
	unsigned long long wd_usec;
	__u64 last_rss, last_stats, last_gc, last_wd = 0;
	int err = 0;

	if (config_load(config_path, &cfg))
		return 1;
	if (force_foreground)
		cfg.foreground = 1;
	if (getenv("NOTIFY_SOCKET"))
		cfg.foreground = 1;

	if (cfg.red_if[0] && !if_nametoindex(cfg.red_if)) {
		log_msg(LL_ERROR, "%s: no such interface", cfg.red_if);
		return 1;
	}
	if (cfg.black_if[0] && !if_nametoindex(cfg.black_if)) {
		log_msg(LL_ERROR, "%s: no such interface", cfg.black_if);
		return 1;
	}
	if (cfg.pin_dir[0]) {
		if (mkdir(cfg.pin_dir, 0755) && errno != EEXIST) {
			log_msg(LL_ERROR, "cannot create pin dir %s: %s",
				cfg.pin_dir, strerror(errno));
			return 1;
		}
		snprintf(bpf_pin_dir, sizeof(bpf_pin_dir), "%s", cfg.pin_dir);
	}
	if (setup_logging(&cfg))
		return 1;
	if (cfg.pidfile[0] && pidfile_open(cfg.pidfile))
		return 1;

	if (!cfg.foreground)
		daemonize();
	pidfile_write_pid();
	notify_setup();
	wd_usec = watchdog_setup();

	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	signal(SIGHUP, on_reload_signal);
	signal(SIGUSR1, on_stats_signal);
	signal(SIGPIPE, SIG_IGN);

	obj = load_bpf_object(&cfg.opts);
	if (!obj) {
		err = 1;
		goto out;
	}

	if (cfg.red_if[0]) {
		red_prog = bpf_object__find_program_by_name(obj, RED_PROG);
		if (!red_prog) {
			log_msg(LL_ERROR, "no program %s", RED_PROG);
			err = 1;
			goto out;
		}
		if (xdp_attach_prog(red_prog, cfg.red_if, &red_att)) {
			err = 1;
			goto out;
		}
		red_attached = 1;
	}
	if (cfg.black_if[0]) {
		black_prog = bpf_object__find_program_by_name(obj, BLACK_PROG);
		if (!black_prog) {
			log_msg(LL_ERROR, "no program %s", BLACK_PROG);
			err = 1;
			goto out;
		}
		if (xdp_attach_prog(black_prog, cfg.black_if, &black_att)) {
			err = 1;
			goto out;
		}
		black_attached = 1;
	}

	map = bpf_object__find_map_by_name(obj, STATS_MAP);
	if (map)
		stats_fd = bpf_map__fd(map);
	map = bpf_object__find_map_by_name(obj, CPU_STATS_MAP);
	if (map)
		cpu_stats_fd = bpf_map__fd(map);
	map = bpf_object__find_map_by_name(obj, RED_STATS_MAP);
	if (map)
		red_stats_fd = bpf_map__fd(map);
	map = bpf_object__find_map_by_name(obj, BLACK_STATS_MAP);
	if (map)
		black_stats_fd = bpf_map__fd(map);
	map = bpf_object__find_map_by_name(obj, FLOW_MAP);
	if (map)
		flow_fd = bpf_map__fd(map);
	map = bpf_object__find_map_by_name(obj, SESSION_MAP);
	if (map)
		session_fd = bpf_map__fd(map);
	if (black_attached &&
	    xfrm_sync_open(&xs, black_att.ifindex, &cfg.opts, session_fd))
		log_msg(LL_WARN, "xfrm sync: cannot open the netlink socket: %s",
			strerror(errno));
	if (metrics_open(&ms, cfg.metrics)) {
		err = 1;
		goto out;
	}
	if (drop_privileges(&cfg)) {
		err = 1;
		goto out;
	}

	log_msg(LL_INFO, "started: red=%s black=%s mode=%s rss=%s",
		cfg.red_if[0] ? cfg.red_if : "-",
		cfg.black_if[0] ? cfg.black_if : "-",
		cfg.opts.separated ? "separated" : "unified",
		cfg.opts.rss ? "on" : "off");
	notify_send("READY=1");

	last_stats = monotonic_ms();
	last_rss = last_stats;
	last_gc = last_stats;
	last_wd = last_stats;

	while (!stop) {
		struct timespec ts = { .tv_nsec = 100 * 1000000L };
		__u64 now;

		nanosleep(&ts, NULL);

		if (reload_request) {
			int changed;

			reload_request = 0;
			changed = daemon_reload(&cfg, obj, flow_fd, session_fd);
			if (changed > 0) {
				if (rss_red_started) {
					rss_free(&rss_red);
					rss_red_started = 0;
				}
				if (rss_black_started) {
					rss_free(&rss_black);
					rss_black_started = 0;
				}
			}
		}
		if (stats_request) {
			stats_request = 0;
			log_stats(&cfg.opts, stats_fd, cpu_stats_fd);
		}

		now = monotonic_ms();
		xfrm_sync_poll(&xs, &cfg.opts, session_fd);
		metrics_serve(&ms, &cfg.opts, stats_fd, cpu_stats_fd, flow_fd,
			      session_fd);
		if (cfg.opts.rss && (red_attached || black_attached)) {
			if (red_attached && !rss_red_started) {
				if (!rss_init(&rss_red, &cfg.opts,
					      red_stats_fd, cpu_stats_fd,
					      flow_fd, 0))
					rss_red_started = 1;
			}
			if (black_attached && !rss_black_started) {
				if (!rss_init(&rss_black, &cfg.opts,
					      black_stats_fd, cpu_stats_fd,
					      session_fd, 1))
					rss_black_started = 1;
			}
			if (now - last_rss >= cfg.opts.rss_interval_ms) {
				if (rss_red_started)
					rss_tick(&rss_red, now);
				if (rss_black_started)
					rss_tick(&rss_black, now);
				last_rss = now;
			}
		}
		if (load_rebalance(&cfg, obj, flow_fd, session_fd, &lb, now)) {
			if (rss_red_started) {
				rss_free(&rss_red);
				rss_red_started = 0;
			}
			if (rss_black_started) {
				rss_free(&rss_black);
				rss_black_started = 0;
			}
		}
		if (now - last_stats >=
		    (__u64)cfg.stats_interval_s * 1000) {
			log_stats(&cfg.opts, stats_fd, cpu_stats_fd);
			last_stats = now;
		}
		if (now - last_gc >= (__u64)cfg.map_gc_interval_s * 1000) {
			__u64 now_ns = monotonic_ns();
			__u64 ttl_ns = (__u64)cfg.map_ttl_s * 1000000000ULL;
			int red_gc = map_gc_one(flow_fd, ttl_ns, now_ns);
			int black_gc = map_gc_one(session_fd, ttl_ns, now_ns);

			if (red_gc > 0 || black_gc > 0)
				log_msg(LL_INFO, "gc: removed %d red and %d black entries",
					red_gc, black_gc);
			last_gc = now;
		}
		if (wd_usec && now - last_wd >= wd_usec / 2000) {
			notify_send("WATCHDOG=1");
			last_wd = now;
		}
	}

	notify_send("STOPPING=1");
	log_msg(LL_INFO, "shutting down");
	err = 0;
	goto out;

out:
	if (red_attached)
		xdp_detach(&red_att);
	if (black_attached)
		xdp_detach(&black_att);
	if (xs.fd >= 0)
		close(xs.fd);
	metrics_close(&ms);
	if (rss_red_started)
		rss_free(&rss_red);
	if (rss_black_started)
		rss_free(&rss_black);
	if (obj)
		unpin_maps(obj);
	if (obj)
		bpf_object__close(obj);
	pidfile_close();
	return err ? 1 : 0;
}

int main(int argc, char **argv)
{
	struct options opts = {
		.separated = 1,
		.rss = 1,
		.rss_interval_ms = 1000,
		.rss_threshold = 5.0,
	};
	int stats_fd = -1, cpu_stats_fd = -1;
	const char *cmd, *ifname;
	int i;

	libbpf_set_print(libbpf_log);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	resolve_bpf_obj_path();

	if (argc >= 2 && !strcmp(argv[1], "daemon")) {
		const char *config = NULL;
		int foreground = 0;

		for (i = 2; i < argc; i++) {
			if (!strcmp(argv[i], "--foreground")) {
				foreground = 1;
			} else if (!config) {
				config = argv[i];
			} else {
				usage(argv[0]);
			}
		}
		if (!config)
			usage(argv[0]);
		return run_daemon(config, foreground);
	}

	if (read_online_cpus(&opts.all)) {
		fprintf(stderr, "cannot read the online CPUs\n");
		return 1;
	}

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
			if (!strcmp(argv[++i], "separated"))
				opts.separated = 1;
			else if (!strcmp(argv[i], "unified"))
				opts.separated = 0;
			else {
				usage(argv[0]);
			}
		} else if (!strcmp(argv[i], "--red-cpus") && i + 1 < argc) {
			if (parse_cpulist(argv[++i], &opts.red))
				usage(argv[0]);
		} else if (!strcmp(argv[i], "--black-cpus") && i + 1 < argc) {
			if (parse_cpulist(argv[++i], &opts.black))
				usage(argv[0]);
		} else if (!strcmp(argv[i], "--no-rss")) {
			opts.rss = 0;
		} else if (!strcmp(argv[i], "--rss-interval") && i + 1 < argc) {
			opts.rss_interval_ms = strtoul(argv[++i], NULL, 10);
			if (!opts.rss_interval_ms)
				usage(argv[0]);
		} else if (!strcmp(argv[i], "--rss-threshold") && i + 1 < argc) {
			opts.rss_threshold = atof(argv[++i]);
			if (opts.rss_threshold < 0)
				usage(argv[0]);
		} else {
			break;
		}
	}

	if (opts.red.nr == 0)
		opts.red = opts.all;
	if (opts.black.nr == 0)
		opts.black = opts.all;

	if (argc - i != 2)
		usage(argv[0]);
	cmd = argv[i];
	ifname = argv[i + 1];

	print_cpu_set("all CPUs", &opts.all);
	print_cpu_set("red CPUs", &opts.red);
	print_cpu_set("black CPUs", &opts.black);
	printf("mode: %s\n", opts.separated ? "separated" : "unified");

	if (!strcmp(cmd, "test"))
		return self_test(&opts) ? 1 : 0;
	if (!strcmp(cmd, "black") || !strcmp(cmd, "xdp"))
		return load_xdp(ifname, 0, &opts, &stats_fd, &cpu_stats_fd) ? 1 : 0;
	if (!strcmp(cmd, "red"))
		return load_xdp(ifname, 1, &opts, &stats_fd, &cpu_stats_fd) ? 1 : 0;

	usage(argv[0]);
	return 1;
}
