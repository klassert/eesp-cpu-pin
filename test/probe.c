// SPDX-License-Identifier: GPL-2.0
/*
 * probe - test helper for eesp_cpu_pin.
 *
 * usage: probe <ifname> [seconds]
 *
 * It attaches the probe program to the ingress path of the device and
 * prints the packets per CPU every second.
 */
#include <errno.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

int main(int argc, char **argv)
{
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct bpf_map *map;
	LIBBPF_OPTS(bpf_tc_hook, hook, .sz = sizeof(hook),
		    .ifindex = if_nametoindex(argv[1]),
		    .attach_point = BPF_TC_INGRESS);
	LIBBPF_OPTS(bpf_tc_opts, opts, .sz = sizeof(opts),
		    .handle = 1, .priority = 1);
	LIBBPF_OPTS(bpf_tc_opts, del_opts, .sz = sizeof(del_opts),
		    .handle = 1, .priority = 1);
	int seconds = argc > 2 ? atoi(argv[2]) : 10;
	int err;

	obj = bpf_object__open_file("probe.bpf.o", NULL);
	err = libbpf_get_error(obj);
	if (err) {
		fprintf(stderr, "open: %s\n", strerror(-err));
		return 1;
	}
	if (bpf_object__load(obj)) {
		fprintf(stderr, "load failed\n");
		return 1;
	}

	prog = bpf_object__find_program_by_name(obj, "probe");
	map = bpf_object__find_map_by_name(obj, "cpu_stats");
	opts.prog_fd = bpf_program__fd(prog);

	err = bpf_tc_hook_create(&hook);
	if (err && err != -EEXIST) {
		fprintf(stderr, "hook: %s\n", strerror(-err));
		return 1;
	}
	err = bpf_tc_attach(&hook, &opts);
	if (err) {
		fprintf(stderr, "attach: %s\n", strerror(-err));
		return 1;
	}

	printf("probe attached to %s\n", argv[1]);
	fflush(stdout);

	for (int i = 0; i < seconds; i++) {
		struct timespec ts = { .tv_sec = 1 };
		unsigned long long v = 0;

		nanosleep(&ts, NULL);
		printf("  cpu counters:");
		for (unsigned int cpu = 0; cpu < 64; cpu++) {
			v = 0;
			bpf_map_lookup_elem(bpf_map__fd(map), &cpu, &v);
			if (v)
				printf(" cpu%u=%llu", cpu, v);
		}
		printf("\n");
		fflush(stdout);
	}

	bpf_tc_detach(&hook, &del_opts);
	return 0;
}
