# eesp_cpu_pin - XDP RSS++ steering for the EESP forwarding gateway

The tool contains two XDP programs in one BPF object:

- **black** (`eesp_black_xdp`, attached to the black/encrypted interface):
  parses the EESP or ESP header (including UDP encapsulated ESP) and
  steers by a jhash of `(daddr, SPI, proto, session id)` to a black CPU.
  The first packet inserts the key into `session_map`; the controller can
  move the entry between black CPUs.  Pinned entries (the pinned flag in
  the value) are left alone.
- **red** (`eesp_red_xdp`, attached to the red/plaintext interface):
  parses the inner IPv4/IPv6 flow (TCP, UDP, ICMP and SCTP) and steers by
  the flow key to a red CPU.  A `flow_map` override can be populated by a
  controller; otherwise the flow is hashed with jhash over the inner flow
  key.

Both programs use `bpf_redirect_map()` and a `BPF_MAP_TYPE_CPUMAP`, so the
packet is processed on the selected CPU from the start.  RPS/RFS must be
off or consistent with the redirect.

## CPU pools

The CPUs can be split into a red pool and a black pool:

- red pool: receives red traffic; handles the inner flow, encryption and
  black transmit on the same CPU;
- black pool: receives EESP traffic; handles decryption, routing and red
  transmit on the same CPU.

`--mode separated` enables the pools, `--mode unified` makes both
programs use all online CPUs (the comparison baseline).  Pool membership
is static per run and should only be changed conservatively (drain and
reload).

The SA key -> black CPU mapping lives in `session_map`.  The first packet
hashes `(daddr, SPI, proto, session id) % nr_black_pool` and inserts the
entry; entries can be moved by the controller.  The destination address
is part of the xfrm state lookup; the source address is not, so it is
deliberately not hashed (an existing SA may see more than one source
address).

## Black side protocols

- **EESP**: `(daddr, SPI, EESP, session id)`; the session id is the
  Sub-SA ID.
- **ESP**: `(daddr, SPI, ESP, 0)`; there is no session id.
- **UDP encapsulated ESP** (NAT-T, RFC 3948): port 4500, a zero non-ESP
  marker and then the ESP header; a non-zero marker is IKE and is
  ignored.
- IPv4 and IPv6 (with VLAN tags and IPv6 extension headers) are parsed.
  Non-first fragments are passed to the stack; they do not carry an
  EESP/ESP header.

## Usage

```
eesp_cpu_pin [--mode separated|unified] \
             [--red-cpus LIST] [--black-cpus LIST] \
             <test|black|red|xdp> <ifname>
```

- `test <ifname>` runs the BPF self test (black and red programs, pools,
  map overrides, ignored packets).
- `black <ifname>` attaches the black program (EESP and ESP) and runs the
  dynamic controller by default.
- `red <ifname>` attaches the red program (inner flows).
- `xdp <ifname>` is an alias for `black`.

Examples:

```
./eesp_cpu_pin --red-cpus 0-7 --black-cpus 8-15 test lo
./eesp_cpu_pin --red-cpus 0-7 --black-cpus 8-15 black eth0
./eesp_cpu_pin --red-cpus 0-7 --black-cpus 8-15 red eth1
./eesp_cpu_pin --mode unified test lo
```

`LIST` is a cpulist (`0-3` or `0,2,4-7`).  Defaults: all online CPUs for
both pools.

## Limitations

- No per-Sub-SA key derivation (SSKDF) yet; do not enable multiple
  per-CPU Sub SAs on the same SA until that is implemented.
- The red parser handles basic IPv6 extension headers and treats
  fragmented packets as L3-only; ICMP error payloads are not parsed
  beyond type/code/id.
- The black `session_map` key is `(daddr, SPI, proto, session id)`; the
  ingress interface is not part of the key.

## Dynamic RSS++

The `red`, `black` and `daemon` commands run a userspace controller by
default.  The XDP programs insert each new red flow into `flow_map` and
each new black SA key into `session_map`, and count its packets.  Every
`--rss-interval` (default 1000 ms) the controller samples the per-CPU
packet rates from the `stats` map.  If the difference between the busiest
and the least busy CPU in the pool exceeds `--rss-threshold` (default
5 pps), it moves the busiest movable entry from the hot CPU to the cold
CPU by updating the map (with a 2 s per-entry minimum dwell time).

On the black side the unit is a `(SA, session id)` Sub-SA for EESP and the
whole SA for ESP (ESP has no session id).  Moving a black entry is safe
now: the kernel keeps one sub state per session id, shared and locked, so
the replay window and sequence number space stay with the entry.

## SA lifecycle sync and map lifecycle

In daemon mode the black `session_map` follows the kernel's XFRM state
table: at startup the daemon dumps the installed SAs (`XFRM_MSG_GETSA`),
subscribes to the SA and expire notifications, and creates/removes the
session entries when SAs are added, updated, deleted or hard expired.
Entries for SAs that disappeared while the daemon was down are removed
at startup (pinned entries are kept).  The EESP `sub-sa` range reported
by the kernel is used to pre-create the session ids.

Dynamic `flow_map` and `session_map` entries have a `last_seen` time
stamp updated per packet.  Every `map_gc_interval` seconds the daemon
removes unpinned entries that have been idle for longer than `map_ttl`
seconds, so the maps do not fill with stale flows/sessions.

Keys include the ingress interface (`ifindex`) for namespace isolation;
the XFRM mark/if_id are not visible in XDP.  The CPU hash itself is
unchanged.

## Pool rebalancing

With `rebalance = yes` in `[pools]` the daemon also resizes the red and
black pools from the per-CPU load in `/proc/stat`: every
`load_interval_ms` it compares the average busy percentage of the two
pools and, if the difference exceeds `load_threshold` percent and
`load_dwell` seconds have passed since the last move, it moves the least
busy CPU of the cooler pool to the hotter one.  A pool never drops below
`min_cpus` CPUs.  The CPU maps are updated live and the dynamic flow and
session entries are cleared to rehash into the new pools.  This requires
`mode = separated` and both interfaces configured.  The pool change is
in memory only; the config file remains the base for the next reload.

Use `--no-rss` for the static hash-only variant and `--rss-interval` /
`--rss-threshold` to tune the controller.  A quick validation run on the
build server moved a single 194 pps flow from CPU 0 to CPU 1 in the
`--red-cpus 0-3` pool.

## Daemon mode

	eesp_cpu_pin daemon [--foreground] <config>

The daemon owns both the red and the black interface.  It reads the
configuration from a file, can detach from the terminal (default), write a
pidfile and log to a file or to syslog.  A systemd unit is optional: with
`NOTIFY_SOCKET` in the environment the daemon sends `READY=1`/`WATCHDOG=1`
itself (no libsystemd dependency), and `--foreground` or `foreground = yes`
keeps it in the foreground for `Type=simple`.  See `eesp_cpu_pin.conf` and
`eesp_cpu_pin.service` for an example.

Config file sections and keys:

- `[daemon]`: `foreground`, `pidfile`, `logfile`, `log_level`
  (`debug|info|warn|error`), `stats_interval` (seconds), `map_ttl`,
  `map_gc_interval`, `pin_dir`, `metrics`, `user`
- `[interfaces]`: `red`, `black` (at least one)
- `[pools]`: `mode` (`separated|unified`), `red`, `black` (cpulists)
- `[rss]`: `enabled`, `interval_ms`, `threshold`

Signals:

- `SIGTERM`/`SIGINT`: detach the XDP programs, remove the pidfile, exit
- `SIGHUP`: reload the config file.  RSS settings, log level and stats
  interval are applied.  CPU pool and mode changes are applied live: the
  CPU list and cpumap entries are updated, `config_map` is switched, and
  the dynamic flow/session entries are dropped so the next packet hashes
  them into the new pool (pinned entries stay).  Interface changes still
  need a restart and are ignored with a warning.
- `SIGUSR1`: dump the packet counters now

Without `--foreground` (and without `NOTIFY_SOCKET`) the daemon double
forks, changes to `/` and redirects stdio to `/dev/null`; the log goes to
`logfile` if configured, otherwise to syslog.  In the foreground it logs to
stderr unless `logfile` is set.  The pidfile is locked with `flock`, so a
second instance fails to start.

## Pinning, metrics and privilege drop

`pin_dir` (requires a mounted bpffs) pins the BPF maps and the XDP links
in that directory.  A daemon crash/restart therefore keeps the XDP
programs attached and the map state (flow/session entries and counters)
intact; the restarted daemon opens the pinned links and reuses the pinned
maps.  A clean exit detaches the links and removes the pins.

`metrics` enables an HTTP metrics endpoint on a Unix socket (for
Prometheus scraping via a unix-socket proxy or `curl --unix-socket`):
`eesp_cpu_pin_mode_separated`, `eesp_cpu_pin_pool_cpus`,
`eesp_cpu_pin_map_entries`, `eesp_cpu_pin_packets{target_cpu,pool}` and
`eesp_cpu_pin_processed{cpu}`.

`user` drops the daemon to that user after all privileged setup,
retaining only `CAP_BPF` and `CAP_NET_ADMIN` for map updates, netlink and
reloads.  The metrics socket and pin directory are handed to the user.
