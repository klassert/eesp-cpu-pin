# eesp_cpu_pin - XDP RSS++ steering for the EESP forwarding gateway

The tool contains two XDP programs in one BPF object:

- **black** (`eesp_black_xdp`, attached to the black/encrypted interface):
  parses the EESP or ESP header (including UDP encapsulated ESP) and
  steers by a jhash of `(daddr, SPI, proto, session id)` to a black CPU.
  A static `session_map` can override the mapping; otherwise the hash
  selects the CPU in the black CPU pool.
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

The SA key -> black CPU mapping is static.  It can be set explicitly in
`session_map`; the default is `jhash(daddr, SPI, proto, session id) %
nr_black_pool`.  The destination address is part of the xfrm state
lookup; the source address is not, so it is deliberately not hashed
(an existing SA may see more than one source address).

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
- `black <ifname>` attaches the black program (EESP and ESP).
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

## Dynamic RSS++ (red side)

The `red` command runs a userspace controller by default.  The XDP program
inserts each new flow into `flow_map` and counts its packets; every
`--rss-interval` (default 1000 ms) the controller samples the per-CPU packet
rates from the `stats` map.  If the difference between the busiest and the
least busy CPU in the red pool exceeds `--rss-threshold` (default 5 pps), it
moves the busiest movable flow from the hot CPU to the cold CPU by updating
`flow_map` (with a 2 s per-flow minimum dwell time).

Use `--no-rss` for the static hash-only variant and `--rss-interval` /
`--rss-threshold` to tune the controller.  A quick validation run on the
build server moved a single 194 pps flow from CPU 0 to CPU 1 in the
`--red-cpus 0-3` pool.
