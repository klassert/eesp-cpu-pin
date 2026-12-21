#!/usr/bin/env python3
"""Send EESP test packets on an interface (raw ethernet frames)."""
import socket
import struct
import sys

IPPROTO_EESP = 49


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_packet(session_id, spi, payload=b"eesp-cpu-pin-test"):
    # EESP base header: optlen, one/version/reserved, session_id, spi
    eesp = struct.pack("!BBHI", 0x80, 0, session_id, spi)

    total_len = 20 + len(eesp) + len(payload)
    iph = struct.pack("!BBHHHBBH4s4s",
                      0x45, 0, total_len, 0x1234, 0, 64, IPPROTO_EESP, 0,
                      socket.inet_aton("192.168.77.1"),
                      socket.inet_aton("192.168.77.2"))
    csum = checksum(iph)
    iph = iph[:10] + struct.pack("!H", csum) + iph[12:]

    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + iph + eesp + payload


def main():
    iface = sys.argv[1]
    session_id = int(sys.argv[2], 0)
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    spi = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0xDEADBEEF

    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    pkt = build_packet(session_id, spi)
    for _ in range(count):
        s.send(pkt)
    print("sent %d packet(s) with session id 0x%04x on %s" %
          (count, session_id, iface))


if __name__ == "__main__":
    main()
