#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# gen_pcap.py - Deterministic mixed-protocol capture for the perf baseline
#
# Every flow gets its own client IP and source port, so the flow table sees
# N distinct TCP flows plus N DNS exchanges. Three packets per flow:
#   TCP client -> server : HTTP request
#   TCP server -> client : HTTP response
#   UDP  client -> server : DNS query
#
# Usage: gen_pcap.py <flows> <output.pcap>
#
# Deterministic on purpose: the same arguments produce a byte-identical
# file, so a throughput number is comparable across runs.

import struct
import sys

ETH_SRC = bytes.fromhex("001122334455")
ETH_DST = bytes.fromhex("66778899aabb")
SERVER_IP = bytes([10, 9, 9, 9])

HTTP_REQ = (b"GET /index.html HTTP/1.1\r\n"
            b"Host: example.test\r\n"
            b"User-Agent: perf-baseline\r\n\r\n")
HTTP_RESP = (b"HTTP/1.1 200 OK\r\n"
             b"Content-Type: text/html\r\n"
             b"Content-Length: 5\r\n\r\nhello")


def eth_ipv4_tcp(src_ip, dst_ip, sport, dport, payload, seq=1):
    eth = ETH_SRC + ETH_DST + b"\x08\x00"
    total = 20 + 20 + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0,
                     src_ip, dst_ip)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, 0x18,
                      8192, 0, 0)
    return eth + ip + tcp + payload


def eth_ipv4_udp(src_ip, dst_ip, sport, dport, payload):
    eth = ETH_SRC + ETH_DST + b"\x08\x00"
    total = 20 + 8 + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 17, 0,
                     src_ip, dst_ip)
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return eth + ip + udp + payload


def dns_query(qid):
    msg = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in "example.test".split("."):
        msg += bytes([len(label)]) + label.encode()
    return msg + b"\x00" + struct.pack("!HH", 1, 1)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: gen_pcap.py <flows> <output.pcap>")

    flows = int(sys.argv[1])
    out = sys.argv[2]
    if flows <= 0:
        raise SystemExit("flows must be positive")

    ts = 1700000000
    with open(out, "wb") as fp:
        # classic pcap, little endian, microsecond stamps, Ethernet
        fp.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(flows):
            client_ip = bytes([10, (i >> 16) & 0xFF, (i >> 8) & 0xFF, i & 0xFF])
            sport = 1024 + (i % 64000)
            packets = (
                eth_ipv4_tcp(client_ip, SERVER_IP, sport, 80, HTTP_REQ, 1),
                eth_ipv4_tcp(SERVER_IP, client_ip, 80, sport, HTTP_RESP, 1),
                eth_ipv4_udp(client_ip, SERVER_IP, sport, 53,
                             dns_query(i & 0xFFFF)),
            )
            for pkt in packets:
                fp.write(struct.pack("<IIII", ts, 0, len(pkt), len(pkt)))
                fp.write(pkt)
                ts += 1

    print(f"wrote {out}: {flows} flows, {flows * 3} packets")


if __name__ == "__main__":
    main()
