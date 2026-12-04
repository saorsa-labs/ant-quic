#!/usr/bin/env python3
"""Minimal RFC 7050 DNS64 responder for the Phase 4 Linux netns NAT-matrix harness.

Listens on an IPv6 UDP socket (default [3fff:10:6::1]:53) inside the NAT64
gateway namespace and answers AAAA queries for ``ipv4only.arpa`` with the
synthesized Well-Known Prefix (64:ff9b::/96) records 64:ff9b::192.0.0.170 and
64:ff9b::192.0.0.171. All other queries return NXDOMAIN immediately so local
resolvers never stall waiting on unreachable host DNS.
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import struct
import sys

WKP_IPS = (
    ipaddress.IPv6Address("64:ff9b::192.0.0.170").packed,
    ipaddress.IPv6Address("64:ff9b::192.0.0.171").packed,
)


def parse_qname(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    pos = offset
    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            return ".".join(labels).lower(), pos + 1
        if (length & 0xC0) != 0:
            raise ValueError("unexpected compression pointer in question")
        pos += 1
        if pos + length > len(packet):
            raise ValueError("truncated label")
        labels.append(packet[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    raise ValueError("unterminated qname")


def build_response(query: bytes) -> bytes | None:
    if len(query) < 12:
        return None
    txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", query[:12])
    if qdcount < 1:
        return None
    try:
        qname, next_off = parse_qname(query, 12)
    except ValueError:
        return None
    if next_off + 4 > len(query):
        return None
    qtype, qclass = struct.unpack("!HH", query[next_off : next_off + 4])
    question = query[12 : next_off + 4]
    rd = flags & 0x0100

    # Type 28 = AAAA, Class 1 = IN
    if qname == "ipv4only.arpa" and qtype == 28 and qclass == 1:
        resp_flags = 0x8400 | rd  # QR=1, AA=1, RCODE=0
        header = struct.pack("!HHHHHH", txid, resp_flags, 1, len(WKP_IPS), 0, 0)
        answers = bytearray()
        for packed_ip in WKP_IPS:
            # Name pointer to offset 12 (0xC00C), TYPE=AAAA(28), CLASS=IN(1), TTL=60, RDLEN=16
            answers.extend(struct.pack("!HHHIH", 0xC00C, 28, 1, 60, 16))
            answers.extend(packed_ip)
        return header + question + bytes(answers)

    # Empty NOERROR for non-AAAA ipv4only.arpa, NXDOMAIN for everything else.
    rcode = 0 if qname == "ipv4only.arpa" else 3
    resp_flags = 0x8400 | rd | rcode
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0)
    return header + question


def main() -> int:
    parser = argparse.ArgumentParser(description="Minimal RFC 7050 DNS64 responder")
    parser.add_argument("--bind", default="3fff:10:6::1", help="IPv6 address to bind")
    parser.add_argument("--port", type=int, default=53, help="UDP port to bind")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.bind, args.port))
    print(f"dns64-ready [{args.bind}]:{args.port}", flush=True)

    while True:
        data, addr = sock.recvfrom(4096)
        resp = build_response(data)
        if resp is not None:
            sock.sendto(resp, addr)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
