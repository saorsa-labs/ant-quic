#!/usr/bin/env python3
"""Offline unit tests for the Phase 4 NAT-matrix harness helpers (runs anywhere)."""

from __future__ import annotations

import ipaddress
import socket
import struct
import unittest
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import dns64_responder  # noqa: E402
import run_nat_matrix  # noqa: E402


def _build_dns_query(name: str, qtype: int = 28, qclass: int = 1, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, qclass)


class TestNatMatrixHelpers(unittest.TestCase):
    def test_parse_nft_counter_extracts_packets_and_bytes(self) -> None:
        sample = """
        table inet bh {
            chain forward {
                ip6 saddr 3fff:100:1::10 counter packets 7 bytes 8960 drop comment "v6_blackhole"
                ip saddr 198.52.1.10 counter packets 14 bytes 17200 accept comment "v4_fallback"
            }
        }
        """
        self.assertEqual(run_nat_matrix.parse_nft_counter(sample, "v6_blackhole"), (7, 8960))
        self.assertEqual(run_nat_matrix.parse_nft_counter(sample, "v4_fallback"), (14, 17200))
        self.assertEqual(run_nat_matrix.parse_nft_counter(sample, "missing"), (0, 0))

    def test_dns64_responder_answers_ipv4only_arpa_aaaa(self) -> None:
        query = _build_dns_query("ipv4only.arpa", qtype=28)
        resp = dns64_responder.build_response(query)
        self.assertIsNotNone(resp)
        assert resp is not None
        txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
        self.assertEqual(txid, 0x1234)
        self.assertEqual(flags & 0x000F, 0)  # NOERROR
        self.assertEqual(qdcount, 1)
        self.assertEqual(ancount, 2)
        self.assertIn(ipaddress.IPv6Address("64:ff9b::192.0.0.170").packed, resp)
        self.assertIn(ipaddress.IPv6Address("64:ff9b::192.0.0.171").packed, resp)

    def test_dns64_responder_nxdomain_for_other_domains(self) -> None:
        query = _build_dns_query("example.invalid", qtype=28)
        resp = dns64_responder.build_response(query)
        self.assertIsNotNone(resp)
        assert resp is not None
        _, flags, _, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
        self.assertEqual(flags & 0x000F, 3)  # NXDOMAIN
        self.assertEqual(ancount, 0)

    def test_all_nine_scenarios_registered(self) -> None:
        self.assertEqual(list(run_nat_matrix.SCENARIOS.keys()), [f"t{i}" for i in range(1, 10)])


if __name__ == "__main__":
    unittest.main()
