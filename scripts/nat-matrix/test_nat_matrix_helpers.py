#!/usr/bin/env python3
"""Offline unit tests for the Phase 4 NAT-matrix harness helpers (runs anywhere)."""

from __future__ import annotations

import ipaddress
import socket
import contextlib
import io
import struct
import threading
import time
import unittest
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import dns64_responder  # noqa: E402
import run_nat_matrix  # noqa: E402
import udp_probe  # noqa: E402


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


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestUdpProbe(unittest.TestCase):
    def _start_server(self, port: int, *, drop_first: int = 0, lifetime_s: float = 5.0) -> None:
        bound = threading.Event()

        def target() -> None:
            with contextlib.redirect_stdout(io.StringIO()):
                udp_probe.run_server(
                    "127.0.0.1", port, ipv6=False, lifetime_s=lifetime_s, drop_first=drop_first, on_ready=bound.set
                )

        threading.Thread(target=target, daemon=True).start()
        self.assertTrue(bound.wait(2.0), "probe server did not bind")

    def test_match_reply_accepts_only_matching_token_and_source(self) -> None:
        reply = udp_probe.encode_reply("n:0", ("10.0.0.2", 40000))
        src = ("198.52.1.10", 41011)
        self.assertEqual(udp_probe.match_reply(reply, src, "n:0", "198.52.1.10", 41011), ("10.0.0.2", 40000))
        # Late duplicate for an earlier target, or a reply from a different responder.
        self.assertIsNone(udp_probe.match_reply(reply, src, "n:1", "198.52.1.10", 41011))
        self.assertIsNone(udp_probe.match_reply(reply, ("198.52.2.10", 41011), "n:0", "198.52.1.10", 41011))
        self.assertIsNone(udp_probe.match_reply(reply, src, "n:0", "198.52.1.10", 41012))
        self.assertIsNone(udp_probe.match_reply(b"not json", src, "n:0", "198.52.1.10", 41011))
        self.assertIsNone(udp_probe.match_reply(b"[1, 2]", src, "n:0", "198.52.1.10", 41011))

    def test_match_reply_normalises_ipv6_source(self) -> None:
        reply = udp_probe.encode_reply("n:0", ("3fff:10:1::2", 40000, 0, 0))
        src = ("3fff:100:1:0::10", 41041, 0, 0)
        self.assertEqual(udp_probe.match_reply(reply, src, "n:0", "3fff:100:1::10", 41041), ("3fff:10:1::2", 40000))

    def test_tokens_are_distinct_per_target(self) -> None:
        self.assertNotEqual(udp_probe.make_token("abc", 0), udp_probe.make_token("abc", 1))

    def test_client_retransmits_through_loss_from_one_socket(self) -> None:
        p1, p2, local = _free_udp_port(), _free_udp_port(), _free_udp_port()
        self._start_server(p1, drop_first=2)
        self._start_server(p2, drop_first=1)
        obs = udp_probe.run_client(
            [("127.0.0.1", p1), ("127.0.0.1", p2)],
            ipv6=False,
            local_port=local,
            tries=5,
            per_try_timeout_s=0.2,
            nonce="t",
        )
        # Both targets observed the same client socket (mapping checks stay meaningful).
        self.assertEqual(obs, [("127.0.0.1", local), ("127.0.0.1", local)])

    def test_client_ignores_stale_reply_for_previous_target(self) -> None:
        p1, p2, local = _free_udp_port(), _free_udp_port(), _free_udp_port()
        self._start_server(p1)
        self._start_server(p2)
        # A reply carrying target 0's token arriving from target 1 must not satisfy target 1.
        stale = udp_probe.encode_reply("t:0", ("1.2.3.4", 1))
        self.assertIsNone(udp_probe.match_reply(stale, ("127.0.0.1", p2), "t:1", "127.0.0.1", p2))
        obs = udp_probe.run_client(
            [("127.0.0.1", p1), ("127.0.0.1", p2)],
            ipv6=False,
            local_port=local,
            tries=2,
            per_try_timeout_s=0.3,
            nonce="t",
        )
        self.assertEqual([port for _, port in obs], [local, local])

    def test_client_times_out_with_bounded_wall_time(self) -> None:
        dead, local = _free_udp_port(), _free_udp_port()
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            udp_probe.run_client(
                [("127.0.0.1", dead)], ipv6=False, local_port=local, tries=3, per_try_timeout_s=0.1, nonce="t"
            )
        self.assertLess(time.monotonic() - start, 2.0)


if __name__ == "__main__":
    unittest.main()
