#!/usr/bin/env python3
"""Offline unit tests for the Phase 4 NAT-matrix harness helpers (runs anywhere)."""

from __future__ import annotations

import ipaddress
import io
import os
import socket
import struct
import subprocess
import threading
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


class TestUdpProbe(unittest.TestCase):
    def _start_thread(self, target, stop: threading.Event) -> None:
        thread = threading.Thread(target=target, daemon=True)
        thread.start()

        def stop_and_join() -> None:
            stop.set()
            thread.join(5.0)
            self.assertFalse(thread.is_alive(), "probe test thread did not stop")

        self.addCleanup(stop_and_join)

    def _start_server(self, *, drop_first: int = 0) -> int:
        ready: list[int] = []
        bound = threading.Event()
        stop = threading.Event()

        def on_ready(port: int) -> None:
            ready.append(port)
            bound.set()

        def target() -> None:
            udp_probe.run_server(
                "127.0.0.1",
                0,
                ipv6=False,
                lifetime_s=30.0,
                drop_first=drop_first,
                on_ready=on_ready,
                out=io.StringIO(),
                stop=stop,
            )

        self._start_thread(target, stop)
        self.assertTrue(bound.wait(5.0), "probe server did not bind")
        return ready[0]

    def _start_stale_then_real_responder(self, stale_token: str) -> int:
        stop = threading.Event()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        impostor = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        self.addCleanup(impostor.close)
        sock.bind(("127.0.0.1", 0))
        impostor.bind(("127.0.0.1", 0))
        sock.settimeout(0.05)

        def target() -> None:
            while not stop.is_set():
                try:
                    data, addr = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                token = data.decode()
                sock.sendto(udp_probe.encode_reply(stale_token, ("1.2.3.4", 1)), addr)
                impostor.sendto(udp_probe.encode_reply(token, ("5.6.7.8", 2)), addr)
                sock.sendto(udp_probe.encode_reply(token, addr), addr)

        self._start_thread(target, stop)
        return sock.getsockname()[1]

    def test_match_reply_accepts_only_matching_token_and_source(self) -> None:
        reply = udp_probe.encode_reply("n:0", ("10.0.0.2", 40000))
        src = ("198.52.1.10", 41011)
        self.assertEqual(udp_probe.match_reply(reply, src, "n:0", "198.52.1.10", 41011), ("10.0.0.2", 40000))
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

    def test_server_reports_bound_port_and_writes_ready_to_out(self) -> None:
        out = io.StringIO()
        ports: list[int] = []
        udp_probe.run_server("127.0.0.1", 0, ipv6=False, lifetime_s=0.01, on_ready=ports.append, out=out)
        self.assertEqual(out.getvalue(), udp_probe.READY_LINE + "\n")
        self.assertEqual(len(ports), 1)
        self.assertGreater(ports[0], 0)

    def test_stop_on_eof_sets_stop_when_stream_closes(self) -> None:
        read_fd, write_fd = os.pipe()
        reader = os.fdopen(read_fd, "r")
        writer = os.fdopen(write_fd, "w")
        self.addCleanup(reader.close)
        self.addCleanup(lambda: writer.closed or writer.close())
        stop = threading.Event()
        watcher = udp_probe.stop_on_eof(reader, stop)
        writer.write("keepalive\n")
        writer.flush()
        self.assertFalse(stop.wait(0.1))
        writer.close()
        self.assertTrue(stop.wait(10.0), "stop was not set after stdin EOF")
        watcher.join(10.0)
        self.assertFalse(watcher.is_alive())

    def test_server_process_exits_promptly_when_stdin_closes(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-B", str(Path(udp_probe.__file__))]
            + ["server", "--bind", "127.0.0.1", "--port", "0", "--lifetime", "120", "--until-stdin-eof"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        def reap() -> None:
            if proc.poll() is None:
                proc.kill()
                proc.wait(10.0)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None and not stream.closed:
                    stream.close()

        self.addCleanup(reap)
        assert proc.stdout is not None and proc.stdin is not None
        self.assertEqual(proc.stdout.readline().strip(), udp_probe.READY_LINE)
        self.assertIsNone(proc.poll())
        proc.stdin.close()
        self.assertEqual(proc.wait(30.0), 0)

    def test_client_retransmits_through_loss_from_one_socket(self) -> None:
        p1 = self._start_server(drop_first=2)
        p2 = self._start_server(drop_first=1)
        obs = udp_probe.run_client(
            [("127.0.0.1", p1), ("127.0.0.1", p2)],
            ipv6=False,
            local_port=0,
            tries=5,
            per_try_timeout_s=0.2,
            nonce="t",
        )
        self.assertEqual([ip for ip, _ in obs], ["127.0.0.1", "127.0.0.1"])
        self.assertEqual(obs[0][1], obs[1][1])
        self.assertGreater(obs[0][1], 0)

    def test_client_ignores_stale_and_spoofed_replies(self) -> None:
        p1 = self._start_server()
        p2 = self._start_stale_then_real_responder(stale_token=udp_probe.make_token("t", 0))
        obs = udp_probe.run_client(
            [("127.0.0.1", p1), ("127.0.0.1", p2)],
            ipv6=False,
            local_port=0,
            tries=2,
            per_try_timeout_s=1.0,
            nonce="t",
        )
        self.assertEqual([ip for ip, _ in obs], ["127.0.0.1", "127.0.0.1"])
        self.assertEqual(obs[0][1], obs[1][1])
        self.assertGreater(obs[0][1], 0)

    def test_client_times_out_when_target_is_silent(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blackhole:
            blackhole.bind(("127.0.0.1", 0))
            with self.assertRaises(TimeoutError):
                udp_probe.run_client(
                    [("127.0.0.1", blackhole.getsockname()[1])],
                    ipv6=False,
                    local_port=0,
                    tries=3,
                    per_try_timeout_s=0.1,
                    nonce="t",
                )


if __name__ == "__main__":
    unittest.main()
