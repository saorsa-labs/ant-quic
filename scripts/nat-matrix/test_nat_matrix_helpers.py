#!/usr/bin/env python3
"""Offline unit tests for the Phase 4 NAT-matrix harness helpers (runs anywhere)."""

from __future__ import annotations

import ipaddress
import io
import os
import re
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


class TestT8TraceHelpers(unittest.TestCase):
    def test_parse_nft_counters_by_comment(self) -> None:
        sample = """
        table ip t8trace {
            chain pre {
                iifname "wan0" ip saddr 198.52.3.10 meta l4proto udp counter packets 12 bytes 3400 comment "ra_wan0_in_from_relay"
                iifname "lan0" ip daddr 198.52.3.10 meta l4proto udp counter packets 0 bytes 0 comment "ra_lan0_in_to_relay"
                ip saddr 1.2.3.4 counter packets 5 bytes 50
            }
        }
        """
        self.assertEqual(
            run_nat_matrix.parse_nft_counters_by_comment(sample),
            {
                "ra_wan0_in_from_relay": {"packets": 12, "bytes": 3400},
                "ra_lan0_in_to_relay": {"packets": 0, "bytes": 0},
            },
        )

    def test_env_prefix(self) -> None:
        self.assertEqual(run_nat_matrix.env_prefix(None), [])
        self.assertEqual(run_nat_matrix.env_prefix({}), [])
        self.assertEqual(
            run_nat_matrix.env_prefix({"RUST_LOG": run_nat_matrix.T8_TRACE_RUST_LOG}),
            ["env", "RUST_LOG=info,ant_quic::connection=trace,ant_quic::masque=debug"],
        )

    def test_stage3_loss_sides(self) -> None:
        self.assertEqual(run_nat_matrix.stage3_loss_sides("both"), ("a", "b"))
        self.assertEqual(run_nat_matrix.stage3_loss_sides("ab"), ("a",))
        self.assertEqual(run_nat_matrix.stage3_loss_sides("ba"), ("b",))
        with self.assertRaises(ValueError):
            run_nat_matrix.stage3_loss_sides("x")

    def test_direct_gate_ruleset_default_is_unchanged(self) -> None:
        expected_block = (
            "flush ruleset\n"
            "table ip direct_gate {\n"
            "    chain forward {\n"
            "        type filter hook forward priority 0; policy accept;\n"
            '        ip saddr 198.52.4.10 ip daddr 198.52.5.10 counter drop comment "direct_ab_block"\n'
            '        ip saddr 198.52.5.10 ip daddr 198.52.4.10 counter drop comment "direct_ba_block"\n'
            "    }\n"
            "}\n"
        )
        got = run_nat_matrix.t8_direct_gate_ruleset(
            "198.52.4.10", "198.52.5.10", blocked=True, preserve_other_tables=False
        )
        self.assertEqual(got, expected_block)
        allow = run_nat_matrix.t8_direct_gate_ruleset(
            "198.52.4.10", "198.52.5.10", blocked=False, preserve_other_tables=False
        )
        self.assertEqual(
            allow,
            expected_block.replace("counter drop", "counter accept").replace("_block", "_allow"),
        )

    def test_direct_gate_ruleset_preserving_trace_table(self) -> None:
        got = run_nat_matrix.t8_direct_gate_ruleset(
            "198.52.4.10", "198.52.5.10", blocked=True, preserve_other_tables=True
        )
        self.assertNotIn("flush ruleset", got)
        self.assertTrue(got.startswith("table ip direct_gate {}\ndelete table ip direct_gate\ntable ip direct_gate {\n"))

    def test_router_trace_ruleset_covers_both_ifaces_and_directions(self) -> None:
        rs = run_nat_matrix.t8_router_trace_ruleset("rb", {"relay": "198.52.3.10", "a": "198.52.4.10"})
        self.assertIn("type filter hook prerouting priority -300; policy accept;", rs)
        self.assertIn("type filter hook postrouting priority 300; policy accept;", rs)
        for label, ip in (("relay", "198.52.3.10"), ("a", "198.52.4.10")):
            self.assertIn(f'iifname "wan0" ip saddr {ip} meta l4proto udp counter comment "rb_wan0_in_from_{label}"', rs)
            self.assertIn(f'iifname "lan0" ip daddr {ip} meta l4proto udp counter comment "rb_lan0_in_to_{label}"', rs)
            self.assertIn(f'oifname "wan0" ip daddr {ip} meta l4proto udp counter comment "rb_wan0_out_to_{label}"', rs)
            self.assertIn(f'oifname "lan0" ip saddr {ip} meta l4proto udp counter comment "rb_lan0_out_from_{label}"', rs)
        self.assertEqual(rs.count("{"), rs.count("}"))
        self.assertNotIn("flush", rs)

    def test_wan_trace_ruleset_counts_each_pair_both_ways(self) -> None:
        hosts = {"relay": "198.52.3.10", "a": "198.52.4.10", "b": "198.52.5.10"}
        rs = run_nat_matrix.t8_wan_trace_ruleset(hosts, [("relay", "a"), ("relay", "b")])
        self.assertIn("chain t8fwd {", rs)
        self.assertNotIn("chain fwd {", rs)
        self.assertIn("type filter hook forward priority -10; policy accept;", rs)
        for src, dst in (("relay", "a"), ("a", "relay"), ("relay", "b"), ("b", "relay")):
            self.assertIn(
                f'ip saddr {hosts[src]} ip daddr {hosts[dst]} meta l4proto udp counter comment "wan_{src}_to_{dst}"', rs
            )
        self.assertEqual(rs.count("counter"), 4)
        self.assertNotIn("flush", rs)

    def test_generated_nft_rulesets_avoid_keywords_and_balance_braces(self) -> None:
        # Bare nftables lexer keywords that cannot be used unquoted as table/chain identifiers.
        nft_keywords = {
            "fwd",
            "ip",
            "ip6",
            "inet",
            "arp",
            "bridge",
            "netdev",
            "table",
            "chain",
            "set",
            "map",
            "flowtable",
            "type",
            "hook",
            "priority",
            "policy",
            "counter",
            "drop",
            "accept",
            "reject",
            "return",
            "jump",
            "goto",
            "continue",
            "queue",
            "meta",
            "ct",
            "udp",
            "tcp",
            "icmp",
            "snat",
            "dnat",
            "masquerade",
            "redirect",
            "comment",
            "flush",
            "add",
            "delete",
            "insert",
            "replace",
            "list",
            "reset",
            "rule",
            "ruleset",
            "iif",
            "oif",
            "iifname",
            "oifname",
            "saddr",
            "daddr",
            "sport",
            "dport",
            "l4proto",
            "last",
        }
        trace_rulesets = [
            run_nat_matrix.t8_router_trace_ruleset("ra", {"relay": "198.52.3.10", "b": "198.52.5.10"}),
            run_nat_matrix.t8_wan_trace_ruleset(
                {"relay": "198.52.3.10", "a": "198.52.4.10", "b": "198.52.5.10"},
                [("relay", "a"), ("relay", "b"), ("a", "b")],
            ),
        ]
        all_rulesets = trace_rulesets + [
            run_nat_matrix.t8_direct_gate_ruleset("198.52.4.10", "198.52.5.10", blocked=True, preserve_other_tables=True),
            run_nat_matrix.t8_direct_gate_ruleset("198.52.4.10", "198.52.5.10", blocked=False, preserve_other_tables=True),
            run_nat_matrix.t8_direct_gate_ruleset("198.52.4.10", "198.52.5.10", blocked=True, preserve_other_tables=False),
        ]

        for rs in all_rulesets:
            depth = 0
            for ch in rs:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    self.assertGreaterEqual(depth, 0, f"unbalanced closing brace in:\n{rs}")
            self.assertEqual(depth, 0, f"unbalanced braces in:\n{rs}")

            tables = re.findall(r"^\s*(?:delete\s+)?table\s+\S+\s+(\S+)", rs, flags=re.MULTILINE)
            chains = re.findall(r"^\s*chain\s+(\S+)\s*\{", rs, flags=re.MULTILINE)
            self.assertTrue(tables, f"expected at least one table in:\n{rs}")
            self.assertTrue(chains, f"expected at least one chain in:\n{rs}")
            for name in tables + chains:
                self.assertNotIn(name, nft_keywords, f"bare nft keyword {name!r} used as identifier in:\n{rs}")
                self.assertRegex(name, r"^[A-Za-z_][A-Za-z0-9_]*$")

        verdict_re = re.compile(r"\b(drop|accept|reject|return|jump|goto|stolen|queue)\b")
        for rs in trace_rulesets:
            for line in rs.splitlines():
                stripped = line.strip()
                if "counter" in stripped:
                    self.assertIsNone(verdict_re.search(stripped), f"trace rule must not carry verdict: {stripped}")
                    self.assertRegex(stripped, r'comment "[^"]+"$')

    def test_stop_bg_tolerates_permission_and_process_lookup_errors(self) -> None:
        class FakeProc:
            def __init__(self, *, send_exc=None, term_exc=None, kill_exc=None, wait_excs=None) -> None:
                self._send_exc = send_exc
                self._term_exc = term_exc
                self._kill_exc = kill_exc
                self._wait_excs = list(wait_excs or [])

            def poll(self):
                return None

            def send_signal(self, _sig) -> None:
                if self._send_exc is not None:
                    raise self._send_exc

            def terminate(self) -> None:
                if self._term_exc is not None:
                    raise self._term_exc

            def kill(self) -> None:
                if self._kill_exc is not None:
                    raise self._kill_exc

            def wait(self, timeout=None) -> int:
                if self._wait_excs:
                    exc = self._wait_excs.pop(0)
                    if exc is not None:
                        raise exc
                return 0

        for exc_cls in (PermissionError, ProcessLookupError):
            run_nat_matrix.NetnsLab.stop_bg(FakeProc(send_exc=exc_cls()))
            run_nat_matrix.NetnsLab.stop_bg(
                FakeProc(wait_excs=[subprocess.TimeoutExpired("cmd", 5.0)], term_exc=exc_cls())
            )
            run_nat_matrix.NetnsLab.stop_bg(
                FakeProc(
                    wait_excs=[subprocess.TimeoutExpired("cmd", 5.0), subprocess.TimeoutExpired("cmd", 2.0)],
                    kill_exc=exc_cls(),
                )
            )

    def test_t8_options_default_matches_legacy_netem(self) -> None:
        opts = run_nat_matrix.T8Options()
        self.assertFalse(opts.trace)
        self.assertEqual(opts.loss_pct, 0.5)
        self.assertEqual(opts.stage3_loss_pct, 0.0)
        self.assertEqual(opts.stage3_loss_dir, "both")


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
