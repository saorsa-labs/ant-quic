#!/usr/bin/env python3
"""Automated Linux netns + nftables + tc netem 9-topology NAT-matrix harness.

Exercises real ant-quic nodes across 9 kernel-enforced NAT, stateful firewall,
dual-stack, MTU/netem, NAT64, migration, and roaming topologies with zero
dedicated STUN/TURN servers.
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class InfraError(RuntimeError):
    """Raised when Linux kernel/netns/nftables conformance fails (not a product bug)."""


class AssertionFailure(RuntimeError):
    """Raised when an ant-quic product invariant fails."""


def run_cmd(
    cmd: list[str],
    *,
    input_text: str | None = None,
    check: bool = True,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise InfraError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout.strip()}\nstderr: {proc.stderr.strip()}"
        )
    return proc


def sudo_cmd(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    if os.geteuid() != 0:
        cmd = ["sudo", "-n"] + cmd
    return run_cmd(cmd, **kwargs)


def netns_exec(ns: str, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return sudo_cmd(["ip", "netns", "exec", ns] + cmd, **kwargs)


def parse_nft_counter(nft_output: str, comment_or_token: str) -> tuple[int, int]:
    """Extract (packets, bytes) from nft list output on lines matching token."""
    total_pkts = 0
    total_bytes = 0
    pattern = re.compile(r"counter packets (\d+) bytes (\d+)")
    for line in nft_output.splitlines():
        if comment_or_token in line:
            match = pattern.search(line)
            if match:
                total_pkts += int(match.group(1))
                total_bytes += int(match.group(2))
    return total_pkts, total_bytes


def parse_nft_counters_by_comment(nft_output: str) -> dict[str, dict[str, int]]:
    """Map each commented counter rule to its {packets, bytes} (summed if a comment repeats)."""
    pattern = re.compile(r'counter packets (\d+) bytes (\d+).*comment "([^"]+)"')
    out: dict[str, dict[str, int]] = {}
    for line in nft_output.splitlines():
        match = pattern.search(line)
        if match:
            entry = out.setdefault(match.group(3), {"packets": 0, "bytes": 0})
            entry["packets"] += int(match.group(1))
            entry["bytes"] += int(match.group(2))
    return out


T8_TRACE_RUST_LOG = "info,ant_quic::connection=trace,ant_quic::masque=debug"
T8_RELAY_IP = "198.52.3.10"
T8_PCAP_SNAPLEN = 256
T8_PCAP_MAX_PACKETS = 200000


@dataclass
class T8Options:
    trace: bool = False
    loss_pct: float = 0.5
    stage3_loss_pct: float = 0.0
    stage3_loss_dir: str = "both"


T8_OPTIONS = T8Options()


def env_prefix(env: dict[str, str] | None) -> list[str]:
    """`env K=V ...` argv prefix; survives `sudo` env_reset and `ip netns exec`."""
    if not env:
        return []
    return ["env"] + [f"{k}={v}" for k, v in env.items()]


def stage3_loss_sides(direction: str) -> tuple[str, ...]:
    """Router sides whose wan0 egress gets Stage 3 loss: 'ab' = A->B (ra), 'ba' = B->A (rb)."""
    sides = {"both": ("a", "b"), "ab": ("a",), "ba": ("b",)}
    if direction not in sides:
        raise ValueError(f"unknown stage-3 loss direction: {direction!r}")
    return sides[direction]


def t8_direct_gate_ruleset(wan_a: str, wan_b: str, *, blocked: bool, preserve_other_tables: bool) -> str:
    verdict, suffix = ("drop", "block") if blocked else ("accept", "allow")
    head = (
        "table ip direct_gate {}\ndelete table ip direct_gate\n" if preserve_other_tables else "flush ruleset\n"
    )
    return head + textwrap.dedent(
        f"""\
        table ip direct_gate {{
            chain forward {{
                type filter hook forward priority 0; policy accept;
                ip saddr {wan_a} ip daddr {wan_b} counter {verdict} comment "direct_ab_{suffix}"
                ip saddr {wan_b} ip daddr {wan_a} counter {verdict} comment "direct_ba_{suffix}"
            }}
        }}
        """
    )


def t8_router_trace_ruleset(router: str, remotes: dict[str, str]) -> str:
    """Counters on a NAT router's wan0/lan0 in both directions, per remote public IPv4.

    prerouting (pre-NAT) sees wan0/lan0 ingress; postrouting (post-NAT) sees wan0/lan0
    egress. wan0 egress is counted before the netem qdisc, so a netem drop shows as
    `<r>_wan0_out_*` > the WAN core's matching counter.
    """
    rules_pre: list[str] = []
    rules_post: list[str] = []
    for label, ip in remotes.items():
        rules_pre.append(
            f'iifname "wan0" ip saddr {ip} meta l4proto udp counter comment "{router}_wan0_in_from_{label}"'
        )
        rules_pre.append(
            f'iifname "lan0" ip daddr {ip} meta l4proto udp counter comment "{router}_lan0_in_to_{label}"'
        )
        rules_post.append(
            f'oifname "wan0" ip daddr {ip} meta l4proto udp counter comment "{router}_wan0_out_to_{label}"'
        )
        rules_post.append(
            f'oifname "lan0" ip saddr {ip} meta l4proto udp counter comment "{router}_lan0_out_from_{label}"'
        )
    pre = "\n".join(f"        {r}" for r in rules_pre)
    post = "\n".join(f"        {r}" for r in rules_post)
    return (
        "table ip t8trace {\n"
        "    chain t8pre {\n"
        "        type filter hook prerouting priority -300; policy accept;\n"
        f"{pre}\n"
        "    }\n"
        "    chain t8post {\n"
        "        type filter hook postrouting priority 300; policy accept;\n"
        f"{post}\n"
        "    }\n"
        "}\n"
    )


def t8_wan_trace_ruleset(hosts: dict[str, str], pairs: list[tuple[str, str]]) -> str:
    """WAN-core forward counters (before the direct gate) for each pair, both directions."""
    rules: list[str] = []
    for x, y in pairs:
        for src, dst in ((x, y), (y, x)):
            rules.append(
                f"ip saddr {hosts[src]} ip daddr {hosts[dst]} meta l4proto udp counter "
                f'comment "wan_{src}_to_{dst}"'
            )
    body = "\n".join(f"        {r}" for r in rules)
    return (
        "table ip t8trace {\n"
        "    chain t8fwd {\n"
        "        type filter hook forward priority -10; policy accept;\n"
        f"{body}\n"
        "    }\n"
        "}\n"
    )


class NodeHandle:
    """Controls a single `nat-matrix-node` process running inside a Linux netns."""

    def __init__(
        self,
        name: str,
        ns: str,
        binary: Path,
        args: list[str],
        log_path: Path,
        env: dict[str, str] | None = None,
    ) -> None:
        self.name = name
        self.ns = ns
        self.log_path = log_path
        self._log_fp = open(log_path, "w", encoding="utf-8")
        prefix = ["sudo", "-n"] if os.geteuid() != 0 else []
        full_cmd = prefix + ["ip", "netns", "exec", ns] + env_prefix(env) + [str(binary)] + args
        self.proc = subprocess.Popen(
            full_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._log_fp,
            text=True,
            bufsize=1,
        )
        assert self.proc.stdout is not None and self.proc.stdin is not None
        try:
            ready_line = self._read_line(timeout=15.0)
            ready = json.loads(ready_line)
            if ready.get("event") != "ready":
                raise InfraError(f"node {name} failed to emit ready: {ready}")
        except Exception:
            self.stop()
            raise
        self.peer_id: str = ready["peer_id"]
        self.local_addr: str | None = ready.get("local_addr")

    def _read_line(self, timeout: float) -> str:
        import selectors

        assert self.proc.stdout is not None
        sel = selectors.DefaultSelector()
        sel.register(self.proc.stdout, selectors.EVENT_READ)
        try:
            events = sel.select(timeout=timeout)
            if not events:
                raise AssertionFailure(
                    f"timed out waiting {timeout}s for response from node {self.name}"
                )
            line = self.proc.stdout.readline()
            if not line:
                rc = self.proc.poll()
                raise InfraError(f"node {self.name} exited unexpectedly (rc={rc})")
            return line
        finally:
            sel.close()

    def call(self, payload: dict[str, Any], timeout: float = 35.0) -> dict[str, Any]:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        line = self._read_line(timeout=timeout)
        return json.loads(line)

    def info(self) -> dict[str, Any]:
        resp = self.call({"cmd": "info"})
        if not resp.get("ok"):
            raise AssertionFailure(f"node {self.name} info failed: {resp}")
        return resp

    def peer_stats(self, peer_id: str) -> dict[str, Any]:
        resp = self.call({"cmd": "peer_stats", "peer_id": peer_id})
        if not resp.get("ok"):
            raise AssertionFailure(f"node {self.name} peer_stats failed: {resp}")
        return resp

    def ping(self, peer_id: str, seq: int, timeout_ms: int = 5000) -> dict[str, Any]:
        return self.call(
            {"cmd": "send_ping", "peer_id": peer_id, "seq": seq, "timeout_ms": timeout_ms},
            timeout=(timeout_ms / 1000.0) + 5.0,
        )

    def stop(self) -> None:
        if self.proc.poll() is None:
            try:
                self.call({"cmd": "shutdown"}, timeout=5.0)
            except Exception:
                pass
            try:
                self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
        self._log_fp.close()


class NetnsLab:
    """Manages an isolated multi-namespace WAN + NAT/FW lab with guaranteed cleanup."""

    def __init__(self, scenario: str, binary: Path, artifacts_dir: Path) -> None:
        self.scenario = scenario
        self.binary = binary
        self.artifacts_dir = artifacts_dir
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.prefix = f"aqm{os.getpid()}_{scenario[:4]}"
        self.namespaces: list[str] = []
        self.nodes: list[NodeHandle] = []
        self.bg_procs: list[tuple[subprocess.Popen[Any], Any]] = []
        self.temp_dirs: list[Path] = []
        self._cleaned = False

    def ns(self, role: str) -> str:
        return f"{self.prefix}_{role}"

    def add_ns(self, role: str, *, resolv_nameserver: str = "127.0.0.1") -> str:
        name = self.ns(role)
        sudo_cmd(["ip", "netns", "add", name])
        self.namespaces.append(name)
        etc_dir = Path("/etc/netns") / name
        sudo_cmd(["mkdir", "-p", str(etc_dir)])
        sudo_cmd(
            ["tee", str(etc_dir / "resolv.conf")],
            input_text=f"nameserver {resolv_nameserver}\noptions timeout:1 attempts:1\n",
        )
        netns_exec(name, ["sysctl", "-q", "-w", "net.ipv6.conf.all.accept_dad=0"], check=False)
        netns_exec(name, ["sysctl", "-q", "-w", "net.ipv6.conf.default.accept_dad=0"], check=False)
        netns_exec(name, ["ip", "link", "set", "lo", "up"])
        return name

    def enable_forwarding(self, ns_name: str, *, ipv4: bool = True, ipv6: bool = True) -> None:
        if ipv4:
            netns_exec(ns_name, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
            netns_exec(ns_name, ["sysctl", "-q", "-w", "net.ipv4.conf.all.rp_filter=0"])
            netns_exec(ns_name, ["sysctl", "-q", "-w", "net.ipv4.conf.default.rp_filter=0"])
        if ipv6:
            netns_exec(ns_name, ["sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=1"])

    def link_veth(
        self,
        ns_a: str,
        if_a: str,
        ns_b: str,
        if_b: str,
        *,
        v4_a: str | None = None,
        v4_b: str | None = None,
        v6_a: str | None = None,
        v6_b: str | None = None,
        mtu: int = 1500,
        disable_tx_offload: bool = False,
    ) -> None:
        tmp_a = f"ta{os.getpid() % 10000}_{if_a}"[:15]
        tmp_b = f"tb{os.getpid() % 10000}_{if_b}"[:15]
        sudo_cmd(["ip", "link", "add", tmp_a, "type", "veth", "peer", "name", tmp_b])
        sudo_cmd(["ip", "link", "set", tmp_a, "netns", ns_a])
        sudo_cmd(["ip", "link", "set", tmp_b, "netns", ns_b])
        netns_exec(ns_a, ["ip", "link", "set", tmp_a, "name", if_a])
        netns_exec(ns_b, ["ip", "link", "set", tmp_b, "name", if_b])
        netns_exec(ns_a, ["ip", "link", "set", if_a, "mtu", str(mtu), "up"])
        netns_exec(ns_b, ["ip", "link", "set", if_b, "mtu", str(mtu), "up"])
        if disable_tx_offload:
            netns_exec(ns_a, ["ethtool", "-K", if_a, "tx", "off"], check=False)
            netns_exec(ns_b, ["ethtool", "-K", if_b, "tx", "off"], check=False)
        if v4_a:
            netns_exec(ns_a, ["ip", "-4", "addr", "add", v4_a, "dev", if_a])
        if v4_b:
            netns_exec(ns_b, ["ip", "-4", "addr", "add", v4_b, "dev", if_b])
        if v6_a:
            netns_exec(ns_a, ["ip", "-6", "addr", "add", v6_a, "dev", if_a, "nodad"])
        if v6_b:
            netns_exec(ns_b, ["ip", "-6", "addr", "add", v6_b, "dev", if_b, "nodad"])

    def add_netem(
        self, ns_name: str, dev: str, *, delay_ms: int = 10, jitter_ms: int = 2, loss_pct: float = 0.0
    ) -> None:
        cmd = ["tc", "qdisc", "replace", "dev", dev, "root", "netem", "delay", f"{delay_ms}ms"]
        if jitter_ms > 0:
            cmd.append(f"{jitter_ms}ms")
        if loss_pct > 0:
            cmd.extend(["loss", f"{loss_pct}%"])
        netns_exec(ns_name, cmd)

    def apply_nft(self, ns_name: str, ruleset: str) -> None:
        netns_exec(ns_name, ["nft", "-f", "-"], input_text=ruleset)

    def dump_nft(self, ns_name: str) -> str:
        return netns_exec(ns_name, ["nft", "list", "ruleset"]).stdout

    def start_node(
        self, name: str, ns_name: str, args: list[str], *, env: dict[str, str] | None = None
    ) -> NodeHandle:
        log_path = self.artifacts_dir / f"{self.scenario}_{name}.log"
        handle = NodeHandle(name, ns_name, self.binary, args, log_path, env=env)
        self.nodes.append(handle)
        return handle

    def start_pcap(self, name: str, ns_name: str, iface: str) -> tuple[subprocess.Popen[str], Path]:
        pcap_path = (self.artifacts_dir / f"{self.scenario}_{name}.pcap").resolve()
        log_path = self.artifacts_dir / f"{self.scenario}_{name}.tcpdump.log"
        fp = open(log_path, "w", encoding="utf-8")
        prefix = ["sudo", "-n"] if os.geteuid() != 0 else []
        cmd = [
            "tcpdump", "-i", iface, "-n", "-U", "-Z", "root",
            "-s", str(T8_PCAP_SNAPLEN), "-c", str(T8_PCAP_MAX_PACKETS), "-w", str(pcap_path), "udp",
        ]  # fmt: skip
        proc = subprocess.Popen(prefix + ["ip", "netns", "exec", ns_name] + cmd, stdout=fp, stderr=fp, text=True)
        self.bg_procs.append((proc, fp))
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if "listening on" in log_path.read_text(encoding="utf-8", errors="replace"):
                return proc, pcap_path
            if proc.poll() is not None:
                raise InfraError(f"tcpdump {name} exited early ({proc.returncode}); see {log_path}")
            time.sleep(0.05)
        raise InfraError(f"tcpdump {name} did not start listening; see {log_path}")

    @staticmethod
    def stop_bg(proc: subprocess.Popen[Any]) -> None:
        if proc.poll() is not None:
            return
        try:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=5.0)
        except (PermissionError, ProcessLookupError):
            return
        except subprocess.TimeoutExpired:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except (PermissionError, ProcessLookupError):
                return
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except (PermissionError, ProcessLookupError, subprocess.TimeoutExpired):
                    return

    def start_bg(
        self, name: str, ns_name: str, cmd: list[str], *, wait_line: str | None = None
    ) -> subprocess.Popen[str]:
        log_path = self.artifacts_dir / f"{self.scenario}_{name}.log"
        fp = open(log_path, "w", encoding="utf-8")
        prefix = ["sudo", "-n"] if os.geteuid() != 0 else []
        proc = subprocess.Popen(
            prefix + ["ip", "netns", "exec", ns_name] + cmd,
            stdout=subprocess.PIPE if wait_line else fp,
            stderr=fp,
            text=True,
            bufsize=1,
        )
        self.bg_procs.append((proc, fp))
        if wait_line:
            assert proc.stdout is not None
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if line:
                    fp.write(line)
                    fp.flush()
                    if wait_line in line:
                        return proc
                elif proc.poll() is not None:
                    raise InfraError(f"bg process {name} exited early ({proc.returncode})")
            raise InfraError(f"bg process {name} did not emit {wait_line!r}")
        return proc

    def build_wan_core(
        self,
        *,
        include_o1: bool = True,
        include_o2: bool = True,
        include_rel: bool = True,
        o1_v6: bool = True,
        o2_v6: bool = True,
        rel_v6: bool = True,
        mtu: int = 1500,
    ) -> dict[str, str]:
        """Creates the core WAN router + standard public nodes on distinct /24 and /64s."""
        out: dict[str, str] = {}
        wan = self.add_ns("wan")
        self.enable_forwarding(wan, ipv4=True, ipv6=True)
        out["wan"] = wan

        if include_o1:
            o1 = self.add_ns("o1")
            self.link_veth(
                wan,
                "w_o1",
                o1,
                "v_o1",
                v4_a="198.52.1.1/24",
                v4_b="198.52.1.10/24",
                v6_a="3fff:100:1::1/64" if o1_v6 else None,
                v6_b="3fff:100:1::10/64" if o1_v6 else None,
                mtu=mtu,
            )
            netns_exec(o1, ["ip", "-4", "route", "add", "default", "via", "198.52.1.1"])
            if o1_v6:
                netns_exec(o1, ["ip", "-6", "route", "add", "default", "via", "3fff:100:1::1"])
            else:
                netns_exec(o1, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
            out["o1"] = o1

        if include_o2:
            o2 = self.add_ns("o2")
            self.link_veth(
                wan,
                "w_o2",
                o2,
                "v_o2",
                v4_a="198.52.2.1/24",
                v4_b="198.52.2.10/24",
                v6_a="3fff:100:2::1/64" if o2_v6 else None,
                v6_b="3fff:100:2::10/64" if o2_v6 else None,
                mtu=mtu,
            )
            netns_exec(o2, ["ip", "-4", "route", "add", "default", "via", "198.52.2.1"])
            if o2_v6:
                netns_exec(o2, ["ip", "-6", "route", "add", "default", "via", "3fff:100:2::1"])
            else:
                netns_exec(o2, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
            out["o2"] = o2

        if include_rel:
            rel = self.add_ns("rel")
            self.link_veth(
                wan,
                "w_rel",
                rel,
                "v_rel",
                v4_a="198.52.3.1/24",
                v4_b="198.52.3.10/24",
                v6_a="3fff:100:3::1/64" if rel_v6 else None,
                v6_b="3fff:100:3::10/64" if rel_v6 else None,
                mtu=mtu,
            )
            netns_exec(rel, ["ip", "-4", "route", "add", "default", "via", "198.52.3.1"])
            if rel_v6:
                netns_exec(rel, ["ip", "-6", "route", "add", "default", "via", "3fff:100:3::1"])
            else:
                netns_exec(rel, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
            out["rel"] = rel

        return out

    def add_nat_peer(
        self,
        wan_ns: str,
        side: str,
        nat_mode: str,
        *,
        mtu: int = 1500,
        udp_timeout_s: int | None = None,
        netem_delay_ms: int = 0,
        netem_jitter_ms: int = 0,
        netem_loss_pct: float = 0.0,
    ) -> tuple[str, str, str, str]:
        """Attach a NAT or IPv6 stateful-FW router + peer behind `wan_ns`.

        Returns (router_ns, peer_ns, wan_ip, peer_ip).
        `side` is 'a' (subnet 4 / LAN 1) or 'b' (subnet 5 / LAN 2).
        `nat_mode` is one of:
          - 'full_cone': IPv4 static 1:1 dnat + snat (EIM + EIF)
          - 'port_restricted': IPv4 masquerade + stateful forward + input drop (EIM + APDF)
          - 'linear_edm': IPv4 in-kernel nft numgen +1 sequential SNAT (EDM linear + APDF)
          - 'random_edm': IPv4 masquerade fully-random (EDM random + APDF)
          - 'ipv6_stateful_fw': Pure IPv6 routed LAN behind stateful ip6 forward firewall
          - 'v4_only_port_restricted': IPv4-only peer (disable_ipv6=1) behind Port-Restricted Cone
        """
        idx = 4 if side == "a" else 5
        lan_idx = 1 if side == "a" else 2
        router_ns = self.add_ns(f"r{side}")
        peer_ns = self.add_ns(f"p{side}")

        is_v6_only = nat_mode == "ipv6_stateful_fw"
        wan_v4_gw = f"198.52.{idx}.1/24"
        wan_v4_r = f"198.52.{idx}.10/24"
        wan_v4_ip = f"198.52.{idx}.10"
        wan_v6_gw = f"3fff:100:{idx}::1/64"
        wan_v6_r = f"3fff:100:{idx}::10/64"

        self.enable_forwarding(router_ns, ipv4=not is_v6_only, ipv6=is_v6_only)
        if udp_timeout_s is not None:
            netns_exec(
                router_ns,
                ["sysctl", "-q", "-w", f"net.netfilter.nf_conntrack_udp_timeout={udp_timeout_s}"],
            )
            netns_exec(
                router_ns,
                [
                    "sysctl",
                    "-q",
                    "-w",
                    f"net.netfilter.nf_conntrack_udp_timeout_stream={udp_timeout_s}",
                ],
            )

        self.link_veth(
            wan_ns,
            f"w_r{side}",
            router_ns,
            "wan0",
            v4_a=None if is_v6_only else wan_v4_gw,
            v4_b=None if is_v6_only else wan_v4_r,
            v6_a=wan_v6_gw if is_v6_only else None,
            v6_b=wan_v6_r if is_v6_only else None,
            mtu=mtu,
        )

        if is_v6_only:
            lan_v6_r = f"3fff:10:{lan_idx}::1/64"
            lan_v6_p = f"3fff:10:{lan_idx}::2/64"
            peer_ip = f"3fff:10:{lan_idx}::2"
            self.link_veth(
                router_ns,
                "lan0",
                peer_ns,
                "eth0",
                v6_a=lan_v6_r,
                v6_b=lan_v6_p,
                mtu=mtu,
            )
            netns_exec(router_ns, ["ip", "-6", "route", "add", "default", "via", f"3fff:100:{idx}::1"])
            netns_exec(
                wan_ns,
                ["ip", "-6", "route", "add", f"3fff:10:{lan_idx}::/64", "via", f"3fff:100:{idx}::10"],
            )
            netns_exec(peer_ns, ["ip", "-6", "route", "add", "default", "via", f"3fff:10:{lan_idx}::1"])
            self.apply_nft(
                router_ns,
                textwrap.dedent(
                    """\
                    flush ruleset
                    table ip6 fw {
                        chain input {
                            type filter hook input priority 0; policy drop;
                            iif "lo" accept
                            icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept
                        }
                        chain forward {
                            type filter hook forward priority 0; policy drop;
                            icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, packet-too-big } accept
                            iifname "lan0" oifname "wan0" counter accept comment "v6_outbound"
                            iifname "wan0" oifname "lan0" ct state established,related counter accept comment "v6_established"
                            iifname "wan0" oifname "lan0" counter drop comment "v6_unsolicited_drop"
                        }
                    }
                    """
                ),
            )
            wan_ip = peer_ip
        else:
            lan_v4_r = f"10.10.{lan_idx}.1/24"
            lan_v4_p = f"10.10.{lan_idx}.2/24"
            peer_ip = f"10.10.{lan_idx}.2"
            if nat_mode == "v4_only_port_restricted":
                netns_exec(peer_ns, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
                netns_exec(router_ns, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
            self.link_veth(
                router_ns,
                "lan0",
                peer_ns,
                "eth0",
                v4_a=lan_v4_r,
                v4_b=lan_v4_p,
                mtu=mtu,
            )
            netns_exec(router_ns, ["ip", "-4", "route", "add", "default", "via", f"198.52.{idx}.1"])
            netns_exec(peer_ns, ["ip", "-4", "route", "add", "default", "via", f"10.10.{lan_idx}.1"])

            if nat_mode == "full_cone":
                ruleset = textwrap.dedent(
                    f"""\
                    flush ruleset
                    table ip nat {{
                        chain prerouting {{
                            type nat hook prerouting priority -100; policy accept;
                            iifname "wan0" ip daddr {wan_v4_ip} meta l4proto udp counter dnat to {peer_ip} comment "fc_dnat"
                        }}
                        chain postrouting {{
                            type nat hook postrouting priority 100; policy accept;
                            oifname "wan0" ip saddr {peer_ip} meta l4proto udp counter snat to {wan_v4_ip} comment "fc_snat"
                        }}
                    }}
                    table ip filter {{
                        chain input {{
                            type filter hook input priority 0; policy drop;
                            iif "lo" accept
                        }}
                        chain forward {{
                            type filter hook forward priority 0; policy drop;
                            iifname "lan0" oifname "wan0" counter accept comment "nat_outbound"
                            iifname "wan0" oifname "lan0" counter accept comment "fc_inbound"
                        }}
                    }}
                    """
                )
            elif nat_mode in ("port_restricted", "v4_only_port_restricted"):
                ruleset = textwrap.dedent(
                    f"""\
                    flush ruleset
                    table ip nat {{
                        chain postrouting {{
                            type nat hook postrouting priority 100; policy accept;
                            oifname "wan0" ip saddr 10.10.{lan_idx}.0/24 counter masquerade comment "pr_masq"
                        }}
                    }}
                    table ip filter {{
                        chain input {{
                            type filter hook input priority 0; policy drop;
                            iif "lo" accept
                            iifname "wan0" meta l4proto udp counter drop comment "nat_unsolicited_drop"
                        }}
                        chain forward {{
                            type filter hook forward priority 0; policy drop;
                            iifname "lan0" oifname "wan0" counter accept comment "nat_outbound"
                            iifname "wan0" oifname "lan0" ct state established,related counter accept comment "nat_established"
                            iifname "wan0" oifname "lan0" counter drop comment "nat_unsolicited_drop"
                        }}
                    }}
                    """
                )
            elif nat_mode == "linear_edm":
                port_map = ", ".join(f"{i} : {20000 + i}" for i in range(64))
                ruleset = textwrap.dedent(
                    f"""\
                    flush ruleset
                    table ip nat {{
                        chain postrouting {{
                            type nat hook postrouting priority 100; policy accept;
                            oifname "wan0" ip saddr 10.10.{lan_idx}.0/24 meta l4proto udp counter snat to {wan_v4_ip} : numgen inc mod 64 map {{ {port_map} }} comment "linear_snat"
                        }}
                    }}
                    table ip filter {{
                        chain input {{
                            type filter hook input priority 0; policy drop;
                            iif "lo" accept
                            iifname "wan0" meta l4proto udp counter drop comment "nat_unsolicited_drop"
                        }}
                        chain forward {{
                            type filter hook forward priority 0; policy drop;
                            iifname "lan0" oifname "wan0" counter accept comment "nat_outbound"
                            iifname "wan0" oifname "lan0" ct state established,related counter accept comment "nat_established"
                            iifname "wan0" oifname "lan0" counter drop comment "nat_unsolicited_drop"
                        }}
                    }}
                    """
                )
            elif nat_mode == "random_edm":
                ruleset = textwrap.dedent(
                    f"""\
                    flush ruleset
                    table ip nat {{
                        chain postrouting {{
                            type nat hook postrouting priority 100; policy accept;
                            oifname "wan0" ip saddr 10.10.{lan_idx}.0/24 meta l4proto udp counter masquerade fully-random comment "rand_masq"
                        }}
                    }}
                    table ip filter {{
                        chain input {{
                            type filter hook input priority 0; policy drop;
                            iif "lo" accept
                            iifname "wan0" meta l4proto udp counter drop comment "nat_unsolicited_drop"
                        }}
                        chain forward {{
                            type filter hook forward priority 0; policy drop;
                            iifname "lan0" oifname "wan0" counter accept comment "nat_outbound"
                            iifname "wan0" oifname "lan0" ct state established,related counter accept comment "nat_established"
                            iifname "wan0" oifname "lan0" counter drop comment "nat_unsolicited_drop"
                        }}
                    }}
                    """
                )
            else:
                raise ValueError(f"unknown nat_mode: {nat_mode}")
            self.apply_nft(router_ns, ruleset)
            wan_ip = wan_v4_ip

        if netem_delay_ms > 0 or netem_loss_pct > 0:
            self.add_netem(
                router_ns,
                "wan0",
                delay_ms=netem_delay_ms,
                jitter_ms=netem_jitter_ms,
                loss_pct=netem_loss_pct,
            )

        return router_ns, peer_ns, wan_ip, peer_ip

    def dump_diagnostics(self) -> None:
        diag_path = self.artifacts_dir / f"{self.scenario}_diagnostics.txt"
        lines: list[str] = []
        for ns_name in self.namespaces:
            lines.append(f"=== {ns_name} ===")
            for cmd in (["ip", "addr"], ["ip", "route"], ["ip", "-6", "route"], ["nft", "list", "ruleset"]):
                res = netns_exec(ns_name, cmd, check=False)
                lines.append(f"$ {' '.join(cmd)}\n{res.stdout}")
        diag_path.write_text("\n".join(lines), encoding="utf-8")

    def cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        for node in self.nodes:
            try:
                node.stop()
            except Exception:
                pass
        for proc, fp in self.bg_procs:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                fp.close()
            except Exception:
                pass
        for ns_name in reversed(self.namespaces):
            sudo_cmd(["ip", "netns", "del", ns_name], check=False)
            sudo_cmd(["rm", "-rf", f"/etc/netns/{ns_name}"], check=False)
        for d in self.temp_dirs:
            shutil.rmtree(d, ignore_errors=True)

    def __enter__(self) -> NetnsLab:
        self._prev_sigterm = signal.getsignal(signal.SIGTERM)
        self._prev_sigint = signal.getsignal(signal.SIGINT)

        def _handle_sig(signum: int, _frame: Any) -> None:
            self.cleanup()
            raise SystemExit(128 + signum)

        signal.signal(signal.SIGTERM, _handle_sig)
        signal.signal(signal.SIGINT, _handle_sig)
        atexit.register(self.cleanup)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            try:
                self.dump_diagnostics()
            except Exception:
                pass
        self.cleanup()
        atexit.unregister(self.cleanup)
        signal.signal(signal.SIGTERM, self._prev_sigterm)
        signal.signal(signal.SIGINT, self._prev_sigint)


# ---------------------------------------------------------------------------
# Plain-UDP NAT conformance pre-checks (separates kernel/infra from product)
# ---------------------------------------------------------------------------


UDP_PROBE_SCRIPT = Path(__file__).resolve().parent / "udp_probe.py"
UDP_PROBE_TRIES = 5
UDP_PROBE_PER_TRY_TIMEOUT_S = 0.5


def udp_echo_probe(
    sender_ns: str,
    targets: list[tuple[str, str, int]],
    *,
    ipv6: bool = False,
    local_port: int = 44555,
) -> list[tuple[str, int]]:
    """Run a UDP echo responder in each target ns, probe them in order from one socket in sender_ns.

    `targets`: list of (target_ns, target_ip, target_port).
    Returns list of observed `(src_ip, src_port)` as seen by each target.

    Probes are retransmitted (see `udp_probe.py`) because some topologies put
    `netem loss` on the router's WAN egress; a single lost datagram must not be
    reported as an infrastructure failure. All targets are probed from the same
    client socket, so EIM/EDM mapping comparisons are unchanged.
    """
    prefix = ["sudo", "-n"] if os.geteuid() != 0 else []
    v6_flag = ["--ipv6"] if ipv6 else []
    budget_s = len(targets) * UDP_PROBE_TRIES * UDP_PROBE_PER_TRY_TIMEOUT_S + 5.0
    servers: list[subprocess.Popen[str]] = []
    try:
        for t_ns, t_ip, t_port in targets:
            p = subprocess.Popen(
                prefix
                + ["ip", "netns", "exec", t_ns, "python3", "-B", str(UDP_PROBE_SCRIPT), "server"]
                + ["--bind", t_ip, "--port", str(t_port), "--lifetime", str(budget_s + 5.0), "--until-stdin-eof"]
                + v6_flag,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            servers.append(p)
        for p in servers:
            assert p.stdout is not None
            if "READY" not in p.stdout.readline():
                raise InfraError(f"udp_echo_probe server failed to become ready: {p.stderr.read() if p.stderr else ''}")
        client_cmd = ["python3", "-B", str(UDP_PROBE_SCRIPT), "client", "--local-port", str(local_port)]
        client_cmd += ["--tries", str(UDP_PROBE_TRIES), "--per-try-timeout", str(UDP_PROBE_PER_TRY_TIMEOUT_S)]
        client_cmd += v6_flag
        for _, ip, port in targets:
            client_cmd += ["--target", f"{ip},{port}"]
        res = netns_exec(sender_ns, client_cmd, timeout=budget_s)
        return [(row[0], int(row[1])) for row in json.loads(res.stdout.strip())]
    finally:
        for p in servers:
            _close_quietly(p.stdin)
        for p in servers:
            try:
                p.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                _terminate_responder(p)
            _close_quietly(p.stdout)
            _close_quietly(p.stderr)


def _close_quietly(stream: Any) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except OSError:
        pass


def _terminate_responder(p: subprocess.Popen[str]) -> None:
    """Fallback stop for a responder that ignored stdin EOF; signals via `sudo -n kill` when not root."""
    for sig in ("TERM", "KILL"):
        if os.geteuid() == 0:
            p.send_signal(signal.SIGTERM if sig == "TERM" else signal.SIGKILL)
        else:
            sudo_cmd(["kill", f"-{sig}", str(p.pid)], check=False, timeout=5.0)
        try:
            p.wait(timeout=2.0)
            return
        except subprocess.TimeoutExpired:
            continue


def udp_unsolicited_arrives(
    sender_ns: str, dst_ip: str, dst_port: int, receiver_ns: str, bind_ip: str, bind_port: int, *, ipv6: bool = False
) -> bool:
    """Verify whether an unsolicited UDP packet from sender_ns reaches receiver_ns."""
    fam = "socket.AF_INET6" if ipv6 else "socket.AF_INET"
    recv_code = (
        f"import socket\n"
        f"s=socket.socket({fam}, socket.SOCK_DGRAM)\n"
        f"s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        f"s.bind(({bind_ip!r}, {bind_port}))\n"
        f"print('READY', flush=True)\n"
        f"s.settimeout(0.8)\n"
        f"try:\n"
        f"    s.recvfrom(2048)\n"
        f"    print('ARRIVED', flush=True)\n"
        f"except socket.timeout:\n"
        f"    print('DROPPED', flush=True)\n"
    )
    prefix = ["sudo", "-n"] if os.geteuid() != 0 else []
    recv_proc = subprocess.Popen(
        prefix + ["ip", "netns", "exec", receiver_ns, "python3", "-c", recv_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    try:
        assert recv_proc.stdout is not None
        if "READY" not in recv_proc.stdout.readline():
            raise InfraError("udp_unsolicited_arrives receiver failed to start")
        send_code = (
            f"import socket; s=socket.socket({fam}, socket.SOCK_DGRAM); "
            f"s.sendto(b'unsolicited', ({dst_ip!r}, {dst_port}))"
        )
        netns_exec(sender_ns, ["python3", "-c", send_code], timeout=5.0)
        out, _ = recv_proc.communicate(timeout=4.0)
        return "ARRIVED" in out
    finally:
        if recv_proc.poll() is None:
            recv_proc.kill()
            recv_proc.wait()


def assert_nat_conformance(
    nat_mode: str,
    peer_ns: str,
    peer_ip: str,
    wan_ip: str,
    o1_ns: str,
    o2_ns: str,
) -> None:
    """Verify the kernel netns NAT/firewall behaves exactly as specified before running QUIC."""
    if nat_mode == "full_cone":
        obs = udp_echo_probe(peer_ns, [(o1_ns, "198.52.1.10", 41001), (o2_ns, "198.52.2.10", 41002)], local_port=44501)
        if obs[0][1] != obs[1][1]:
            raise InfraError(f"full_cone failed EIM check: {obs}")
        if not udp_unsolicited_arrives(o2_ns, wan_ip, 44502, peer_ns, peer_ip, 44502):
            raise InfraError("full_cone failed EIF check: unsolicited inbound was dropped")
    elif nat_mode in ("port_restricted", "v4_only_port_restricted"):
        obs = udp_echo_probe(peer_ns, [(o1_ns, "198.52.1.10", 41011), (o2_ns, "198.52.2.10", 41012)], local_port=44511)
        if obs[0][1] != obs[1][1]:
            raise InfraError(f"port_restricted failed EIM check: {obs}")
        if udp_unsolicited_arrives(o2_ns, wan_ip, 44512, peer_ns, peer_ip, 44512):
            raise InfraError("port_restricted failed APDF check: unsolicited inbound arrived")
    elif nat_mode == "linear_edm":
        obs = udp_echo_probe(peer_ns, [(o1_ns, "198.52.1.10", 41021), (o2_ns, "198.52.2.10", 41022)], local_port=44521)
        delta = (obs[1][1] - obs[0][1]) % 64
        if delta != 1:
            raise InfraError(f"linear_edm failed +1 port delta check: {obs}")
        if udp_unsolicited_arrives(o2_ns, wan_ip, 44522, peer_ns, peer_ip, 44522):
            raise InfraError("linear_edm failed APDF check: unsolicited inbound arrived")
    elif nat_mode == "random_edm":
        obs = udp_echo_probe(peer_ns, [(o1_ns, "198.52.1.10", 41031), (o2_ns, "198.52.2.10", 41032)], local_port=44531)
        if obs[0][1] == obs[1][1]:
            raise InfraError(f"random_edm failed EDM check (got identical ports): {obs}")
        if udp_unsolicited_arrives(o2_ns, wan_ip, 44532, peer_ns, peer_ip, 44532):
            raise InfraError("random_edm failed APDF check: unsolicited inbound arrived")
    elif nat_mode == "ipv6_stateful_fw":
        obs = udp_echo_probe(
            peer_ns,
            [(o1_ns, "3fff:100:1::10", 41041)],
            ipv6=True,
            local_port=44541,
        )
        if obs[0][0] != peer_ip:
            raise InfraError(f"ipv6_stateful_fw unexpectedly translated source IP: {obs}")
        if udp_unsolicited_arrives(o1_ns, peer_ip, 44542, peer_ns, peer_ip, 44542, ipv6=True):
            raise InfraError("ipv6_stateful_fw failed inbound drop check")


def wait_until(predicate: Any, timeout_s: float, interval_s: float = 0.25, desc: str = "condition") -> Any:
    deadline = time.monotonic() + timeout_s
    last_val = None
    while time.monotonic() < deadline:
        last_val = predicate()
        if last_val:
            return last_val
        time.sleep(interval_s)
    raise AssertionFailure(f"timed out after {timeout_s}s waiting for {desc} (last={last_val})")


# ---------------------------------------------------------------------------
# The 9 Topologies
# ---------------------------------------------------------------------------


def run_t1_public_happy_eyeballs(binary: Path, artifacts: Path) -> dict[str, Any]:
    """T1: Public <-> Public dual-stack Happy Eyeballs + IPv6 blackhole -> IPv4 <500ms."""
    with NetnsLab("t1", binary, artifacts) as lab:
        core = lab.build_wan_core(include_o1=True, include_o2=True, include_rel=False)
        node_b = lab.start_node("pub_b", core["o2"], ["--bind", "[::]:5483"])

        # Phase A: Normal dual-stack Happy Eyeballs connect.
        node_a1 = lab.start_node("pub_a1", core["o1"], ["--bind", "[::]:5483"])
        res_normal = node_a1.call(
            {
                "cmd": "connect_dual_stack",
                "addrs": ["[3fff:100:2::10]:5483", "198.52.2.10:5483"],
                "peer_id": node_b.peer_id,
                "timeout_ms": 5000,
            }
        )
        if not res_normal.get("ok"):
            raise AssertionFailure(f"T1 Phase A dual-stack connect failed: {res_normal}")
        ping_a = node_a1.ping(node_b.peer_id, 1)
        if not ping_a.get("ok"):
            raise AssertionFailure(f"T1 Phase A ping failed: {ping_a}")
        node_a1.stop()

        # Phase B: Silent IPv6 blackhole on core WAN router (drop, NOT reject!), fresh process
        # so FamilyHealthCache starts cold. Happy Eyeballs must fall back to IPv4 in <500ms.
        lab.apply_nft(
            core["wan"],
            textwrap.dedent(
                """\
                flush ruleset
                table inet bh {
                    chain forward {
                        type filter hook forward priority 0; policy accept;
                        ip6 saddr 3fff:100:1::10 ip6 daddr 3fff:100:2::10 udp dport 5483 counter drop comment "v6_blackhole"
                        ip saddr 198.52.1.10 ip daddr 198.52.2.10 udp dport 5483 counter accept comment "v4_fallback"
                    }
                }
                """
            ),
        )
        node_a2 = lab.start_node("pub_a2", core["o1"], ["--bind", "[::]:5484"])
        res_bh = node_a2.call(
            {
                "cmd": "connect_dual_stack",
                "addrs": ["[3fff:100:2::10]:5483", "198.52.2.10:5483"],
                "peer_id": node_b.peer_id,
                "timeout_ms": 5000,
            }
        )
        if not res_bh.get("ok"):
            raise AssertionFailure(f"T1 Phase B IPv6 blackhole fallback failed: {res_bh}")
        elapsed_ms = int(res_bh["elapsed_ms"])
        remote_addr = str(res_bh.get("remote_addr") or "")
        if "198.52.2.10" not in remote_addr:
            raise AssertionFailure(f"T1 Phase B did not fall back to IPv4: {res_bh}")
        if elapsed_ms >= 500:
            raise AssertionFailure(f"T1 Phase B fallback took {elapsed_ms}ms (budget <500ms)")

        nft_out = lab.dump_nft(core["wan"])
        v6_drops, _ = parse_nft_counter(nft_out, "v6_blackhole")
        v4_pkts, _ = parse_nft_counter(nft_out, "v4_fallback")
        if v6_drops < 1 or v4_pkts < 1:
            raise AssertionFailure(f"T1 counter proof failed: v6_drops={v6_drops}, v4_pkts={v4_pkts}")

        ping_b = node_a2.ping(node_b.peer_id, 2)
        if not ping_b.get("ok"):
            raise AssertionFailure(f"T1 Phase B post-fallback ping failed: {ping_b}")

        return {
            "normal_remote": res_normal.get("remote_addr"),
            "normal_ms": res_normal.get("elapsed_ms"),
            "blackhole_fallback_ms": elapsed_ms,
            "blackhole_remote": remote_addr,
            "v6_dropped_packets": v6_drops,
            "v4_packets": v4_pkts,
        }


def run_t2_full_cone_to_port_restricted(binary: Path, artifacts: Path) -> dict[str, Any]:
    """T2: Full-Cone <-> Port-Restricted Cone (dial-back reachability + direct QUIC)."""
    with NetnsLab("t2", binary, artifacts) as lab:
        core = lab.build_wan_core(include_o1=True, include_o2=True, include_rel=False, o1_v6=False, o2_v6=False)
        ra_ns, pa_ns, wan_a, ip_a = lab.add_nat_peer(core["wan"], "a", "full_cone")
        rb_ns, pb_ns, wan_b, ip_b = lab.add_nat_peer(core["wan"], "b", "port_restricted")

        assert_nat_conformance("full_cone", pa_ns, ip_a, wan_a, core["o1"], core["o2"])
        assert_nat_conformance("port_restricted", pb_ns, ip_b, wan_b, core["o1"], core["o2"])

        o1 = lab.start_node("o1", core["o1"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        o2 = lab.start_node("o2", core["o2"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        pa = lab.start_node("peer_a", pa_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        pb = lab.start_node("peer_b", pb_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])

        # Connect both NAT peers to both distinct-/24 public observers for OBSERVED_ADDRESS + dial-back.
        for peer in (pa, pb):
            for addr in ("198.52.1.10:5483", "198.52.2.10:5483"):
                r = peer.call({"cmd": "connect_addr", "addr": addr, "timeout_ms": 5000})
                if not r.get("ok"):
                    raise AssertionFailure(f"T2 observer connect failed: {r}")

        # Wait briefly for OBSERVED_ADDRESS exchange before dial-back probe.
        wait_until(lambda: len(pa.info()["external_addrs"]) >= 1, 5.0, desc="peer_a external_addrs")
        wait_until(lambda: len(pb.info()["external_addrs"]) >= 1, 5.0, desc="peer_b external_addrs")

        probe_a = pa.call({"cmd": "probe_direct_reachability", "timeout_ms": 10000})
        probe_b = pb.call({"cmd": "probe_direct_reachability", "timeout_ms": 10000})
        if not probe_a.get("ok") or not probe_a.get("ipv4_reachable"):
            raise AssertionFailure(f"T2 Full-Cone peer_a dial-back did not confirm reachability: {probe_a}")
        if probe_b.get("ipv4_reachable") is not None:
            raise AssertionFailure(f"T2 Port-Restricted peer_b unexpectedly passed dial-back: {probe_b}")

        # Port-Restricted B dials Full-Cone A's dial-back-verified public address directly (zero relay!).
        fc_addr = probe_a["ipv4_reachable"]
        fc_in_before, _ = parse_nft_counter(lab.dump_nft(ra_ns), "fc_inbound")
        dial_res = pb.call(
            {
                "cmd": "connect_with_fallback",
                "candidates": [fc_addr],
                "peer_id": pa.peer_id,
                "relay_enabled": False,
                "timeout_ms": 10000,
            }
        )
        if not dial_res.get("ok") or dial_res.get("is_relayed"):
            raise AssertionFailure(f"T2 direct connect B->A failed: {dial_res}")

        ping_res = pb.ping(pa.peer_id, 1)
        if not ping_res.get("ok"):
            raise AssertionFailure(f"T2 direct ping failed: {ping_res}")

        fc_in_after, _ = parse_nft_counter(lab.dump_nft(ra_ns), "fc_inbound")
        fc_in_delta = fc_in_after - fc_in_before
        if fc_in_delta < 1:
            raise AssertionFailure(f"T2 Full-Cone inbound counter did not increment for B->A ({fc_in_before} -> {fc_in_after})")

        return {
            "peer_a_dial_back": probe_a.get("ipv4_reachable"),
            "peer_b_dial_back": probe_b.get("ipv4_reachable"),
            "connect_ms": dial_res.get("elapsed_ms"),
            "method": dial_res.get("method"),
            "fc_inbound_delta_packets": fc_in_delta,
        }


def run_t3_port_restricted_to_port_restricted(binary: Path, artifacts: Path) -> dict[str, Any]:
    """T3: Port-Restricted Cone <-> Port-Restricted Cone (negative control + coordinated punch)."""
    with NetnsLab("t3", binary, artifacts) as lab:
        core = lab.build_wan_core(include_o1=True, include_o2=True, include_rel=True, o1_v6=False, o2_v6=False, rel_v6=False)
        ra_ns, pa_ns, wan_a, ip_a = lab.add_nat_peer(core["wan"], "a", "port_restricted")
        rb_ns, pb_ns, wan_b, ip_b = lab.add_nat_peer(core["wan"], "b", "port_restricted")

        assert_nat_conformance("port_restricted", pa_ns, ip_a, wan_a, core["o1"], core["o2"])
        assert_nat_conformance("port_restricted", pb_ns, ip_b, wan_b, core["o1"], core["o2"])

        # Coordinator C has relay DISABLED so T3 cannot cheat via relay.
        coord = lab.start_node("coord", core["rel"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        pa = lab.start_node("peer_a", pa_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        pb = lab.start_node("peer_b", pb_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])

        # Register both NAT peers with Coordinator C so both learn their mapped external addrs.
        for peer in (pa, pb):
            r = peer.call({"cmd": "connect_addr", "addr": "198.52.3.10:5483", "timeout_ms": 5000})
            if not r.get("ok"):
                raise AssertionFailure(f"T3 coordinator connect failed: {r}")

        ext_a = wait_until(lambda: pa.info()["external_addrs"], 5.0, desc="peer_a external_addrs")[0]
        ext_b = wait_until(lambda: pb.info()["external_addrs"], 5.0, desc="peer_b external_addrs")[0]

        # Negative control: direct dial from a separate uncoordinated peer_a_neg on port 5484 to
        # B's mapped address WITHOUT coordination must FAIL and increment Router B's drop counter
        # without pre-opening peer_a's (port 5483) NAT pinhole toward B.
        pa_neg = lab.start_node("peer_a_neg", pa_ns, ["--bind", "0.0.0.0:5484", "--relay-service", "false"])
        drops_before, _ = parse_nft_counter(lab.dump_nft(rb_ns), "nat_unsolicited_drop")
        neg = pa_neg.call({"cmd": "connect_addr", "addr": ext_b, "timeout_ms": 1500})
        pa_neg.stop()
        if neg.get("ok"):
            raise AssertionFailure(f"T3 negative control failed: uncoordinated dial succeeded: {neg}")
        drops_after, _ = parse_nft_counter(lab.dump_nft(rb_ns), "nat_unsolicited_drop")
        if drops_after <= drops_before:
            raise AssertionFailure(
                f"T3 negative control drop counter did not increment ({drops_before} -> {drops_after})"
            )

        # Now perform coordinated hole-punch via Coordinator C (relay_enabled=False!).
        # Use a short direct stage budget (400ms) so the punch stage starts immediately and
        # measures true hole-punch convergence time.
        punch_res = pa.call(
            {
                "cmd": "connect_with_fallback",
                "candidates": [ext_b],
                "peer_id": pb.peer_id,
                "coordinator": "198.52.3.10:5483",
                "relay_enabled": False,
                "direct_timeout_ms": 400,
                "holepunch_timeout_ms": 8000,
                "max_holepunch_rounds": 3,
                "timeout_ms": 15000,
            }
        )
        if not punch_res.get("ok") or punch_res.get("is_relayed"):
            raise AssertionFailure(f"T3 coordinated punch failed: {punch_res}")
        if "HolePunched" not in str(punch_res.get("method") or ""):
            raise AssertionFailure(f"T3 expected HolePunched method, got: {punch_res}")

        ping = pa.ping(pb.peer_id, 1)
        if not ping.get("ok"):
            raise AssertionFailure(f"T3 post-punch ping failed: {ping}")

        return {
            "ext_a": ext_a,
            "ext_b": ext_b,
            "neg_control_drops": drops_after - drops_before,
            "punch_elapsed_ms": punch_res.get("elapsed_ms"),
            "method": punch_res.get("method"),
            "remote_addr": punch_res.get("remote_addr"),
            "ping_rtt_ms": ping.get("rtt_ms"),
        }


def run_t4_ipv6_stateful_fw_idle(binary: Path, artifacts: Path) -> dict[str, Any]:
    """T4: IPv6 Stateful FW <-> IPv6 Stateful FW (direct IPv6 punch + 35s idle survival vs 30s conntrack)."""
    with NetnsLab("t4", binary, artifacts) as lab:
        core = lab.build_wan_core(include_o1=True, include_o2=False, include_rel=True)
        ra_ns, pa_ns, _, ip_a = lab.add_nat_peer(core["wan"], "a", "ipv6_stateful_fw", udp_timeout_s=30)
        rb_ns, pb_ns, _, ip_b = lab.add_nat_peer(core["wan"], "b", "ipv6_stateful_fw", udp_timeout_s=30)

        assert_nat_conformance("ipv6_stateful_fw", pa_ns, ip_a, ip_a, core["o1"], core["rel"])
        assert_nat_conformance("ipv6_stateful_fw", pb_ns, ip_b, ip_b, core["o1"], core["rel"])

        coord = lab.start_node(
            "coord",
            core["rel"],
            ["--bind", "[::]:5483", "--relay-service", "false", "--keep-alive-policy", "path_adaptive"],
        )
        pa = lab.start_node(
            "peer_a",
            pa_ns,
            ["--bind", "[::]:5483", "--relay-service", "false", "--keep-alive-policy", "path_adaptive"],
        )
        pb = lab.start_node(
            "peer_b",
            pb_ns,
            ["--bind", "[::]:5483", "--relay-service", "false", "--keep-alive-policy", "path_adaptive"],
        )

        for peer in (pa, pb):
            r = peer.call({"cmd": "connect_addr", "addr": "[3fff:100:3::10]:5483", "timeout_ms": 5000})
            if not r.get("ok"):
                raise AssertionFailure(f"T4 IPv6 coordinator connect failed: {r}")

        # Negative control: direct uncoordinated IPv6 dial must be dropped by FW B.
        drops_before, _ = parse_nft_counter(lab.dump_nft(rb_ns), "v6_unsolicited_drop")
        neg = pa.call({"cmd": "connect_addr", "addr": f"[{ip_b}]:5483", "timeout_ms": 1500})
        if neg.get("ok"):
            raise AssertionFailure(f"T4 negative control failed: uncoordinated IPv6 dial succeeded: {neg}")
        drops_after, _ = parse_nft_counter(lab.dump_nft(rb_ns), "v6_unsolicited_drop")
        if drops_after <= drops_before:
            raise AssertionFailure("T4 negative control did not hit v6_unsolicited_drop")

        # Coordinated direct IPv6 punch (relay disabled).
        punch_res = pa.call(
            {
                "cmd": "connect_with_fallback",
                "candidates": [f"[{ip_b}]:5483"],
                "peer_id": pb.peer_id,
                "coordinator": "[3fff:100:3::10]:5483",
                "relay_enabled": False,
                "direct_timeout_ms": 400,
                "holepunch_timeout_ms": 8000,
                "max_holepunch_rounds": 3,
                "timeout_ms": 15000,
            }
        )
        if not punch_res.get("ok") or punch_res.get("is_relayed"):
            raise AssertionFailure(f"T4 IPv6 coordinated punch failed: {punch_res}")

        # Allow simultaneous-punch FollowArbiter tie-break to converge before recording generation.
        time.sleep(0.5)
        warmup = pa.ping(pb.peer_id, 0)
        if not warmup.get("ok"):
            raise AssertionFailure(f"T4 warm-up ping failed: {warmup}")
        time.sleep(0.5)
        pre_ping = pa.ping(pb.peer_id, 1)
        if not pre_ping.get("ok"):
            raise AssertionFailure(f"T4 pre-idle ping failed: {pre_ping}")
        gen_before = pre_ping.get("generation")
        if gen_before is None:
            raise AssertionFailure(f"T4 missing pre-idle generation: {pre_ping}")

        # Hold completely idle for 35s (> 30s kernel nf_conntrack_udp_timeout + _stream).
        # PathAdaptive keeps the unverified/firewall pinhole alive (22s keep-alive).
        time.sleep(35.0)

        post_ping = pa.ping(pb.peer_id, 2, timeout_ms=5000)
        if not post_ping.get("ok"):
            raise AssertionFailure(f"T4 post-35s-idle ping failed (firewall pinhole expired!): {post_ping}")
        gen_after = post_ping.get("generation")
        if gen_after is None or gen_after != gen_before:
            raise AssertionFailure(f"T4 connection re-handshaked during idle: gen {gen_before} -> {gen_after}")

        return {
            "neg_control_drops": drops_after - drops_before,
            "punch_elapsed_ms": punch_res.get("elapsed_ms"),
            "generation_preserved": gen_after,
            "post_idle_rtt_ms": post_ping.get("rtt_ms"),
        }


def _run_t5_subcase(
    binary: Path, artifacts: Path, sub_name: str, hard_mode: str, expect_direct: bool
) -> dict[str, Any]:
    with NetnsLab(sub_name, binary, artifacts) as lab:
        core = lab.build_wan_core(include_o1=True, include_o2=True, include_rel=True, o1_v6=False, o2_v6=False, rel_v6=False)
        ra_ns, pa_ns, wan_a, ip_a = lab.add_nat_peer(core["wan"], "a", "port_restricted")
        rb_ns, pb_ns, wan_b, ip_b = lab.add_nat_peer(core["wan"], "b", hard_mode)

        assert_nat_conformance("port_restricted", pa_ns, ip_a, wan_a, core["o1"], core["o2"])
        assert_nat_conformance(hard_mode, pb_ns, ip_b, wan_b, core["o1"], core["o2"])

        # Keep Router A strictly Port-Restricted Cone against Hard B (198.52.5.10), while
        # allowing Relay R (198.52.3.10) forwarding packets to reach Easy A's bound port so
        # Hard B's MASQUE relay session reaches Easy A and drives Phase 3 AQPM + linear spray.
        lab.apply_nft(
            ra_ns,
            textwrap.dedent(
                f"""\
                flush ruleset
                table ip nat {{
                    chain prerouting {{
                        type nat hook prerouting priority -100; policy accept;
                        iifname "wan0" ip saddr 198.52.3.10 ip daddr {wan_a} udp dport 5483 counter dnat to {ip_a}:5483 comment "relay_dnat"
                    }}
                    chain postrouting {{
                        type nat hook postrouting priority 100; policy accept;
                        oifname "wan0" ip saddr 10.10.1.0/24 counter masquerade comment "pr_masq"
                    }}
                }}
                table ip filter {{
                    chain input {{
                        type filter hook input priority 0; policy drop;
                        iif "lo" accept
                        iifname "wan0" meta l4proto udp counter drop comment "nat_unsolicited_drop"
                    }}
                    chain forward {{
                        type filter hook forward priority 0; policy drop;
                        iifname "lan0" oifname "wan0" counter accept comment "nat_outbound"
                        iifname "wan0" oifname "lan0" ip saddr 198.52.3.10 counter accept comment "relay_forward"
                        iifname "wan0" oifname "lan0" ct state established,related counter accept comment "nat_established"
                        iifname "wan0" oifname "lan0" counter drop comment "nat_unsolicited_drop"
                    }}
                }}
                """
            ),
        )

        # Two observers (relay off) so Symmetric EDM B sees >=2 distinct remote IPs & ports,
        # plus Relay R (Hybrid enabled).
        lab.start_node("o1", core["o1"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        lab.start_node("o2", core["o2"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        lab.start_node("relay", core["rel"], ["--bind", "0.0.0.0:5483", "--relay-service", "true"])

        pa = lab.start_node("easy_a", pa_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        pb = lab.start_node("hard_b", pb_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])

        # Connect both peers to O1, O2, and Relay R so NAT classification completes.
        for peer in (pa, pb):
            for addr in ("198.52.1.10:5483", "198.52.2.10:5483", "198.52.3.10:5483"):
                r = peer.call({"cmd": "connect_addr", "addr": addr, "timeout_ms": 5000})
                if not r.get("ok"):
                    raise AssertionFailure(f"{sub_name} observer/relay connect failed: {r}")

        wait_until(
            lambda: "Symmetric" in pb.info().get("nat_type", ""),
            8.0,
            desc=f"{sub_name} hard_b Symmetric NAT classification",
        )

        # Seed authenticated peer hints (matching x0x gossip IdentityAnnouncement discovery)
        # so Easy A holds evidence for Hard B's public IP before AQPM linear/bounded spray.
        hard_ext_addrs = [a for a in pb.info().get("external_addrs", []) if a.startswith(f"{wan_b}:")]
        if not hard_ext_addrs:
            raise AssertionFailure(f"{sub_name} hard_b missing WAN external_addrs: {pb.info().get('external_addrs')}")
        pa.call({"cmd": "upsert_peer_hints", "peer_id": pb.peer_id, "addrs": hard_ext_addrs})
        pb.call({"cmd": "upsert_peer_hints", "peer_id": pa.peer_id, "addrs": [f"{wan_a}:5483"]})

        # Hard B dials Easy A via Relay R (max_holepunch_rounds=0 so it starts cleanly relayed
        # with direct_candidates=[ext_a], triggering Phase 3 AQPM + Easy->Hard linear spray).
        conn_res = pb.call(
            {
                "cmd": "connect_with_fallback",
                "candidates": [f"{wan_a}:5483"],
                "peer_id": pa.peer_id,
                "coordinator": "198.52.3.10:5483",
                "relay_addrs": ["198.52.3.10:5483"],
                "relay_enabled": True,
                "direct_timeout_ms": 250,
                "max_holepunch_rounds": 0,
                "relay_timeout_ms": 10000,
                "timeout_ms": 20000,
            }
        )
        if not conn_res.get("ok") or not conn_res.get("is_relayed"):
            raise AssertionFailure(f"{sub_name} Hard->Easy relay connect failed: {conn_res}")

        pa.call({"cmd": "watch_peer", "peer_id": pb.peer_id})
        pb.call({"cmd": "watch_peer", "peer_id": pa.peer_id})

        # Pump pings while AQPM + linear/bounded spray runs (up to 25s).
        gen_initial = None
        pings_ok = 0
        for seq in range(1, 25):
            p = pb.ping(pa.peer_id, seq, timeout_ms=5000)
            if not p.get("ok"):
                raise AssertionFailure(f"{sub_name} ping {seq} failed during migration: {p}")
            pings_ok += 1
            if gen_initial is None:
                gen_initial = p.get("generation")
                if gen_initial is None:
                    raise AssertionFailure(f"{sub_name} missing initial generation: {p}")
            stats_b = pb.peer_stats(pa.peer_id)
            if not stats_b.get("is_relayed") and seq >= 5:
                break
            time.sleep(1.0)

        info_a = pa.info()
        info_b = pb.info()
        stats_b = pb.peer_stats(pa.peer_id)
        final_direct = stats_b.get("connected") is True and stats_b.get("is_relayed") is False
        gen_preserved = gen_initial is not None and stats_b.get("generation") == gen_initial
        if not gen_preserved:
            raise AssertionFailure(
                f"{sub_name} generation changed or null: {gen_initial} -> {stats_b.get('generation')}"
            )
        if expect_direct:
            if not final_direct or wan_a not in str(stats_b.get("remote_addr") or ""):
                raise AssertionFailure(
                    f"{sub_name} expected final direct path to {wan_a}:5483 via linear spray: "
                    f"stats_b={stats_b}, mig_a={info_a['migration_stats']}, mig_b={info_b['migration_stats']}"
                )
            direct_migs = [
                m for m in info_b.get("path_migrations", [])
                if m.get("via_relay") is False and m.get("rolled_back") is False
            ]
            if not direct_migs:
                raise AssertionFailure(f"{sub_name} missing non-rolled-back direct path_migration event: {info_b.get('path_migrations')}")

        return {
            "hard_nat_type": info_b.get("nat_type"),
            "initial_method": conn_res.get("method"),
            "migrated_direct": final_direct,
            "final_remote_on_hard": stats_b.get("remote_addr"),
            "generation_preserved": gen_preserved,
            "pings_ok": pings_ok,
            "migration_stats_b": info_b.get("migration_stats"),
        }


def run_t5_easy_to_hard_symmetric(binary: Path, artifacts: Path) -> dict[str, Any]:
    """T5: Easy (EIM Cone) <-> Hard (Symmetric EDM: T5a linear +1 direct, T5b random bounded)."""
    t5a = _run_t5_subcase(binary, artifacts, "t5a_lin", "linear_edm", expect_direct=True)
    t5b = _run_t5_subcase(binary, artifacts, "t5b_rnd", "random_edm", expect_direct=False)
    return {"t5a_linear_edm": t5a, "t5b_random_edm": t5b}


def run_t6_hard_to_hard_masque_1280(binary: Path, artifacts: Path) -> dict[str, Any]:
    """T6: Hard <-> Hard via dynamically promoted community MASQUE Hybrid relay at 1280B MTU + datagrams."""
    with NetnsLab("t6", binary, artifacts) as lab:
        core = lab.build_wan_core(
            include_o1=True, include_o2=True, include_rel=True, o1_v6=False, o2_v6=False, rel_v6=False, mtu=1280
        )
        ra_ns, pa_ns, wan_a, ip_a = lab.add_nat_peer(
            core["wan"], "a", "random_edm", mtu=1280, netem_delay_ms=15, netem_jitter_ms=3, netem_loss_pct=0.5
        )
        rb_ns, pb_ns, wan_b, ip_b = lab.add_nat_peer(
            core["wan"], "b", "random_edm", mtu=1280, netem_delay_ms=15, netem_jitter_ms=3, netem_loss_pct=0.5
        )

        assert_nat_conformance("random_edm", pa_ns, ip_a, wan_a, core["o1"], core["o2"])
        assert_nat_conformance("random_edm", pb_ns, ip_b, wan_b, core["o1"], core["o2"])

        lab.start_node("o1", core["o1"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        lab.start_node("o2", core["o2"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        # Community node R starts with relay OFF, verifies inbound reachability via dial-back,
        # then dynamically promotes itself with community RelayServiceQuota.
        rel = lab.start_node("comm_rel", core["rel"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        for addr in ("198.52.1.10:5483", "198.52.2.10:5483"):
            r = rel.call({"cmd": "connect_addr", "addr": addr, "timeout_ms": 5000})
            if not r.get("ok"):
                raise AssertionFailure(f"T6 relay observer connect failed: {r}")
        probe_r = rel.call({"cmd": "probe_direct_reachability", "timeout_ms": 10000})
        if not probe_r.get("ipv4_reachable"):
            raise AssertionFailure(f"T6 community relay dial-back failed: {probe_r}")
        promo = rel.call({"cmd": "set_relay_service", "enabled": True, "community_quota": True})
        if not promo.get("relay_service_enabled"):
            raise AssertionFailure(f"T6 dynamic relay promotion failed: {promo}")

        pa = lab.start_node("hard_a", pa_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        pb = lab.start_node("hard_b", pb_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        for peer in (pa, pb):
            for addr in ("198.52.1.10:5483", "198.52.2.10:5483", "198.52.3.10:5483"):
                r = peer.call({"cmd": "connect_addr", "addr": addr, "timeout_ms": 5000})
                if not r.get("ok"):
                    raise AssertionFailure(f"T6 peer->observer/relay connect failed: {r}")

        def get_relay_addr(node: NodeHandle) -> str | None:
            for ev in reversed(node.info().get("events", [])):
                if ev.get("type") == "relay_established" and ev.get("relay_addr"):
                    return str(ev["relay_addr"])
            return None

        relay_addr_b = wait_until(
            lambda: get_relay_addr(pb),
            10.0,
            desc="T6 hard_b proactive community relay allocation",
        )

        # Negative control: direct/holepunch only (relay_enabled=False) MUST FAIL between Hard<->Hard.
        neg = pa.call(
            {
                "cmd": "connect_with_fallback",
                "candidates": [f"{wan_b}:5483"],
                "peer_id": pb.peer_id,
                "coordinator": "198.52.3.10:5483",
                "relay_enabled": False,
                "direct_timeout_ms": 500,
                "holepunch_timeout_ms": 2000,
                "max_holepunch_rounds": 1,
                "timeout_ms": 6000,
            }
        )
        if neg.get("ok"):
            raise AssertionFailure(f"T6 negative control failed: Hard<->Hard connected without relay: {neg}")

        # Now connect Hard A -> Hard B via Hard B's community-promoted MASQUE Hybrid relay allocation at 1280B MTU.
        conn = pa.call({"cmd": "connect_addr", "addr": relay_addr_b, "timeout_ms": 10000})
        if not conn.get("ok"):
            raise AssertionFailure(f"T6 Hard<->Hard community relay connect failed: {conn}")
        stats_b = wait_until(
            lambda: (s := pb.peer_stats(pa.peer_id)) if pb.peer_stats(pa.peer_id).get("connected") else None,
            5.0,
            desc="T6 hard_b accept registration",
        )
        if not stats_b.get("is_relayed"):
            raise AssertionFailure(f"T6 Hard<->Hard unexpectedly reported direct instead of relayed: {stats_b}")

        pa.call({"cmd": "watch_peer", "peer_id": pb.peer_id})
        pb.call({"cmd": "watch_peer", "peer_id": pa.peer_id})

        # Verify bidirectional reliable streams + concurrent voice-sized QUIC datagrams at 1280B MTU.
        for seq in range(1, 6):
            p = pa.ping(pb.peer_id, seq)
            if not p.get("ok"):
                raise AssertionFailure(f"T6 stream ping {seq} failed: {p}")

        dg = pa.call(
            {
                "cmd": "send_datagram_burst",
                "peer_id": pb.peer_id,
                "count": 20,
                "size": 160,
                "interval_ms": 25,
                "timeout_ms": 6000,
            },
            timeout=15.0,
        )
        if not dg.get("ok") or int(dg.get("echoed", 0)) < 16:
            raise AssertionFailure(f"T6 concurrent voice datagrams over 1280B Hybrid relay failed (expected >=16/20): {dg}")

        stats_a = pa.peer_stats(pb.peer_id)
        if int(stats_a.get("black_holes_detected", 0)) != 0:
            raise AssertionFailure(f"T6 MTU black hole detected at 1280B: {stats_a}")
        cur_mtu = stats_a.get("current_mtu")
        if cur_mtu is None or int(cur_mtu) < 1100:
            raise AssertionFailure(f"T6 unexpected current_mtu at 1280B link: {stats_a}")

        return {
            "relay_dial_back": probe_r.get("ipv4_reachable"),
            "hard_b_relay_addr": relay_addr_b,
            "relayed_on_hard_b": stats_b.get("is_relayed"),
            "current_mtu": stats_a.get("current_mtu"),
            "black_holes_detected": stats_a.get("black_holes_detected"),
            "datagrams_sent": dg.get("sent"),
            "datagrams_echoed": dg.get("echoed"),
            "max_datagram_size": dg.get("max_datagram_size"),
        }


def run_t7_v4_only_to_v6_only(binary: Path, artifacts: Path) -> dict[str, Any]:
    """T7: IPv4-Only <-> IPv6-Only (T7a dual-stack MASQUE bridge + T7b IPv6-only NAT64 DNS64)."""
    # --- T7a: Dual-Stack MASQUE Relay Bridge ---
    with NetnsLab("t7a", binary, artifacts) as lab:
        core = lab.build_wan_core(include_o1=True, include_o2=False, include_rel=True, o1_v6=False, rel_v6=True)
        _, pa_ns, _, _ = lab.add_nat_peer(core["wan"], "a", "v4_only_port_restricted")

        # Pure IPv6-only peer on its own /64 (NO IPv4 address or route at all).
        pb_ns = lab.add_ns("v6only_b")
        lab.link_veth(
            core["wan"],
            "w_v6b",
            pb_ns,
            "eth0",
            v6_a="3fff:100:2::1/64",
            v6_b="3fff:100:2::10/64",
        )
        netns_exec(pb_ns, ["ip", "-6", "route", "add", "default", "via", "3fff:100:2::1"])

        # Negative control: v4-only relay (o1) cannot be reached by IPv6-only peer_b.
        lab.start_node("v4_only_rel", core["o1"], ["--bind", "0.0.0.0:5483", "--relay-service", "true"])
        # Dual-stack community relay (rel).
        lab.start_node("ds_rel", core["rel"], ["--bind", "[::]:5483", "--relay-service", "true"])

        pa = lab.start_node("v4_peer", pa_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        pb = lab.start_node("v6_peer", pb_ns, ["--bind", "[::]:5483", "--relay-service", "false"])

        # Negative control: IPv6-only pb cannot dial IPv4-only relay o1 (no NAT64 here).
        neg = pb.call({"cmd": "connect_addr", "addr": "198.52.1.10:5483", "timeout_ms": 2000})
        if neg.get("ok"):
            raise AssertionFailure(f"T7a negative control failed: v6-only reached v4-only without NAT64: {neg}")

        # Both connect to dual-stack relay R on their native family.
        ra = pa.call({"cmd": "connect_addr", "addr": "198.52.3.10:5483", "timeout_ms": 5000})
        rb = pb.call({"cmd": "connect_addr", "addr": "[3fff:100:3::10]:5483", "timeout_ms": 5000})
        if not ra.get("ok") or not rb.get("ok"):
            raise AssertionFailure(f"T7a dual-stack relay connect failed: ra={ra}, rb={rb}")

        # v4-only A dials v6-only B via dual-stack relay R.
        bridge = pa.call(
            {
                "cmd": "connect_with_fallback",
                "candidates": ["[3fff:100:2::10]:5483"],
                "peer_id": pb.peer_id,
                "coordinator": "198.52.3.10:5483",
                "relay_addrs": ["198.52.3.10:5483"],
                "relay_enabled": True,
                "ipv6_enabled": False,
                "direct_timeout_ms": 300,
                "holepunch_timeout_ms": 1500,
                "max_holepunch_rounds": 1,
                "relay_timeout_ms": 10000,
                "timeout_ms": 20000,
            }
        )
        if not bridge.get("ok"):
            raise AssertionFailure(f"T7a dual-stack MASQUE bridge failed: {bridge}")
        ping_a = pa.ping(pb.peer_id, 1)
        ping_b = pb.ping(pa.peer_id, 2)
        if not ping_a.get("ok") or not ping_b.get("ok"):
            raise AssertionFailure(f"T7a bidirectional bridge ping failed: a={ping_a}, b={ping_b}")
        t7a_result = {
            "method": bridge.get("method"),
            "ping_v4_to_v6_ms": ping_a.get("rtt_ms"),
            "ping_v6_to_v4_ms": ping_b.get("rtt_ms"),
        }

    # --- T7b: IPv6-Only NAT64 (RFC 7050 DNS64 ipv4only.arpa + tayga stateless NAT64) ---
    if not shutil.which("tayga"):
        raise InfraError("tayga is required for T7b NAT64 topology (install apt package 'tayga')")

    with NetnsLab("t7b", binary, artifacts) as lab:
        core = lab.build_wan_core(include_o1=True, include_o2=False, include_rel=False, o1_v6=False)
        gw = lab.add_ns("n64")
        v6_peer = lab.add_ns("v6only", resolv_nameserver="3fff:10:6::1")
        lab.enable_forwarding(gw, ipv4=True, ipv6=True)

        lab.link_veth(
            core["wan"],
            "w_n64",
            gw,
            "wan0",
            v4_a="198.52.6.1/24",
            v4_b="198.52.6.10/24",
            v6_a="3fff:100:6::1/64",
            v6_b="3fff:100:6::10/64",
            disable_tx_offload=True,
        )
        lab.link_veth(
            gw,
            "lan0",
            v6_peer,
            "eth0",
            v6_a="3fff:10:6::1/64",
            v6_b="3fff:10:6::2/64",
            disable_tx_offload=True,
        )
        netns_exec(gw, ["ip", "-4", "route", "add", "default", "via", "198.52.6.1"])
        netns_exec(gw, ["ip", "-6", "route", "add", "default", "via", "3fff:100:6::1"])
        netns_exec(core["wan"], ["ip", "-4", "route", "add", "198.52.6.128/25", "via", "198.52.6.10"])
        netns_exec(core["wan"], ["ip", "-6", "route", "add", "3fff:10:6::/64", "via", "3fff:100:6::10"])
        netns_exec(v6_peer, ["ip", "-6", "route", "add", "default", "via", "3fff:10:6::1"])

        tayga_dir = Path(tempfile.mkdtemp(prefix="aqm_tayga_"))
        lab.temp_dirs.append(tayga_dir)
        tayga_conf = tayga_dir / "tayga.conf"
        tayga_conf.write_text(
            textwrap.dedent(
                f"""\
                tun-device nat64
                ipv4-addr 198.52.6.129
                prefix 64:ff9b::/96
                dynamic-pool 198.52.6.128/25
                data-dir {tayga_dir}
                """
            ),
            encoding="utf-8",
        )
        netns_exec(gw, ["tayga", "-c", str(tayga_conf), "--mktun"])
        netns_exec(gw, ["ip", "link", "set", "nat64", "up"])
        netns_exec(gw, ["ip", "-4", "addr", "add", "198.52.6.129/32", "dev", "nat64"])
        netns_exec(gw, ["ip", "-4", "route", "add", "198.52.6.128/25", "dev", "nat64"])
        netns_exec(gw, ["ip", "-6", "route", "add", "64:ff9b::/96", "dev", "nat64"])
        lab.start_bg("tayga", gw, ["tayga", "-c", str(tayga_conf), "-d"])

        dns64_script = Path(__file__).resolve().parent / "dns64_responder.py"
        lab.start_bg(
            "dns64",
            gw,
            ["python3", str(dns64_script), "--bind", "3fff:10:6::1", "--port", "53"],
            wait_line="dns64-ready",
        )
        time.sleep(0.3)

        # Verify DNS64 conformance inside v6_peer before running QUIC.
        dns_check = netns_exec(
            v6_peer,
            [
                "python3",
                "-c",
                "import socket; print([x[4][0] for x in socket.getaddrinfo('ipv4only.arpa', None, socket.AF_INET6)])",
            ],
        ).stdout.strip()
        if "64:ff9b::" not in dns_check:
            raise InfraError(f"T7b DNS64 conformance check failed: {dns_check}")

        v4_pub = lab.start_node("v4_pub", core["o1"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        v6_node = lab.start_node(
            "v6_nat64",
            v6_peer,
            ["--bind", "[::]:5483", "--relay-service", "false", "--nat64-synthesis", "true"],
        )

        # IPv6-only node dials IPv4-only public peer (198.52.1.10:5483) directly via NAT64 synthesis!
        dial_res = v6_node.call(
            {
                "cmd": "connect_peer_addrs",
                "peer_id": v4_pub.peer_id,
                "addrs": ["198.52.1.10:5483"],
                "timeout_ms": 12000,
            }
        )
        if not dial_res.get("ok") or dial_res.get("is_relayed"):
            raise AssertionFailure(f"T7b NAT64 direct connect failed: {dial_res}")
        if "64:ff9b::" not in str(dial_res.get("remote_addr") or ""):
            raise AssertionFailure(f"T7b did not connect via synthesized 64:ff9b:: NAT64 address: {dial_res}")
        ping_nat64 = v6_node.ping(v4_pub.peer_id, 1)
        if not ping_nat64.get("ok"):
            raise AssertionFailure(f"T7b NAT64 stream ping failed: {ping_nat64}")
        t7b_result = {
            "dns64_answer": dns_check,
            "synthesized_remote": dial_res.get("remote_addr"),
            "connect_ms": dial_res.get("elapsed_ms"),
            "ping_rtt_ms": ping_nat64.get("rtt_ms"),
        }

    return {"t7a_masque_bridge": t7a_result, "t7b_nat64_direct": t7b_result}


def run_t8_relay_to_direct_and_standby_failover(binary: Path, artifacts: Path) -> dict[str, Any]:
    """T8: Live Relay -> Direct (0x50C6) + Direct Blackhole -> Standby Relay Failover (0x50C7), 0 drops."""
    opts = T8_OPTIONS
    trace: dict[str, Any] = {}
    with NetnsLab("t8", binary, artifacts) as lab:
        core = lab.build_wan_core(
            include_o1=True, include_o2=True, include_rel=True, o1_v6=False, o2_v6=False, rel_v6=False, mtu=1280
        )
        ra_ns, pa_ns, wan_a, ip_a = lab.add_nat_peer(
            core["wan"], "a", "port_restricted", mtu=1280, netem_delay_ms=15, netem_jitter_ms=3, netem_loss_pct=opts.loss_pct
        )
        rb_ns, pb_ns, wan_b, ip_b = lab.add_nat_peer(
            core["wan"], "b", "port_restricted", mtu=1280, netem_delay_ms=15, netem_jitter_ms=3, netem_loss_pct=opts.loss_pct
        )
        router_ns = {"a": ra_ns, "b": rb_ns}

        assert_nat_conformance("port_restricted", pa_ns, ip_a, wan_a, core["o1"], core["o2"])
        assert_nat_conformance("port_restricted", pb_ns, ip_b, wan_b, core["o1"], core["o2"])

        # Keep Router B strictly Port-Restricted Cone against Peer A (198.52.4.10), while
        # allowing Relay R's (198.52.3.10) ephemeral forwarding socket to reach Peer B's bound port
        # so Peer A's MASQUE relay session reaches Peer B cleanly before AQPM migrates A<->B direct.
        lab.apply_nft(
            rb_ns,
            textwrap.dedent(
                f"""\
                flush ruleset
                table ip nat {{
                    chain prerouting {{
                        type nat hook prerouting priority -100; policy accept;
                        iifname "wan0" ip saddr 198.52.3.10 ip daddr {wan_b} udp dport 5483 counter dnat to {ip_b}:5483 comment "relay_dnat"
                    }}
                    chain postrouting {{
                        type nat hook postrouting priority 100; policy accept;
                        oifname "wan0" ip saddr 10.10.2.0/24 counter masquerade comment "pr_masq"
                    }}
                }}
                table ip filter {{
                    chain input {{
                        type filter hook input priority 0; policy drop;
                        iif "lo" accept
                        iifname "wan0" meta l4proto udp counter drop comment "nat_unsolicited_drop"
                    }}
                    chain forward {{
                        type filter hook forward priority 0; policy drop;
                        iifname "lan0" oifname "wan0" counter accept comment "nat_outbound"
                        iifname "wan0" oifname "lan0" ip saddr 198.52.3.10 counter accept comment "relay_forward"
                        iifname "wan0" oifname "lan0" ct state established,related counter accept comment "nat_established"
                        iifname "wan0" oifname "lan0" counter drop comment "nat_unsolicited_drop"
                    }}
                }}
                """
            ),
        )

        node_env: dict[str, str] | None = None
        if opts.trace:
            node_env = {"RUST_LOG": T8_TRACE_RUST_LOG}
            lab.apply_nft(ra_ns, t8_router_trace_ruleset("ra", {"relay": T8_RELAY_IP, "b": wan_b}))
            lab.apply_nft(rb_ns, t8_router_trace_ruleset("rb", {"relay": T8_RELAY_IP, "a": wan_a}))
            lab.apply_nft(
                core["wan"],
                t8_wan_trace_ruleset(
                    {"relay": T8_RELAY_IP, "a": wan_a, "b": wan_b}, [("relay", "a"), ("relay", "b"), ("a", "b")]
                ),
            )
            trace["rust_log"] = T8_TRACE_RUST_LOG
            trace["node_logs"] = [f"t8_{n}.log" for n in ("relay", "peer_a", "peer_b")]
            trace["counter_snapshots"] = {}
            trace["pcaps"] = []

        def snapshot_counters(label: str) -> None:
            sections: list[str] = []
            counters: dict[str, dict[str, int]] = {}
            for role, ns_name in (("ra", ra_ns), ("rb", rb_ns), ("wan", core["wan"])):
                out = netns_exec(ns_name, ["nft", "list", "table", "ip", "t8trace"], check=False).stdout
                sections.append(f"=== {role} ({ns_name}) t+{time.monotonic() - t8_t0:.3f}s ===\n{out}")
                counters.update(parse_nft_counters_by_comment(out))
            gate = netns_exec(core["wan"], ["nft", "list", "table", "ip", "direct_gate"], check=False).stdout
            sections.append(f"=== wan direct_gate ===\n{gate}")
            counters.update(parse_nft_counters_by_comment(gate))
            fname = f"t8_nft_counters_{label}.txt"
            (artifacts / fname).write_text("\n".join(sections), encoding="utf-8")
            trace["counter_snapshots"][label] = {"file": fname, "packets": {k: v["packets"] for k, v in counters.items()}}

        t8_t0 = time.monotonic()
        lab.start_node("relay", core["rel"], ["--bind", "0.0.0.0:5483", "--relay-service", "true"], env=node_env)
        pa = lab.start_node("peer_a", pa_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"], env=node_env)
        pb = lab.start_node("peer_b", pb_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"], env=node_env)

        for peer in (pa, pb):
            r = peer.call({"cmd": "connect_addr", "addr": "198.52.3.10:5483", "timeout_ms": 5000})
            if not r.get("ok"):
                raise AssertionFailure(f"T8 peer->relay connect failed: {r}")

        # Stage 1: Block direct A<->B on WAN router so initial connection deterministically uses Relay R.
        def set_wan_direct_block(blocked: bool) -> None:
            lab.apply_nft(
                core["wan"],
                t8_direct_gate_ruleset(wan_a, wan_b, blocked=blocked, preserve_other_tables=opts.trace),
            )

        set_wan_direct_block(True)
        conn = pa.call(
            {
                "cmd": "connect_with_fallback",
                "candidates": [f"{wan_b}:5483"],
                "peer_id": pb.peer_id,
                "coordinator": "198.52.3.10:5483",
                "relay_addrs": ["198.52.3.10:5483"],
                "relay_enabled": True,
                "direct_timeout_ms": 250,
                "max_holepunch_rounds": 1,
                "relay_timeout_ms": 10000,
                "timeout_ms": 20000,
            }
        )
        if not conn.get("ok") or not conn.get("is_relayed"):
            raise AssertionFailure(f"T8 Stage 1 did not start relayed: {conn}")

        pa.call({"cmd": "watch_peer", "peer_id": pb.peer_id})
        pb.call({"cmd": "watch_peer", "peer_id": pa.peer_id})

        seq = 1
        p1 = pa.ping(pb.peer_id, seq)
        if not p1.get("ok"):
            raise AssertionFailure(f"T8 Stage 1 relayed ping failed: {p1}")
        gen_initial = p1.get("generation")
        if gen_initial is None:
            raise AssertionFailure(f"T8 Stage 1 missing generation: {p1}")

        pcaps: list[subprocess.Popen[str]] = []
        if opts.trace:
            for name, ns_name, iface in (
                ("ra_wan0", ra_ns, "wan0"),
                ("rb_wan0", rb_ns, "wan0"),
                ("rel_v_rel", core["rel"], "v_rel"),
            ):
                proc, pcap_path = lab.start_pcap(name, ns_name, iface)
                pcaps.append(proc)
                trace["pcaps"].append(pcap_path.name)

        try:
            # Stage 2: Lift direct WAN block -> AQPM + 0x50C6 migrates live connection to Direct!
            set_wan_direct_block(False)
            migrated_direct = False
            for _ in range(25):
                seq += 1
                p = pa.ping(pb.peer_id, seq, timeout_ms=5000)
                if not p.get("ok"):
                    raise AssertionFailure(f"T8 Stage 2 ping {seq} dropped during migration: {p}")
                if p.get("generation") != gen_initial:
                    raise AssertionFailure(f"T8 Stage 2 re-handshaked: gen {gen_initial} -> {p.get('generation')}")
                if not p.get("is_relayed"):
                    migrated_direct = True
                    break
                time.sleep(1.0)
            if not migrated_direct:
                wan_nft = lab.dump_nft(core["wan"])
                direct_ab_pkts, _ = parse_nft_counter(wan_nft, "direct_ab_allow")
                direct_ba_pkts, _ = parse_nft_counter(wan_nft, "direct_ba_allow")
                if direct_ba_pkts < 1:
                    raise AssertionFailure(
                        "T8 Stage 2: responder B sent no direct openers toward A "
                        "(relayed-from-start connection has no AQPM evidence for A): "
                        f"ab={direct_ab_pkts}, ba={direct_ba_pkts}, info_a={pa.info()['migration_stats']}"
                    )
                raise AssertionFailure(
                    f"T8 Stage 2 failed to migrate Relay -> Direct: info_a={pa.info()['migration_stats']}"
                )

            wan_nft = lab.dump_nft(core["wan"])
            direct_ab_pkts, _ = parse_nft_counter(wan_nft, "direct_ab_allow")
            direct_ba_pkts, _ = parse_nft_counter(wan_nft, "direct_ba_allow")
            if direct_ab_pkts < 1 or direct_ba_pkts < 1:
                raise AssertionFailure(
                    f"T8 Stage 2 bidirectional direct WAN counters failed: ab={direct_ab_pkts}, ba={direct_ba_pkts}"
                )

            # Send 2 clean direct pings before killing the direct path.
            for _ in range(2):
                seq += 1
                p = pa.ping(pb.peer_id, seq, timeout_ms=5000)
                if not p.get("ok") or p.get("is_relayed"):
                    raise AssertionFailure(f"T8 direct steady-state ping failed: {p}")

            # Stage 3: Blackhole direct A<->B mid-stream -> 0x50C7 standby relay failover!
            set_wan_direct_block(True)
            failover_t0 = time.monotonic()
            stage3_overhead_s = 0.0
            if opts.stage3_loss_pct > 0:
                overhead_t0 = time.monotonic()
                for side in stage3_loss_sides(opts.stage3_loss_dir):
                    lab.add_netem(router_ns[side], "wan0", delay_ms=15, jitter_ms=3, loss_pct=opts.stage3_loss_pct)
                stage3_overhead_s += time.monotonic() - overhead_t0
                trace["stage3_loss"] = {"pct": opts.stage3_loss_pct, "dir": opts.stage3_loss_dir}
            if opts.trace:
                overhead_t0 = time.monotonic()
                snapshot_counters("stage3_after_block")
                stage3_overhead_s += time.monotonic() - overhead_t0
                trace["stage3_overhead_ms"] = int(stage3_overhead_s * 1000)
            failed_over_to_relay = False
            failover_t1 = failover_t0
            try:
                for _ in range(10):
                    seq += 1
                    p = pa.ping(pb.peer_id, seq, timeout_ms=5000)
                    if not p.get("ok"):
                        raise AssertionFailure(f"T8 Stage 3 ping {seq} dropped during standby failover: {p}")
                    if p.get("generation") != gen_initial:
                        raise AssertionFailure(f"T8 Stage 3 re-handshaked on failover: gen {gen_initial} -> {p.get('generation')}")
                    if p.get("is_relayed"):
                        failed_over_to_relay = True
                        break
                    time.sleep(0.5)
                failover_t1 = time.monotonic()
            finally:
                if opts.trace:
                    try:
                        snapshot_counters("stage3_end_pass" if failed_over_to_relay else "stage3_end_fail")
                    except Exception as snap_exc:
                        trace["snapshot_error"] = str(snap_exc)
            failover_ms = max(0, int((failover_t1 - failover_t0 - stage3_overhead_s) * 1000))
            if not failed_over_to_relay:
                raise AssertionFailure(f"T8 Stage 3 did not fail over to standby relay: stats={pa.peer_stats(pb.peer_id)}")

            info_a = pa.info()
            migs = info_a.get("path_migrations", [])
            if not any(m.get("via_relay") is False and m.get("rolled_back") is False for m in migs):
                raise AssertionFailure(f"T8 missing 0x50C6 direct PathMigrationInfo event: {migs}")
            if not any(m.get("via_relay") is True for m in migs):
                raise AssertionFailure(f"T8 missing 0x50C7 standby relay PathMigrationInfo event: {migs}")
            detail = {
                "generation_preserved": gen_initial,
                "total_zero_drop_pings": seq,
                "direct_ab_packets": direct_ab_pkts,
                "direct_ba_packets": direct_ba_pkts,
                "failover_ms": failover_ms,
                "migration_stats": info_a.get("migration_stats"),
                "path_migrations": migs,
            }
            if opts.trace:
                detail["trace"] = trace
            return detail
        except BaseException as exc:
            if opts.trace:
                exc.t8_trace = trace  # type: ignore[attr-defined]
            raise
        finally:
            for proc in pcaps:
                lab.stop_bg(proc)


def run_t9_nat_rebind_and_rtm_newaddr(binary: Path, artifacts: Path) -> dict[str, Any]:
    """T9: Mid-connection NAT rebind (<3s) + OS interface switch RTM_NEWADDR (<3s)."""
    # --- T9a: Mid-connection Dialer NAT Rebind ---
    with NetnsLab("t9a", binary, artifacts) as lab:
        core = lab.build_wan_core(include_o1=True, include_o2=False, include_rel=False, o1_v6=False)
        ra_ns, pa_ns, wan_a, ip_a = lab.add_nat_peer(core["wan"], "a", "port_restricted")

        # Start Router A with SNAT pinned to port range 30000-30500.
        lab.apply_nft(
            ra_ns,
            textwrap.dedent(
                f"""\
                flush ruleset
                table ip nat {{
                    chain postrouting {{
                        type nat hook postrouting priority 100; policy accept;
                        oifname "wan0" ip saddr 10.10.1.0/24 meta l4proto udp counter snat to {wan_a}:30000-30500 comment "snat_phase1"
                    }}
                }}
                table ip filter {{
                    chain input {{
                        type filter hook input priority 0; policy drop;
                        iif "lo" accept
                    }}
                    chain forward {{
                        type filter hook forward priority 0; policy accept;
                    }}
                }}
                """
            ),
        )

        pub = lab.start_node("pub_b", core["o1"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        pa = lab.start_node("nat_a", pa_ns, ["--bind", "0.0.0.0:5483", "--relay-service", "false"])

        c = pa.call({"cmd": "connect_addr", "addr": "198.52.1.10:5483", "timeout_ms": 5000})
        if not c.get("ok"):
            raise AssertionFailure(f"T9a initial connect failed: {c}")
        p1 = pa.ping(pub.peer_id, 1)
        if not p1.get("ok"):
            raise AssertionFailure(f"T9a pre-rebind ping failed: {p1}")
        gen_before = p1.get("generation")
        if gen_before is None:
            raise AssertionFailure(f"T9a missing pre-rebind generation: {p1}")
        pub_stats_before = pub.peer_stats(pa.peer_id)
        remote_before = pub_stats_before.get("remote_addr")

        # Trigger real NAT rebind: assign secondary WAN IP 198.52.4.11 to Router A, switch SNAT to
        # 198.52.4.11:40000-40500, and flush conntrack so the old 198.52.4.10 mapping cannot be reused.
        netns_exec(ra_ns, ["ip", "-4", "addr", "add", "198.52.4.11/24", "dev", "wan0"])
        lab.apply_nft(
            ra_ns,
            textwrap.dedent(
                """\
                flush ruleset
                table ip nat {
                    chain postrouting {
                        type nat hook postrouting priority 100; policy accept;
                        oifname "wan0" ip saddr 10.10.1.0/24 meta l4proto udp counter snat to 198.52.4.11:40000-40500 comment "snat_phase2"
                    }
                }
                table ip filter {
                    chain input {
                        type filter hook input priority 0; policy drop;
                        iif "lo" accept
                    }
                    chain forward {
                        type filter hook forward priority 0; policy accept;
                    }
                }
                """
            ),
        )
        if not shutil.which("conntrack"):
            raise InfraError("T9a requires 'conntrack' to flush the active NAT entry")
        netns_exec(ra_ns, ["conntrack", "-F"])

        rebind_t0 = time.monotonic()
        p2 = pa.ping(pub.peer_id, 2, timeout_ms=3000)
        rebind_ms = int((time.monotonic() - rebind_t0) * 1000)
        if not p2.get("ok"):
            raise AssertionFailure(f"T9a post-rebind ping failed: {p2}")
        if rebind_ms >= 3000:
            raise AssertionFailure(f"T9a NAT rebind recovery took {rebind_ms}ms (budget <3000ms)")
        if p2.get("generation") != gen_before:
            raise AssertionFailure(f"T9a re-handshaked instead of migrating: {gen_before} -> {p2.get('generation')}")
        remote_after = pub.peer_stats(pa.peer_id).get("remote_addr")
        if remote_after == remote_before or "198.52.4.11" not in str(remote_after):
            raise AssertionFailure(f"T9a remote addr did not rebind to 198.52.4.11: {remote_before} -> {remote_after}")

        t9a_res = {
            "remote_before": remote_before,
            "remote_after": remote_after,
            "recovery_ms": rebind_ms,
            "generation_preserved": gen_before,
        }

    # --- T9b: Mid-connection Interface Switch (AF_NETLINK RTM_NEWADDR / RTM_DELADDR) ---
    with NetnsLab("t9b", binary, artifacts) as lab:
        core = lab.build_wan_core(include_o1=True, include_o2=True, include_rel=False, o1_v6=False, o2_v6=False)
        pub = lab.start_node("pub_b", core["o2"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])
        roam = lab.start_node("roam_a", core["o1"], ["--bind", "0.0.0.0:5483", "--relay-service", "false"])

        c = roam.call({"cmd": "connect_addr", "addr": "198.52.2.10:5483", "timeout_ms": 5000})
        if not c.get("ok"):
            raise AssertionFailure(f"T9b initial connect failed: {c}")
        p1 = roam.ping(pub.peer_id, 1)
        if not p1.get("ok"):
            raise AssertionFailure(f"T9b pre-switch ping failed: {p1}")
        gen_before = p1.get("generation")
        if gen_before is None:
            raise AssertionFailure(f"T9b missing pre-switch generation: {p1}")
        remote_before = pub.peer_stats(roam.peer_id).get("remote_addr")

        # Emit real Linux kernel AF_NETLINK RTM_NEWADDR + RTM_DELADDR by adding 198.52.1.20/24
        # (with promote_secondaries=1 so the /24 subnet route stays alive) and removing 198.52.1.10/24.
        netns_exec(core["o1"], ["sysctl", "-q", "-w", "net.ipv4.conf.v_o1.promote_secondaries=1"])
        switch_t0 = time.monotonic()
        netns_exec(core["o1"], ["ip", "-4", "addr", "add", "198.52.1.20/24", "dev", "v_o1"])
        netns_exec(core["o1"], ["ip", "-4", "addr", "del", "198.52.1.10/24", "dev", "v_o1"])
        netns_exec(core["o1"], ["ip", "-4", "route", "replace", "default", "via", "198.52.1.1", "src", "198.52.1.20"])

        p2 = roam.ping(pub.peer_id, 2, timeout_ms=3000)
        switch_ms = int((time.monotonic() - switch_t0) * 1000)
        if not p2.get("ok"):
            raise AssertionFailure(f"T9b post-RTM_NEWADDR ping failed: {p2}")
        if switch_ms >= 3000:
            raise AssertionFailure(f"T9b RTM_NEWADDR recovery took {switch_ms}ms (budget <3000ms)")
        if p2.get("generation") != gen_before:
            raise AssertionFailure(f"T9b re-handshaked on interface switch: {gen_before} -> {p2.get('generation')}")
        remote_after = pub.peer_stats(roam.peer_id).get("remote_addr")
        if "198.52.1.20" not in str(remote_after):
            raise AssertionFailure(f"T9b peer did not observe new IP 198.52.1.20: {remote_before} -> {remote_after}")

        # Verify ant-quic's AF_NETLINK OS network-change monitor actually observed the IP switch
        # and refreshed reachability (not merely passive kernel source-IP selection).
        wait_until(
            lambda: "network change detected" in roam.log_path.read_text(encoding="utf-8", errors="ignore")
            and "198.52.1.20" in roam.log_path.read_text(encoding="utf-8", errors="ignore"),
            5.0,
            interval_s=0.1,
            desc="T9b AF_NETLINK network_monitor RTM_NEWADDR observation",
        )

        t9b_res = {
            "remote_before": remote_before,
            "remote_after": remote_after,
            "recovery_ms": switch_ms,
            "generation_preserved": gen_before,
            "netlink_monitor_triggered": True,
        }

    return {"t9a_nat_rebind": t9a_res, "t9b_rtm_newaddr": t9b_res}


SCENARIOS = {
    "t1": ("Public <-> Public Happy Eyeballs + IPv6 Blackhole <500ms", run_t1_public_happy_eyeballs),
    "t2": ("Full-Cone <-> Port-Restricted Cone (Dial-Back + Direct)", run_t2_full_cone_to_port_restricted),
    "t3": ("Port-Restricted Cone <-> Port-Restricted Cone (Coordinated Punch)", run_t3_port_restricted_to_port_restricted),
    "t4": ("IPv6 Stateful FW <-> IPv6 Stateful FW (Direct Punch + 35s Idle)", run_t4_ipv6_stateful_fw_idle),
    "t5": ("Easy (EIM) <-> Hard (Symmetric EDM Linear + Random)", run_t5_easy_to_hard_symmetric),
    "t6": ("Hard <-> Hard (Community MASQUE Hybrid 1280B MTU + Datagrams)", run_t6_hard_to_hard_masque_1280),
    "t7": ("IPv4-Only <-> IPv6-Only (MASQUE Bridge + NAT64 DNS64)", run_t7_v4_only_to_v6_only),
    "t8": ("Relay -> Direct (0x50C6) + Standby Relay Failover (0x50C7)", run_t8_relay_to_direct_and_standby_failover),
    "t9": ("Mid-Connection NAT Rebind + RTM_NEWADDR Recovery <3s", run_t9_nat_rebind_and_rtm_newaddr),
}


def main() -> int:
    parser = argparse.ArgumentParser(description="ant-quic Phase 4 Linux netns 9-topology NAT-matrix runner")
    parser.add_argument(
        "--binary",
        type=Path,
        required=True,
        help="Path to compiled nat-matrix-node binary",
    )
    parser.add_argument(
        "--scenarios",
        default="all",
        help="Comma-separated list of scenarios (t1..t9) or 'all'",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=Path("/tmp/ant-quic-nat-matrix-artifacts"),
        help="Directory for logs and failure diagnostics",
    )
    parser.add_argument(
        "--json-report",
        type=Path,
        default=None,
        help="Optional path to write machine-readable JSON report",
    )
    parser.add_argument(
        "--t8-trace",
        action="store_true",
        help=f"T8 only: run nodes with RUST_LOG={T8_TRACE_RUST_LOG}, add router/WAN nft counters and Stage 2-3 pcaps",
    )
    parser.add_argument(
        "--t8-netem-loss-pct",
        "--netem-loss-pct",
        type=float,
        default=0.5,
        help="T8 only: netem loss %% on both routers' wan0 for the whole run (default 0.5)",
    )
    parser.add_argument(
        "--t8-stage3-loss-pct",
        type=float,
        default=0.0,
        help="T8 only: netem loss %% applied right after the Stage 3 blackhole (0 = unchanged)",
    )
    parser.add_argument(
        "--t8-stage3-loss-dir",
        choices=["both", "ab", "ba"],
        default="both",
        help="T8 only: Stage 3 loss on A->B egress (ra wan0), B->A egress (rb wan0) or both",
    )
    args = parser.parse_args()
    for name in ("t8_netem_loss_pct", "t8_stage3_loss_pct"):
        if not 0.0 <= getattr(args, name) <= 100.0:
            print(f"ERROR: --{name.replace('_', '-')} must be within 0..100", file=sys.stderr)
            return 2
    T8_OPTIONS.trace = args.t8_trace
    T8_OPTIONS.loss_pct = args.t8_netem_loss_pct
    T8_OPTIONS.stage3_loss_pct = args.t8_stage3_loss_pct
    T8_OPTIONS.stage3_loss_dir = args.t8_stage3_loss_dir

    if sys.platform != "linux":
        print("ERROR: NAT-matrix harness requires Linux network namespaces (ip netns)", file=sys.stderr)
        return 2
    if not args.binary.is_file():
        print(f"ERROR: nat-matrix-node binary not found at {args.binary}", file=sys.stderr)
        return 2

    if args.scenarios.strip().lower() == "all":
        selected = list(SCENARIOS.keys())
    else:
        selected = [s.strip().lower() for s in args.scenarios.split(",") if s.strip()]
        unknown = [s for s in selected if s not in SCENARIOS]
        if unknown:
            print(f"ERROR: unknown scenarios: {unknown} (valid: {list(SCENARIOS.keys())})", file=sys.stderr)
            return 2

    kernel = run_cmd(["uname", "-r"]).stdout.strip()
    print(f"=== ant-quic Phase 4 NAT Matrix (kernel={kernel}, scenarios={selected}) ===", flush=True)
    if T8_OPTIONS != T8Options():
        print(f"T8 options: {T8_OPTIONS}", flush=True)

    results: list[dict[str, Any]] = []
    any_failed = False

    for key in selected:
        title, fn = SCENARIOS[key]
        t0 = time.monotonic()
        print(f"\n[{key.upper()}] {title} ...", flush=True)
        try:
            detail = fn(args.binary, args.artifacts_dir)
            elapsed = round(time.monotonic() - t0, 2)
            print(f"[{key.upper()}] PASS ({elapsed}s): {json.dumps(detail)}", flush=True)
            results.append({"scenario": key, "title": title, "status": "PASS", "elapsed_s": elapsed, "detail": detail})
        except InfraError as exc:
            elapsed = round(time.monotonic() - t0, 2)
            any_failed = True
            print(f"[{key.upper()}] INFRA_ERROR ({elapsed}s): {exc}", file=sys.stderr, flush=True)
            entry = {"scenario": key, "title": title, "status": "INFRA_ERROR", "elapsed_s": elapsed, "error": str(exc)}
            if hasattr(exc, "t8_trace"):
                entry["detail"] = {"trace": exc.t8_trace}
            results.append(entry)
        except Exception as exc:
            elapsed = round(time.monotonic() - t0, 2)
            any_failed = True
            print(f"[{key.upper()}] FAIL ({elapsed}s): {exc}", file=sys.stderr, flush=True)
            entry = {"scenario": key, "title": title, "status": "FAIL", "elapsed_s": elapsed, "error": str(exc)}
            if hasattr(exc, "t8_trace"):
                entry["detail"] = {"trace": exc.t8_trace}
                print(f"[{key.upper()}] trace: {json.dumps(exc.t8_trace)}", file=sys.stderr, flush=True)
            results.append(entry)

    report = {
        "kernel": kernel,
        "passed": sum(1 for r in results if r["status"] == "PASS"),
        "failed": sum(1 for r in results if r["status"] != "PASS"),
        "total": len(results),
        "results": results,
    }
    if args.json_report:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        args.json_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\n=== SUMMARY: {report['passed']}/{report['total']} PASSED ===", flush=True)
    return 1 if any_failed else 0


if __name__ == "__main__":
    sys.exit(main())
