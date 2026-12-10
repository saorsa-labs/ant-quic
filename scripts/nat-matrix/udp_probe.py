#!/usr/bin/env python3
"""Loss-tolerant plain-UDP echo probe for the NAT-matrix conformance pre-checks.

``server`` binds one UDP socket, prints ``READY`` once bound (the kernel queues
datagrams from then on) and answers every datagram until it is killed, its
lifetime expires or, with ``--until-stdin-eof``, its stdin reaches EOF (so an
unprivileged parent can stop a ``sudo``-wrapped server by closing the pipe). The reply echoes the probe's token and the source address
the server observed, so the client can tell which probe a reply belongs to.

``client`` binds ONE socket and probes each target in order from it, so
mapping checks (EIM/EDM) keep their meaning. Each target is retransmitted up to
``--tries`` times with a short per-try timeout; replies whose token or source
does not match the current target (late duplicates for an earlier target) are
ignored. Retransmits reuse the same 5-tuple, so the NAT keeps the conntrack
mapping created by the first send. Wall time is bounded by
``len(targets) * tries * per_try_timeout``.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from typing import Callable, TextIO

READY_LINE = "READY"


def make_token(nonce: str, index: int) -> str:
    return f"{nonce}:{index}"


def encode_reply(token: str, addr: tuple) -> bytes:
    return json.dumps({"token": token, "addr": [addr[0], int(addr[1])]}).encode()


def _same_ip(a: str, b: str) -> bool:
    try:
        return ipaddress.ip_address(a.split("%", 1)[0]) == ipaddress.ip_address(b.split("%", 1)[0])
    except ValueError:
        return False


def match_reply(
    data: bytes, src: tuple, expected_token: str, expected_ip: str, expected_port: int
) -> tuple[str, int] | None:
    """Return the observed (ip, port) if `data` is the reply for this probe, else None."""
    if int(src[1]) != expected_port or not _same_ip(str(src[0]), expected_ip):
        return None
    try:
        msg = json.loads(data.decode())
        if not isinstance(msg, dict) or msg.get("token") != expected_token:
            return None
        ip, port = msg["addr"]
        return str(ip), int(port)
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return None


def _family(ipv6: bool) -> int:
    return socket.AF_INET6 if ipv6 else socket.AF_INET


def run_server(
    bind_ip: str,
    port: int,
    *,
    ipv6: bool,
    lifetime_s: float,
    drop_first: int = 0,
    on_ready: Callable[[int], None] | None = None,
    out: TextIO | None = None,
    stop: threading.Event | None = None,
) -> None:
    """Answer probes until killed, `stop` is set, or `lifetime_s` elapses.

    `READY` is written to `out` (default `sys.stdout`). `drop_first` silently
    ignores the first N datagrams, `on_ready` receives the bound port, and
    `stop` ends the loop within ~50 ms (all three are test hooks).
    """
    with socket.socket(_family(ipv6), socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((bind_ip, port))
        print(READY_LINE, file=out if out is not None else sys.stdout, flush=True)
        if on_ready is not None:
            on_ready(s.getsockname()[1])
        deadline = time.monotonic() + lifetime_s
        seen = 0
        while stop is None or not stop.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            s.settimeout(remaining if stop is None else min(remaining, 0.05))
            try:
                data, addr = s.recvfrom(2048)
            except socket.timeout:
                if stop is None:
                    return
                continue
            seen += 1
            if seen <= drop_first:
                continue
            s.sendto(encode_reply(data.decode(errors="replace"), addr), addr)


def stop_on_eof(stream: TextIO, stop: threading.Event) -> threading.Thread:
    """Set `stop` once `stream` reaches EOF; returns the started daemon watcher thread."""

    def watch() -> None:
        try:
            while stream.readline():
                pass
        except (OSError, ValueError):
            pass
        stop.set()

    thread = threading.Thread(target=watch, daemon=True)
    thread.start()
    return thread


def run_client(
    targets: list[tuple[str, int]],
    *,
    ipv6: bool,
    local_port: int,
    tries: int,
    per_try_timeout_s: float,
    nonce: str,
) -> list[tuple[str, int]]:
    """Probe each target in order from one socket; raise TimeoutError if a target never answers."""
    with socket.socket(_family(ipv6), socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("::" if ipv6 else "0.0.0.0", local_port))
        out: list[tuple[str, int]] = []
        for index, (ip, port) in enumerate(targets):
            token = make_token(nonce, index)
            observed = None
            for _ in range(tries):
                s.sendto(token.encode(), (ip, port))
                try_deadline = time.monotonic() + per_try_timeout_s
                while observed is None:
                    remaining = try_deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    s.settimeout(remaining)
                    try:
                        data, src = s.recvfrom(2048)
                    except (socket.timeout, ConnectionRefusedError):
                        break
                    observed = match_reply(data, src, token, ip, port)
                if observed is not None:
                    break
            if observed is None:
                raise TimeoutError(f"no echo from {ip}:{port} after {tries} tries x {per_try_timeout_s}s")
            out.append(observed)
        return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    srv = sub.add_parser("server")
    srv.add_argument("--bind", required=True)
    srv.add_argument("--port", type=int, required=True)
    srv.add_argument("--ipv6", action="store_true")
    srv.add_argument("--lifetime", type=float, default=30.0)
    srv.add_argument("--until-stdin-eof", action="store_true")
    cli = sub.add_parser("client")
    cli.add_argument("--local-port", type=int, required=True)
    cli.add_argument("--ipv6", action="store_true")
    cli.add_argument("--tries", type=int, default=5)
    cli.add_argument("--per-try-timeout", type=float, default=0.5)
    cli.add_argument("--nonce", default=None)
    cli.add_argument("--target", action="append", required=True, help="IP,PORT (repeatable, probed in order)")
    args = parser.parse_args(argv)

    if args.mode == "server":
        stop = threading.Event() if args.until_stdin_eof else None
        if stop is not None:
            stop_on_eof(sys.stdin, stop)
        run_server(args.bind, args.port, ipv6=args.ipv6, lifetime_s=args.lifetime, stop=stop)
        return 0
    targets = []
    for spec in args.target:
        ip, port = spec.rsplit(",", 1)
        targets.append((ip, int(port)))
    nonce = args.nonce or os.urandom(6).hex()
    obs = run_client(
        targets,
        ipv6=args.ipv6,
        local_port=args.local_port,
        tries=args.tries,
        per_try_timeout_s=args.per_try_timeout,
        nonce=nonce,
    )
    print(json.dumps([[ip, port] for ip, port in obs]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
