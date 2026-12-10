# ADR-025: Phase 3 Traversal — Coordinated Relay Punch, Easy-to-Hard Port Spray, Network-Change Monitor and Firewall-Safe Keep-Alive

- **Status:** Proposed
- **Date:** 2026-12-03
- **Decision owners:** David Irvine
- **Reviewers:** —
- **Supersedes:** none (extends ADR-020, ADR-021, ADR-022, ADR-024)
- **Superseded by:** none
- **Related:** ADR-016, ADR-020, ADR-021, ADR-022, ADR-024,
  `src/relay_punch.rs`, `src/p2p_endpoint/relay_punch.rs`,
  `src/symmetric_spray.rs`, `src/network_monitor.rs`,
  `src/p2p_endpoint/network_monitor.rs`, `src/config/keep_alive.rs`,
  `src/high_level/runtime/multiplexed.rs`, `src/port_mapping.rs`,
  `tests/relay_punch_migration.rs`

## Context

After Phase 2 a relayed connection can move in place to a direct path
(`InConnectionMigrationV1`, `0x50C6`, ADR-021). Four gaps remain.

1. **Unilateral probes.** `run_relay_direct_migration` sends `PATH_CHALLENGE`
   probes from one side only. When both peers are behind port-restricted NATs
   or stateful IPv6 firewalls, the peer's NAT drops the probes, because the
   peer never sent a packet toward the prober.
2. **Endpoint-dependent mapping.** When one peer is behind an
   endpoint-dependent mapping NAT ("Hard", `NatType::Symmetric`), its new
   external port for a flow is not predictable. Nothing tries to cover it.
3. **Stale state after a network change.** A Wi-Fi to cellular switch, a new
   IPv6 prefix or a sleep-wake leaves the NAT64 prefix, the router port
   mapping and the dial-back reachability evidence stale until their timers
   expire.
4. **Keep-alive on stateful firewalls.** The path-adaptive policy (#374) uses
   55 s on native IPv6 and public IPv4 paths. A residential stateful firewall
   (RFC 6092) can drop an idle UDP flow after 30–60 s even without address
   translation.

A dial that cannot fall back to a direct stage also had a timing defect: with a
zero direct budget, `tokio::time::timeout(Duration::ZERO, race)` still polls
the race once, so a loopback handshake could win or lose depending on the
scheduler.

## Decision Drivers

- No change to frozen wire codepoints, QUIC frame types or transport
  parameters.
- No new crates.
- Full backward compatibility with 0.36.0 peers.
- Every new packet source is bounded and rate limited, and it stops on
  endpoint shutdown.
- Wave 3/4 defaults stay conservative until the 1,280 B MTU soak passes
  (Phase 4).

## Considered Options

1. New QUIC frames for punch coordination. Rejected: changes the wire format
   and needs a transport parameter.
2. Coordination through the relay server. Rejected: the relay would need to
   understand the protocol, and old relays would not.
3. A versioned bidirectional stream on the live relayed connection, the same
   pattern as `AQDB` dial-back (ADR-024). Chosen.

## Decision

### 3A. `AQPM` v1 coordinated relay punch

- The initiator (the side whose connection runs on a virtual MASQUE path)
  opens a bidirectional stream on the relayed connection. The stream starts
  with `AQPM` and version `0x01`. Request:
  `round u32 | rtt_ms u32 | local_nat_type u8 | count u8 | candidates`.
  Response: `accepted u8 | delay_ms u16 | remote_nat_type u8 | count u8 |
  candidates`. A candidate is `family u8 (4|6) | ip | port u16`. Each message
  holds at most 8 candidates and 512 bytes. Decode is exact-length.
  `delay_ms` is at most 500.
- The demux checks for `AQPM` next to `AQDB`, before the application and relay
  handlers. Application streams and `AQDB` are not affected.
- The responder rate-limits (1 request per 3 s per peer, 32 per second in
  total, 1,024 peer entries with eviction, 16 concurrent tasks and 2 per
  peer). It reads the request within 500 ms. It answers with up to 8 of its
  own candidates, ranked global IPv6, global IPv4, then LAN, and with
  `delay_ms = clamp(rtt_ms / 2, 10, 250)`. Then it sends three waves of
  20-byte opener datagrams (`00 'P' 'M' 01 || 16 random bytes`) from its
  physical socket, at 0 ms, 40 ms and `2 * delay_ms`. The late wave reaches
  an initiator that starts sending only after the response and its delay.
- Target evidence. The responder sends openers only to candidate IPs it
  already holds authenticated evidence for, for that peer: hinted and cached
  addresses, `ADD_ADDRESS` candidates, and the remote IPs of the peer's open
  physical connections. What the request claims is not evidence. A loopback
  target needs no evidence when the context is loopback (same-host tests).
  The initiator applies the same rule to its spray.
- Target budget. Every opener and spray packet is charged to its destination
  IP: 16 packets per 30 s per IP across all peers, with at most 4,096 IPs
  tracked. Many peers together cannot aim more than that at one address.
- The opener's first byte has neither the QUIC long-header bit nor the fixed
  bit. `MultiplexedUdpSocket` consumes openers on the physical receive path
  before QUIC and records the source for 5 s, with at most 64 entries.
- Candidate sanitizer: no unspecified, port 0, multicast or broadcast
  addresses, and no synthetic virtual ULAs. Loopback and LAN targets are
  permitted only when the context address (the relay for the initiator, the
  connection remote for the responder) is itself loopback or LAN.
- The initiator waits `delay_ms`, then merges at most 2 learned opener
  sources, the responder's candidates and the cached candidates. A learned
  source counts only when it arrived within `2 * max(rtt, 250 ms)` (at most
  2 s) of the request and its IP is one the responder named and the
  initiator holds evidence for. The list is deduplicated
  and capped at `MAX_CONCURRENT_PROBE_PATHS`. Then the initiator calls
  `probe_direct_candidates`. A successful probe promotes the same connection
  through `0x50C6` with no new handshake.
- If the exchange fails (reset, error, malformed answer, timeout after 1.5 s,
  or declined), the initiator probes unilaterally, as 0.36.0 does.
  `MigrationStats` counts `relay_punch_coordinated` and
  `relay_punch_fallbacks`.

### 3B. Easy-to-Hard port spray and zero direct budget

- `symmetric_spray` plans only when exactly one side is `Symmetric` and the
  other side has endpoint-independent mapping. Ports are taken in observation
  order. A consistent stride of 1 to 16, or fewer than 3 distinct observed
  ports, gives a linear-delta plan of up to 32 ports. A random (birthday)
  plan needs 3 or more distinct ports with no stride and is a burst of 16
  ports in `1024..=65535`. Only global targets on one IP backed by evidence
  are used, and a claimed `Symmetric` type alone never starts a spray. Each
  target IP has a 30 s cooldown and the per-IP budget above, and the spray
  is paced at 2 ms.
- The Easy side sprays openers from the QUIC socket toward the Hard side's IP.
  This opens its own filter for the Hard side's new mapping. Both the
  initiator and the responder spray when they are the Easy side.
- `connect_with_fallback_candidates` skips the direct stages when the direct
  budget is zero, in one transition with one error. It does not race with a
  zero timeout.

### 3C. Network-change and sleep-wake monitor

- Linux: an `AF_NETLINK` / `NETLINK_ROUTE` socket subscribed to IPv4/IPv6
  address and route groups. macOS and BSD: a `PF_ROUTE` socket. Both use
  `AsyncFd`. If the socket cannot be opened, and on other platforms, the
  monitor polls `NetworkFingerprint::current()` every 2 s.
- `PF_ROUTE` messages count only for `RTM_NEWADDR`, `RTM_DELADDR`,
  `RTM_ADD`, `RTM_DELETE`, `RTM_CHANGE` and `RTM_IFINFO`; on macOS, ARP / NDP
  entries (`RTF_LLINFO`) are ignored.
- Bursts are debounced (350 ms after the last notification, at most 1.4 s
  after the first). A debounced burst raises `InterfaceChanged` even when the
  fingerprint is the same (two networks that hand out the same RFC 1918
  address), at most once per 10 s; a later burst is deferred, not dropped. A
  wall-clock jump of more than 5 s that the monotonic clock did not see is
  reported as `SleepWake`, and that one event covers any interface change
  found in the same check.
- Delivery is latest-wins (`watch`), so the monitor never waits for the
  endpoint. The endpoint races each handler, re-probe included, against
  shutdown.
- The monitor runs only on endpoints that are not bound to loopback only, and
  it stops on shutdown. On each event the endpoint invalidates the NAT64
  cache, wakes the port-mapping task (gateway rediscovery and immediate
  renewal), emits `ExternalAddressDiscovered` for new global host addresses
  and runs one dial-back re-probe. When the gateway changed, the port-mapping
  task releases the lease held on the old gateway first (best effort, at
  most 1 s).

### 3D. Firewall-safe keep-alive and Wave 3/4 opt-in

- `classify_keep_alive_path_with_reachability` keeps loopback and LAN paths
  `Direct`. A global path is `Direct` only when a dial-back probe proved
  unsolicited inbound reachability for its family and the base rules found no
  translation. Otherwise it is `Unknown` (22 s). `classify_keep_alive_path`
  does not change. The endpoint keeps one verified flag per family. A global
  dial-back result sets it, a network change clears it, and both flags are
  applied to every open connection and to each connection when its reader
  starts. A connection keeps both flags, so a migration to the other family
  uses that family's flag.
- The defaults stay as they are: `RelayForwardMode::Stream`,
  `auto_migrate = false`, `standby_relay_failover = false`,
  `KeepAlivePolicy::Fixed`.
  `P2pConfigBuilder::phase3_traversal_defaults()` and
  `NodeConfigBuilder::phase3_traversal_defaults()` turn on `Hybrid`,
  `auto_migrate`, standby failover and `KeepAlivePolicy::PathAdaptive`
  together, and `NodeConfigBuilder::keep_alive_policy` exposes the keep-alive
  policy directly. The defaults change after the Phase 4 1,280 B MTU soak
  passes.

## Consequences

### Positive

- Port-restricted ↔ port-restricted and firewalled IPv6 pairs can leave the
  relay without a second PQC handshake.
- Easy ↔ Hard pairs get a bounded chance to go direct.
- Network changes refresh NAT64, port mappings and reachability evidence
  immediately and not after the next timer.
- Idle connections behind stateful firewalls are no longer dropped.

### Negative / Trade-offs

- Openers and sprays toward one IP are at most 16 packets per 30 s across all
  peers. This also limits how much a spray can cover.
- Openers go only to IPs with evidence, so a peer that has just moved to an
  address we have not seen (no `ADD_ADDRESS` yet) gets no opener from us.
- Unverified global paths use the 22 s keep-alive interval until a dial-back
  succeeds.
- The local NAT estimate is a heuristic: symmetric evidence, then router
  mapping, then observed address against local addresses. Address-restricted
  filtering is not told apart from port-restricted filtering, so it is
  reported as port-restricted.

### Neutral / Operational

- No wire codepoint, frame type or transport parameter changes. 0.36.0 peers
  never see `AQPM` unless a 0.37 peer opens it, and they reset or ignore it.

## Validation

- Unit tests: `relay_punch` codec, sanitizer, rate limiter, opener log,
  learned-source cap and window, wave schedule, per-IP budget across peers,
  per-peer in-flight limit; responder refusal of IPs without evidence;
  `symmetric_spray` planners; `network_monitor` sleep-wake, debounce and poll
  fallback; keep-alive classifier; port-mapping wake; NAT64 `invalidate`;
  `phase3_traversal_defaults`.
- `p2p_endpoint` tests
  `relay_punch_exchange_learns_openers_and_falls_back_when_declined` and
  `relay_punch_responder_refuses_third_party_targets`.
- `tests/relay_punch_migration.rs` puts B behind a UDP proxy that drops A's
  packets until B sends toward A. `AQPM` plus `0x50C6` migrates the same
  connection (same `stable_id`, physical slot, no `Replaced`). The negative
  control with `AQPM` off fails to migrate. The full Phase 3 set checks the
  `DatagramMuxV1` datagram lane and `0x50C7` before the migration, the
  standby relay path after it, and every message across it, with the MTU
  capped at 1,280 B (no netem).
- `relay_only_data_plane_end_to_end` and
  `migration_in_connection_wave4_preserves_connection_and_generation` pass in
  repeated runs.
- Before the defaults change: the Phase 4 1,280 B MTU netem soak.

## Notes for AI-assisted work

AI tools helped draft this ADR. It must not be marked Accepted without human
review.

## Addendum 2026-12-09: replay known local addresses as ADD_ADDRESS when a connection goes live (#422 option 2)

- **Gap.** With `#422` honouring `max_holepunch_rounds = 0`, a connection that
  starts relayed skips hole-punch coordination, so side A never advertises its
  direct (reflexive / port-mapped / local) addresses to B. B's `AQPM` responder
  holds no authenticated target evidence for A's direct IP, sends no openers,
  and A's direct probes drop at B's NAT.
- **Change.** When a connection is registered on the dial or accept path with
  NAT traversal negotiated, each side replays its already-known local addresses
  over that connection using the existing `ADD_ADDRESS` frame. Hole-punch-winner
  and validated-candidate-winner registrations do not replay: they are punched,
  so the gap does not arise. Replayed addresses are, in order: router-mapped
  addresses; observed (server-reflexive) addresses confirmed by at least two
  distinct authenticated peers over live physical connections; then
  local-interface discovery candidates. The node's own relay IP is excluded.
  An address reported by only one peer, however many times or on however many
  of its connections, is not replayed, and relayed (virtual-slot) connections
  do not count as reporters, so one peer cannot steer where other peers send
  openers. Confirmation is counted locally in memory. There is no
  wire change, no new frame type, and no new transport parameter. Replay runs at
  most once per connection (idempotent), skips synthetic virtual, unspecified,
  port-0, broadcast, and multicast addresses, deduplicates, and caps at
  `SEED_LOCAL_CANDIDATES_CAP` (8). Peer-address update ingestion also resolves
  the authenticated peer from the live connection's wire remote address so
  `ADD_ADDRESS` frames arriving on virtual relayed paths populate peer evidence.
- **Target evidence rule unchanged.** No ADR-025 evidence rule is relaxed:
  replayed addresses arrive as `ADD_ADDRESS` frames over an already
  authenticated QUIC connection, which ADR-025 already counts as target
  evidence.
- **Residual.** A peer predating this change does not replay its known local
  addresses on connect, so when that peer dials relayed-from-start with zero
  hole-punch rounds, the responder still lacks evidence for it unless learned
  through another path. A node without a router mapping replays its public
  reflexive address only once two distinct peers have reported it; until then
  peers learn it through hole-punch coordination or live `OBSERVED_ADDRESS`
  broadcasts. Two colluding peers can still confirm a false address.
