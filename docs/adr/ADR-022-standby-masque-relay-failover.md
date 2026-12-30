# ADR-022: Standby MASQUE Relay Failover (`PathStandbyRelayV1 = 0x50C7`)

- **Status:** Proposed
- **Date:** 2026-11-29
- **Decision owners:** David Irvine (delegated design review)
- **Reviewers:** Fable (`claude-fable-5-2`), Opus (`claude-opus-4-6`)
- **Supersedes:** ADR-021 §Phase 4B (replaces the deferred `draft-ietf-quic-multipath` `initial_max_path_id` placeholder with an opt-in single-standby virtual relay failover extension while keeping full multipath deferred until IETF RFC publication per ADR-012)
- **Superseded by:** none
- **Related:** `saorsa-labs/ant-quic#375`, `saorsa-labs/ant-quic#395`, [ADR-012](ADR-012-standards-basis-refresh.md), [ADR-014](ADR-014-relay-resource-governance.md), [ADR-021](ADR-021-unified-multiplexed-udp-socket-and-in-connection-migration.md), `docs/rfcs/ant-quic-nat-traversal.md` §3.6 & §8.1

## Context

[ADR-021](ADR-021-unified-multiplexed-udp-socket-and-in-connection-migration.md) Phase 4A delivered unified `MultiplexedUdpSocket` and non-disruptive relay-to-direct in-connection migration (`InConnectionMigrationV1 = 0x50C6`). Once the post-migration `3 * max(pto, prev_pto)` grace window completes, Phase 4A immediately retires the virtual MASQUE relay path (`Event::VirtualRouteDrained`).

When a mobile or NAT-bound client subsequently suffers a Wi-Fi↔5G handoff or sudden NAT mapping expiry on its direct physical path, tearing down the virtual relay path earlier forces a full ~15 KiB ML-KEM-768/ML-DSA-65 re-handshake and stream reset. Adopting full `draft-ietf-quic-multipath` (`initial_max_path_id`, concurrent multi-path packet number spaces and scheduling) while that draft is still evolving carries high wire-churn and state-machine complexity.

## Decision Drivers

- Recover from sudden direct-path blackholes without a ~15 KiB pure-PQC re-handshake or stream reset.
- Keep wire codepoints frozen behind explicit opt-in negotiation per [ADR-012](ADR-012-standards-basis-refresh.md), preserving 100% compatibility with `<= 0.32.0` peers.
- Never fail over blindly onto a dead, evicted, or CID-retired standby path.
- Bound local standby virtual-route memory and ensure idle standby routes cannot starve active relayed clients ([ADR-014](ADR-014-relay-resource-governance.md)).

## Considered Options

1. **Wait for full `draft-ietf-quic-multipath` RFC and implement concurrent multi-path packet number spaces.** Deferred: high wire-churn risk while the draft is still moving and unnecessary for single-standby failover.
2. **Retain the validated virtual MASQUE relay path behind an opt-in private transport parameter `PathStandbyRelayV1 (0x50C7)` with keepalive liveness gating, RFC 9000 §5.1.2 CID rotation reconciliation, and local ADR-014 standby quotas.** Chosen.
3. **Keep `prev_path` indefinitely without negotiation or keepalives.** Rejected: risks blind failover onto dead NAT/relay bindings, leaks virtual routes, and violates server drain expectations.

## Decision

We will adopt Option 2: an opt-in standby MASQUE relay failover extension negotiated via zero-length QUIC transport parameter **`PathStandbyRelayV1` (`0x50C7`)** (normatively specified in `docs/rfcs/ant-quic-nat-traversal.md` §3.6 & §8.1):

1. **Negotiation & 0-RTT safety:** `PathStandbyRelayV1 (0x50C7)` is empty (`len == 0`), disabled by default (`standby_relay_failover = false`, `standby_relay_ttl = None`), and effective only when mutually negotiated alongside `InConnectionMigrationV1 (0x50C6)` with active migration permitted. On 0-RTT resumption, `cached && !current` fails closed with `TransportError::PROTOCOL_VIOLATION`.
2. **Standby retention ceiling:** Each endpoint enforces its own local maximum retention TTL (`standby_relay_ttl`, default `120 s`, un-negotiated). After post-migration `Timer::PathValidation` completes with a 1-RTT ACK on the direct path, the previously validated virtual relay `PathData` (preserving `virtual_mtu_hint` / `virtual_mtu_applied`) is retained in standby up to `expires_at = now + ttl`. The client keeps the standby's leased peer CID; the server retires its old client CID immediately and holds only the validated virtual route.
3. **Keepalive liveness & CID reconciliation:** The client sends low-frequency 1,200-byte `PATH_CHALLENGE` keepalives on the standby path (`min(standby_keepalive_interval, ttl / 2)`). Off-path standby packets remain subject to ADR-021 §4.2's post-AEAD pre-dedup probing-only gate and never seed inbound direct probes. Two consecutive unanswered keepalives (`MAX_MISSED_STANDBY_KEEPALIVES = 2`) evict the standby path and retire its CID. On peer `NEW_CONNECTION_ID` advancing `retire_prior_to` past the standby CID, the client immediately re-leases a fresh spare CID or evicts the standby path with `retire_cid = false` (RFC 9000 §5.1.2).
4. **Liveness-gated failover & server 0-RTT promotion:** When consecutive Data-space PTOs on a direct physical path reach `standby_failover_pto_threshold` (default `3`), or the path has unacknowledged ack-eliciting packets and receives no new ACK for `max(pto * (2^threshold - 1), 1 s)` (a deadline that sends do not extend, so steady low-rate traffic cannot starve failover, #436; confirmed by a second expiry 100 ms later so that ACKs queued during a process stall are read first), failover to standby runs ONLY when the standby CID is leased-valid, `now < expires_at`, no keepalive challenge is pending, `missed_keepalives == 0`, and `last_verified_at` is within `max(2 * keepalive_interval, 5 s)`. On failover, both sides refresh `virtual_mtu_hint`, clamp datagrams, and continue live streams with zero PQC handshake. The server promotes its retained synthetic standby route upon receiving an AEAD-valid, highest-numbered non-probing 1-RTT packet without an extra `PATH_CHALLENGE` round-trip (synthetic routes are process-internal and unspoofable from physical sockets).
5. **Local ADR-014 standby quota & eviction propagation:** `MultiplexedUdpSocket` caps local standby routes at `MAX_STANDBY_VIRTUAL_ROUTES = MAX_VIRTUAL_ROUTES / 4` (`1024`), evicts oldest idle standby routes before refusing active relayed clients at `MAX_VIRTUAL_ROUTES`, and broadcasts evictions to `P2pEndpoint` so owning connections immediately call `evict_standby_relay_route` (with conservative eviction on broadcast lag).

## Consequences

### Positive

- Zero-handshake, zero-stream-loss failover from sudden direct-path blackholes onto a verified standby MASQUE relay path.
- Zero wire change for `<= 0.32.0` or non-opted-in peers.
- Strict RFC 9000 §5.1.2 CID hygiene, liveness gating, and local ADR-014 route caps prevent blackhole failovers and route leaks.

### Negative / Trade-offs

- Adds `Event::VirtualRouteStandby { remote, standby }` and four `NatConfig` fields (source-breaking before 1.0; targeted for `0.33.0`).
- Local ADR-014 standby quota bounds each endpoint's route table; VPS relays bound standby duration indirectly through existing relay idle timeouts and the client's `standby_relay_ttl` ceiling.
- Async broadcast between `MultiplexedUdpSocket` eviction and `Connection::evict_standby_relay_route` leaves a narrow race window resolved by idle timeout / keepalive miss.

### Neutral / Operational

- Full concurrent multi-path scheduling (`draft-ietf-quic-multipath`) remains deferred to a future superseding ADR once the IETF draft reaches RFC status.

## Validation

- Unit tests in `src/connection/wave4_path_standby_tests.rs`, `src/high_level/runtime/multiplexed.rs`, `src/transport_parameters.rs`, and `src/connection/timer.rs` covering `0x50C7` negotiation/0-RTT validation, keepalive round-trip, zero-handshake failover with intact stream delivery, dead-keepalive failover block + 2-miss eviction, `retire_prior_to` CID re-lease and zero-spare eviction, close/kill drain, and `MAX_STANDBY_VIRTUAL_ROUTES` priority eviction.
- `python3 scripts/adr-governance.py` passes with zero edits to any Accepted ADR.

## Notes for AI-assisted work

Drafted with AI assistance for `saorsa-labs/ant-quic#375` / `#395`. AI tools must **not** mark this ADR Accepted without human review. Accepted ADRs are immutable: create a new superseding ADR rather than editing an Accepted ADR.
