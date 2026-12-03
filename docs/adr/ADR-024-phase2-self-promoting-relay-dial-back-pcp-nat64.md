# ADR-024: Phase 2 Dual-Stack NAT Traversal — Runtime Relay Serving, Peer Dial-Back, Unified Port Mapping and Default NAT64

- **Status:** Proposed
- **Date:** 2026-12-02
- **Decision owners:** David Irvine
- **Reviewers:** —
- **Supersedes:** none (extends ADR-006, ADR-014, ADR-019, ADR-021)
- **Superseded by:** none
- **Related:** ADR-004, ADR-005, ADR-006, ADR-008, ADR-009, ADR-013, ADR-014,
  ADR-016, ADR-019, ADR-021, `src/masque/relay_server.rs`,
  `src/masque/relay_session.rs`, `src/dial_back.rs`,
  `src/p2p_endpoint/dial_back.rs`, `src/port_mapping.rs`,
  `src/port_mapping/`, `src/host_addrs.rs`, `src/nat64.rs`,
  `src/p2p_endpoint/nat64_dial.rs`

## Context

Phase 1 (0.35.0) made the MASQUE relay and Happy Eyeballs racing dual-stack.
Four gaps remained before a node can decide for itself, at runtime, whether it
is a useful relay for others:

1. **Relay serving was fixed at construction.** ADR-019 lets a leaf node turn
   relay serving off, but only through `enable_relay_service` at startup. A
   node that later learns it is directly reachable could not start serving, and
   a node that becomes constrained could not stop without a restart. The relay
   server also had no server-wide byte budget, so a node relaying for others
   could saturate its own uplink.
2. **No evidence of unsolicited inbound reachability.** `OBSERVED_ADDRESS`
   tells a node where it appears to be, not whether an unfamiliar source can
   reach it there. The only ways to get that evidence were an external
   STUN-like service, which ADR-005 rules out, or waiting for an inbound
   connection that may never come.
3. **Port mapping was UPnP IGD only.** Many residential and enterprise
   gateways speak PCP (RFC 6887) or NAT-PMP (RFC 6886) but not UPnP, and none
   of them could open an IPv6 firewall pinhole for us.
4. **NAT64 synthesis was opt-in.** On IPv6-only networks with a NAT64 gateway,
   IPv4-only known peers, coordinators and relays were unreachable unless the
   application enabled `nat64_synthesis` explicitly.

## Decision Drivers

- Symmetric P2P (ADR-004): every node may relay and coordinate; the decision
  to serve must be local, reversible and cheap.
- No STUN, ICE or TURN (ADR-005): reachability evidence must come from peers
  over authenticated QUIC connections.
- No amplification and no reflection: a peer must never be able to aim our
  datagrams at a third party.
- Resource governance (ADR-014): relaying for others is bounded per session
  and in aggregate.
- Frozen wire codepoints: no new transport parameter or QUIC frame.
- Backwards compatibility with deployed peers that predate these features.

## Considered Options

1. **Keep relay serving static; add an external reachability check.**
   Rejected: reintroduces STUN-style infrastructure (ADR-005) and still needs a
   restart to act on the result.
2. **Peer dial-back over a new QUIC frame or transport parameter.** Rejected:
   wire codepoints are frozen (ADR-012); negotiation would be needed for a
   feature that works as an application-level stream.
3. **Peer dial-back over a tagged bidirectional stream plus a fixed-size UDP
   probe; runtime-toggleable relay server; PCP → NAT-PMP → UPnP cascade;
   NAT64 synthesis on by default.** Chosen.

## Decision

### Runtime-toggleable relay serving

- `NatTraversalEndpoint::set_relay_service_enabled(bool)` (surfaced on
  `P2pEndpoint` and `Node`) turns relay serving on or off without a restart.
  Enabling creates the `MasqueRelayServer` lazily on first use, dual-stack
  when the endpoint is, and reconciles its public addresses.
- Disabling first marks the server as not accepting (`set_accepting(false)`);
  the accepting check shares the session-table lock with session insertion,
  so a CONNECT-UDP request racing the disable either is drained or is refused
  with `403 "relay service disabled"`. Live sessions are then drained by a
  background task bounded by a 10 s timeout; each forwarding loop is cancelled
  through its session's forwarding handle.
- `RelayServiceQuota` carries the runtime limits: `max_sessions` (at least 1),
  per-session byte budget, server-wide byte budget, and idle timeout (`0`
  means the 300 s default; otherwise at least 5 s). A `0` byte budget keeps
  the configured default rather than meaning "unlimited", so applying
  `RelayServiceQuota::default()` never removes
  `MasqueRelayConfig::global_bandwidth_limit`. `RelayServiceQuota::community()`
  is a conservative preset for nodes promoted at runtime.
- `GlobalRelayRateLimiter` is a lock-free 1-second window shared by every
  session on a server. Each forwarded datagram is admitted against the global
  budget first and the session budget second; whichever refuses, neither
  budget is charged for the dropped datagram.
- Disabling with a quota never creates a server; the quota reaches only a
  server that already exists.
- Router-mapped addresses (IPv4 mapping, IPv6 pinhole) are stored on the
  endpoint and win over observed addresses of the same family on every
  relay public-address reconciliation, including the background
  observed-address path and lazily created servers.

### Zero-STUN peer dial-back

- The requester opens a bidirectional stream on an existing authenticated
  connection. The request is the 4-byte stream magic `AQDB`, a version byte
  (`1`), a 16-byte random nonce and a 2-byte target port (`0` = "the port you
  see me on"). The response echoes `AQDB`/version and is either `Sent`
  (claimed probe source port and probed address) or `Rejected` (reason code).
  Messages are capped at 256 bytes.
- On `Sent`, the responder has sent one 20-byte UDP datagram — magic
  `00 'D' 'B' 01` plus the nonce — from a fresh ephemeral socket. The first
  byte has neither the QUIC long-header nor fixed bit set, so it can never be
  mistaken for QUIC. The probe is smaller than the request, so the
  amplification factor is below 1.0x.
- **Target locking.** The responder probes only the IP of the authenticated
  connection's remote address; the request may choose the port but never the
  IP. Unspecified, multicast, broadcast, port-0 and synthetic relay addresses
  are refused. Responders cap probes at 10 per second globally and one per
  peer per 10 s, with at most 16 requests in flight.
- **Requester verification.** The nonce is matched on the
  `MultiplexedUdpSocket` receive path before QUIC sees the datagram. The
  probe must come from the responder connection's IP, on a port other than
  the connection's port (so the existing NAT mapping cannot explain it), in
  the connection's address family. The responder's claimed probed address
  must name our observed IP on that connection and the port we asked for.
  The claimed probe source port is not compared, because a NAT in front of
  the responder may rewrite it.
- **On-link and same-host exclusion.** A responder whose IP is one of our own
  interface addresses can vouch only for loopback reachability; one sharing a
  global IPv6 `/64` or a global IPv4 `/24` with us only for local-network
  reachability. Responder selection prefers peers that can vouch for global
  reachability, then peers the bootstrap cache knows to be globally directly
  reachable.
- **Address-Restricted Cone nuance.** The probe comes from an IP we already
  contacted. An address-restricted cone NAT, which filters by source IP only,
  passes it; a port-restricted or symmetric NAT drops it. A verified probe
  therefore shows that a new port on a known peer's IP reaches us, which is
  weaker than endpoint-independent filtering. It is recorded as direct
  reachability with that caveat, and relay-promotion policy must treat it as
  evidence, not proof, of reachability from arbitrary hosts.
- **Backwards compatibility.** No transport parameter or frame is added.
  A pre-0.36 peer does not recognise the `AQDB` stream; the requester treats
  a reset, a malformed reply or the 2.5 s timeout as "no evidence" and
  records nothing.

### Unified port mapping

- IPv4: PCP `MAP` (RFC 6887) → NAT-PMP (RFC 6886) → UPnP IGD, against the
  default gateway. Grants whose external address is not globally routable
  (CGNAT, double NAT) are deleted and the next protocol is tried.
- IPv6: a PCP `MAP` firewall pinhole for a global address, requested from
  that address. A stable (non-temporary, non-deprecated, non-tentative)
  global address is preferred; the default-route source is used only when no
  stable global address exists.
- PCP replies long enough to carry the `MAP` nonce must echo ours before an
  `UNSUPP_VERSION` result is acted on, so a spoofed LAN datagram cannot force
  the NAT-PMP downgrade. Renewals are held to the same family and
  random-external-port rules as establishment.
- After three consecutive establish or renewal failures on either family the
  gateway / client-address plan is rebuilt, so a gateway change or IPv6
  prefix rotation heals without a restart.
- On shutdown the endpoint waits up to 1 s for the mapping task to delete its
  leases (lifetime-0 `MAP`, NAT-PMP delete, UPnP `DeletePortMapping`).

### Default NAT64

- `nat64_synthesis` defaults to `true` (RFC 6052 / RFC 7050 / RFC 8781
  `PREF64`). Synthesis covers multi-candidate direct dials, single-address
  known-peer and bootstrap dials, coordinator pre-dials and MASQUE relay
  dials. Dials that cannot benefit (non-global IPv4 targets, IPv6 targets,
  IPv4 or loopback binds, hosts with native IPv4) never resolve a prefix.

## Consequences

### Positive

- Nodes can promote themselves to relays, or step down, at runtime, with
  per-session and aggregate limits.
- Nodes get evidence of unsolicited inbound reachability from peers only,
  with no external service and no amplification.
- More gateways can map ports, IPv6 hosts behind stateful firewalls can be
  reached through PCP pinholes, and mappings survive gateway or prefix
  changes.
- IPv6-only hosts reach IPv4-only peers through NAT64 without configuration.

### Negative / Trade-offs

- Dial-back evidence is weaker than endpoint-independent filtering
  (address-restricted cone nuance above).
- A responder behind a NAT that changes its source IP per destination, or a
  multi-homed responder whose probe leaves from another IP, cannot provide
  evidence.
- The on-link heuristic (`/64`, global `/24`) can under-classify a genuinely
  remote peer in the same prefix; that only loses evidence, never inflates it.
- Shutdown can take up to 1 s longer while router leases are deleted.

### Neutral / Operational

- Relay drains, rate-limit rejections and dial-back outcomes are logged;
  connectivity is described by tier (Direct, Punched, Relayed) per ADR-013,
  with rates left to telemetry.
- Platforms without interface-flag access (non-Linux, or macOS without the
  `network-discovery` feature) fall back to the default-route IPv6 source
  for pinholes.

## Validation

- `src/masque/relay_server.rs`: quota normalisation, runtime `max_sessions`,
  drain of live forwarding loops, CONNECT-UDP racing disable/drain leaves no
  session, shared global budget across sessions.
- `src/masque/relay_session.rs`: a global-limiter rejection does not drain
  the per-session budget, and a per-session rejection refunds the global one.
- `src/nat_traversal_api.rs`: router-mapped relay addresses survive
  observed-address reconciliation on both paths.
- `src/dial_back.rs` and `src/p2p_endpoint/dial_back.rs`: forged probed
  address rejected, NAT-rewritten probe source port accepted, same-`/64` and
  same-host responders cannot record global reachability, loopback dial-back
  end to end, dropped probe records nothing.
- `src/port_mapping.rs` and `src/port_mapping/`: spoofed `UNSUPP_VERSION`
  ignored, PCP renewal family/port rules, plan rebuild after repeated
  failures, stable IPv6 preference, lease release on shutdown.
- `tests/relay_service_runtime_toggle.rs`: relay serving toggled on a live
  node.
- Review trigger: any change to the `AQDB` stream format or probe datagram,
  or evidence from the testnet that address-restricted cone results mislead
  relay promotion.

## Notes for AI-assisted work

AI tools may help draft this ADR, but **must not mark it Accepted without human review**. Accepted ADRs are immutable: create a new superseding ADR rather than editing an Accepted ADR.
