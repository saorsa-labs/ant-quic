# Architecture Decision Records

This directory contains Architecture Decision Records (ADRs) for the ant-quic project.

## What are ADRs?

ADRs document significant architectural decisions made in the project. Each record captures the context, decision, and consequences to help future maintainers understand why things are the way they are.

## Index

| ADR | Title | Status | Date |
|-----|-------|--------|------|
| [ADR-001](ADR-001-link-transport-abstraction.md) | LinkTransport Trait Abstraction | Accepted | 2025-12-21 |
| [ADR-002](ADR-002-epsilon-greedy-bootstrap-cache.md) | Epsilon-Greedy Bootstrap Cache | Accepted | 2025-12-21 |
| [ADR-003](ADR-003-pure-post-quantum-cryptography.md) | Pure Post-Quantum Cryptography | Accepted | 2025-12-21 |
| [ADR-004](ADR-004-symmetric-p2p-architecture.md) | Symmetric P2P Architecture | Accepted | 2025-12-21 |
| [ADR-005](ADR-005-native-quic-nat-traversal.md) | Native QUIC NAT Traversal | Accepted | 2025-12-21 |
| [ADR-006](ADR-006-masque-relay-fallback.md) | MASQUE CONNECT-UDP Bind Relay | Accepted | 2025-12-21 |
| [ADR-007](ADR-007-local-only-hostkey.md) | Local-only HostKey | Accepted | 2025-12-22 |
| [ADR-008](ADR-008-universal-connectivity-architecture.md) | Universal Connectivity Architecture | Accepted | 2025-12-26 |
| [ADR-010](ADR-010-ble-transport-opt-in.md) | BLE Transport Stays Opt-In Until macOS Packaging Is Solved | Proposed | 2026-08-06 |
| [ADR-017](ADR-017-single-arbiter-connection-retirement.md) | Single-Arbiter, Evidence-Gated Connection Retirement | Accepted | 2026-10-12 |
| [ADR-019](ADR-019-relay-serving-opt-out.md) | Relay-Serving Opt-Out for Leaf Nodes | Accepted | 2026-11-17 |
| [ADR-020](ADR-020-hybrid-relay-session-negotiation.md) | Hybrid Relay Session Negotiation and Verified Relay-to-Direct Migration | Accepted | 2026-11-19 |
| [ADR-021](ADR-021-unified-multiplexed-udp-socket-and-in-connection-migration.md) | Unified MultiplexedUdpSocket, In-Connection Relay-to-Direct Migration, Single-Process Dual-Port, and Staged Multipath/NAT64 Follow-Ons | Accepted | 2026-11-25 |
| [ADR-022](ADR-022-standby-masque-relay-failover.md) | Standby MASQUE Relay Failover (`PathStandbyRelayV1 = 0x50C7`) | Proposed | 2026-11-29 |
| [ADR-023](ADR-023-eclipse-resistant-bootstrap-cache.md) | Eclipse-Resistant Bootstrap Cache Hardening | Proposed | 2026-11-29 |
| [ADR-024](ADR-024-phase2-self-promoting-relay-dial-back-pcp-nat64.md) | Phase 2 Dual-Stack NAT Traversal — Runtime Relay Serving, Peer Dial-Back, Unified Port Mapping and Default NAT64 | Proposed | 2026-12-02 |
| [ADR-025](ADR-025-phase3-coordinated-relay-punch-symmetric-spray-network-monitor.md) | Phase 3 Traversal — Coordinated Relay Punch, Easy-to-Hard Port Spray, Network-Change Monitor and Firewall-Safe Keep-Alive | Proposed | 2026-12-03 |

## Implementation Notes on Accepted ADRs

Accepted ADRs are immutable, so dated implementation notes that leave a decision unchanged are kept here.

- **ADR-008, 9 Dec 2026: macOS ephemeral-port clash on the dual-stack socket.** On macOS, an `IPV6_V6ONLY=0` bind to `[::]:0` takes its port from the IPv6 table only, so it can be given a port that an IPv4 socket (`0.0.0.0` or `127.0.0.1`) already holds; IPv4 datagrams for that port then go to the IPv4 socket. On macOS only, and only for a wildcard IPv6 address with port 0, `UdpTransport` (`src/transport/udp.rs`) now gets a port from the IPv4 allocator (it binds `0.0.0.0:0`, reads the port, then closes that socket) and binds `[::]:<port>` dual-stack. On `AddrInUse` it retries with a new port, up to 16 times. If all attempts fail, it falls back to the plain `[::]:0` bind. The single-socket design is unchanged, and other platforms and bind addresses behave as before.

## ADR Template

New ADRs should follow this structure:

```markdown
# ADR-N: Title

## Status
Proposed | Accepted | Deprecated | Superseded

## Context
Why this decision was necessary.

## Decision
What was chosen and why.

## Consequences
Benefits and trade-offs.

## Alternatives Considered
Other options and why rejected.

## References
Relevant commits, RFCs, code paths.
```

## Related Documentation

- [Architecture Overview](../architecture/ARCHITECTURE.md)
- [Symmetric P2P Design](../SYMMETRIC_P2P.md)
- [NAT Traversal Guide](../NAT_TRAVERSAL_GUIDE.md)
- [PQC Authentication Spec](../rfcs/ant-quic-pqc-authentication.md)
