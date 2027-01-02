# GEMINI.md

Repository guidelines for Google Gemini when working with ant-quic.

> **Related AI Assistant Guides**: See also [AGENTS.md](AGENTS.md) (read by Claude Code, Codex and other agents). Both guides share the same core project information.

## Repository Independence

**ant-quic is an independent project (NOT a Quinn fork for contributions).**

- Do NOT open PRs to `quinn-rs/quinn`
- Do NOT add `quinn-rs/quinn` as an upstream remote
- Contribute only to `github.com/saorsa-labs/ant-quic`
- Although GitHub shows it as a fork (legacy), we do NOT contribute back to Quinn

## Engineering principles
Do the hard, right thing. Reject workarounds, embrace the pain, and fix root causes. Caching, timeouts, limits, caps are a crutch until the code is fast.

Push to the limits of physics. On hot paths and scale, never accept the first working result. Compute hardware limits in bandwidth, cycles, cores, or frame time, iterate hard until near them, and keep only measured gains. Leave cold bugfixes simple.

## Project Overview

ant-quic is a QUIC transport protocol implementation with advanced NAT traversal capabilities, optimized for P2P networks and the Autonomi ecosystem.

**v0.13.0+: Pure Symmetric P2P Architecture**
- **One Node Type**: All nodes are identical - every node can connect AND accept connections
- **100% PQC Always**: ML-KEM-768 key exchange on every connection, no classical crypto fallback
- **No Roles**: No Client/Server/Bootstrap distinction - all nodes are symmetric peers
- **Known Peers**: Uses `known_peers` terminology instead of "bootstrap nodes"

## Key Technical Decisions

### Authentication: Pure PQC with Raw Public Keys (v0.2)

We use **Pure Post-Quantum Cryptography** with raw public keys (inspired by RFC 7250):
- Reference: `docs/rfcs/ant-quic-pqc-authentication.md` (our specification)
- Identity: ML-DSA-65 key pairs (PeerId = SHA-256 hash → 32 bytes compact identifier)
- Key Exchange: ML-KEM-768 (IANA 0x0201) - FIPS 203
- Signatures: ML-DSA-65 (IANA 0x0905) - FIPS 204
- No PKI infrastructure required
- No CA dependency - peers authenticate directly via public key fingerprints

v0.2: This is a greenfield network - NO hybrid algorithms, NO classical fallback.
Single ML-DSA-65 key pair for identity and auth. PeerId = SHA-256(public_key) for compact 32-byte identifiers.

### Post-Quantum Cryptography: Always On (v0.13.0+)

**100% PQC on every connection** - there is no classical-only mode:
- **ML-KEM-768**: Key encapsulation (FIPS 203, NIST Level 3)
- **ML-DSA-65**: Digital signatures (FIPS 204, used on every connection)
- Reference: `docs/rfcs/fips-203-ml-kem.pdf`, `docs/rfcs/fips-204-ml-dsa.pdf`

### Network: Dual-Stack IPv4 and IPv6 Support

ant-quic supports **both IPv4 and IPv6** addresses:
- Dual-stack socket binding when available
- IPv4-mapped IPv6 addresses handled transparently
- NAT traversal works across both IP versions
- Address candidates can be either IPv4 or IPv6
- QUIC connection migration works across address families

### NAT Traversal: Native QUIC (NO STUN, NO ICE, NO TURN)

**CRITICAL**: We use **native QUIC protocol extensions** specified normatively in:
- Normative Spec: `docs/rfcs/ant-quic-nat-traversal.md` (ADR-012 / ADR-021)
- Provenance: `docs/rfcs/draft-seemann-quic-nat-traversal-02.txt` (expired IETF draft, inspiration only)

We do **NOT** use:
- STUN (Session Traversal Utilities for NAT)
- ICE (Interactive Connectivity Establishment)
- TURN (Traversal Using Relays around NAT)
- External NAT traversal servers

All NAT traversal is performed **natively within QUIC** using:

**Transport Parameters:**
- `0x3d7e9f0bca12fea6`: NAT traversal capability negotiation
- `0x3d7e9f0bca12fea8`: RFC-compliant frame format
- `0x9f81a176`: Address discovery configuration
- `0x50C4`: Connection-level RFC 9297 Context-ID datagram multiplexing (`DatagramMuxV1`)
- `0x50C6`: Non-disruptive in-connection relay-to-direct migration (`InConnectionMigrationV1`)

**Extension Frames:**
- `ADD_ADDRESS`: 0x3d7e90 (IPv4), 0x3d7e91 (IPv6) - Advertise candidate addresses
- `PUNCH_ME_NOW`: 0x3d7e92 (IPv4), 0x3d7e93 (IPv6) - Coordinate hole punching
- `REMOVE_ADDRESS`: 0x3d7e94 - Remove stale address
- `OBSERVED_ADDRESS`: 0x9f81a6 (IPv4), 0x9f81a7 (IPv6) - Report external address

### Symmetric P2P Model (v0.13.0+)

All nodes are equal. Any connected peer can:
- Observe your external address from incoming packets
- Report your address via OBSERVED_ADDRESS frames
- Coordinate NAT traversal for other peers
- Act as relay when direct connection fails

## Project Structure

```
src/                    # Core library
  bin/                  # CLI binary (ant-quic)
  connection/           # QUIC connection with NAT traversal extensions
  crypto/               # TLS 1.3 with Pure PQC Raw Public Keys (v0.2)
  crypto/pqc/           # Post-quantum cryptography (ML-KEM, ML-DSA)
  unified_config.rs     # P2pConfig, NatConfig, MtuConfig
tests/                  # Integration test suites
examples/               # Runnable demos
benches/                # Criterion benchmarks
scripts/                # CI/coverage helpers
docs/rfcs/                   # Local copies of reference specifications
docs/                   # Documentation
```

## Build and Test Commands

```bash
# Build optimized
cargo build --release

# Test all
cargo test --all-features

# Quick checks
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# Run binary (all nodes are symmetric)
cargo run --bin ant-quic -- --listen 0.0.0.0:9000

# Run example
cargo run --example simple_chat

# Fast compilation check
cargo check --all-targets
```

## Primary API (v0.13.0+)

```rust
use ant_quic::{P2pEndpoint, P2pConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = P2pConfig::builder()
        .known_peer("peer.example.com:9000".parse()?)
        .build()?;

    let endpoint = P2pEndpoint::new(config).await?;
    println!("Peer ID: {:?}", endpoint.peer_id());

    // Seed connectivity and address discovery from configured known peers
    endpoint.connect_known_peers().await?;

    // Your external address is now discoverable
    if let Some(addr) = endpoint.external_addr() {
        println!("External address: {}", addr);
    }

    Ok(())
}
```

## Coding Conventions

- **Rust Edition**: 2024
- **Formatting**: `cargo fmt --all`
- **Linting**: `cargo clippy --all-targets -- -D warnings` (zero warnings)
- **Error Handling**:
  - Non-test code: NO `unwrap`, `expect`, or `panic!`
  - Use `thiserror` for custom errors
  - Use `tracing` for structured logging
- **Naming**: `snake_case` functions, `CamelCase` types, `SCREAMING_SNAKE_CASE` constants

## Commit Guidelines

Conventional Commits required:
- `feat(nat): add punch scheduling`
- `fix(frame): correct varint parse`
- `test: add pqc regressions`
- `docs: update NAT traversal architecture`

## Reference Specifications (docs/rfcs/)

### Core Protocol
- `rfc9000.txt` - QUIC: A UDP-Based Multiplexed and Secure Transport
- `ant-quic-pqc-authentication.md` - **Pure PQC Raw Public Keys** (v0.2 - our specification)

### NAT Traversal (Native QUIC - NO STUN/ICE)
- `ant-quic-nat-traversal.md` - **QUIC NAT Traversal, Address Discovery & Relay Wire Specification** (normative spec, ADR-012 / ADR-021)
- `draft-seemann-quic-nat-traversal-02.txt` - Historical provenance only (expired IETF draft)
- `draft-ietf-quic-address-discovery-00.txt` - Historical provenance (`OBSERVED_ADDRESS` aligns with `-01`)

### Post-Quantum Cryptography
- `fips-203-ml-kem.pdf` - ML-KEM (Kyber) key encapsulation
- `fips-204-ml-dsa.pdf` - ML-DSA (Dilithium) digital signatures

## Key File Locations

- **Main Library**: `src/lib.rs`
- **P2P Endpoint**: `src/p2p_endpoint.rs` - Primary API
- **Configuration**: `src/unified_config.rs` - P2pConfig, NatConfig
- **NAT Traversal API**: `src/nat_traversal_api.rs`
- **Node API**: `src/node.rs`
- **PQC Implementation**: `src/crypto/pqc/`
- **Binary**: `src/bin/ant-quic.rs`

---

## AI Assistant Guide Synchronization

| File | Purpose |
|------|---------|
| [AGENTS.md](AGENTS.md) | Claude Code and other AI coding assistants |
| [GEMINI.md](GEMINI.md) | Google Gemini - this file |

**Keep core technical information consistent across both files:**
- Repository independence (not a Quinn fork for contributions)
- v0.13.0+ symmetric P2P architecture (no roles)
- v0.2 Pure PQC: ML-KEM-768 (0x0201) + ML-DSA-65 (0x0905)
- Native QUIC NAT traversal (NO STUN/ICE/TURN)
- Correct frame IDs (0x3d7e90+, 0x9f81a6+)
- Pure PQC Raw Public Keys (v0.2 - see `docs/rfcs/ant-quic-pqc-authentication.md`)
- IPv4 and IPv6 dual-stack support
