# Phase 4 Linux `netns` + `nftables` + `tc netem` NAT-Matrix Harness

Automated acceptance suite verifying all 9 real kernel-enforced NAT, stateful
firewall, dual-stack, MTU/netem, NAT64, in-connection migration, and roaming
topologies for `ant-quic` without dedicated STUN or TURN servers.

## Topologies

| ID | Topology | Core Assertions |
|----|----------|-----------------|
| `t1` | Public ↔ Public (Dual-Stack) | RFC 8305 Happy Eyeballs; silent IPv6 `drop` blackhole falls back to IPv4 in `<500 ms` with `nft` drop/accept counter proof |
| `t2` | Full-Cone ↔ Port-Restricted Cone | AutoNAT-v2 `AQDB` dial-back confirms Full-Cone reachability & rejects Port-Restricted; direct QUIC with zero relay |
| `t3` | Port-Restricted ↔ Port-Restricted | Negative control (uncoordinated direct dial dropped by `nft`), then mutual-peer coordinated punch (relay disabled) |
| `t4` | IPv6 Stateful FW ↔ IPv6 Stateful FW | Direct IPv6 punch (no IPv4, no NAT66) + `35 s` idle survival against `30 s` `nf_conntrack_udp_timeout` under `KeepAlivePolicy::PathAdaptive` |
| `t5` | Easy (EIM) ↔ Hard (Symmetric EDM) | `t5a` Linear `+1` EDM (`nft numgen inc`) migrates to Direct via `AQPM` + linear spray; `t5b` Random EDM (`masquerade fully-random`) stays bounded and delivers zero-drop streams |
| `t6` | Hard ↔ Hard at `1,280 B` MTU + `netem` | Dynamically promoted community MASQUE `Hybrid` relay (`set_relay_service_enabled_with_quota`), zero MTU black holes, concurrent reliable streams + voice-sized `LinkConn` datagrams (`0x50C4`) |
| `t7` | IPv4-Only ↔ IPv6-Only | `t7a` Dual-stack MASQUE relay bridge (with negative control vs v4-only relay); `t7b` IPv6-only RFC 7050 DNS64 (`ipv4only.arpa`) + `tayga` stateless NAT64 (`64:ff9b::/96`) direct dial |
| `t8` | Relay → Direct (`0x50C6`) + Failover (`0x50C7`) | Live `Hybrid` relay at `1,280 B` MTU → direct migration (`generation` preserved, 0 drops) → direct blackhole standby relay failover (`generation` preserved, 0 drops) |
| `t9` | NAT Rebind + `RTM_NEWADDR` Roaming | `t9a` Mid-connection SNAT IP/port rebind recovery `<3 s`; `t9b` OS `AF_NETLINK` `RTM_NEWADDR`/`RTM_DELADDR` IP switch recovery `<3 s` |

## Running locally (Linux with `sudo`)

```bash
sudo apt-get install -y iproute2 nftables tayga conntrack ethtool
cargo build --bin nat-matrix-node
sudo python3 scripts/nat-matrix/run_nat_matrix.py \
  --binary target/debug/nat-matrix-node \
  --scenarios all \
  --json-report target/nat-matrix-report.json
```

Run offline helper unit tests on any OS:

```bash
python3 -m unittest scripts/nat-matrix/test_nat_matrix_helpers.py
```
