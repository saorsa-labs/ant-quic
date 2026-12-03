// Copyright 2026 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! ADR-025 Pillar 3A: `AQPM` coordinated punch over a live relayed
//! connection, then in-connection relay-to-direct migration
//! (`InConnectionMigrationV1`, `0x50C6`) with zero re-handshakes.
//!
//! Three loopback endpoints: A (initiator), R (relay), B (target). B sits
//! behind [`ConeNat`], a UDP proxy that drops everything from A until B has
//! sent something toward A through it, as a NAT or stateful firewall does.
//! Only B's `AQPM` openers do that, so a migration proves the coordinated
//! punch; the negative control turns `AQPM` off and the migration fails.

#![cfg(all(unix, feature = "platform-verifier", feature = "network-discovery"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ant_quic::masque::RelayForwardMode;
use ant_quic::{
    MigrationConfig, MtuConfig, P2pConfig, P2pConfigBuilder, P2pEndpoint, PeerId,
    PeerLifecycleEvent, StrategyConfig, TraversalMethod,
};
use tokio::net::UdpSocket;

const WITHIN: Duration = Duration::from_secs(20);

/// Opener datagram magic (`relay_punch::PUNCH_OPENER_MAGIC`).
const OPENER_MAGIC: [u8; 4] = [0x00, b'P', b'M', 0x01];
const OPENER_LEN: usize = 20;

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn local(addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
    } else {
        addr
    }
}

fn fast_migration(initial_delay: Duration) -> MigrationConfig {
    MigrationConfig {
        auto_migrate: true,
        initial_delay,
        probe_interval: Duration::from_millis(200),
        validation_timeout: Duration::from_millis(1500),
        max_attempts: 3,
        ..MigrationConfig::default()
    }
}

fn base_builder() -> P2pConfigBuilder {
    P2pConfig::builder()
        .bind_addr(loopback())
        .port_mapping_enabled(false)
}

async fn endpoint(builder: P2pConfigBuilder) -> P2pEndpoint {
    P2pEndpoint::new(builder.build().expect("config"))
        .await
        .expect("endpoint binds")
}

fn accept_pump(endpoint: &P2pEndpoint) -> tokio::task::JoinHandle<()> {
    let endpoint = endpoint.clone();
    tokio::spawn(async move { while endpoint.accept().await.is_some() {} })
}

fn relay_only(relay_addr: SocketAddr) -> StrategyConfig {
    StrategyConfig {
        ipv4_timeout: Duration::ZERO,
        ipv6_timeout: Duration::ZERO,
        ipv6_enabled: false,
        holepunch_timeout: Duration::ZERO,
        max_holepunch_rounds: 0,
        coordinator: None,
        relay_enabled: true,
        relay_addrs: vec![relay_addr],
        relay_timeout: Duration::from_secs(10),
    }
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WITHIN;
    while !check() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn expect_message(receiver: &P2pEndpoint, expected: &[u8]) {
    let (_, data) = tokio::time::timeout(WITHIN, receiver.recv())
        .await
        .expect("message in time")
        .expect("message");
    assert_eq!(data, expected);
}

fn is_opener(payload: &[u8]) -> bool {
    payload.len() == OPENER_LEN && payload[..OPENER_MAGIC.len()] == OPENER_MAGIC
}

/// A full-cone NAT with address-restricted filtering in front of B.
///
/// Outside sources send to `public`. Each one gets its own inside socket
/// toward B, so B sees outside source X as that socket. Packets from B to an
/// inside socket leave from `public` to X. Packets from `gated` (A) are
/// dropped until B has sent anything to A's inside socket (`inside_for_gated`).
struct ConeNat {
    public: SocketAddr,
    inside_for_gated: SocketAddr,
    opened: Arc<AtomicBool>,
    dropped_from_gated: Arc<AtomicU64>,
    openers_toward_gated: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl ConeNat {
    async fn start(inside_target: SocketAddr, gated: SocketAddr) -> Self {
        let public_socket = Arc::new(UdpSocket::bind(loopback()).await.expect("nat binds"));
        let public = public_socket.local_addr().expect("nat addr");
        let opened = Arc::new(AtomicBool::new(false));
        let dropped_from_gated = Arc::new(AtomicU64::new(0));
        let openers_toward_gated = Arc::new(AtomicU64::new(0));

        let shared = (
            Arc::clone(&public_socket),
            Arc::clone(&opened),
            Arc::clone(&openers_toward_gated),
        );
        let spawn_inside = move |outside: SocketAddr, inside: Arc<UdpSocket>| {
            let public_socket = Arc::clone(&shared.0);
            let opened = Arc::clone(&shared.1);
            let openers = Arc::clone(&shared.2);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, _)) = inside.recv_from(&mut buf).await {
                    if outside == gated {
                        if is_opener(&buf[..n]) {
                            openers.fetch_add(1, Ordering::Relaxed);
                        }
                        opened.store(true, Ordering::Release);
                    }
                    let _ = public_socket.send_to(&buf[..n], outside).await;
                }
            })
        };

        let gated_inside = Arc::new(UdpSocket::bind(loopback()).await.expect("inside binds"));
        let inside_for_gated = gated_inside.local_addr().expect("inside addr");
        let mut inside_tasks = vec![spawn_inside(gated, Arc::clone(&gated_inside))];
        let mut routes: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        routes.insert(gated, gated_inside);

        let front = Arc::clone(&public_socket);
        let gate = Arc::clone(&opened);
        let dropped = Arc::clone(&dropped_from_gated);
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, src)) = front.recv_from(&mut buf).await else {
                    break;
                };
                if src == gated && !gate.load(Ordering::Acquire) {
                    dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let inside = match routes.get(&src) {
                    Some(inside) => Arc::clone(inside),
                    None => {
                        let Ok(inside) = UdpSocket::bind(loopback()).await else {
                            break;
                        };
                        let inside = Arc::new(inside);
                        inside_tasks.push(spawn_inside(src, Arc::clone(&inside)));
                        routes.insert(src, Arc::clone(&inside));
                        inside
                    }
                };
                let _ = inside.send_to(&buf[..n], inside_target).await;
            }
            for task in inside_tasks {
                task.abort();
            }
        });
        Self {
            public,
            inside_for_gated,
            opened,
            dropped_from_gated,
            openers_toward_gated,
            task,
        }
    }
}

impl Drop for ConeNat {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// R, B behind a [`ConeNat`], and A. A and B advertise only the addresses
/// the NAT gives them, so A never learns B's real socket.
struct Topology {
    a: P2pEndpoint,
    b: P2pEndpoint,
    relay: P2pEndpoint,
    nat: ConeNat,
    b_id: PeerId,
    relay_addr: SocketAddr,
    _pumps: [tokio::task::JoinHandle<()>; 2],
}

impl Topology {
    async fn start(
        a_builder: P2pConfigBuilder,
        b_builder: P2pConfigBuilder,
        relay_builder: P2pConfigBuilder,
    ) -> Self {
        let relay = endpoint(relay_builder).await;
        let relay_addr = local(relay.local_addr().expect("relay addr"));
        let b = endpoint(b_builder).await;
        let b_addr = local(b.local_addr().expect("b addr"));
        let a = endpoint(a_builder).await;
        let a_addr = local(a.local_addr().expect("a addr"));
        let nat = ConeNat::start(b_addr, a_addr).await;
        b.set_relay_punch_candidates_for_testing(Some(vec![nat.public]));
        a.set_relay_punch_candidates_for_testing(Some(vec![nat.inside_for_gated]));
        let pumps = [accept_pump(&b), accept_pump(&relay)];
        let b_id = b.peer_id();
        Self {
            a,
            b,
            relay,
            nat,
            b_id,
            relay_addr,
            _pumps: pumps,
        }
    }

    async fn connect_via_relay(&self) -> ant_quic::high_level::Connection {
        let (conn, _) = tokio::time::timeout(
            Duration::from_secs(30),
            self.a.connect_with_fallback(
                Some(self.nat.public),
                None,
                Some(relay_only(self.relay_addr)),
                Some(self.b_id),
            ),
        )
        .await
        .expect("relay connect bounded")
        .expect("relay connect");
        assert!(matches!(conn.traversal_method, TraversalMethod::Relay));
        let quic = self
            .a
            .get_quic_connection(&self.b_id)
            .expect("lookup")
            .expect("connection live");
        assert!(quic.local_slot().is_virtual(), "starts on the relay path");
        quic
    }

    async fn shutdown(self) {
        self.a.shutdown().await;
        self.b.shutdown().await;
        self.relay.shutdown().await;
    }
}

/// The same QUIC connection is now on a physical slot, and no lifecycle
/// event replaced it.
fn assert_same_connection_now_direct(
    a: &P2pEndpoint,
    b_id: &PeerId,
    before: &ant_quic::high_level::Connection,
    lifecycle: &mut tokio::sync::broadcast::Receiver<PeerLifecycleEvent>,
) {
    let after = a
        .get_quic_connection(b_id)
        .expect("lookup")
        .expect("connection live");
    assert_eq!(
        after.stable_id(),
        before.stable_id(),
        "same QUIC connection"
    );
    assert!(
        before.local_slot().is_physical(),
        "moved to a physical slot"
    );
    assert!(!ant_quic::is_synthetic_virtual_addr(after.remote_address()));
    while let Ok(event) = lifecycle.try_recv() {
        assert!(
            !matches!(event, PeerLifecycleEvent::Replaced { .. }),
            "in-connection migration keeps the connection generation: {event:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aqpm_opens_the_nat_and_migrates_the_same_connection() {
    let migration = fast_migration(Duration::from_millis(300));
    let topo = Topology::start(
        base_builder().migration(migration),
        base_builder(),
        base_builder(),
    )
    .await;
    let mut lifecycle = topo.a.subscribe_peer_events(&topo.b_id);
    let conn = topo.connect_via_relay().await;

    let stats = topo.a.migration_stats();
    eventually("AQPM-coordinated in-connection migration", || {
        stats.successful.load(Ordering::Relaxed) == 1
    })
    .await;
    assert_eq!(stats.failed.load(Ordering::Relaxed), 0);
    assert!(stats.relay_punch_coordinated.load(Ordering::Relaxed) >= 1);
    assert!(
        topo.nat.openers_toward_gated.load(Ordering::Relaxed) >= 1,
        "B's AQPM openers opened the NAT"
    );
    assert!(topo.nat.opened.load(Ordering::Acquire));
    assert_eq!(
        normalize(conn.remote_address()),
        topo.nat.public,
        "direct path goes through B's NAT mapping"
    );
    assert_same_connection_now_direct(&topo.a, &topo.b_id, &conn, &mut lifecycle);

    topo.a
        .send(&topo.b_id, b"after-aqpm-migration")
        .await
        .expect("send");
    expect_message(&topo.b, b"after-aqpm-migration").await;
    topo.shutdown().await;
}

/// Negative control: without `AQPM` the NAT never opens, so unilateral
/// probing fails and the connection stays on the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_aqpm_unilateral_probing_cannot_cross_the_nat() {
    let migration = fast_migration(Duration::from_millis(300));
    let topo = Topology::start(
        base_builder().migration(migration),
        base_builder(),
        base_builder(),
    )
    .await;
    topo.a.set_relay_punch_disabled_for_testing(true);
    let conn = topo.connect_via_relay().await;

    let stats = topo.a.migration_stats();
    eventually("unilateral migration gives up", || {
        stats.failed.load(Ordering::Relaxed) >= 1
    })
    .await;
    assert_eq!(stats.successful.load(Ordering::Relaxed), 0);
    assert_eq!(stats.relay_punch_coordinated.load(Ordering::Relaxed), 0);
    assert!(
        !topo.nat.opened.load(Ordering::Acquire),
        "nothing opened B's NAT"
    );
    assert!(
        topo.nat.dropped_from_gated.load(Ordering::Relaxed) >= 1,
        "A's probes reached the NAT and were filtered"
    );
    assert!(
        conn.local_slot().is_virtual(),
        "the connection stays on the relay"
    );

    topo.a
        .send(&topo.b_id, b"still-relayed")
        .await
        .expect("send");
    expect_message(&topo.b, b"still-relayed").await;
    topo.shutdown().await;
}

fn normalize(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// The ADR-025 set together, with the MTU capped at 1,280 B: `Hybrid` relay
/// forwarding (`DatagramMuxV1`), standby relay retention (`0x50C7`), `AQPM`
/// through B's NAT and `0x50C6`, with traffic flowing across the migration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase3_set_migrates_through_the_nat_with_concurrent_traffic() {
    let mtu = MtuConfig {
        initial_mtu: 1200,
        min_mtu: 1200,
        discovery_enabled: true,
        max_mtu: 1280,
        auto_pqc_adjustment: false,
    };
    // A long initial delay leaves time to check the relayed state first.
    let a_builder = base_builder()
        .mtu(mtu)
        .phase3_traversal_defaults()
        .migration(fast_migration(Duration::from_millis(2500)));
    let topo = Topology::start(
        a_builder,
        base_builder().phase3_traversal_defaults(),
        base_builder().relay_forward_mode(RelayForwardMode::Hybrid),
    )
    .await;
    let b_id = topo.b_id;
    let mut lifecycle = topo.a.subscribe_peer_events(&b_id);
    let conn = topo.connect_via_relay().await;

    // Before the migration: Hybrid datagram lane in use, 0x50C7 negotiated.
    topo.a.send(&b_id, b"over-the-relay").await.expect("send");
    expect_message(&topo.b, b"over-the-relay").await;
    let (datagrams, _, mux_v1_sessions) = topo.a.relay_lane_counts_for_testing();
    assert!(
        mux_v1_sessions >= 1,
        "DatagramMuxV1 negotiated with the relay"
    );
    assert!(datagrams > 0, "Hybrid forwarding used the datagram lane");
    assert!(
        conn.supports_path_standby_relay_v1(),
        "PathStandbyRelayV1 (0x50C7) negotiated"
    );
    assert!(conn.local_slot().is_virtual());
    assert_eq!(
        topo.a.migration_stats().successful.load(Ordering::Relaxed),
        0
    );

    let payload = vec![0xA5u8; 1100];
    let sent = Arc::new(AtomicU64::new(0));
    let sender = {
        let a = topo.a.clone();
        let payload = payload.clone();
        let sent = Arc::clone(&sent);
        tokio::spawn(async move {
            for _ in 0..40 {
                if a.send(&b_id, &payload).await.is_ok() {
                    sent.fetch_add(1, Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    };

    let stats = topo.a.migration_stats();
    eventually("migration with Hybrid + standby enabled", || {
        stats.successful.load(Ordering::Relaxed) == 1
    })
    .await;
    assert!(stats.relay_punch_coordinated.load(Ordering::Relaxed) >= 1);
    assert!(topo.nat.openers_toward_gated.load(Ordering::Relaxed) >= 1);
    sender.await.expect("sender task");
    assert_same_connection_now_direct(&topo.a, &b_id, &conn, &mut lifecycle);
    // The initiator keeps the relay path as a standby once its path
    // validation timer closes the migration.
    eventually("the relay path is kept as a standby (0x50C7)", || {
        conn.standby_relay_remote()
            .is_some_and(ant_quic::is_synthetic_virtual_addr)
    })
    .await;

    let total = sent.load(Ordering::Relaxed);
    assert_eq!(total, 40, "every send across the migration succeeded");
    for _ in 0..total {
        expect_message(&topo.b, &payload).await;
    }
    topo.a
        .send(&b_id, b"after-phase3-migration")
        .await
        .expect("send");
    expect_message(&topo.b, b"after-phase3-migration").await;
    topo.shutdown().await;
}
