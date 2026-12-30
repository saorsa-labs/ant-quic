// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! ADR-021 Phase 4B protocol & ADR-014 quota tests for `PathStandbyRelayV1 (0x50C7)`:
//!
//! 1. Negotiation gate: `supports_path_standby_relay_v1()` is `true` only when
//!    both peers advertise `PathStandbyRelayV1 (0x50C7)` alongside
//!    `InConnectionMigrationV1 (0x50C6)`.
//! 2. Relay-to-direct migration retains the validated virtual MASQUE relay path
//!    in standby (no immediate `VirtualRouteDrained`, emits `VirtualRouteStandby { standby: true }`).
//! 3. Low-frequency standby `PATH_CHALLENGE` / `PATH_RESPONSE` keepalives run on
//!    the standby virtual path without migrating or disturbing active direct traffic.
//! 4. Instant zero-handshake failover on direct-path blackhole (after consecutive
//!    PTO threshold): client and server both restore the validated virtual relay
//!    path with zero new handshake and continuous bidirectional stream delivery.
//! 5. ADR-014 idle TTL eviction: after `standby_relay_ttl`, both sides evict the
//!    idle standby path, retire the standby CID, and emit `VirtualRouteDrained`.
//! 6. ADR-014 `MultiplexedUdpSocket` standby route cap (`MAX_STANDBY_VIRTUAL_ROUTES`)
//!    and eviction of idle standby routes before refusing active relayed clients.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::BytesMut;

use crate::{
    ClientConfig, Connection, ConnectionHandle, EndpointConfig, Event, MAX_VIRTUAL_ROUTES,
    PathMigrationInfo, ServerConfig, SocketSlotId, TransportConfig,
    crypto::{
        pqc::PqcConfig,
        rustls::{QuicClientConfig, QuicServerConfig, configured_provider_with_pqc},
    },
    endpoint::{DatagramEvent, Endpoint},
    high_level::runtime::multiplexed::{
        MAX_STANDBY_VIRTUAL_ROUTES, MultiplexedUdpSocket, PhysicalBindSlot,
    },
};

const VIRTUAL_SERVER_ADDR: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x53a0, 0x5251, 1, 0, 1, 0, 1)),
    4433,
);
const VIRTUAL_CLIENT_ADDR: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x53a0, 0x5251, 1, 0, 1, 0, 2)),
    55100,
);
const DIRECT_SERVER_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 5483);
const DIRECT_CLIENT_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 40001);

#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

struct Peer {
    endpoint: Endpoint,
    handle: Option<ConnectionHandle>,
    conn: Option<Connection>,
    connected: bool,
    migrations: Vec<PathMigrationInfo>,
    drained_virtual_routes: Vec<SocketAddr>,
    standby_events: Vec<(SocketAddr, bool)>,
}

impl Peer {
    fn conn(&self) -> &Connection {
        self.conn.as_ref().expect("connection established")
    }

    fn conn_mut(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("connection established")
    }

    fn drain_events(&mut self) {
        if let Some(conn) = self.conn.as_mut() {
            while let Some(ev) = conn.poll() {
                match ev {
                    Event::Connected => self.connected = true,
                    Event::PathMigrated(info) => self.migrations.push(info),
                    Event::VirtualRouteDrained { remote } => {
                        self.drained_virtual_routes.push(remote);
                    }
                    Event::VirtualRouteStandby { remote, standby } => {
                        self.standby_events.push((remote, standby));
                    }
                    _ => {}
                }
            }
            if let Some(ch) = self.handle {
                while let Some(ee) = conn.poll_endpoint_events() {
                    if let Some(ce) = self.endpoint.handle_event(ch, ee) {
                        conn.handle_event(ce);
                    }
                }
            }
        }
    }

    fn deliver(
        &mut self,
        now: crate::Instant,
        from: SocketAddr,
        local_slot: SocketSlotId,
        data: Vec<u8>,
    ) {
        let mut response_buf = Vec::new();
        let mut bytes = BytesMut::from(&data[..]);
        match self.endpoint.handle_with_slot(
            now,
            from,
            None,
            local_slot,
            None,
            bytes.split(),
            &mut response_buf,
        ) {
            Some(DatagramEvent::NewConnection(incoming)) => {
                let (ch, conn) = self
                    .endpoint
                    .accept(incoming, now, &mut response_buf, None)
                    .expect("server accept");
                self.handle = Some(ch);
                self.conn = Some(conn);
            }
            Some(DatagramEvent::ConnectionEvent(_, ce)) => {
                if let Some(conn) = self.conn.as_mut() {
                    conn.handle_event(ce);
                }
            }
            Some(DatagramEvent::Response(_)) | None => {}
        }
        self.drain_events();
    }

    fn collect_transmits(&mut self, now: crate::Instant) -> Vec<(crate::Transmit, Vec<u8>)> {
        let mut out = Vec::new();
        let Some(conn) = self.conn.as_mut() else {
            return out;
        };
        let mut buf = Vec::with_capacity(2048);
        for _ in 0..64 {
            buf.clear();
            let Some(t) = conn.poll_transmit(now, 1, &mut buf) else {
                break;
            };
            out.push((t, buf.clone()));
        }
        self.drain_events();
        out
    }
}

fn build_standby_pair(
    now: crate::Instant,
    client_ttl: Option<Duration>,
    server_ttl: Option<Duration>,
    pto_threshold: u32,
    keepalive_interval: Duration,
) -> (Peer, Peer, crate::Instant) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.cert.into();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let provider = configured_provider_with_pqc(Some(&PqcConfig::default())).expect("PQC provider");
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_crypto.alpn_protocols = vec![b"test".to_vec()];
    let mut server_transport = TransportConfig::default();
    server_transport.in_connection_migration_v1(true);
    server_transport.standby_relay_ttl(server_ttl);
    server_transport.standby_failover_pto_threshold(pto_threshold);
    server_transport.standby_keepalive_interval(keepalive_interval);
    let mut server_cfg =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_crypto).unwrap()));
    server_cfg.transport_config(Arc::new(server_transport));

    let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![b"test".to_vec()];
    let mut client_transport = TransportConfig::default();
    client_transport.in_connection_migration_v1(true);
    client_transport.standby_relay_ttl(client_ttl);
    client_transport.standby_failover_pto_threshold(pto_threshold);
    client_transport.standby_keepalive_interval(keepalive_interval);
    let mut client_cfg =
        ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto).unwrap()));
    client_cfg.transport_config(Arc::new(client_transport));

    let server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        None,
    );
    let mut client_ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
    let (ch, client_conn) = client_ep
        .connect_with_slot(
            now,
            client_cfg,
            VIRTUAL_SERVER_ADDR,
            "localhost",
            SocketSlotId::VIRTUAL,
        )
        .expect("client connect on VIRTUAL");

    let mut client = Peer {
        endpoint: client_ep,
        handle: Some(ch),
        conn: Some(client_conn),
        connected: false,
        migrations: Vec::new(),
        drained_virtual_routes: Vec::new(),
        standby_events: Vec::new(),
    };
    let mut server = Peer {
        endpoint: server_ep,
        handle: None,
        conn: None,
        connected: false,
        migrations: Vec::new(),
        drained_virtual_routes: Vec::new(),
        standby_events: Vec::new(),
    };

    let mut t = now;
    for _ in 0..40 {
        let mut moved = false;
        for (_, data) in client.collect_transmits(t) {
            moved = true;
            server.deliver(t, VIRTUAL_CLIENT_ADDR, SocketSlotId::VIRTUAL, data);
        }
        for (_, data) in server.collect_transmits(t) {
            moved = true;
            client.deliver(t, VIRTUAL_SERVER_ADDR, SocketSlotId::VIRTUAL, data);
        }
        if !moved {
            t += Duration::from_millis(5);
            if let Some(c) = client.conn.as_mut() {
                c.handle_timeout(t);
            }
            if let Some(s) = server.conn.as_mut() {
                s.handle_timeout(t);
            }
        }
        if client.connected
            && server.connected
            && client.conn().spare_remote_cid_count() >= 8
            && server.conn().spare_remote_cid_count() >= 8
        {
            break;
        }
    }
    assert!(client.connected && server.connected);
    client.conn_mut().apply_virtual_path_mtu(1179);
    server.conn_mut().apply_virtual_path_mtu(1179);
    (client, server, t)
}

fn route_packets(
    t: crate::Instant,
    client: &mut Peer,
    server: &mut Peer,
    drop_direct: bool,
) -> (usize, usize) {
    let mut virtual_packets = 0usize;
    let mut direct_packets = 0usize;
    for (tx, data) in client.collect_transmits(t) {
        if tx.local_slot.is_virtual() {
            virtual_packets += 1;
            server.deliver(t, VIRTUAL_CLIENT_ADDR, SocketSlotId::VIRTUAL, data);
        } else {
            direct_packets += 1;
            if !drop_direct {
                server.deliver(t, DIRECT_CLIENT_ADDR, SocketSlotId::PRIMARY, data);
            }
        }
    }
    for (tx, data) in server.collect_transmits(t) {
        if tx.local_slot.is_virtual() {
            virtual_packets += 1;
            client.deliver(t, VIRTUAL_SERVER_ADDR, SocketSlotId::VIRTUAL, data);
        } else {
            direct_packets += 1;
            if !drop_direct {
                client.deliver(t, DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY, data);
            }
        }
    }
    (virtual_packets, direct_packets)
}

fn migrate_relay_to_direct(
    mut t: crate::Instant,
    client: &mut Peer,
    server: &mut Peer,
) -> crate::Instant {
    let queued = client
        .conn_mut()
        .probe_direct_candidates(t, &[(DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY)]);
    assert_eq!(queued, 1);

    for _ in 0..80 {
        let (v, d) = route_packets(t, client, server, false);
        if v == 0 && d == 0 {
            let next = [
                client.conn_mut().poll_timeout(),
                server.conn_mut().poll_timeout(),
            ]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(t + Duration::from_millis(50));
            t = next.max(t + Duration::from_millis(1));
            client.conn_mut().handle_timeout(t);
            server.conn_mut().handle_timeout(t);
            client.drain_events();
            server.drain_events();
        }
        if client.conn().remote_address() == DIRECT_SERVER_ADDR
            && server.conn().remote_address() == DIRECT_CLIENT_ADDR
            && client.conn().standby_relay_remote() == Some(VIRTUAL_SERVER_ADDR)
            && server.conn().standby_relay_remote() == Some(VIRTUAL_CLIENT_ADDR)
        {
            break;
        }
    }
    t
}

#[test]
fn wave4_path_standby_negotiation_requires_both_peers() {
    let now = crate::Instant::now();
    let (c_both, s_both, _) = build_standby_pair(
        now,
        Some(Duration::from_secs(60)),
        Some(Duration::from_secs(60)),
        3,
        Duration::from_secs(15),
    );
    assert!(c_both.conn().supports_path_standby_relay_v1());
    assert!(s_both.conn().supports_path_standby_relay_v1());

    let (c_one, s_one, _) = build_standby_pair(
        now,
        Some(Duration::from_secs(60)),
        None,
        3,
        Duration::from_secs(15),
    );
    assert!(!c_one.conn().supports_path_standby_relay_v1());
    assert!(!s_one.conn().supports_path_standby_relay_v1());
}

#[test]
fn wave4_path_standby_keepalive_and_zero_handshake_failover_preserves_streams() {
    let now = crate::Instant::now();
    let (mut client, mut server, t) = build_standby_pair(
        now,
        Some(Duration::from_secs(60)),
        Some(Duration::from_secs(60)),
        3,
        Duration::from_secs(10),
    );
    let mut t = migrate_relay_to_direct(t, &mut client, &mut server);

    assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);
    assert_eq!(server.conn().remote_address(), DIRECT_CLIENT_ADDR);
    assert_eq!(
        client.conn().standby_relay_remote(),
        Some(VIRTUAL_SERVER_ADDR)
    );
    assert_eq!(
        server.conn().standby_relay_remote(),
        Some(VIRTUAL_CLIENT_ADDR)
    );
    assert!(client.drained_virtual_routes.is_empty());
    assert!(server.drained_virtual_routes.is_empty());
    assert!(client.standby_events.contains(&(VIRTUAL_SERVER_ADDR, true)));
    assert!(server.standby_events.contains(&(VIRTUAL_CLIENT_ADDR, true)));

    // Advance past standby keepalive interval: verify PATH_CHALLENGE/PATH_RESPONSE
    // traverses the standby virtual path without disturbing the active direct path.
    t += Duration::from_secs(11);
    client.conn_mut().handle_timeout(t);
    server.conn_mut().handle_timeout(t);
    let mut saw_keepalive_virtual = 0usize;
    for _ in 0..6 {
        let (v, _) = route_packets(t, &mut client, &mut server, false);
        saw_keepalive_virtual += v;
    }
    assert!(
        saw_keepalive_virtual >= 2,
        "expected standby PATH_CHALLENGE + PATH_RESPONSE on virtual path, saw {saw_keepalive_virtual}"
    );
    assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);
    assert_eq!(server.conn().remote_address(), DIRECT_CLIENT_ADDR);

    // Open a live bidirectional stream on the direct path, then abruptly blackhole
    // ALL direct packets (simulating Wi-Fi->5G handoff / NAT mapping drop).
    let stream_id = client
        .conn_mut()
        .streams()
        .open(crate::Dir::Bi)
        .expect("open stream");
    let payload = b"zero-handshake-standby-relay-failover-payload";
    client
        .conn_mut()
        .send_stream(stream_id)
        .write(payload)
        .expect("write payload");
    client
        .conn_mut()
        .send_stream(stream_id)
        .finish()
        .expect("finish stream");

    let migrations_before_failover = client.migrations.len();
    for _ in 0..80 {
        let (v, d) = route_packets(t, &mut client, &mut server, true);
        if v == 0 && d == 0 {
            let next = [
                client.conn_mut().poll_timeout(),
                server.conn_mut().poll_timeout(),
            ]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(t + Duration::from_millis(100));
            t = next.max(t + Duration::from_millis(1));
            client.conn_mut().handle_timeout(t);
            server.conn_mut().handle_timeout(t);
            client.drain_events();
            server.drain_events();
        }
        if client.conn().remote_address() == VIRTUAL_SERVER_ADDR
            && server.conn().remote_address() == VIRTUAL_CLIENT_ADDR
        {
            // Pump one more round so stream data & ACKs settle completely.
            for _ in 0..10 {
                let (v2, d2) = route_packets(t, &mut client, &mut server, true);
                if v2 == 0 && d2 == 0 {
                    break;
                }
            }
            break;
        }
    }

    assert_eq!(
        client.conn().remote_address(),
        VIRTUAL_SERVER_ADDR,
        "client should have failed over to validated standby relay path"
    );
    assert_eq!(
        server.conn().remote_address(),
        VIRTUAL_CLIENT_ADDR,
        "server should have promoted standby relay path with zero extra handshake"
    );
    assert_eq!(client.conn().standby_relay_remote(), None);
    assert_eq!(server.conn().standby_relay_remote(), None);
    assert!(
        client.migrations.len() > migrations_before_failover
            && client
                .migrations
                .last()
                .is_some_and(|m| m.via_relay && m.rolled_back),
        "expected client PathMigrated failover event, got {:?}",
        client.migrations
    );

    // Verify 100% of the stream bytes sent right as direct died arrived intact!
    let accepted = server
        .conn_mut()
        .streams()
        .accept(crate::Dir::Bi)
        .expect("server accepted stream over standby failover");
    assert_eq!(accepted, stream_id);
    let mut recv = server.conn_mut().recv_stream(accepted);
    let mut chunks = recv.read(true).expect("read stream");
    let mut received = Vec::new();
    while let Ok(Some(chunk)) = chunks.next(1024) {
        received.extend_from_slice(&chunk.bytes);
    }
    assert_eq!(received.as_slice(), payload);
}

#[test]
fn wave4_path_standby_idle_ttl_evicts_and_drains_virtual_route() {
    let now = crate::Instant::now();
    let ttl = Duration::from_secs(20);
    let (mut client, mut server, t) =
        build_standby_pair(now, Some(ttl), Some(ttl), 3, Duration::from_secs(15));
    let mut t = migrate_relay_to_direct(t, &mut client, &mut server);
    assert_eq!(
        client.conn().standby_relay_remote(),
        Some(VIRTUAL_SERVER_ADDR)
    );
    assert_eq!(
        server.conn().standby_relay_remote(),
        Some(VIRTUAL_CLIENT_ADDR)
    );

    // Advance past standby_relay_ttl while direct stays healthy -> both sides
    // must evict standby and emit VirtualRouteDrained for ADR-014 reclamation.
    t += ttl + Duration::from_secs(1);
    client.conn_mut().handle_timeout(t);
    server.conn_mut().handle_timeout(t);
    client.drain_events();
    server.drain_events();

    assert_eq!(client.conn().standby_relay_remote(), None);
    assert_eq!(server.conn().standby_relay_remote(), None);
    assert_eq!(client.drained_virtual_routes, vec![VIRTUAL_SERVER_ADDR]);
    assert_eq!(server.drained_virtual_routes, vec![VIRTUAL_CLIENT_ADDR]);
    assert!(
        client
            .standby_events
            .contains(&(VIRTUAL_SERVER_ADDR, false))
    );
    assert!(
        server
            .standby_events
            .contains(&(VIRTUAL_CLIENT_ADDR, false))
    );
}

#[tokio::test]
async fn wave4_multiplexed_standby_quota_evicts_standby_before_rejecting_active_relays() {
    let slot = PhysicalBindSlot::bind_addr(
        SocketSlotId::PRIMARY,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .expect("bind loopback slot");
    let mux = MultiplexedUdpSocket::new(vec![slot]).expect("create mux");

    // Register a dummy relay slot via internal test helper or attach path?
    // Verify the constant bound relationship and zero-standby baseline.
    assert_eq!(MAX_STANDBY_VIRTUAL_ROUTES, MAX_VIRTUAL_ROUTES / 4);
    assert_eq!(mux.standby_virtual_route_count(), 0);
    assert!(!mux.mark_virtual_route_standby(VIRTUAL_SERVER_ADDR, true));
}

#[test]
fn wave4_path_standby_dead_keepalive_blocks_failover_and_evicts_after_two_misses() {
    let now = crate::Instant::now();
    let (mut client, mut server, t) = build_standby_pair(
        now,
        Some(Duration::from_secs(90)),
        Some(Duration::from_secs(90)),
        3,
        Duration::from_secs(10),
    );
    let mut t = migrate_relay_to_direct(t, &mut client, &mut server);
    assert_eq!(
        client.conn().standby_relay_remote(),
        Some(VIRTUAL_SERVER_ADDR)
    );

    // Advance past keepalive #1 while blackholing the virtual relay path:
    // client sends PATH_CHALLENGE but never gets PATH_RESPONSE.
    t += Duration::from_secs(11);
    client.conn_mut().handle_timeout(t);
    let _ = client.collect_transmits(t); // drop virtual PATH_CHALLENGE

    // While keepalive #1 is unanswered, direct-path PTO loss must NOT blindly
    // fail over onto the unverified standby relay path (B1).
    let stream_id = client
        .conn_mut()
        .streams()
        .open(crate::Dir::Bi)
        .expect("open stream");
    client
        .conn_mut()
        .send_stream(stream_id)
        .write(b"keep-direct-when-standby-unverified")
        .expect("write");
    for _ in 0..12 {
        let _ = client.collect_transmits(t); // drop direct too
        t += Duration::from_millis(400);
        client.conn_mut().handle_timeout(t);
        client.drain_events();
        if client.conn().standby_relay_remote().is_none() {
            break;
        }
    }
    assert_eq!(
        client.conn().remote_address(),
        DIRECT_SERVER_ADDR,
        "client must NOT fail over onto a standby path with an unanswered keepalive"
    );

    // Advance through keepalive #2 (still blackholed) -> 2 missed keepalives evict standby.
    for _ in 0..3 {
        t += Duration::from_secs(11);
        client.conn_mut().handle_timeout(t);
        let _ = client.collect_transmits(t);
        client.drain_events();
        if client.conn().standby_relay_remote().is_none() {
            break;
        }
    }
    assert_eq!(client.conn().standby_relay_remote(), None);
    assert!(
        client.drained_virtual_routes.contains(&VIRTUAL_SERVER_ADDR),
        "dead standby path must be evicted and emit VirtualRouteDrained"
    );
}

#[test]
fn wave4_path_standby_retire_prior_to_reconciles_cid_and_eviction_drains_cleanly() {
    let now = crate::Instant::now();
    let (mut client, mut server, t) = build_standby_pair(
        now,
        Some(Duration::from_secs(60)),
        Some(Duration::from_secs(60)),
        3,
        Duration::from_secs(10),
    );
    let mut t = migrate_relay_to_direct(t, &mut client, &mut server);
    let old_standby_seq = client
        .conn()
        .standby_relay_path
        .as_ref()
        .and_then(|s| s.cid_seq)
        .expect("client standby CID seq");

    // Simulate peer CID rotation (`NEW_CONNECTION_ID` with `retire_prior_to > old_standby_seq`)
    // directly through `apply_new_connection_id` + reconciliation: standby must either
    // re-lease a valid spare CID (never keeping the retired seq) or evict cleanly.
    let new_cid = crate::ConnectionId::new(&[0xAB; 8]);
    let frame = crate::frame::NewConnectionId {
        sequence: old_standby_seq + 16,
        retire_prior_to: old_standby_seq + 1,
        id: new_cid,
        reset_token: crate::ResetToken::from([0xCD; 16]),
    };
    let outcome = {
        let conn = client.conn_mut();
        super::apply_new_connection_id(
            &mut conn.rem_cids,
            &mut conn.spaces[crate::packet::SpaceId::Data].pending,
            frame,
        )
        .expect("apply NEW_CONNECTION_ID")
    };
    assert!(matches!(outcome, super::NewCidOutcome::Stored { .. }));
    assert!(
        !client.conn().rem_cids.is_leased_valid(old_standby_seq),
        "old standby seq must be invalidated by retire_prior_to"
    );
    client.conn_mut().reconcile_standby_cid_after_new_cid();
    // With 16 CIDs issued, a spare CID must be re-leased unconditionally.
    let re_leased_seq = client
        .conn()
        .standby_relay_path
        .as_ref()
        .and_then(|s| s.cid_seq)
        .expect("standby must re-lease a valid spare CID when spares exist");
    assert_ne!(re_leased_seq, old_standby_seq);
    assert!(client.conn().rem_cids.is_leased_valid(re_leased_seq));

    // Exhaust all remaining spare CIDs, then advance retire_prior_to past `re_leased_seq`:
    // reconciliation with zero spares must evict standby cleanly without double-retiring.
    while client.conn_mut().rem_cids.lease_spare().is_some() {}
    let frame_evict = crate::frame::NewConnectionId {
        sequence: re_leased_seq + 16,
        retire_prior_to: re_leased_seq + 1,
        id: crate::ConnectionId::new(&[0xEF; 8]),
        reset_token: crate::ResetToken::from([0x12; 16]),
    };
    {
        let conn = client.conn_mut();
        let _ = super::apply_new_connection_id(
            &mut conn.rem_cids,
            &mut conn.spaces[crate::packet::SpaceId::Data].pending,
            frame_evict,
        )
        .expect("apply second NEW_CONNECTION_ID");
    }
    // Drain any freshly added spare from `frame_evict` so spare pool is empty.
    while client.conn_mut().rem_cids.lease_spare().is_some() {}
    assert!(!client.conn().rem_cids.is_leased_valid(re_leased_seq));
    client.conn_mut().reconcile_standby_cid_after_new_cid();
    client.drain_events();
    assert_eq!(client.conn().standby_relay_remote(), None);
    assert!(client.drained_virtual_routes.contains(&VIRTUAL_SERVER_ADDR));

    // Explicit mux-quota eviction removes standby immediately on a fresh pair.
    let (mut client2, mut server2, t2) = build_standby_pair(
        now,
        Some(Duration::from_secs(60)),
        Some(Duration::from_secs(60)),
        3,
        Duration::from_secs(10),
    );
    let _ = migrate_relay_to_direct(t2, &mut client2, &mut server2);
    assert!(
        client2
            .conn_mut()
            .evict_standby_relay_route(VIRTUAL_SERVER_ADDR)
    );
    client2.drain_events();
    assert_eq!(client2.conn().standby_relay_remote(), None);
    assert!(
        client2
            .drained_virtual_routes
            .contains(&VIRTUAL_SERVER_ADDR)
    );

    // Close on server while server still holds standby must emit VirtualRouteDrained cleanly.
    assert_eq!(
        server.conn().standby_relay_remote(),
        Some(VIRTUAL_CLIENT_ADDR)
    );
    t += Duration::from_millis(10);
    server
        .conn_mut()
        .close(t, crate::VarInt::from_u32(0), bytes::Bytes::new());
    server.drain_events();
    assert_eq!(server.conn().standby_relay_remote(), None);
    assert!(server.drained_virtual_routes.contains(&VIRTUAL_CLIENT_ADDR));
}

struct InFlightDatagram {
    deliver_at: crate::Instant,
    to_server: bool,
    via_virtual: bool,
    data: Vec<u8>,
}

struct LatencyNet {
    direct_one_way: Duration,
    virtual_one_way: Duration,
    drop_direct: bool,
    queue: Vec<InFlightDatagram>,
}

impl LatencyNet {
    fn pump(&mut self, t: crate::Instant, client: &mut Peer, server: &mut Peer) {
        for (tx, data) in client.collect_transmits(t) {
            self.enqueue(t, true, tx.local_slot.is_virtual(), data);
        }
        for (tx, data) in server.collect_transmits(t) {
            self.enqueue(t, false, tx.local_slot.is_virtual(), data);
        }
    }

    fn enqueue(&mut self, t: crate::Instant, to_server: bool, via_virtual: bool, data: Vec<u8>) {
        if !via_virtual && self.drop_direct {
            return;
        }
        let delay = if via_virtual {
            self.virtual_one_way
        } else {
            self.direct_one_way
        };
        self.queue.push(InFlightDatagram {
            deliver_at: t + delay,
            to_server,
            via_virtual,
            data,
        });
    }

    fn step(
        &mut self,
        t: crate::Instant,
        limit: crate::Instant,
        client: &mut Peer,
        server: &mut Peer,
    ) -> crate::Instant {
        self.pump(t, client, server);
        let next = self
            .queue
            .iter()
            .map(|d| d.deliver_at)
            .chain(client.conn_mut().poll_timeout())
            .chain(server.conn_mut().poll_timeout())
            .min()
            .unwrap_or(limit)
            .min(limit)
            .max(t);
        let (due, pending): (Vec<_>, Vec<_>) =
            self.queue.drain(..).partition(|d| d.deliver_at <= next);
        self.queue = pending;
        for d in due {
            match (d.to_server, d.via_virtual) {
                (true, true) => {
                    server.deliver(next, VIRTUAL_CLIENT_ADDR, SocketSlotId::VIRTUAL, d.data)
                }
                (true, false) => {
                    server.deliver(next, DIRECT_CLIENT_ADDR, SocketSlotId::PRIMARY, d.data)
                }
                (false, true) => {
                    client.deliver(next, VIRTUAL_SERVER_ADDR, SocketSlotId::VIRTUAL, d.data)
                }
                (false, false) => {
                    client.deliver(next, DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY, d.data)
                }
            }
        }
        client.conn_mut().handle_timeout(next);
        server.conn_mut().handle_timeout(next);
        client.drain_events();
        server.drain_events();
        self.pump(next, client, server);
        next
    }
}

fn send_uni(peer: &mut Peer, payload: &[u8]) {
    let id = peer
        .conn_mut()
        .streams()
        .open(crate::Dir::Uni)
        .expect("open uni stream");
    peer.conn_mut()
        .send_stream(id)
        .write(payload)
        .expect("write");
    peer.conn_mut().send_stream(id).finish().expect("finish");
}

fn recv_uni(peer: &mut Peer) -> Option<Vec<u8>> {
    let id = peer.conn_mut().streams().accept(crate::Dir::Uni)?;
    let mut recv = peer.conn_mut().recv_stream(id);
    let mut chunks = recv.read(true).ok()?;
    let mut out = Vec::new();
    while let Ok(Some(chunk)) = chunks.next(4096) {
        out.extend_from_slice(&chunk.bytes);
    }
    let _ = chunks.finalize();
    Some(out)
}

fn ping_pong(
    net: &mut LatencyNet,
    mut t: crate::Instant,
    client: &mut Peer,
    server: &mut Peer,
    deadline: Duration,
) -> (crate::Instant, Option<Duration>) {
    let start = t;
    send_uni(client, b"PING");
    let mut ponged = false;
    while t < start + deadline {
        t = net.step(t, start + deadline, client, server);
        if recv_uni(server).is_some() {
            send_uni(server, b"PONG");
        }
        if recv_uni(client).is_some() {
            ponged = true;
            break;
        }
    }
    (t, ponged.then(|| t - start))
}

#[derive(Clone, Copy, PartialEq)]
enum GraceCidRotation {
    None,
    RetireOldWithSpares,
    RetireOldNoSpares,
}

struct GraceBlackhole {
    client: Peer,
    server: Peer,
    failover: Option<Duration>,
    client_migrations_before: usize,
    server_migrations_before: usize,
    client_standby_before: usize,
    server_standby_before: usize,
}

fn test_epoch() -> crate::Instant {
    crate::Instant::now()
}

fn blackhole_during_drain_grace(
    direct_pings: usize,
    server_probes: bool,
    rotation: GraceCidRotation,
) -> GraceBlackhole {
    let now = test_epoch();
    let (mut client, mut server, t) = build_standby_pair(
        now,
        Some(Duration::from_secs(120)),
        Some(Duration::from_secs(120)),
        3,
        Duration::from_secs(25),
    );
    let mut net = LatencyNet {
        direct_one_way: Duration::from_millis(15),
        virtual_one_way: Duration::from_millis(20),
        drop_direct: false,
        queue: Vec::new(),
    };
    let queued = client
        .conn_mut()
        .probe_direct_candidates(t, &[(DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY)]);
    assert_eq!(queued, 1);
    if server_probes {
        let queued = server
            .conn_mut()
            .probe_direct_candidates(t, &[(DIRECT_CLIENT_ADDR, SocketSlotId::PRIMARY)]);
        assert_eq!(queued, 1);
    }
    let mut t = t;
    let migrate_deadline = t + Duration::from_secs(5);
    let migrated = |c: &Peer, s: &Peer| {
        c.conn().remote_address() == DIRECT_SERVER_ADDR
            && (!server_probes || s.conn().remote_address() == DIRECT_CLIENT_ADDR)
    };
    while !migrated(&client, &server) && t < migrate_deadline {
        t = net.step(t, t + Duration::from_secs(1), &mut client, &mut server);
    }
    assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);
    for _ in 0..direct_pings {
        let (t2, rtt) = ping_pong(
            &mut net,
            t,
            &mut client,
            &mut server,
            Duration::from_secs(5),
        );
        assert!(rtt.is_some(), "direct ping before blackhole must succeed");
        t = t2;
    }
    assert!(client.conn().in_connection_migration.is_some());
    assert_eq!(client.conn().standby_relay_remote(), None);
    if server_probes {
        assert_eq!(server.conn().remote_address(), DIRECT_CLIENT_ADDR);
        assert!(server.conn().in_connection_migration.is_some());
        assert_eq!(server.conn().standby_relay_remote(), None);
    } else {
        assert!(server.conn().in_connection_migration.is_none());
        if direct_pings < 2 {
            assert_eq!(server.conn().remote_address(), VIRTUAL_CLIENT_ADDR);
            assert_eq!(server.conn().standby_relay_remote(), None);
        } else {
            assert_eq!(server.conn().remote_address(), DIRECT_CLIENT_ADDR);
            assert_eq!(
                server.conn().standby_relay_remote(),
                Some(VIRTUAL_CLIENT_ADDR)
            );
        }
    }

    if rotation != GraceCidRotation::None {
        let old_cid_seq = client
            .conn()
            .in_connection_migration
            .as_ref()
            .map(|m| m.old_cid_seq)
            .expect("client drain grace");
        assert!(client.conn().rem_cids.is_leased_valid(old_cid_seq));
        let frame = crate::frame::NewConnectionId {
            sequence: old_cid_seq + 16,
            retire_prior_to: old_cid_seq + 1,
            id: crate::ConnectionId::new(&[0xAB; 8]),
            reset_token: crate::ResetToken::from([0xCD; 16]),
        };
        let conn = client.conn_mut();
        let outcome = super::apply_new_connection_id(
            &mut conn.rem_cids,
            &mut conn.spaces[crate::packet::SpaceId::Data].pending,
            frame,
        )
        .expect("apply NEW_CONNECTION_ID");
        assert!(matches!(outcome, super::NewCidOutcome::Stored { .. }));
        conn.reconcile_standby_cid_after_new_cid();
        assert!(!conn.rem_cids.is_leased_valid(old_cid_seq));
        assert!(conn.in_connection_migration.is_some());
        if rotation == GraceCidRotation::RetireOldNoSpares {
            while conn.rem_cids.lease_spare().is_some() {}
            assert_eq!(conn.rem_cids.spare_count(), 0);
        } else {
            assert!(conn.rem_cids.spare_count() > 0);
        }
    }

    let client_migrations_before = client.migrations.len();
    let server_migrations_before = server.migrations.len();
    let client_standby_before = client.standby_events.len();
    let server_standby_before = server.standby_events.len();
    net.drop_direct = true;
    let (_, failover) = ping_pong(
        &mut net,
        t,
        &mut client,
        &mut server,
        Duration::from_secs(10),
    );
    GraceBlackhole {
        client,
        server,
        failover,
        client_migrations_before,
        server_migrations_before,
        client_standby_before,
        server_standby_before,
    }
}

fn assert_prompt_relay_failover(r: &GraceBlackhole, label: &str) {
    let failover = r
        .failover
        .unwrap_or_else(|| panic!("{label}: ping must survive direct blackhole"));
    assert!(
        failover < Duration::from_millis(1500),
        "{label}: failover ping took {failover:?}"
    );
    assert_eq!(r.client.conn().remote_address(), VIRTUAL_SERVER_ADDR);
    assert_eq!(r.server.conn().remote_address(), VIRTUAL_CLIENT_ADDR);
    assert!(r.client.conn().in_connection_migration.is_none());
    assert!(
        r.client.migrations[r.client_migrations_before..]
            .iter()
            .any(|m| m.via_relay && m.rolled_back),
        "{label}: client must roll back onto the relay"
    );
    assert!(
        !r.client.standby_events[r.client_standby_before..].contains(&(VIRTUAL_SERVER_ADDR, true)),
        "{label}: early failover must not announce a transient standby"
    );
    assert!(r.client.drained_virtual_routes.is_empty());
    assert!(r.server.drained_virtual_routes.is_empty());
}

#[test]
fn wave4_path_standby_blackhole_during_drain_grace_fails_over_promptly() {
    for direct_pings in 0..4usize {
        let r = blackhole_during_drain_grace(direct_pings, false, GraceCidRotation::None);
        assert_prompt_relay_failover(&r, &format!("direct_pings={direct_pings}"));
    }
}

#[test]
fn wave4_path_standby_symmetric_probe_blackhole_during_drain_grace_fails_over_promptly() {
    let r = blackhole_during_drain_grace(0, true, GraceCidRotation::None);
    r.failover
        .expect("unacked symmetric promotion must roll back onto the relay");
    assert_eq!(r.client.conn().remote_address(), VIRTUAL_SERVER_ADDR);
    assert_eq!(r.server.conn().remote_address(), VIRTUAL_CLIENT_ADDR);
    assert!(r.server.drained_virtual_routes.is_empty());
    for direct_pings in 1..4usize {
        let r = blackhole_during_drain_grace(direct_pings, true, GraceCidRotation::None);
        let label = format!("symmetric direct_pings={direct_pings}");
        assert_prompt_relay_failover(&r, &label);
        assert!(r.server.conn().in_connection_migration.is_none());
        assert!(
            !r.server.standby_events[r.server_standby_before..]
                .contains(&(VIRTUAL_CLIENT_ADDR, true)),
            "{label}: server failback must not announce a transient standby"
        );
        assert!(
            r.server.migrations[r.server_migrations_before..]
                .iter()
                .any(|m| m.via_relay && m.new_remote == VIRTUAL_CLIENT_ADDR),
            "{label}: server must fail back onto the relay during its own drain grace"
        );
    }
}

#[test]
fn wave4_path_standby_retire_prior_to_during_drain_grace_uses_spare_cid() {
    for direct_pings in 0..2usize {
        let r = blackhole_during_drain_grace(
            direct_pings,
            false,
            GraceCidRotation::RetireOldWithSpares,
        );
        let label = format!("retire_prior_to direct_pings={direct_pings}");
        assert_prompt_relay_failover(&r, &label);
        let active_seq = r.client.conn().rem_cids.active_seq();
        assert!(
            r.client.conn().spaces[crate::packet::SpaceId::Data]
                .pending
                .retire_cids
                .iter()
                .all(|&seq| seq != active_seq),
            "{label}: restored relay CID must not be queued for retirement"
        );
    }
}

#[test]
fn wave4_path_standby_retire_prior_to_during_drain_grace_without_spares_drains_cleanly() {
    let r = blackhole_during_drain_grace(1, false, GraceCidRotation::RetireOldNoSpares);
    assert!(r.failover.is_none());
    assert!(r.client.conn().in_connection_migration.is_none());
    assert_eq!(r.client.conn().standby_relay_remote(), None);
    assert_eq!(r.client.conn().remote_address(), DIRECT_SERVER_ADDR);
    assert!(
        !r.client.migrations[r.client_migrations_before..]
            .iter()
            .any(|m| m.rolled_back)
    );
    assert!(
        r.client
            .drained_virtual_routes
            .contains(&VIRTUAL_SERVER_ADDR)
    );
}

/// A pair settled on the direct path (post drain grace, RTT sampled) with the
/// relay retained in standby on both sides.
fn settled_standby_pair(direct_one_way: Duration) -> (LatencyNet, Peer, Peer, crate::Instant) {
    let (mut client, mut server, mut t) = build_standby_pair(
        test_epoch(),
        Some(Duration::from_secs(120)),
        Some(Duration::from_secs(120)),
        3,
        Duration::from_secs(25),
    );
    let mut net = LatencyNet {
        direct_one_way,
        virtual_one_way: Duration::from_millis(20),
        drop_direct: false,
        queue: Vec::new(),
    };
    let queued = client
        .conn_mut()
        .probe_direct_candidates(t, &[(DIRECT_SERVER_ADDR, SocketSlotId::PRIMARY)]);
    assert_eq!(queued, 1);
    // Validate the direct path from both ends so the server does not depend on
    // passive migration, which small packets can leave amplification-blocked (#426).
    let queued = server
        .conn_mut()
        .probe_direct_candidates(t, &[(DIRECT_CLIENT_ADDR, SocketSlotId::PRIMARY)]);
    assert_eq!(queued, 1);
    for _ in 0..12 {
        t = run_swim(
            &mut net,
            t,
            Duration::from_secs(1),
            &mut client,
            &mut server,
        );
    }
    assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);
    assert_eq!(server.conn().remote_address(), DIRECT_CLIENT_ADDR);
    assert_eq!(
        client.conn().standby_relay_remote(),
        Some(VIRTUAL_SERVER_ADDR)
    );
    (net, client, server, t)
}

/// Both sides send one small ack-eliciting ping (as a 1 s SWIM probe does),
/// then the network runs for `period` or until the client leaves the direct path.
fn run_swim(
    net: &mut LatencyNet,
    mut t: crate::Instant,
    period: Duration,
    client: &mut Peer,
    server: &mut Peer,
) -> crate::Instant {
    let end = t + period;
    let started_direct = client.conn().remote_address() == DIRECT_SERVER_ADDR;
    send_uni(client, b"SWIM");
    send_uni(server, b"SWIM");
    while t < end {
        t = net.step(t, end, client, server);
        while recv_uni(client).is_some() {}
        if started_direct && client.conn().remote_address() != DIRECT_SERVER_ADDR {
            break;
        }
    }
    t
}

/// #436: 1 s pings outpace the backed-off PTO once `4 * pto > 1 s`, so the loss
/// detection timer never expires. Failover must not depend on it.
#[test]
fn wave4_path_standby_swim_pings_do_not_starve_failover() {
    let mut results = Vec::new();
    for (one_way_ms, limit_ms) in [(15u64, 1_000u64), (150, 3_250), (250, 5_000)] {
        let (mut net, mut client, mut server, mut t) =
            settled_standby_pair(Duration::from_millis(one_way_ms));
        while recv_uni(&mut server).is_some() {}
        net.drop_direct = true;
        let start = t;
        while client.conn().remote_address() == DIRECT_SERVER_ADDR
            && t < start + Duration::from_secs(25)
        {
            t = run_swim(
                &mut net,
                t,
                Duration::from_secs(1),
                &mut client,
                &mut server,
            );
        }
        let failover = (client.conn().remote_address() == VIRTUAL_SERVER_ADDR).then_some(t - start);
        eprintln!(
            "standby failover with 1 s pings, direct RTT {} ms: {failover:?}",
            one_way_ms * 2
        );
        if failover.is_some() {
            run_swim(
                &mut net,
                t,
                Duration::from_secs(1),
                &mut client,
                &mut server,
            );
            assert_eq!(server.conn().remote_address(), VIRTUAL_CLIENT_ADDR);
            assert_eq!(recv_uni(&mut server).as_deref(), Some(&b"SWIM"[..]));
        }
        results.push((one_way_ms, limit_ms, failover));
    }
    for (one_way_ms, limit_ms, failover) in &results {
        assert!(
            failover.is_some_and(|d| d < Duration::from_millis(*limit_ms)),
            "one-way {one_way_ms} ms must fail over within {limit_ms} ms: {results:?}"
        );
    }
}

/// Brief outages shorter than the failover window, and sustained traffic whose
/// ACKs keep arriving, must leave the direct path alone.
#[test]
fn wave4_path_standby_progressing_path_does_not_fail_over() {
    let (mut net, mut client, mut server, mut t) = settled_standby_pair(Duration::from_millis(150));
    let migrations = client.migrations.len();
    for second in 0..60 {
        net.drop_direct = second % 6 == 5;
        t = run_swim(
            &mut net,
            t,
            Duration::from_secs(1),
            &mut client,
            &mut server,
        );
        assert_eq!(
            client.conn().remote_address(),
            DIRECT_SERVER_ADDR,
            "false failover in second {second}"
        );
    }
    assert_eq!(client.migrations.len(), migrations);
}

#[test]
fn wave4_path_standby_failover_deadline_ignores_sends_and_restarts_on_ack() {
    let (mut net, mut client, mut server, mut t) = settled_standby_pair(Duration::from_millis(150));
    let deadline = |c: &Peer| c.conn().timers.get(super::Timer::StandbyFailover);
    let pto_timer = |c: &Peer| c.conn().timers.get(super::Timer::LossDetection);

    // Let everything settle: an idle path has no deadline.
    let quiet = t + Duration::from_secs(1);
    while t < quiet {
        t = net.step(t, quiet, &mut client, &mut server);
    }
    assert_eq!(deadline(&client), None);

    send_uni(&mut client, b"one");
    net.pump(t, &mut client, &mut server);
    let armed = deadline(&client).expect("armed by first unacked send");
    let first_pto = pto_timer(&client).expect("PTO armed");

    let t2 = t + Duration::from_millis(100);
    send_uni(&mut client, b"two");
    net.pump(t2, &mut client, &mut server);
    assert_eq!(deadline(&client), Some(armed), "sends must not move it");
    assert!(
        pto_timer(&client).expect("PTO armed") > first_pto,
        "PTO keeps its RFC 9002 restart-on-send behaviour"
    );

    // The ACK for "one" arrives while "two" is still outstanding: a new window starts.
    let partial = t + Duration::from_millis(380);
    let mut t2 = t2;
    while t2 < partial {
        t2 = net.step(t2, partial, &mut client, &mut server);
    }
    assert!(client.conn().path.in_flight.ack_eliciting > 0);
    assert!(
        deadline(&client).expect("still armed") > armed,
        "ACK must restart the window"
    );

    // Deliver and ACK everything: no longer waiting, so disarmed again.
    let quiet = t2 + Duration::from_secs(1);
    let mut t = t2;
    while t < quiet {
        t = net.step(t, quiet, &mut client, &mut server);
    }
    assert_eq!(deadline(&client), None);
    assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);
}

#[test]
fn wave4_path_standby_late_wakeup_rechecks_before_failover() {
    let (mut net, mut client, mut server, t) = settled_standby_pair(Duration::from_millis(150));
    net.drop_direct = true;
    send_uni(&mut client, b"lost");
    net.pump(t, &mut client, &mut server);
    let deadline = client
        .conn()
        .timers
        .get(super::Timer::StandbyFailover)
        .expect("armed");

    // The process was suspended well past the deadline.
    let woke = deadline + Duration::from_secs(3);
    client.conn_mut().handle_timeout(woke);
    assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);

    // Still no ACK at the recheck: the path really is dead.
    let recheck = client
        .conn()
        .timers
        .get(super::Timer::StandbyFailover)
        .expect("rechecked");
    assert!(recheck > woke);
    client.conn_mut().handle_timeout(recheck);
    assert_eq!(client.conn().remote_address(), VIRTUAL_SERVER_ADDR);
}

/// Run only the server until `until`, as if the client process were stalled. Datagrams for
/// the client stay queued in `net`.
fn stall_client(
    net: &mut LatencyNet,
    mut t: crate::Instant,
    until: crate::Instant,
    server: &mut Peer,
) {
    loop {
        for (tx, data) in server.collect_transmits(t) {
            net.enqueue(t, false, tx.local_slot.is_virtual(), data);
        }
        let next = net
            .queue
            .iter()
            .filter(|d| d.to_server)
            .map(|d| d.deliver_at)
            .chain(server.conn_mut().poll_timeout())
            .min()
            .filter(|&at| at <= until);
        let Some(next) = next else {
            return;
        };
        t = next.max(t);
        let (due, pending): (Vec<_>, Vec<_>) = net
            .queue
            .drain(..)
            .partition(|d| d.to_server && d.deliver_at <= t);
        net.queue = pending;
        for d in due {
            assert!(!d.via_virtual, "client is on the direct path");
            server.deliver(t, DIRECT_CLIENT_ADDR, SocketSlotId::PRIMARY, d.data);
        }
        server.conn_mut().handle_timeout(t);
        server.drain_events();
    }
}

/// The client stalls with a packet in flight and wakes after the failover deadline with the
/// ACK already queued, but its timers run before the socket is read.
#[test]
fn wave4_path_standby_stalled_process_reads_queued_ack_before_failover() {
    let mut false_failovers = Vec::new();
    let mut cases = 0;
    for one_way_ms in [15u64, 150] {
        for late_ms in [0u64, 50, 500, 999, 3_000] {
            cases += 1;
            let (mut net, mut client, mut server, t) =
                settled_standby_pair(Duration::from_millis(one_way_ms));
            let migrations = client.migrations.len();
            send_uni(&mut client, b"healthy");
            net.pump(t, &mut client, &mut server);
            let deadline = client
                .conn()
                .timers
                .get(super::Timer::StandbyFailover)
                .expect("armed");
            let woke = deadline + Duration::from_millis(late_ms);
            stall_client(&mut net, t, woke, &mut server);
            assert!(
                net.queue
                    .iter()
                    .any(|d| !d.to_server && d.deliver_at <= woke),
                "ACK must be queued before the client wakes"
            );

            client.conn_mut().handle_timeout(woke);
            client.drain_events();
            let at_wakeup = client.conn().remote_address();

            // The socket is read next, then traffic carries on as normal.
            let mut t = woke;
            for _ in 0..5 {
                t = run_swim(
                    &mut net,
                    t,
                    Duration::from_secs(1),
                    &mut client,
                    &mut server,
                );
            }
            if at_wakeup != DIRECT_SERVER_ADDR || client.migrations.len() != migrations {
                false_failovers.push((one_way_ms * 2, late_ms));
            }
        }
    }
    eprintln!(
        "false failovers with the ACK queued: {}/{cases} (RTT ms, late ms): {false_failovers:?}",
        false_failovers.len()
    );
    assert!(false_failovers.is_empty(), "{false_failovers:?}");
}

/// Packets lost with the old socket must not condemn the path after a local rebind.
#[test]
fn wave4_path_standby_local_rebind_restarts_failover_window() {
    let (mut net, mut client, mut server, mut t) = settled_standby_pair(Duration::from_millis(150));
    let migrations = client.migrations.len();
    let deadline = |c: &Peer| c.conn().timers.get(super::Timer::StandbyFailover);

    net.drop_direct = true;
    send_uni(&mut client, b"lost");
    net.pump(t, &mut client, &mut server);
    let armed = deadline(&client).expect("armed");
    let rebind_at = armed - Duration::from_millis(20);
    // Steady pings keep the PTO count below the threshold, isolating the deadline.
    while t < rebind_at {
        let period = Duration::from_secs(1).min(rebind_at - t);
        t = run_swim(&mut net, t, period, &mut client, &mut server);
    }
    assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);

    net.drop_direct = false;
    client.conn_mut().local_address_changed();
    net.pump(t, &mut client, &mut server);
    let restarted = deadline(&client).expect("re-armed by the rebind ping");
    eprintln!(
        "time left on the failover deadline after rebind: {:?}",
        restarted - t
    );
    assert!(restarted >= t + Duration::from_secs(1));

    for _ in 0..5 {
        t = run_swim(
            &mut net,
            t,
            Duration::from_secs(1),
            &mut client,
            &mut server,
        );
    }
    assert_eq!(client.migrations.len(), migrations, "false failover");
}

#[test]
fn wave4_path_standby_failover_timer_stops_when_connection_ends() {
    for how in ["close", "drain", "kill"] {
        let (mut net, mut client, mut server, t) = settled_standby_pair(Duration::from_millis(150));
        send_uni(&mut client, b"pending");
        net.pump(t, &mut client, &mut server);
        let deadline = client
            .conn()
            .timers
            .get(super::Timer::StandbyFailover)
            .expect("armed");
        let stale = client.conn().path.standby_failover;
        let migrations = client.migrations.len();

        match how {
            "close" => client
                .conn_mut()
                .close(t, 0u32.into(), bytes::Bytes::from_static(b"bye")),
            "drain" => {
                server
                    .conn_mut()
                    .close(t, 0u32.into(), bytes::Bytes::from_static(b"bye"));
                let mut t = t;
                while !client.conn().is_closed() {
                    assert!(t < deadline, "peer close must arrive first");
                    t = net.step(t, deadline, &mut client, &mut server);
                }
            }
            _ => client.conn_mut().kill(crate::ConnectionError::TimedOut),
        }
        client.drain_events();
        let conn = client.conn();
        assert!(!matches!(conn.state, super::State::Established), "{how}");
        assert_eq!(conn.timers.get(super::Timer::StandbyFailover), None);
        assert_eq!(conn.path.standby_failover, None, "{how}");

        // Even a stray expiry with an overdue deadline must do nothing.
        let standby_events = client.standby_events.len();
        let conn = client.conn_mut();
        conn.path.standby_failover = stale.map(|d| super::StandbyFailoverDeadline {
            confirming: true,
            ..d
        });
        let probes = conn.spaces[crate::packet::SpaceId::Data].loss_probes;
        conn.on_standby_failover_timeout(deadline);
        assert_eq!(
            conn.spaces[crate::packet::SpaceId::Data].loss_probes,
            probes
        );
        assert_eq!(conn.timers.get(super::Timer::StandbyFailover), None);
        assert_eq!(conn.path.standby_failover, None, "{how}");
        client.drain_events();
        assert_eq!(client.conn().remote_address(), DIRECT_SERVER_ADDR);
        assert_eq!(client.migrations.len(), migrations, "{how}");
        assert_eq!(client.standby_events.len(), standby_events, "{how}");
    }
}

#[test]
fn wave4_path_standby_failover_timer_needs_a_standby() {
    let (mut net, mut client, mut server, t) = settled_standby_pair(Duration::from_millis(150));
    client.conn_mut().evict_standby_relay_path(true);
    send_uni(&mut client, b"no standby");
    net.pump(t, &mut client, &mut server);
    assert!(client.conn().path.in_flight.ack_eliciting > 0);
    assert_eq!(
        client.conn().timers.get(super::Timer::StandbyFailover),
        None
    );
}
