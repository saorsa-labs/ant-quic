// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Runtime relay-service toggle, through the public `Node` API.
//!
//! A node started with relay serving off refuses CONNECT-UDP with `403`.
//! Enabling serving at runtime with the community quota makes the same
//! request succeed and forward data; disabling it again drains the live
//! session and the next request is refused with `403` once more.
//!
//! All nodes bind loopback with ephemeral ports.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use ant_quic::{
    Node, NodeConfig, RelayServiceQuota, VarInt,
    masque::{ConnectUdpRequest, ConnectUdpResponse, UncompressedDatagram},
};
use bytes::Bytes;
use tokio::time::timeout;

fn loopback(node: &Node) -> SocketAddr {
    let addr = node.local_addr().expect("node bound");
    if addr.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
    } else {
        addr
    }
}

async fn node(relay_serving: bool) -> Node {
    let config = NodeConfig::builder()
        .bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .port_mapping_enabled(false)
        .mdns_enabled(false)
        .relay_service_enabled(relay_serving)
        .build();
    Node::with_config(config).await.expect("node starts")
}

fn spawn_accept(node: &Node) -> tokio::task::JoinHandle<()> {
    let node = node.clone();
    tokio::spawn(async move { while node.accept().await.is_some() {} })
}

/// Open a raw bidi stream to `relay`, send a CONNECT-UDP Bind and read the
/// response frame. The stream is returned so a successful session can be used.
async fn bind_request(
    client: &Node,
    relay: &Node,
) -> (
    ConnectUdpResponse,
    ant_quic::high_level::SendStream,
    ant_quic::high_level::RecvStream,
) {
    let conn = client
        .inner_endpoint()
        .get_quic_connection(&relay.peer_id())
        .expect("get_quic_connection")
        .expect("connection to relay");
    let (mut send, mut recv) = timeout(Duration::from_secs(5), conn.open_bi())
        .await
        .expect("open_bi timed out")
        .expect("open_bi");
    let request: Bytes = ConnectUdpRequest::bind_any().encode();
    send.write_all(&(request.len() as u32).to_be_bytes())
        .await
        .expect("write length");
    send.write_all(&request).await.expect("write request");

    let mut len = [0u8; 4];
    timeout(Duration::from_secs(5), recv.read_exact(&mut len))
        .await
        .expect("read length timed out")
        .expect("read length");
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    timeout(Duration::from_secs(5), recv.read_exact(&mut body))
        .await
        .expect("read body timed out")
        .expect("read body");
    let response = ConnectUdpResponse::decode(&mut Bytes::from(body)).expect("decode response");
    (response, send, recv)
}

async fn assert_refused(client: &Node, relay: &Node) {
    let (response, _send, mut recv) = bind_request(client, relay).await;
    assert_eq!(response.status, ConnectUdpResponse::STATUS_FORBIDDEN);
    assert!(response.is_relay_service_disabled());
    let rest = timeout(Duration::from_secs(5), recv.read_to_end(1024))
        .await
        .expect("stream end timed out")
        .expect("the refusal stream is finished, not reset");
    assert!(rest.is_empty(), "no bytes after the response");
}

async fn relay_sessions(node: &Node) -> usize {
    node.status().await.relay_sessions
}

#[tokio::test]
async fn relay_service_toggles_at_runtime_403_200_drain_403() {
    let relay = node(false).await;
    let client = node(true).await;
    let accept_relay = spawn_accept(&relay);
    timeout(
        Duration::from_secs(10),
        client.connect_addr(loopback(&relay)),
    )
    .await
    .expect("connect timed out")
    .expect("connect");

    // Serving off: refused.
    assert!(!relay.relay_service_enabled());
    assert_refused(&client, &relay).await;

    // Promote at runtime with the community quota.
    relay.set_relay_service_enabled_with_quota(true, RelayServiceQuota::community());
    assert!(relay.relay_service_enabled());
    assert!(relay.status().await.relay_service_enabled);
    assert_eq!(
        relay.relay_service_quota(),
        Some(RelayServiceQuota::community())
    );

    let (response, mut send, mut recv) = bind_request(&client, &relay).await;
    assert_eq!(
        response.status,
        ConnectUdpResponse::STATUS_OK,
        "{response:?}"
    );
    assert_eq!(relay_sessions(&relay).await, 1);

    // Client -> target through the relay.
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let frame = UncompressedDatagram::new(
        VarInt::from_u32(0),
        target_addr,
        Bytes::from_static(b"via-relay"),
    )
    .encode();
    send.write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .unwrap();
    send.write_all(&frame).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, relay_source) = timeout(Duration::from_secs(5), target.recv_from(&mut buf))
        .await
        .expect("relayed datagram timed out")
        .unwrap();
    assert_eq!(&buf[..n], b"via-relay");

    // Target -> client through the relay.
    target.send_to(b"reply", relay_source).await.unwrap();
    let mut len = [0u8; 4];
    timeout(Duration::from_secs(5), recv.read_exact(&mut len))
        .await
        .expect("relayed reply timed out")
        .unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    recv.read_exact(&mut body).await.unwrap();
    let reply = UncompressedDatagram::decode(&mut Bytes::from(body)).unwrap();
    assert_eq!(&reply.payload[..], b"reply");

    // Demote: the live session drains and its stream ends.
    relay.set_relay_service_enabled(false);
    assert!(!relay.relay_service_enabled());
    let ended = timeout(Duration::from_secs(5), recv.read_to_end(64 * 1024)).await;
    assert!(ended.is_ok(), "drained relay stream must end");
    timeout(Duration::from_secs(5), async {
        while relay_sessions(&relay).await != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("relay sessions drained");

    // Serving off again: refused.
    assert_refused(&client, &relay).await;
    assert_eq!(
        relay
            .inner_endpoint()
            .stats()
            .await
            .relay_requests_refused_disabled,
        2
    );

    accept_relay.abort();
    client.shutdown().await;
    relay.shutdown().await;
}
