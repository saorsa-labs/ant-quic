// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Lightweight stdio JSON-lines driver for the automated Linux `netns` NAT-matrix
//! acceptance harness (`scripts/nat-matrix/run_nat_matrix.py`).
//!
//! Control messages travel over stdin/stdout so the test namespace needs no
//! out-of-band management network interface that would pollute candidate
//! discovery. Tracing logs go strictly to stderr.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ant_quic::masque::RelayForwardMode;
use ant_quic::{
    KeepAlivePolicy, LinkConn as _, Node, NodeConfig, P2pEvent, P2pLinkConn, PeerId,
    RelayServiceQuota, StrategyConfig,
};
use bytes::Bytes;
use clap::Parser;
use futures_util::StreamExt as _;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, oneshot};
use tracing::{debug, warn};

#[derive(Parser, Debug)]
#[command(name = "nat-matrix-node")]
struct Args {
    /// Local socket address to bind (default dual-stack `[::]:5483`).
    #[arg(long, default_value = "[::]:5483")]
    bind: SocketAddr,

    /// Known peer addresses to seed at startup (repeatable).
    #[arg(long)]
    known_peer: Vec<SocketAddr>,

    /// Apply Phase 3 traversal defaults (Hybrid relay, auto_migrate,
    /// standby_relay_failover, PathAdaptive keep-alive).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    phase3_defaults: bool,

    /// Explicit override for relay serving (`true` or `false`).
    #[arg(long)]
    relay_service: Option<bool>,

    /// Explicit override for `auto_migrate`.
    #[arg(long)]
    auto_migrate: Option<bool>,

    /// Explicit override for `standby_relay_failover`.
    #[arg(long)]
    standby_relay_failover: Option<bool>,

    /// Explicit override for `relay_forward_mode` (`hybrid` or `stream`).
    #[arg(long)]
    relay_forward_mode: Option<String>,

    /// Explicit override for `nat64_synthesis`.
    #[arg(long)]
    nat64_synthesis: Option<bool>,

    /// Explicit override for `keep_alive_policy` (`path_adaptive` or `fixed`).
    #[arg(long)]
    keep_alive_policy: Option<String>,

    /// Enable or disable OS port mapping (UPnP/PCP/NAT-PMP). Disabled by
    /// default inside synthetic netns topologies.
    #[arg(long, default_value_t = false, action = clap::ArgAction::Set)]
    port_mapping: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Command {
    Info,
    PeerStats {
        peer_id: String,
    },
    ConnectAddr {
        addr: SocketAddr,
        #[serde(default = "default_connect_timeout_ms")]
        timeout_ms: u64,
    },
    ConnectDualStack {
        addrs: Vec<SocketAddr>,
        peer_id: Option<String>,
        #[serde(default = "default_connect_timeout_ms")]
        timeout_ms: u64,
    },
    ConnectPeerAddrs {
        peer_id: String,
        addrs: Vec<SocketAddr>,
        #[serde(default = "default_fallback_timeout_ms")]
        timeout_ms: u64,
    },
    ConnectWithFallback {
        candidates: Vec<SocketAddr>,
        peer_id: Option<String>,
        coordinator: Option<SocketAddr>,
        #[serde(default)]
        relay_addrs: Vec<SocketAddr>,
        relay_enabled: Option<bool>,
        ipv6_enabled: Option<bool>,
        max_holepunch_rounds: Option<u32>,
        direct_timeout_ms: Option<u64>,
        holepunch_timeout_ms: Option<u64>,
        relay_timeout_ms: Option<u64>,
        #[serde(default = "default_fallback_timeout_ms")]
        timeout_ms: u64,
    },
    UpsertPeerHints {
        peer_id: String,
        addrs: Vec<SocketAddr>,
    },
    AddPeer {
        addr: SocketAddr,
    },
    ConnectKnownPeers {
        #[serde(default = "default_fallback_timeout_ms")]
        timeout_ms: u64,
    },
    ProbeDirectReachability {
        #[serde(default = "default_fallback_timeout_ms")]
        timeout_ms: u64,
    },
    SetRelayService {
        enabled: bool,
        #[serde(default)]
        community_quota: bool,
    },
    WatchPeer {
        peer_id: String,
    },
    SendPing {
        peer_id: String,
        seq: u64,
        #[serde(default = "default_ping_timeout_ms")]
        timeout_ms: u64,
    },
    SendDatagramBurst {
        peer_id: String,
        #[serde(default = "default_burst_count")]
        count: u32,
        #[serde(default = "default_burst_size")]
        size: usize,
        #[serde(default = "default_burst_interval_ms")]
        interval_ms: u64,
        #[serde(default = "default_ping_timeout_ms")]
        timeout_ms: u64,
    },
    Disconnect {
        peer_id: String,
    },
    Shutdown,
}

fn default_connect_timeout_ms() -> u64 {
    10_000
}

fn default_fallback_timeout_ms() -> u64 {
    30_000
}

fn default_ping_timeout_ms() -> u64 {
    5_000
}

fn default_burst_count() -> u32 {
    20
}

fn default_burst_size() -> usize {
    160
}

fn default_burst_interval_ms() -> u64 {
    20
}

#[derive(Default)]
struct DriverState {
    events: Vec<Value>,
    path_migrations: Vec<Value>,
    watched_generations: HashMap<PeerId, u64>,
    pending_pongs: HashMap<(PeerId, u64), oneshot::Sender<Instant>>,
    dgram_burst_acks: HashMap<u64, HashSet<u32>>,
    datagrams_received: AtomicU64,
    datagrams_echoed: AtomicU64,
    next_burst_id: AtomicU64,
}

fn parse_peer_id(hex_str: &str) -> Result<PeerId, String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid hex peer_id: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "peer_id must be 32 bytes (64 hex chars)".to_string())?;
    Ok(PeerId(arr))
}

fn is_synthetic_relay_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
        IpAddr::V4(_) => false,
    }
}

fn ensure_peer_watchers(node: &Arc<Node>, state: &Arc<Mutex<DriverState>>, peer_id: PeerId) {
    let Ok(Some(conn)) = node.inner_endpoint().get_quic_connection(&peer_id) else {
        return;
    };
    let generation = node.current_connection_generation(&peer_id).unwrap_or(0);
    let remote = conn.remote_address();

    let state_clone = Arc::clone(state);
    tokio::spawn(async move {
        {
            let mut st = state_clone.lock().await;
            if st.watched_generations.get(&peer_id) == Some(&generation) {
                return;
            }
            st.watched_generations.insert(peer_id, generation);
        }

        // Path migration watcher (`0x50C6` direct migration & `0x50C7` standby failover).
        let mut mig_rx = conn.subscribe_path_migrations();
        let mig_state = Arc::clone(&state_clone);
        let mig_peer_hex = hex::encode(peer_id.0);
        tokio::spawn(async move {
            while let Ok(info) = mig_rx.recv().await {
                let mut st = mig_state.lock().await;
                st.path_migrations.push(json!({
                    "peer_id": mig_peer_hex,
                    "old_remote": info.old_remote.to_string(),
                    "new_remote": info.new_remote.to_string(),
                    "via_relay": info.via_relay,
                    "rolled_back": info.rolled_back,
                }));
            }
        });

        // Application datagram echo/ack receiver (`DatagramMuxV1` Context ID `0x01`).
        let link_conn = P2pLinkConn::new(conn, peer_id, remote);
        let dg_state = Arc::clone(&state_clone);
        tokio::spawn(async move {
            let mut stream = link_conn.recv_datagrams();
            while let Some(payload) = stream.next().await {
                dg_state
                    .lock()
                    .await
                    .datagrams_received
                    .fetch_add(1, Ordering::Relaxed);
                if let Ok(text) = std::str::from_utf8(&payload) {
                    if let Some(rest) = text.strip_prefix("DG:") {
                        let parts: Vec<&str> = rest.splitn(3, ':').collect();
                        if parts.len() >= 2 {
                            let mut reply = format!("DGR:{}:{}:", parts[0], parts[1]).into_bytes();
                            if reply.len() < payload.len() {
                                reply.resize(payload.len(), b'r');
                            }
                            if link_conn.send_datagram(Bytes::from(reply)).is_ok() {
                                dg_state
                                    .lock()
                                    .await
                                    .datagrams_echoed
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    } else if let Some((burst_id, seq)) =
                        text.strip_prefix("DGR:").and_then(|rest| {
                            let mut parts = rest.splitn(3, ':');
                            let b_str = parts.next()?;
                            let s_str = parts.next()?;
                            Some((b_str.parse::<u64>().ok()?, s_str.parse::<u32>().ok()?))
                        })
                    {
                        let mut st = dg_state.lock().await;
                        st.dgram_burst_acks.entry(burst_id).or_default().insert(seq);
                    }
                }
            }
        });
    });
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,ant_quic=info")),
        )
        .with_ansi(false)
        .init();

    let args = Args::parse();

    let mut builder = NodeConfig::builder()
        .bind_addr(args.bind)
        .port_mapping_enabled(args.port_mapping);

    if args.phase3_defaults {
        builder = builder.phase3_traversal_defaults();
    }
    if !args.known_peer.is_empty() {
        builder = builder.known_peers(args.known_peer.iter().copied());
    }
    if let Some(enabled) = args.relay_service {
        builder = builder.relay_service_enabled(enabled);
    }
    if let Some(enabled) = args.auto_migrate {
        builder = builder.auto_migrate(enabled);
    }
    if let Some(enabled) = args.standby_relay_failover {
        builder = builder.standby_relay_failover(enabled);
    }
    if let Some(ref mode) = args.relay_forward_mode {
        let parsed = match mode.as_str() {
            "hybrid" => RelayForwardMode::Hybrid,
            "stream" => RelayForwardMode::Stream,
            other => anyhow::bail!("unsupported relay_forward_mode: {other}"),
        };
        builder = builder.relay_forward_mode(parsed);
    }
    if let Some(enabled) = args.nat64_synthesis {
        builder = builder.nat64_synthesis(enabled);
    }
    if let Some(ref policy) = args.keep_alive_policy {
        let parsed = match policy.as_str() {
            "path_adaptive" => KeepAlivePolicy::path_adaptive(),
            "fixed" => KeepAlivePolicy::Fixed,
            other => anyhow::bail!("unsupported keep_alive_policy: {other}"),
        };
        builder = builder.keep_alive_policy(parsed);
    }

    let node = Arc::new(Node::with_config(builder.build()).await?);
    let state = Arc::new(Mutex::new(DriverState::default()));

    // Spawn incoming connection accept loop so incoming peers have their
    // stream readers, dial-back responders, and watchers attached.
    {
        let node_acc = Arc::clone(&node);
        let state_acc = Arc::clone(&state);
        tokio::spawn(async move {
            while let Some(conn) = node_acc.accept().await {
                ensure_peer_watchers(&node_acc, &state_acc, conn.peer_id);
            }
        });
    }

    // Spawn P2pEvent recorder + automatic peer watcher attachment.
    {
        let node_ev = Arc::clone(&node);
        let state_ev = Arc::clone(&state);
        let mut rx = node.subscribe_raw();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let json_ev = match &ev {
                            P2pEvent::PeerConnected {
                                peer_id,
                                addr,
                                side,
                                traversal_method,
                            } => {
                                ensure_peer_watchers(&node_ev, &state_ev, *peer_id);
                                json!({
                                    "type": "peer_connected",
                                    "peer_id": hex::encode(peer_id.0),
                                    "addr": addr.to_string(),
                                    "side": format!("{side:?}"),
                                    "traversal_method": format!("{traversal_method:?}"),
                                })
                            }
                            P2pEvent::PeerDisconnected { peer_id, reason } => json!({
                                "type": "peer_disconnected",
                                "peer_id": hex::encode(peer_id.0),
                                "reason": format!("{reason:?}"),
                            }),
                            P2pEvent::ExternalAddressDiscovered { addr } => json!({
                                "type": "external_address_discovered",
                                "addr": addr.to_string(),
                            }),
                            P2pEvent::RelayEstablished { relay_addr } => json!({
                                "type": "relay_established",
                                "relay_addr": relay_addr.to_string(),
                            }),
                            P2pEvent::NatTraversalProgress { peer_id, phase } => json!({
                                "type": "nat_traversal_progress",
                                "peer_id": hex::encode(peer_id.0),
                                "phase": format!("{phase:?}"),
                            }),
                            P2pEvent::PeerAddressUpdated {
                                peer_addr,
                                advertised_addr,
                            } => json!({
                                "type": "peer_address_updated",
                                "peer_addr": peer_addr.to_string(),
                                "advertised_addr": advertised_addr.to_string(),
                            }),
                            _ => json!({
                                "type": "other",
                                "detail": format!("{ev:?}"),
                            }),
                        };
                        let mut st = state_ev.lock().await;
                        if st.events.len() < 512 {
                            st.events.push(json_ev);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!(lagged = n, "event subscriber lagged");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    // Spawn reliable stream recv echo loop (`PING:<seq>` -> `PONG:<seq>`).
    {
        let node_rx = Arc::clone(&node);
        let state_rx = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                match node_rx.recv().await {
                    Ok((peer_id, data)) => {
                        if let Ok(text) = std::str::from_utf8(&data) {
                            if let Some(seq_str) = text.strip_prefix("PING:") {
                                let reply = format!("PONG:{seq_str}");
                                if let Err(e) = node_rx.send(&peer_id, reply.as_bytes()).await {
                                    debug!(error = %e, "failed to echo PONG");
                                }
                            } else if let Some(seq) = text
                                .strip_prefix("PONG:")
                                .and_then(|s| s.parse::<u64>().ok())
                            {
                                let tx =
                                    state_rx.lock().await.pending_pongs.remove(&(peer_id, seq));
                                if let Some(tx) = tx {
                                    let _ = tx.send(Instant::now());
                                }
                            }
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "recv loop stopped");
                        break;
                    }
                }
            }
        });
    }

    let mut stdout = tokio::io::stdout();
    let ready = json!({
        "event": "ready",
        "peer_id": hex::encode(node.peer_id().0),
        "local_addr": node.local_addr().map(|a| a.to_string()),
    });
    write_json_line(&mut stdout, &ready).await?;

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Result<Command, _> = serde_json::from_str(trimmed);
        let resp = match parsed {
            Ok(Command::Shutdown) => {
                write_json_line(&mut stdout, &json!({"ok": true, "shutdown": true})).await?;
                break;
            }
            Ok(cmd) => handle_command(&node, &state, cmd).await,
            Err(e) => json!({"ok": false, "error": format!("invalid command json: {e}")}),
        };
        write_json_line(&mut stdout, &resp).await?;
    }

    node.inner_endpoint().shutdown().await;
    Ok(())
}

async fn write_json_line(stdout: &mut tokio::io::Stdout, value: &Value) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    stdout.write_all(&bytes).await?;
    stdout.flush().await?;
    Ok(())
}

async fn handle_command(node: &Arc<Node>, state: &Arc<Mutex<DriverState>>, cmd: Command) -> Value {
    match cmd {
        Command::Info => {
            let status = node.status().await;
            let peers = node.connected_peers().await;
            let mut peer_list = Vec::with_capacity(peers.len());
            for p in peers {
                let conn_remote = node
                    .inner_endpoint()
                    .get_quic_connection(&p.peer_id)
                    .ok()
                    .flatten()
                    .map(|c| c.remote_address());
                let effective_remote = conn_remote.unwrap_or_else(|| {
                    p.remote_addr
                        .as_socket_addr()
                        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)))
                });
                peer_list.push(json!({
                    "peer_id": hex::encode(p.peer_id.0),
                    "remote_addr": effective_remote.to_string(),
                    "is_relayed": is_synthetic_relay_addr(effective_remote),
                    "generation": node.current_connection_generation(&p.peer_id),
                }));
            }
            let ms = node.inner_endpoint().migration_stats();
            let st = state.lock().await;
            json!({
                "ok": true,
                "peer_id": hex::encode(status.peer_id.0),
                "local_addr": status.local_addr.to_string(),
                "external_addrs": status.external_addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "nat_type": format!("{:?}", status.nat_type),
                "can_receive_direct": status.can_receive_direct,
                "direct_reachability_scope": status.direct_reachability_scope.map(|s| format!("{s:?}")),
                "has_global_address": status.has_global_address,
                "relay_service_enabled": node.relay_service_enabled(),
                "connected_peers": peer_list,
                "migration_stats": {
                    "attempts": ms.attempts.load(Ordering::Relaxed),
                    "successful": ms.successful.load(Ordering::Relaxed),
                    "failed": ms.failed.load(Ordering::Relaxed),
                    "paths_probed": ms.paths_probed.load(Ordering::Relaxed),
                    "avg_migration_time_ms": ms.avg_migration_time_ms.load(Ordering::Relaxed),
                    "relay_punch_coordinated": ms.relay_punch_coordinated.load(Ordering::Relaxed),
                    "relay_punch_fallbacks": ms.relay_punch_fallbacks.load(Ordering::Relaxed),
                },
                "events": st.events,
                "path_migrations": st.path_migrations,
                "datagrams_received": st.datagrams_received.load(Ordering::Relaxed),
                "datagrams_echoed": st.datagrams_echoed.load(Ordering::Relaxed),
            })
        }

        Command::PeerStats { peer_id } => {
            let pid = match parse_peer_id(&peer_id) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let stats = node.connection_transport_stats(&pid).await;
            let conn = node
                .inner_endpoint()
                .get_quic_connection(&pid)
                .ok()
                .flatten();
            let remote_addr = conn.as_ref().map(|c| c.remote_address());
            let direct_status = node.direct_path_status(pid);
            let connected = stats.as_ref().map(|s| s.connected).unwrap_or(false);
            let generation = stats.as_ref().and_then(|s| s.generation);
            json!({
                "ok": true,
                "connected": connected,
                "generation": generation,
                "remote_addr": remote_addr.map(|a| a.to_string()),
                "is_relayed": remote_addr.map(is_synthetic_relay_addr).unwrap_or(false),
                "rtt_ms": stats.as_ref().and_then(|s| s.rtt_ms),
                "current_mtu": stats.as_ref().and_then(|s| s.current_mtu),
                "black_holes_detected": stats.as_ref().map(|s| s.black_holes_detected).unwrap_or(0),
                "sent_packets": stats.as_ref().map(|s| s.sent_packets).unwrap_or(0),
                "lost_packets": stats.as_ref().map(|s| s.lost_packets).unwrap_or(0),
                "udp_tx_bytes": stats.as_ref().map(|s| s.udp_tx_bytes).unwrap_or(0),
                "udp_rx_bytes": stats.as_ref().map(|s| s.udp_rx_bytes).unwrap_or(0),
                "direct_path_status": direct_status.map(|s| format!("{s:?}")),
            })
        }

        Command::ConnectAddr { addr, timeout_ms } => {
            let started = Instant::now();
            match tokio::time::timeout(Duration::from_millis(timeout_ms), node.connect_addr(addr))
                .await
            {
                Ok(Ok(conn)) => {
                    ensure_peer_watchers(node, state, conn.peer_id);
                    let remote = node
                        .inner_endpoint()
                        .get_quic_connection(&conn.peer_id)
                        .ok()
                        .flatten()
                        .map(|c| c.remote_address());
                    json!({
                        "ok": true,
                        "peer_id": hex::encode(conn.peer_id.0),
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                        "remote_addr": remote.map(|a| a.to_string()),
                        "is_relayed": remote.map(is_synthetic_relay_addr).unwrap_or(false),
                    })
                }
                Ok(Err(e)) => json!({
                    "ok": false,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "error": e.to_string(),
                }),
                Err(_) => json!({
                    "ok": false,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "error": "timeout",
                }),
            }
        }

        Command::ConnectDualStack {
            addrs,
            peer_id,
            timeout_ms,
        } => {
            let pid = match peer_id.as_deref().map(parse_peer_id).transpose() {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let started = Instant::now();
            match tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                node.inner_endpoint().connect_dual_stack(&addrs, pid),
            )
            .await
            {
                Ok(Ok(conn)) => {
                    ensure_peer_watchers(node, state, conn.peer_id);
                    let remote = node
                        .inner_endpoint()
                        .get_quic_connection(&conn.peer_id)
                        .ok()
                        .flatten()
                        .map(|c| c.remote_address());
                    json!({
                        "ok": true,
                        "peer_id": hex::encode(conn.peer_id.0),
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                        "remote_addr": remote.map(|a| a.to_string()),
                        "is_relayed": remote.map(is_synthetic_relay_addr).unwrap_or(false),
                    })
                }
                Ok(Err(e)) => json!({
                    "ok": false,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "error": e.to_string(),
                }),
                Err(_) => json!({
                    "ok": false,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "error": "timeout",
                }),
            }
        }

        Command::ConnectPeerAddrs {
            peer_id,
            addrs,
            timeout_ms,
        } => {
            let pid = match parse_peer_id(&peer_id) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let started = Instant::now();
            match tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                node.connect_peer_with_addrs(pid, addrs),
            )
            .await
            {
                Ok(Ok(conn)) => {
                    ensure_peer_watchers(node, state, conn.peer_id);
                    let remote = node
                        .inner_endpoint()
                        .get_quic_connection(&conn.peer_id)
                        .ok()
                        .flatten()
                        .map(|c| c.remote_address());
                    json!({
                        "ok": true,
                        "peer_id": hex::encode(conn.peer_id.0),
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                        "remote_addr": remote.map(|a| a.to_string()),
                        "is_relayed": remote.map(is_synthetic_relay_addr).unwrap_or(false),
                    })
                }
                Ok(Err(e)) => json!({
                    "ok": false,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "error": e.to_string(),
                }),
                Err(_) => json!({
                    "ok": false,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "error": "timeout",
                }),
            }
        }

        Command::ConnectWithFallback {
            candidates,
            peer_id,
            coordinator,
            relay_addrs,
            relay_enabled,
            ipv6_enabled,
            max_holepunch_rounds,
            direct_timeout_ms,
            holepunch_timeout_ms,
            relay_timeout_ms,
            timeout_ms,
        } => {
            let pid = match peer_id.as_deref().map(parse_peer_id).transpose() {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let strategy = if coordinator.is_some()
                || !relay_addrs.is_empty()
                || relay_enabled.is_some()
                || ipv6_enabled.is_some()
                || max_holepunch_rounds.is_some()
                || direct_timeout_ms.is_some()
                || holepunch_timeout_ms.is_some()
                || relay_timeout_ms.is_some()
            {
                let mut cfg = StrategyConfig::default();
                if let Some(c) = coordinator {
                    cfg.coordinator = Some(c);
                }
                if !relay_addrs.is_empty() {
                    cfg.relay_addrs = relay_addrs;
                }
                if let Some(en) = relay_enabled {
                    cfg.relay_enabled = en;
                }
                if let Some(en) = ipv6_enabled {
                    cfg.ipv6_enabled = en;
                }
                if let Some(r) = max_holepunch_rounds {
                    cfg.max_holepunch_rounds = r;
                }
                if let Some(ms) = direct_timeout_ms {
                    cfg.ipv4_timeout = Duration::from_millis(ms);
                    cfg.ipv6_timeout = Duration::from_millis(ms);
                }
                if let Some(ms) = holepunch_timeout_ms {
                    cfg.holepunch_timeout = Duration::from_millis(ms);
                }
                if let Some(ms) = relay_timeout_ms {
                    cfg.relay_timeout = Duration::from_millis(ms);
                }
                Some(cfg)
            } else {
                None
            };
            let started = Instant::now();
            match tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                node.inner_endpoint()
                    .connect_with_fallback_candidates(candidates, strategy, pid),
            )
            .await
            {
                Ok(Ok((conn, method))) => {
                    ensure_peer_watchers(node, state, conn.peer_id);
                    let remote = node
                        .inner_endpoint()
                        .get_quic_connection(&conn.peer_id)
                        .ok()
                        .flatten()
                        .map(|c| c.remote_address());
                    json!({
                        "ok": true,
                        "peer_id": hex::encode(conn.peer_id.0),
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                        "method": format!("{method:?}"),
                        "remote_addr": remote.map(|a| a.to_string()),
                        "is_relayed": remote.map(is_synthetic_relay_addr).unwrap_or(false),
                    })
                }
                Ok(Err(e)) => json!({
                    "ok": false,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "error": e.to_string(),
                }),
                Err(_) => json!({
                    "ok": false,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "error": "timeout",
                }),
            }
        }

        Command::UpsertPeerHints { peer_id, addrs } => {
            let pid = match parse_peer_id(&peer_id) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            node.upsert_peer_hints(pid, addrs, None).await;
            json!({"ok": true})
        }

        Command::AddPeer { addr } => {
            node.add_peer(addr).await;
            json!({"ok": true})
        }

        Command::ConnectKnownPeers { timeout_ms } => {
            let started = Instant::now();
            match tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                node.connect_known_peers(),
            )
            .await
            {
                Ok(Ok(count)) => json!({
                    "ok": true,
                    "connected_count": count,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }),
                Ok(Err(e)) => json!({
                    "ok": false,
                    "error": e.to_string(),
                }),
                Err(_) => json!({
                    "ok": false,
                    "error": "timeout",
                }),
            }
        }

        Command::ProbeDirectReachability { timeout_ms } => {
            let started = Instant::now();
            match tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                node.probe_direct_reachability(),
            )
            .await
            {
                Ok(report) => json!({
                    "ok": true,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "ipv4_reachable": report.ipv4_reachable.map(|a| a.to_string()),
                    "ipv6_reachable": report.ipv6_reachable.map(|a| a.to_string()),
                }),
                Err(_) => json!({
                    "ok": false,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "error": "timeout",
                }),
            }
        }

        Command::SetRelayService {
            enabled,
            community_quota,
        } => {
            if enabled && community_quota {
                let quota = RelayServiceQuota {
                    max_sessions: 16,
                    max_session_bytes_per_sec: 256 * 1024,
                    max_global_bytes_per_sec: 1_000_000,
                    session_idle_timeout: Duration::from_secs(120),
                };
                node.set_relay_service_enabled_with_quota(true, quota);
            } else {
                node.set_relay_service_enabled(enabled);
            }
            json!({
                "ok": true,
                "relay_service_enabled": node.relay_service_enabled(),
            })
        }

        Command::WatchPeer { peer_id } => {
            let pid = match parse_peer_id(&peer_id) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            ensure_peer_watchers(node, state, pid);
            json!({"ok": true})
        }

        Command::SendPing {
            peer_id,
            seq,
            timeout_ms,
        } => {
            let pid = match parse_peer_id(&peer_id) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let (tx, rx) = oneshot::channel();
            state.lock().await.pending_pongs.insert((pid, seq), tx);
            let started = Instant::now();
            let payload = format!("PING:{seq}");
            if let Err(e) = node.send(&pid, payload.as_bytes()).await {
                state.lock().await.pending_pongs.remove(&(pid, seq));
                return json!({
                    "ok": false,
                    "seq": seq,
                    "error": format!("send failed: {e}"),
                });
            }
            match tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await {
                Ok(Ok(received_at)) => {
                    let remote = node
                        .inner_endpoint()
                        .get_quic_connection(&pid)
                        .ok()
                        .flatten()
                        .map(|c| c.remote_address());
                    json!({
                        "ok": true,
                        "seq": seq,
                        "rtt_ms": received_at.saturating_duration_since(started).as_millis() as u64,
                        "generation": node.current_connection_generation(&pid),
                        "remote_addr": remote.map(|a| a.to_string()),
                        "is_relayed": remote.map(is_synthetic_relay_addr).unwrap_or(false),
                    })
                }
                _ => {
                    state.lock().await.pending_pongs.remove(&(pid, seq));
                    json!({
                        "ok": false,
                        "seq": seq,
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                        "error": "pong timeout",
                    })
                }
            }
        }

        Command::SendDatagramBurst {
            peer_id,
            count,
            size,
            interval_ms,
            timeout_ms,
        } => {
            let pid = match parse_peer_id(&peer_id) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let conn = match node.inner_endpoint().get_quic_connection(&pid) {
                Ok(Some(c)) => c,
                Ok(None) => return json!({"ok": false, "error": "peer not connected"}),
                Err(e) => return json!({"ok": false, "error": e.to_string()}),
            };
            ensure_peer_watchers(node, state, pid);
            let max_dg = conn.max_datagram_size();
            let remote = conn.remote_address();
            let link_conn = P2pLinkConn::new(conn, pid, remote);
            let burst_id = state
                .lock()
                .await
                .next_burst_id
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            let mut sent = 0u32;
            let mut send_errors = 0u32;
            for seq in 0..count {
                let prefix = format!("DG:{burst_id}:{seq}:");
                let mut payload = prefix.into_bytes();
                if payload.len() < size {
                    payload.resize(size, b'x');
                }
                match link_conn.send_datagram(Bytes::from(payload)) {
                    Ok(()) => sent += 1,
                    Err(_) => send_errors += 1,
                }
                if interval_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(interval_ms)).await;
                }
            }
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            let mut echoed = 0usize;
            while Instant::now() < deadline {
                echoed = state
                    .lock()
                    .await
                    .dgram_burst_acks
                    .get(&burst_id)
                    .map(HashSet::len)
                    .unwrap_or(0);
                if echoed >= sent as usize {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            json!({
                "ok": echoed > 0,
                "burst_id": burst_id,
                "sent": sent,
                "send_errors": send_errors,
                "echoed": echoed,
                "max_datagram_size": max_dg,
            })
        }

        Command::Disconnect { peer_id } => {
            let pid = match parse_peer_id(&peer_id) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            match node.disconnect(&pid).await {
                Ok(()) => json!({"ok": true}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }

        Command::Shutdown => json!({"ok": true}),
    }
}
