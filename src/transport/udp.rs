// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! UDP transport provider implementation
//!
//! This module implements the [`TransportProvider`] trait for UDP/IP sockets,
//! providing high-bandwidth, low-latency transport for standard Internet connectivity.
//!
//! The UDP transport is the default and most capable transport, supporting:
//! - Full QUIC protocol
//! - IPv4 and IPv6 dual-stack
//! - Broadcast on local networks
//! - No link-layer acknowledgements (QUIC handles reliability)

use async_trait::async_trait;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::addr::{TransportAddr, TransportType};
use super::capabilities::TransportCapabilities;
use super::provider::{
    InboundDatagram, LinkQuality, TransportError, TransportProvider, TransportStats,
};

/// UDP transport provider for standard Internet connectivity
///
/// This is the primary transport for ant-quic, providing high-bandwidth,
/// low-latency connectivity over UDP/IP.
pub struct UdpTransport {
    socket: Arc<UdpSocket>,
    capabilities: TransportCapabilities,
    local_addr: SocketAddr,
    online: AtomicBool,
    /// Whether the socket has been delegated to Quinn (recv handled externally)
    delegated_to_quinn: AtomicBool,
    stats: UdpTransportStats,
    inbound_tx: mpsc::Sender<InboundDatagram>,
    shutdown_tx: mpsc::Sender<()>,
}

struct UdpTransportStats {
    datagrams_sent: AtomicU64,
    datagrams_received: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    send_errors: AtomicU64,
    receive_errors: AtomicU64,
}

impl Default for UdpTransportStats {
    fn default() -> Self {
        Self {
            datagrams_sent: AtomicU64::new(0),
            datagrams_received: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            receive_errors: AtomicU64::new(0),
        }
    }
}

impl UdpTransport {
    /// Bind a new UDP transport to the specified address
    ///
    /// # Arguments
    ///
    /// * `addr` - The socket address to bind to. Use `0.0.0.0:0` for automatic port selection.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket cannot be bound.
    pub async fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr).await?;
        let local_addr = socket.local_addr()?;
        let socket = Arc::new(socket);

        let (inbound_tx, _) = mpsc::channel(1024);
        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);

        let transport = Self {
            socket: socket.clone(),
            capabilities: TransportCapabilities::broadband(),
            local_addr,
            online: AtomicBool::new(true),
            delegated_to_quinn: AtomicBool::new(false),
            stats: UdpTransportStats::default(),
            inbound_tx,
            shutdown_tx,
        };

        // Spawn receive loop
        transport.spawn_recv_loop(socket, shutdown_rx);

        Ok(transport)
    }

    /// Bind a new UDP transport for use with Quinn (no recv loop)
    ///
    /// This creates a transport where the socket will be shared with Quinn's
    /// QUIC endpoint. The transport can still send, but receiving is handled
    /// by Quinn's internal polling.
    ///
    /// When `addr` is an IPv6 address (e.g. `[::]:0`), this creates a dual-stack socket
    /// with `IPV6_V6ONLY=0`, allowing both IPv4 and IPv6 peers on a single socket.
    /// IPv4 connections appear as IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`).
    ///
    /// If dual-stack socket creation fails, falls back to a standard bind.
    ///
    /// # Arguments
    ///
    /// * `addr` - The socket address to bind to. Use `[::]:0` for dual-stack with automatic
    ///   port selection, or `0.0.0.0:0` for IPv4-only.
    ///
    /// # Returns
    ///
    /// Returns a tuple of:
    /// - The `UdpTransport` for use in the transport registry
    /// - The `std::net::UdpSocket` for Quinn's endpoint
    ///
    /// # Errors
    ///
    /// Returns an error if the socket cannot be bound.
    pub async fn bind_for_quinn(addr: SocketAddr) -> io::Result<(Self, std::net::UdpSocket)> {
        let std_socket = Self::create_socket_for_quinn(addr)?;
        let local_addr = std_socket.local_addr()?;

        // Clone for transport's tokio socket
        let std_socket_for_transport = std_socket.try_clone()?;
        let tokio_socket = UdpSocket::from_std(std_socket_for_transport)?;
        let socket_arc = Arc::new(tokio_socket);

        let (inbound_tx, _) = mpsc::channel(1024);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel(1);

        let transport = Self {
            socket: socket_arc,
            capabilities: TransportCapabilities::broadband(),
            local_addr,
            online: AtomicBool::new(true),
            delegated_to_quinn: AtomicBool::new(true), // Quinn handles recv
            stats: UdpTransportStats::default(),
            inbound_tx,
            shutdown_tx,
        };

        // Do NOT spawn recv loop - Quinn will handle packet reception

        Ok((transport, std_socket))
    }

    /// Bind separate IPv4 and IPv6 sockets for true dual-stack operation.
    ///
    /// Returns the `UdpTransport` (for the transport registry) and an
    /// `Arc<DualStackSocket>` that wraps both sockets behind a single
    /// `AsyncUdpSocket` interface for the QUIC endpoint.
    ///
    /// The transport registry gets a clone of the IPv4 socket (or IPv6 if
    /// IPv4 is unavailable). The QUIC endpoint receives the `DualStackSocket`.
    pub async fn bind_dual_stack_for_endpoint(
        port: u16,
    ) -> io::Result<(
        Self,
        std::sync::Arc<crate::high_level::runtime::dual_stack::DualStackSocket>,
    )> {
        use crate::high_level::runtime::dual_stack;

        let (v4_std, v6_std) = dual_stack::create_dual_stack_sockets(port)?;

        // Pick a socket for the transport registry (prefer v4)
        let registry_socket = v4_std
            .as_ref()
            .or(v6_std.as_ref())
            .ok_or_else(|| io::Error::other("no sockets created"))?;

        // Clone for the transport's tokio socket
        let transport_clone = registry_socket.try_clone()?;
        transport_clone.set_nonblocking(true)?;
        let tokio_socket = UdpSocket::from_std(transport_clone)?;
        let local_addr = tokio_socket.local_addr()?;

        let (inbound_tx, _) = mpsc::channel(1024);
        let (shutdown_tx, _) = mpsc::channel(1);

        let transport = Self {
            socket: Arc::new(tokio_socket),
            capabilities: TransportCapabilities::broadband(),
            local_addr,
            online: AtomicBool::new(true),
            delegated_to_quinn: AtomicBool::new(true),
            stats: UdpTransportStats::default(),
            inbound_tx,
            shutdown_tx,
        };

        // Create the DualStackSocket wrapper
        let dual = dual_stack::wrap_dual_stack(v4_std, v6_std)?;
        Ok((transport, std::sync::Arc::new(dual)))
    }

    fn create_socket_for_quinn(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
        #[cfg(target_os = "macos")]
        if addr.is_ipv6() && addr.ip().is_unspecified() && addr.port() == 0 {
            return bind_on_ipv4_free_port(
                addr,
                probe_ipv4_port,
                Self::bind_socket_for_quinn,
                DUAL_STACK_PORT_PROBE_ATTEMPTS,
            );
        }
        Self::bind_socket_for_quinn(addr)
    }

    /// Create a std UDP socket with proper dual-stack configuration.
    ///
    /// Uses `socket2` (when available via the `network-discovery` feature) to set
    /// `IPV6_V6ONLY=0` on IPv6 sockets, enabling true dual-stack operation.
    /// Falls back to standard `std::net::UdpSocket::bind` otherwise.
    #[cfg(feature = "network-discovery")]
    fn bind_socket_for_quinn(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
        use socket2::{Domain, Protocol, Socket, Type};

        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

        if addr.is_ipv6() && addr.ip().is_unspecified() {
            // Enable dual-stack only on wildcard `[::]` sockets. Explicit IPv6
            // addresses (such as `[::1]`) cannot carry IPv4 traffic, and setting
            // `IPV6_V6ONLY=0` on them causes `quinn-udp`'s Windows socket setup
            // to apply IPv4 `IPPROTO_IP` options that fail with WSAEINVAL (10022).
            if let Err(e) = socket.set_only_v6(false) {
                tracing::debug!(%e, "unable to make socket dual-stack, IPv6-only mode");
            }
        }

        socket.set_nonblocking(true)?;

        tune_socket_buffers(&socket);

        socket.bind(&addr.into())?;
        Ok(socket.into())
    }

    /// Fallback socket creation without `socket2` (no dual-stack configuration).
    #[cfg(not(feature = "network-discovery"))]
    fn bind_socket_for_quinn(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let socket = std::net::UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }

    /// Create a UDP transport from an existing socket
    ///
    /// This is useful when you want to share a socket with other components.
    /// Note: This spawns a recv loop, so don't use this if Quinn will handle recv.
    /// Use `bind_for_quinn()` instead for Quinn integration.
    pub fn from_socket(socket: Arc<UdpSocket>, local_addr: SocketAddr) -> Self {
        let (inbound_tx, _) = mpsc::channel(1024);
        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);

        let transport = Self {
            socket: socket.clone(),
            capabilities: TransportCapabilities::broadband(),
            local_addr,
            online: AtomicBool::new(true),
            delegated_to_quinn: AtomicBool::new(false),
            stats: UdpTransportStats::default(),
            inbound_tx,
            shutdown_tx,
        };

        transport.spawn_recv_loop(socket, shutdown_rx);
        transport
    }

    /// Check if this transport's recv is delegated to Quinn
    ///
    /// When true, the socket is shared with Quinn's QUIC endpoint and
    /// packet reception is handled by Quinn, not this transport.
    pub fn is_delegated_to_quinn(&self) -> bool {
        self.delegated_to_quinn.load(Ordering::SeqCst)
    }

    fn spawn_recv_loop(&self, socket: Arc<UdpSocket>, mut shutdown_rx: mpsc::Receiver<()>) {
        let inbound_tx = self.inbound_tx.clone();
        let online = self.online.load(Ordering::SeqCst);

        if !online {
            return;
        }

        // Note: This is a simplified receive loop for the transport abstraction.
        // In practice, the actual packet reception is handled by the QUIC endpoint's
        // polling mechanism, not this transport directly.
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];

            loop {
                tokio::select! {
                    result = socket.recv_from(&mut buf) => {
                        match result {
                            Ok((len, source)) => {
                                let datagram = InboundDatagram {
                                    data: buf[..len].to_vec(),
                                    source: TransportAddr::Udp(source),
                                    received_at: Instant::now(),
                                    link_quality: None,
                                };

                                // Best-effort send; drop if channel is full
                                let _ = inbound_tx.try_send(datagram);
                            }
                            Err(_) => {
                                // Receive error, but continue trying
                                continue;
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => {
                        break;
                    }
                }
            }
        });
    }

    /// Get the underlying UDP socket
    pub fn socket(&self) -> &Arc<UdpSocket> {
        &self.socket
    }

    /// Get the local address this transport is bound to
    pub fn local_address(&self) -> SocketAddr {
        self.local_addr
    }
}

#[async_trait]
impl TransportProvider for UdpTransport {
    fn name(&self) -> &str {
        "UDP"
    }

    fn transport_type(&self) -> TransportType {
        TransportType::Udp
    }

    fn capabilities(&self) -> &TransportCapabilities {
        &self.capabilities
    }

    fn local_addr(&self) -> Option<TransportAddr> {
        Some(TransportAddr::Udp(self.local_addr))
    }

    async fn send(&self, data: &[u8], dest: &TransportAddr) -> Result<(), TransportError> {
        if !self.online.load(Ordering::SeqCst) {
            return Err(TransportError::Offline);
        }

        let socket_addr = match dest {
            TransportAddr::Udp(addr) => *addr,
            _ => {
                return Err(TransportError::AddressMismatch {
                    expected: TransportType::Udp,
                    actual: dest.transport_type(),
                });
            }
        };

        if data.len() > self.capabilities.mtu {
            return Err(TransportError::MessageTooLarge {
                size: data.len(),
                mtu: self.capabilities.mtu,
            });
        }

        match self.socket.send_to(data, socket_addr).await {
            Ok(sent) => {
                self.stats.datagrams_sent.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .bytes_sent
                    .fetch_add(sent as u64, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                Err(TransportError::SendFailed {
                    reason: e.to_string(),
                })
            }
        }
    }

    fn inbound(&self) -> mpsc::Receiver<InboundDatagram> {
        // Create a new receiver from the same channel
        // Note: In a real implementation, you might want to use a broadcast channel
        // or have the endpoint subscribe to the transport's inbound stream.
        let (_, rx) = mpsc::channel(1024);
        rx
    }

    fn is_online(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }

    async fn shutdown(&self) -> Result<(), TransportError> {
        self.online.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(()).await;
        Ok(())
    }

    async fn broadcast(&self, data: &[u8]) -> Result<(), TransportError> {
        // UDP supports broadcast
        if !self.capabilities.broadcast {
            return Err(TransportError::BroadcastNotSupported);
        }

        // Broadcast to 255.255.255.255 on the same port
        let broadcast_addr = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
            self.local_addr.port(),
        );

        self.send(data, &TransportAddr::Udp(broadcast_addr)).await
    }

    async fn link_quality(&self, _peer: &TransportAddr) -> Option<LinkQuality> {
        // UDP doesn't provide link quality metrics directly
        None
    }

    fn stats(&self) -> TransportStats {
        TransportStats {
            datagrams_sent: self.stats.datagrams_sent.load(Ordering::Relaxed),
            datagrams_received: self.stats.datagrams_received.load(Ordering::Relaxed),
            bytes_sent: self.stats.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.stats.bytes_received.load(Ordering::Relaxed),
            send_errors: self.stats.send_errors.load(Ordering::Relaxed),
            receive_errors: self.stats.receive_errors.load(Ordering::Relaxed),
            current_rtt: None,
        }
    }

    fn socket(&self) -> Option<&Arc<UdpSocket>> {
        Some(&self.socket)
    }
}

/// Buffer sizes to request, largest first. Older macOS kernels reject requests
/// above the effective `kern.ipc.maxsockbuf` ceiling with `ENOBUFS`, while
/// newer kernels silently clamp an oversize request to that ceiling and return
/// `Ok(())`; stepping down handles `ENOBUFS`, and `getsockopt` readback
/// reflects any clamping.
#[cfg(all(feature = "network-discovery", target_os = "macos"))]
const SOCKET_BUFFER_SIZES: &[usize] = &[
    8 * 1024 * 1024,
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    crate::config::buffer_defaults::PLATFORM_DEFAULT,
];

#[cfg(all(feature = "network-discovery", not(target_os = "macos")))]
const SOCKET_BUFFER_SIZES: &[usize] = &[crate::config::buffer_defaults::PLATFORM_DEFAULT];

/// Request the largest send and receive buffers the OS accepts without
/// shrinking buffers that are already larger.
///
/// Best effort: if every size is rejected (or no candidate exceeds the current
/// size) the OS default stays in place.
#[cfg(feature = "network-discovery")]
pub(crate) fn tune_socket_buffers(socket: &socket2::Socket) {
    let current_send = socket.send_buffer_size().unwrap_or(0);
    if let Err(e) = set_largest_buffer(SOCKET_BUFFER_SIZES, current_send, |n| {
        socket.set_send_buffer_size(n)
    }) {
        tracing::debug!(%e, current_send, "unable to set send buffer size");
    }
    let current_recv = socket.recv_buffer_size().unwrap_or(0);
    if let Err(e) = set_largest_buffer(SOCKET_BUFFER_SIZES, current_recv, |n| {
        socket.set_recv_buffer_size(n)
    }) {
        tracing::debug!(%e, current_recv, "unable to set recv buffer size");
    }
}

/// Try `sizes` strictly larger than `current` in order until `set` accepts one.
///
/// Returns `Ok(size)` for the first accepted request, `Ok(current)` if no
/// candidate exceeds `current`, or the last error if every attempted request
/// was rejected. An OS may silently clamp an accepted request below `size`, so
/// callers that need the actual granted capacity must read it back via
/// `getsockopt`.
#[cfg(feature = "network-discovery")]
fn set_largest_buffer(
    sizes: &[usize],
    current: usize,
    mut set: impl FnMut(usize) -> io::Result<()>,
) -> io::Result<usize> {
    let mut attempted = false;
    let mut result = Ok(current);
    for &size in sizes {
        if size <= current {
            continue;
        }
        attempted = true;
        result = set(size).map(|()| size);
        if result.is_ok() {
            return result;
        }
    }
    if attempted { result } else { Ok(current) }
}

#[cfg(any(target_os = "macos", test))]
const DUAL_STACK_PORT_PROBE_ATTEMPTS: usize = 16;

#[cfg(target_os = "macos")]
fn probe_ipv4_port() -> io::Result<u16> {
    std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))?
        .local_addr()
        .map(|local| local.port())
}

/// Bind the wildcard `addr` on a port the IPv4 allocator reports free (ADR-008).
///
/// macOS assigns a dual-stack `[::]:0` bind a port from the IPv6 table only, so it
/// can share a port with an IPv4 socket that then receives the IPv4 datagrams.
/// Retries on `AddrInUse`; otherwise, or after `attempts`, binds `addr` unchanged.
#[cfg(any(target_os = "macos", test))]
fn bind_on_ipv4_free_port<T>(
    addr: SocketAddr,
    mut probe: impl FnMut() -> io::Result<u16>,
    mut bind: impl FnMut(SocketAddr) -> io::Result<T>,
    attempts: usize,
) -> io::Result<T> {
    for _ in 0..attempts {
        let Ok(port) = probe() else { break };
        let mut candidate = addr;
        candidate.set_port(port);
        match bind(candidate) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(_) => break,
            bound => return bound,
        }
    }
    bind(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "network-discovery")]
    #[test]
    fn socket_buffer_request_steps_down_until_accepted() {
        const KB: usize = 1024;
        const MB: usize = 1024 * KB;
        let sizes = [8 * MB, 4 * MB, 2 * MB, MB / 2];

        for (current, limit, accepted, attempts) in [
            (0, 8 * MB, Some(8 * MB), 1),
            (0, 5 * MB, Some(4 * MB), 2),
            (0, MB, Some(MB / 2), 4),
            (0, 0, None, 4),
            // Never shrink an OS default already larger than the smallest fallback
            // (e.g. macOS default net.inet.udp.recvspace ~768 KiB vs 512 KiB fallback).
            (768 * KB, MB, None, 3),
            // Skip setsockopt when the current buffer already meets the largest target.
            (8 * MB, 8 * MB, Some(8 * MB), 0),
        ] {
            let mut tried = Vec::new();
            let result = set_largest_buffer(&sizes, current, |size| {
                tried.push(size);
                if size <= limit {
                    Ok(())
                } else {
                    Err(io::Error::other("no buffer space available"))
                }
            });
            assert_eq!(
                result.ok(),
                accepted,
                "current={current}, limit={limit}, tried={tried:?}"
            );
            assert_eq!(tried, sizes[..attempts], "current={current}, limit={limit}");
        }
    }

    #[cfg(all(feature = "network-discovery", target_os = "macos"))]
    #[tokio::test]
    async fn macos_bound_sockets_get_enlarged_buffers() {
        // Measure untuned OS defaults on a fresh UDP socket before any tuning.
        let baseline = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let baseline_ref = socket2::SockRef::from(&baseline);
        let default_recv = baseline_ref.recv_buffer_size().unwrap();
        let default_send = baseline_ref.send_buffer_size().unwrap();
        drop(baseline);

        // Probe the largest buffers this host's kernel actually grants.
        // Modern macOS can silently clamp oversize SO_RCVBUF/SO_SNDBUF requests
        // down to its effective `kern.ipc.maxsockbuf` ceiling while returning
        // Ok(()), so read back the granted sizes via getsockopt rather than
        // comparing against the raw requested size.
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let probe_ref = socket2::SockRef::from(&probe);
        let probe_send_requested = set_largest_buffer(SOCKET_BUFFER_SIZES, default_send, |size| {
            probe_ref.set_send_buffer_size(size)
        })
        .ok();
        let probe_recv_requested = set_largest_buffer(SOCKET_BUFFER_SIZES, default_recv, |size| {
            probe_ref.set_recv_buffer_size(size)
        })
        .ok();
        let expected_send = probe_ref.send_buffer_size().unwrap();
        let expected_recv = probe_ref.recv_buffer_size().unwrap();
        drop(probe);

        assert!(
            expected_send > default_send,
            "probe send buffer did not grow above OS default: \
             expected_send={expected_send}, default_send={default_send}, \
             probe_send_requested={probe_send_requested:?}"
        );
        assert!(
            expected_recv >= default_recv,
            "probe recv buffer shrank below OS default: \
             expected_recv={expected_recv}, default_recv={default_recv}, \
             probe_recv_requested={probe_recv_requested:?}"
        );

        let (_transport_v4, single_v4) =
            UdpTransport::bind_for_quinn("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
        let (_transport_v6, single_v6) = UdpTransport::bind_for_quinn("[::]:0".parse().unwrap())
            .await
            .unwrap();
        let (v4, v6) =
            crate::high_level::runtime::dual_stack::create_dual_stack_sockets(0).unwrap();

        let assert_enlarged = |label: &str, socket: &std::net::UdpSocket| {
            let sock_ref = socket2::SockRef::from(socket);
            let actual_recv = sock_ref.recv_buffer_size().unwrap();
            let actual_send = sock_ref.send_buffer_size().unwrap();
            assert!(
                actual_recv >= expected_recv,
                "{label}: recv buffer {actual_recv} < expected {expected_recv} \
                 (default_recv={default_recv}, probe_recv_requested={probe_recv_requested:?})"
            );
            assert!(
                actual_send >= expected_send,
                "{label}: send buffer {actual_send} < expected {expected_send} \
                 (default_send={default_send}, probe_send_requested={probe_send_requested:?})"
            );
        };

        assert_enlarged("bind_for_quinn(127.0.0.1:0)", &single_v4);
        assert_enlarged("bind_for_quinn([::]:0)", &single_v6);
        if let Some(ref s) = v4 {
            assert_enlarged("dual_stack_v4(pre-wrap)", s);
        }
        if let Some(ref s) = v6 {
            assert_enlarged("dual_stack_v6(pre-wrap)", s);
        }

        // Verify wrapping in DualStackSocket (which runs quinn_udp::UdpSocketState::new)
        // preserves the enlarged socket buffers.
        let v4_post = v4.as_ref().map(|s| s.try_clone().unwrap());
        let v6_post = v6.as_ref().map(|s| s.try_clone().unwrap());
        let _dual = crate::high_level::runtime::dual_stack::wrap_dual_stack(v4, v6).unwrap();

        if let Some(ref s) = v4_post {
            assert_enlarged("dual_stack_v4(post-wrap)", s);
        }
        if let Some(ref s) = v6_post {
            assert_enlarged("dual_stack_v6(post-wrap)", s);
        }
    }

    #[tokio::test]
    async fn test_udp_transport_bind() {
        let transport = UdpTransport::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        assert!(transport.is_online());
        assert_eq!(transport.transport_type(), TransportType::Udp);
        assert!(transport.capabilities().supports_full_quic());

        let local_addr = transport.local_addr();
        assert!(local_addr.is_some());
        if let Some(TransportAddr::Udp(addr)) = local_addr {
            assert_eq!(
                addr.ip(),
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            );
            assert_ne!(addr.port(), 0);
        }
    }

    #[tokio::test]
    async fn test_udp_transport_send() {
        let transport1 = UdpTransport::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let transport2 = UdpTransport::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let dest = transport2.local_addr().unwrap();
        let result = transport1.send(b"hello", &dest).await;
        assert!(result.is_ok());

        let stats = transport1.stats();
        assert_eq!(stats.datagrams_sent, 1);
        assert_eq!(stats.bytes_sent, 5);
    }

    #[tokio::test]
    async fn test_udp_transport_address_mismatch() {
        let transport = UdpTransport::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let ble_addr = TransportAddr::ble([0x00, 0x11, 0x22, 0x33, 0x44, 0x55], None);
        let result = transport.send(b"hello", &ble_addr).await;

        match result {
            Err(TransportError::AddressMismatch { expected, actual }) => {
                assert_eq!(expected, TransportType::Udp);
                assert_eq!(actual, TransportType::Ble);
            }
            _ => panic!("expected AddressMismatch error"),
        }
    }

    #[tokio::test]
    async fn test_udp_transport_shutdown() {
        let transport = UdpTransport::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        assert!(transport.is_online());
        transport.shutdown().await.unwrap();
        assert!(!transport.is_online());

        // Sending after shutdown should fail
        let dest = TransportAddr::Udp("127.0.0.1:9000".parse().unwrap());
        let result = transport.send(b"hello", &dest).await;
        assert!(matches!(result, Err(TransportError::Offline)));
    }

    #[test]
    fn test_udp_capabilities() {
        let caps = TransportCapabilities::broadband();

        assert!(caps.supports_full_quic());
        assert!(!caps.half_duplex);
        assert!(caps.broadcast);
        assert!(!caps.metered);
        assert!(!caps.power_constrained);
    }

    #[tokio::test]
    async fn test_udp_transport_socket_accessor() {
        let transport = UdpTransport::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        // Test the inherent socket() method
        let socket_ref = transport.socket();
        assert!(socket_ref.local_addr().is_ok());

        // Test the trait method via TransportProvider
        let provider: &dyn TransportProvider = &transport;
        let socket_opt = provider.socket();
        assert!(socket_opt.is_some());
        assert!(socket_opt.unwrap().local_addr().is_ok());
    }

    // ─── Dual-stack IPv4/IPv6 tests ──────────────────────────────────────

    #[tokio::test]
    async fn test_bind_for_quinn_ipv6_dual_stack() {
        // Bind to [::]:0 — should create a dual-stack socket
        let addr: SocketAddr = "[::]:0".parse().unwrap();
        let (transport, quinn_socket) = UdpTransport::bind_for_quinn(addr).await.unwrap();

        let local = quinn_socket.local_addr().unwrap();
        assert!(local.is_ipv6(), "expected IPv6 address, got {local}");
        assert_ne!(local.port(), 0, "port should be assigned by OS");

        // Transport should report same address
        let transport_addr = transport.local_address();
        assert!(transport_addr.is_ipv6());
        assert_eq!(transport_addr.port(), local.port());
    }

    #[tokio::test]
    async fn test_bind_for_quinn_ipv4_explicit() {
        // Explicit IPv4 bind should still work
        let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let (transport, quinn_socket) = UdpTransport::bind_for_quinn(addr).await.unwrap();

        let local = quinn_socket.local_addr().unwrap();
        assert!(local.is_ipv4(), "expected IPv4 address, got {local}");
        assert_ne!(local.port(), 0);
        assert_eq!(transport.local_address().port(), local.port());
    }

    async fn bind_dual_stack_on_ipv4_free_port() -> (UdpTransport, std::net::UdpSocket) {
        for _ in 0..64 {
            let port = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
                .and_then(|probe| probe.local_addr())
                .expect("IPv4 ephemeral port")
                .port();
            let addr = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
            match UdpTransport::bind_for_quinn(addr).await {
                Ok(bound) => return bound,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("dual-stack bind on {addr} failed: {e}"),
            }
        }
        panic!("no port was free in both address families");
    }

    fn recv_within(socket: &std::net::UdpSocket, buf: &mut [u8]) -> (usize, SocketAddr) {
        socket.set_nonblocking(false).expect("blocking mode");
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("read timeout");
        socket
            .recv_from(buf)
            .expect("datagram within the read timeout")
    }

    // Windows default dual-stack behaviour differs for IPv4-mapped addresses;
    // the functional dual-stack tests (receive_from_ipv4_sender, communicate_ipv6)
    // cover Windows adequately.
    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn test_dual_stack_socket_can_send_to_ipv4_mapped() {
        let (_receiver_transport, receiver) = bind_dual_stack_on_ipv4_free_port().await;
        let recv_port = receiver.local_addr().unwrap().port();

        // Bind a dual-stack sender via bind_for_quinn
        let addr: SocketAddr = "[::]:0".parse().unwrap();
        let (transport, _quinn_socket) = UdpTransport::bind_for_quinn(addr).await.unwrap();

        // Send to the receiver using an IPv4-mapped IPv6 address (::ffff:127.0.0.1)
        let ipv4_mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{recv_port}").parse().unwrap();
        let dest = TransportAddr::Udp(ipv4_mapped);
        transport.send(b"dual-stack-test", &dest).await.unwrap();

        let mut buf = [0u8; 64];
        let (len, _src) = recv_within(&receiver, &mut buf);
        assert_eq!(&buf[..len], b"dual-stack-test");
    }

    #[tokio::test]
    async fn test_dual_stack_socket_can_receive_from_ipv4_sender() {
        let (_transport, quinn_socket) = bind_dual_stack_on_ipv4_free_port().await;
        let recv_port = quinn_socket.local_addr().unwrap().port();

        // Send from a plain IPv4 socket
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dest: SocketAddr = format!("127.0.0.1:{recv_port}").parse().unwrap();
        sender.send_to(b"from-ipv4", dest).unwrap();

        let mut buf = [0u8; 64];
        let (len, src) = recv_within(&quinn_socket, &mut buf);
        assert_eq!(&buf[..len], b"from-ipv4");
        // Source should be IPv4-mapped IPv6 or plain IPv4 depending on OS
        let src_ip = src.ip();
        let is_loopback = match src_ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback(),
            std::net::IpAddr::V6(v6) => {
                // IPv4-mapped: ::ffff:127.0.0.1
                v6.to_ipv4_mapped()
                    .map(|v4| v4.is_loopback())
                    .unwrap_or(false)
            }
        };
        assert!(is_loopback, "source should be loopback, got {src_ip}");
    }

    #[tokio::test]
    async fn test_dual_stack_socket_can_communicate_ipv6() {
        // Bind a dual-stack socket via bind_for_quinn
        let addr: SocketAddr = "[::]:0".parse().unwrap();
        let (_transport, quinn_socket) = UdpTransport::bind_for_quinn(addr).await.unwrap();
        let recv_port = quinn_socket.local_addr().unwrap().port();
        quinn_socket.set_nonblocking(true).unwrap();

        // Send from a pure IPv6 socket to ::1 (loopback)
        let sender = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let dest: SocketAddr = format!("[::1]:{recv_port}").parse().unwrap();
        sender.send_to(b"from-ipv6", dest).unwrap();

        // The dual-stack socket should receive it
        let mut buf = [0u8; 64];
        let mut received = false;
        for _ in 0..50 {
            match quinn_socket.recv_from(&mut buf) {
                Ok((len, src)) => {
                    assert_eq!(&buf[..len], b"from-ipv6");
                    // Source should be ::1 (IPv6 loopback)
                    let is_v6_loopback = match src.ip() {
                        std::net::IpAddr::V6(v6) => v6 == std::net::Ipv6Addr::LOCALHOST,
                        _ => false,
                    };
                    assert!(is_v6_loopback, "source should be ::1, got {}", src.ip());
                    received = true;
                    break;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("unexpected recv error: {e}"),
            }
        }
        assert!(received, "dual-stack socket did not receive IPv6 datagram");
    }

    #[tokio::test]
    async fn test_bind_for_quinn_with_specific_port() {
        // Bind to a specific port on IPv6 dual-stack
        let addr: SocketAddr = "[::]:0".parse().unwrap();
        let (_, socket1) = UdpTransport::bind_for_quinn(addr).await.unwrap();
        let port = socket1.local_addr().unwrap().port();

        // Port should be non-zero and allocated
        assert!(port > 0);

        // Binding to the same port again should fail (port in use)
        let specific: SocketAddr = format!("[::]:{port}").parse().unwrap();
        let result = UdpTransport::bind_for_quinn(specific).await;
        assert!(result.is_err(), "binding to same port should fail");
    }

    #[cfg(all(feature = "network-discovery", not(target_os = "windows")))]
    #[test]
    fn test_create_socket_for_quinn_dual_stack_flag() {
        use socket2::Socket;

        // Create socket via our helper
        let addr: SocketAddr = "[::]:0".parse().unwrap();
        let std_socket = UdpTransport::create_socket_for_quinn(addr).unwrap();

        // Verify it's actually dual-stack by checking the socket option
        // Note: Socket::from() panics on Windows due to handle type validation,
        // so this test is Unix-only. Windows dual-stack is verified by the
        // functional send/receive tests instead.
        let socket2_sock = Socket::from(std_socket);
        let only_v6 = socket2_sock.only_v6().unwrap();
        assert!(!only_v6, "IPV6_V6ONLY should be false (dual-stack enabled)");
    }

    fn in_use() -> io::Error {
        io::Error::from(io::ErrorKind::AddrInUse)
    }

    #[test]
    fn test_ipv4_free_port_bind_retries_on_addr_in_use() {
        let wildcard: SocketAddr = "[::]:0".parse().unwrap();
        let mut ports = [40001u16, 40002, 40003].into_iter();
        let mut tried = Vec::new();
        let bound = bind_on_ipv4_free_port(
            wildcard,
            || Ok(ports.next().unwrap()),
            |candidate| {
                tried.push(candidate);
                if candidate.port() == 40003 {
                    Ok(candidate)
                } else {
                    Err(in_use())
                }
            },
            DUAL_STACK_PORT_PROBE_ATTEMPTS,
        )
        .unwrap();
        assert_eq!(bound, "[::]:40003".parse::<SocketAddr>().unwrap());
        let tried_ports: Vec<u16> = tried.iter().map(SocketAddr::port).collect();
        assert_eq!(tried_ports, [40001, 40002, 40003]);
    }

    #[test]
    fn test_ipv4_free_port_bind_falls_back_to_original_addr() {
        let wildcard: SocketAddr = "[::]:0".parse().unwrap();

        let mut tried = Vec::new();
        let bound = bind_on_ipv4_free_port(
            wildcard,
            || Ok(40001),
            |candidate| {
                tried.push(candidate);
                if candidate.port() == 0 {
                    Ok(candidate)
                } else {
                    Err(in_use())
                }
            },
            DUAL_STACK_PORT_PROBE_ATTEMPTS,
        )
        .unwrap();
        assert_eq!(bound, wildcard);
        assert_eq!(tried.len(), DUAL_STACK_PORT_PROBE_ATTEMPTS + 1);

        let mut tried = Vec::new();
        let bound = bind_on_ipv4_free_port(
            wildcard,
            || Err(io::Error::other("no IPv4")),
            |candidate| {
                tried.push(candidate);
                Ok(candidate)
            },
            DUAL_STACK_PORT_PROBE_ATTEMPTS,
        )
        .unwrap();
        assert_eq!(bound, wildcard);
        assert_eq!(tried, [wildcard]);

        let mut tried = Vec::new();
        let bound = bind_on_ipv4_free_port(
            wildcard,
            || Ok(40001),
            |candidate| {
                tried.push(candidate);
                if candidate.port() == 0 {
                    Ok(candidate)
                } else {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                }
            },
            DUAL_STACK_PORT_PROBE_ATTEMPTS,
        )
        .unwrap();
        assert_eq!(bound, wildcard);
        assert_eq!(tried.len(), 2);

        let err = bind_on_ipv4_free_port(
            wildcard,
            || Ok(40001),
            |_| Err::<SocketAddr, _>(in_use()),
            DUAL_STACK_PORT_PROBE_ATTEMPTS,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_dual_stack_wildcard_bind_avoids_ipv4_held_ports() {
        const HELD_PER_ADDR: usize = 2000;
        const BINDS: usize = 64;

        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        let wanted = (2 * HELD_PER_ADDR + BINDS + 256) as libc::rlim_t;
        if limit.rlim_cur < wanted {
            limit.rlim_cur = wanted.min(limit.rlim_max);
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        }

        let mut held = Vec::with_capacity(2 * HELD_PER_ADDR);
        for ip in [
            std::net::Ipv4Addr::LOCALHOST,
            std::net::Ipv4Addr::UNSPECIFIED,
        ] {
            for _ in 0..HELD_PER_ADDR {
                held.push(std::net::UdpSocket::bind((ip, 0)).expect("hold IPv4 port"));
            }
        }
        let held_ports: std::collections::HashSet<u16> = held
            .iter()
            .map(|socket| socket.local_addr().unwrap().port())
            .collect();

        let wildcard: SocketAddr = "[::]:0".parse().unwrap();
        let bound: Vec<std::net::UdpSocket> = (0..BINDS)
            .map(|_| UdpTransport::create_socket_for_quinn(wildcard).unwrap())
            .collect();
        for socket in &bound {
            let port = socket.local_addr().unwrap().port();
            assert!(
                !held_ports.contains(&port),
                "dual-stack [::]:0 bind got port {port} already held by an IPv4 socket"
            );
        }
    }
}
