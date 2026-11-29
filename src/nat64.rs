// Copyright 2024 Saorsa Labs Ltd.
//
// This Saorsa Network Software is licensed under the General Public License (GPL), version 3.
// Please see the file LICENSE-GPL, or visit <http://www.gnu.org/licenses/> for the full text.
//
// Full details available at https://saorsalabs.com/licenses

//! `PREF64` / NAT64 IPv4-to-IPv6 address synthesis (RFC 6052, RFC 7050, RFC 8781).
//!
//! Enables IPv6-only hosts (such as mobile carriers with no default IPv4 route) to
//! reach IPv4-only bootstrap and relay peers by discovering the local NAT64 prefix
//! via Router Advertisement `PREF64` options (RFC 8781) or bounded `ipv4only.arpa`
//! DNS64 lookup (RFC 7050), caching the result per [`NetworkFingerprint`], and
//! synthesizing RFC 6052 IPv6 socket addresses for the Happy Eyeballs dialer.
//!
//! Per ADR-021 Phase 4C, synthesis is never performed when the host has native IPv4
//! reachability or when the target peer already has a native IPv6 address.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use thiserror::Error;
use tracing::debug;

use crate::happy_eyeballs::NetworkFingerprint;

/// RFC 8781 Router Advertisement option type for `PREF64`.
pub const PREF64_RA_OPTION_TYPE: u8 = 38;

/// RFC 8781 Router Advertisement `PREF64` option length in 8-octet units (`16` bytes).
pub const PREF64_RA_OPTION_LEN_UNITS: u8 = 2;

/// RFC 7050 well-known domain used to probe DNS64 resolvers for the local NAT64 prefix.
pub const IPV4ONLY_ARPA: &str = "ipv4only.arpa";

/// RFC 7050 / RFC 8880 first well-known IPv4 address (`192.0.0.170`).
pub const RFC7050_WKA_1: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 170);

/// RFC 7050 / RFC 8880 second well-known IPv4 address (`192.0.0.171`).
pub const RFC7050_WKA_2: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 171);

/// Default bounded timeout for RFC 7050 `ipv4only.arpa` DNS64 discovery.
pub const DEFAULT_DNS64_DISCOVERY_TIMEOUT: Duration = Duration::from_millis(1500);

/// Default TTL for a DNS64-discovered NAT64 prefix (`10` minutes, matching RFC 8781 default).
pub const DEFAULT_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(600);

/// Default TTL for a negative discovery result (`60` seconds).
pub const DEFAULT_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum lifetime accepted from a Router Advertisement `PREF64` option (`65528` s per RFC 8781).
pub const MAX_RA_PREF64_LIFETIME: Duration = Duration::from_secs(65_528);

/// Standard RFC 6052 §2.2 NAT64 prefix lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Nat64PrefixLength {
    /// `/32` prefix (4 bytes).
    Len32,
    /// `/40` prefix (5 bytes).
    Len40,
    /// `/48` prefix (6 bytes).
    Len48,
    /// `/56` prefix (7 bytes).
    Len56,
    /// `/64` prefix (8 bytes).
    Len64,
    /// `/96` prefix (12 bytes; includes the RFC 6052 Well-Known Prefix `64:ff9b::/96`).
    Len96,
}

impl Nat64PrefixLength {
    /// All six RFC 6052 prefix lengths ordered from longest (`/96`) to shortest (`/32`).
    pub const ALL: [Self; 6] = [
        Self::Len96,
        Self::Len64,
        Self::Len56,
        Self::Len48,
        Self::Len40,
        Self::Len32,
    ];

    /// Construct from a bit count (`32`, `40`, `48`, `56`, `64`, or `96`).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            32 => Some(Self::Len32),
            40 => Some(Self::Len40),
            48 => Some(Self::Len48),
            56 => Some(Self::Len56),
            64 => Some(Self::Len64),
            96 => Some(Self::Len96),
            _ => None,
        }
    }

    /// Decode an RFC 8781 §4 3-bit Prefix Length Code (PLC).
    #[must_use]
    pub const fn from_rfc8781_plc(plc: u8) -> Option<Self> {
        match plc {
            0 => Some(Self::Len96),
            1 => Some(Self::Len64),
            2 => Some(Self::Len56),
            3 => Some(Self::Len48),
            4 => Some(Self::Len40),
            5 => Some(Self::Len32),
            _ => None,
        }
    }

    /// Encode as an RFC 8781 §4 3-bit Prefix Length Code (PLC).
    #[must_use]
    pub const fn to_rfc8781_plc(self) -> u8 {
        match self {
            Self::Len96 => 0,
            Self::Len64 => 1,
            Self::Len56 => 2,
            Self::Len48 => 3,
            Self::Len40 => 4,
            Self::Len32 => 5,
        }
    }

    /// Bit length of this prefix (`32`, `40`, `48`, `56`, `64`, or `96`).
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::Len32 => 32,
            Self::Len40 => 40,
            Self::Len48 => 48,
            Self::Len56 => 56,
            Self::Len64 => 64,
            Self::Len96 => 96,
        }
    }

    /// Byte length of this prefix (`4`, `5`, `6`, `7`, `8`, or `12`).
    #[must_use]
    pub const fn prefix_bytes(self) -> usize {
        (self.bits() / 8) as usize
    }
}

/// Errors produced while validating or discovering a NAT64 prefix.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Nat64Error {
    /// Prefix contains non-zero bits past its declared prefix length.
    #[error("NAT64 prefix has non-zero bits beyond /{0}")]
    NonZeroHostBits(u8),
    /// Prefix fails RFC 6052 / RFC 7050 §3.1 safety checks (e.g. loopback, link-local, multicast).
    #[error("NAT64 prefix {0} is unsafe or reserved for synthesis")]
    UnsafePrefix(Ipv6Addr),
    /// RFC 8781 Router Advertisement `PREF64` option is malformed.
    #[error("malformed RFC 8781 PREF64 RA option: {0}")]
    MalformedRaOption(&'static str),
    /// `ipv4only.arpa` AAAA records yielded conflicting NAT64 prefixes.
    #[error("conflicting NAT64 prefixes discovered from ipv4only.arpa")]
    InconsistentPrefix,
    /// DNS64 discovery timed out before resolving `ipv4only.arpa`.
    #[error("NAT64 DNS64 discovery timed out")]
    DiscoveryTimeout,
    /// DNS64 resolution failed with an OS/resolver error.
    #[error("NAT64 DNS64 lookup failed: {0}")]
    LookupFailed(String),
}

/// Validated RFC 6052 NAT64 IPv6 prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nat64Prefix {
    bytes: [u8; 16],
    len: Nat64PrefixLength,
}

impl Nat64Prefix {
    /// RFC 6052 §2.1 Well-Known Prefix `64:ff9b::/96`.
    pub const WELL_KNOWN: Self = Self {
        bytes: [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        len: Nat64PrefixLength::Len96,
    };

    /// Validate and construct a NAT64 prefix.
    ///
    /// Rejects prefixes with non-zero bits past `len` as well as reserved or
    /// non-synthesizable IPv6 ranges (unspecified, loopback, multicast,
    /// link-local, IPv4-mapped `::ffff:0:0/96`, and documentation `2001:db8::/32`).
    pub fn new(network: Ipv6Addr, len: Nat64PrefixLength) -> Result<Self, Nat64Error> {
        let bytes = network.octets();
        let p = len.prefix_bytes();
        if bytes[p..].iter().any(|&b| b != 0) {
            return Err(Nat64Error::NonZeroHostBits(len.bits()));
        }
        if !is_safe_nat64_prefix(network) {
            return Err(Nat64Error::UnsafePrefix(network));
        }
        Ok(Self { bytes, len })
    }

    /// Network portion of this NAT64 prefix with all trailing bits zeroed.
    #[must_use]
    pub const fn network(&self) -> Ipv6Addr {
        Ipv6Addr::from_bits(u128::from_be_bytes(self.bytes))
    }

    /// Prefix length.
    #[must_use]
    pub const fn prefix_len(&self) -> Nat64PrefixLength {
        self.len
    }

    /// Synthesize an RFC 6052 §2.2 IPv6 address embedding `ipv4`.
    #[must_use]
    pub fn synthesize_ipv4(&self, ipv4: Ipv4Addr) -> Ipv6Addr {
        let mut out = [0u8; 16];
        let v4 = ipv4.octets();
        let p = self.len.prefix_bytes();
        out[..p].copy_from_slice(&self.bytes[..p]);
        match self.len {
            Nat64PrefixLength::Len96 => {
                out[12..16].copy_from_slice(&v4);
            }
            Nat64PrefixLength::Len64 => {
                out[8] = 0;
                out[9..13].copy_from_slice(&v4);
            }
            Nat64PrefixLength::Len56 => {
                out[7] = v4[0];
                out[8] = 0;
                out[9..12].copy_from_slice(&v4[1..4]);
            }
            Nat64PrefixLength::Len48 => {
                out[6..8].copy_from_slice(&v4[0..2]);
                out[8] = 0;
                out[9..11].copy_from_slice(&v4[2..4]);
            }
            Nat64PrefixLength::Len40 => {
                out[5..8].copy_from_slice(&v4[0..3]);
                out[8] = 0;
                out[9] = v4[3];
            }
            Nat64PrefixLength::Len32 => {
                out[4..8].copy_from_slice(&v4);
                out[8] = 0;
            }
        }
        Ipv6Addr::from(out)
    }

    /// Synthesize an IPv6 socket address preserving the IPv4 target port.
    #[must_use]
    pub fn synthesize_socket_addr(&self, addr: SocketAddrV4) -> SocketAddrV6 {
        SocketAddrV6::new(self.synthesize_ipv4(*addr.ip()), addr.port(), 0, 0)
    }

    /// Extract the embedded IPv4 address if `addr` matches this RFC 6052 prefix
    /// (including mandatory zero `u` byte and zero suffix octets).
    #[must_use]
    pub fn extract_ipv4(&self, addr: Ipv6Addr) -> Option<Ipv4Addr> {
        let octets = addr.octets();
        let p = self.len.prefix_bytes();
        if octets[..p] != self.bytes[..p] {
            return None;
        }
        let v4 = match self.len {
            Nat64PrefixLength::Len96 => [octets[12], octets[13], octets[14], octets[15]],
            Nat64PrefixLength::Len64 => {
                if octets[8] != 0 || octets[13..16] != [0, 0, 0] {
                    return None;
                }
                [octets[9], octets[10], octets[11], octets[12]]
            }
            Nat64PrefixLength::Len56 => {
                if octets[8] != 0 || octets[12..16] != [0, 0, 0, 0] {
                    return None;
                }
                [octets[7], octets[9], octets[10], octets[11]]
            }
            Nat64PrefixLength::Len48 => {
                if octets[8] != 0 || octets[11..16] != [0, 0, 0, 0, 0] {
                    return None;
                }
                [octets[6], octets[7], octets[9], octets[10]]
            }
            Nat64PrefixLength::Len40 => {
                if octets[8] != 0 || octets[10..16] != [0, 0, 0, 0, 0, 0] {
                    return None;
                }
                [octets[5], octets[6], octets[7], octets[9]]
            }
            Nat64PrefixLength::Len32 => {
                if octets[8] != 0 || octets[9..16] != [0, 0, 0, 0, 0, 0, 0] {
                    return None;
                }
                [octets[4], octets[5], octets[6], octets[7]]
            }
        };
        Some(Ipv4Addr::from(v4))
    }
}

impl fmt::Display for Nat64Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.len.bits())
    }
}

/// Parsed RFC 8781 Router Advertisement `PREF64` option (Option Type 38).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pref64RaOption {
    /// Advertised NAT64 prefix.
    pub prefix: Nat64Prefix,
    /// Scaled lifetime in seconds (multiple of 8 s; `Duration::ZERO` withdraws the prefix).
    pub lifetime: Duration,
}

/// Parse a raw 16-byte RFC 8781 Router Advertisement `PREF64` option (Type 38).
///
/// Per RFC 8781 §4, any bits beyond the prefix length encoded in PLC are
/// masked to zero on receipt.
pub fn parse_pref64_ra_option(bytes: &[u8]) -> Result<Pref64RaOption, Nat64Error> {
    if bytes.len() != 16 {
        return Err(Nat64Error::MalformedRaOption(
            "PREF64 option must be exactly 16 bytes",
        ));
    }
    if bytes[0] != PREF64_RA_OPTION_TYPE {
        return Err(Nat64Error::MalformedRaOption(
            "unexpected ICMPv6 option type (expected 38)",
        ));
    }
    if bytes[1] != PREF64_RA_OPTION_LEN_UNITS {
        return Err(Nat64Error::MalformedRaOption(
            "PREF64 option length field must be 2",
        ));
    }
    let scaled_and_plc = u16::from_be_bytes([bytes[2], bytes[3]]);
    let plc = (scaled_and_plc & 0x0007) as u8;
    let scaled_lifetime = u64::from(scaled_and_plc >> 3);
    let prefix_len = Nat64PrefixLength::from_rfc8781_plc(plc)
        .ok_or(Nat64Error::MalformedRaOption("reserved PLC value (6 or 7)"))?;
    let mut prefix_octets = [0u8; 16];
    let p = prefix_len.prefix_bytes();
    prefix_octets[..p].copy_from_slice(&bytes[4..4 + p]);
    let prefix = Nat64Prefix::new(Ipv6Addr::from(prefix_octets), prefix_len)?;
    Ok(Pref64RaOption {
        prefix,
        lifetime: Duration::from_secs(scaled_lifetime * 8),
    })
}

/// Whether `prefix` is safe for RFC 6052 NAT64 address synthesis.
#[must_use]
pub fn is_safe_nat64_prefix(prefix: Ipv6Addr) -> bool {
    let segs = prefix.segments();
    if prefix.is_unspecified() || prefix.is_loopback() || prefix.is_multicast() {
        return false;
    }
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
        return false;
    }
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    true
}

/// Whether `ip` is eligible for NAT64 synthesis (excludes non-routable local ranges).
#[must_use]
pub fn is_synthesizable_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast())
}

/// Extract a single consistent NAT64 prefix from AAAA records returned for
/// `ipv4only.arpa` (RFC 7050).
///
/// Returns:
/// - `Ok(Some(prefix))` when one consistent RFC 6052 prefix matches the
///   embedded `192.0.0.170` / `192.0.0.171` well-known IPv4 addresses.
/// - `Ok(None)` when no AAAA records match a valid NAT64 prefix.
/// - `Err(Nat64Error::InconsistentPrefix)` when records advertise conflicting
///   NAT64 prefixes.
pub fn discover_prefix_from_aaaa_records(
    records: &[Ipv6Addr],
) -> Result<Option<Nat64Prefix>, Nat64Error> {
    if records.is_empty() {
        return Ok(None);
    }

    let mut matched: Option<Nat64Prefix> = None;
    for &addr in records {
        let mut candidate_for_record: Option<Nat64Prefix> = None;
        for len in Nat64PrefixLength::ALL {
            let mut prefix_octets = [0u8; 16];
            let p = len.prefix_bytes();
            prefix_octets[..p].copy_from_slice(&addr.octets()[..p]);
            let Ok(prefix) = Nat64Prefix::new(Ipv6Addr::from(prefix_octets), len) else {
                continue;
            };
            if let Some(embedded) = prefix.extract_ipv4(addr) {
                if embedded == RFC7050_WKA_1 || embedded == RFC7050_WKA_2 {
                    candidate_for_record = Some(prefix);
                    break;
                }
            }
        }
        if let Some(prefix) = candidate_for_record {
            if let Some(existing) = matched {
                if existing != prefix {
                    return Err(Nat64Error::InconsistentPrefix);
                }
            } else {
                matched = Some(prefix);
            }
        }
    }
    Ok(matched)
}

/// Discover the local NAT64 prefix via a bounded-timeout RFC 7050 DNS64 lookup
/// of `ipv4only.arpa`.
pub async fn discover_prefix_dns64(timeout: Duration) -> Result<Option<Nat64Prefix>, Nat64Error> {
    let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((IPV4ONLY_ARPA, 0)))
        .await
        .map_err(|_| Nat64Error::DiscoveryTimeout)?
        .map_err(|e| Nat64Error::LookupFailed(e.to_string()))?;
    let aaaa_records: Vec<Ipv6Addr> = lookup
        .filter_map(|addr| match addr {
            SocketAddr::V6(v6) => Some(*v6.ip()),
            SocketAddr::V4(_) => None,
        })
        .collect();
    discover_prefix_from_aaaa_records(&aaaa_records)
}

#[derive(Debug, Clone, Copy)]
struct CachedNat64Entry {
    prefix: Option<Nat64Prefix>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct Nat64CacheState {
    fingerprint: Option<NetworkFingerprint>,
    entry: Option<CachedNat64Entry>,
}

/// Per-network cache of the discovered NAT64 prefix, keyed by
/// [`NetworkFingerprint`] (flushing automatically on interface/network change).
#[derive(Debug)]
pub struct Nat64PrefixCache {
    positive_ttl: Duration,
    negative_ttl: Duration,
    state: Mutex<Nat64CacheState>,
}

impl Default for Nat64PrefixCache {
    fn default() -> Self {
        Self::new(DEFAULT_POSITIVE_CACHE_TTL, DEFAULT_NEGATIVE_CACHE_TTL)
    }
}

impl Nat64PrefixCache {
    /// Create a cache with explicit positive and negative entry TTLs.
    #[must_use]
    pub fn new(positive_ttl: Duration, negative_ttl: Duration) -> Self {
        Self {
            positive_ttl,
            negative_ttl,
            state: Mutex::new(Nat64CacheState::default()),
        }
    }

    /// Look up the cached discovery outcome for `fingerprint` at `now`.
    ///
    /// Returns `None` on a cache miss or expiry, `Some(Some(prefix))` on a
    /// cached NAT64 prefix, and `Some(None)` on a cached negative result.
    #[must_use]
    pub fn get(
        &self,
        fingerprint: NetworkFingerprint,
        now: Instant,
    ) -> Option<Option<Nat64Prefix>> {
        let mut guard = self.state.lock();
        if guard.fingerprint != Some(fingerprint) {
            return None;
        }
        let entry = guard.entry?;
        if now < entry.expires_at {
            Some(entry.prefix)
        } else {
            guard.entry = None;
            None
        }
    }

    /// Record an RFC 8781 Router Advertisement `PREF64` option for `fingerprint`.
    ///
    /// A zero lifetime immediately withdraws any cached prefix for this network.
    pub fn record_ra_option(
        &self,
        fingerprint: NetworkFingerprint,
        option: Pref64RaOption,
        now: Instant,
    ) {
        let mut guard = self.state.lock();
        guard.fingerprint = Some(fingerprint);
        if option.lifetime.is_zero() {
            guard.entry = Some(CachedNat64Entry {
                prefix: None,
                expires_at: now + self.negative_ttl,
            });
            return;
        }
        let ttl = option.lifetime.min(MAX_RA_PREF64_LIFETIME);
        guard.entry = Some(CachedNat64Entry {
            prefix: Some(option.prefix),
            expires_at: now + ttl,
        });
    }

    /// Record a DNS64 discovery result (`Some(prefix)` or negative `None`).
    pub fn record_discovery(
        &self,
        fingerprint: NetworkFingerprint,
        prefix: Option<Nat64Prefix>,
        now: Instant,
    ) {
        let mut guard = self.state.lock();
        guard.fingerprint = Some(fingerprint);
        let ttl = if prefix.is_some() {
            self.positive_ttl
        } else {
            self.negative_ttl
        };
        guard.entry = Some(CachedNat64Entry {
            prefix,
            expires_at: now + ttl,
        });
    }

    /// Resolve the NAT64 prefix for `fingerprint`, using cached RA/DNS64 state
    /// first and falling back to bounded RFC 7050 DNS64 discovery ONLY when
    /// `fingerprint.is_ipv6_only()`.
    pub async fn resolve_for_fingerprint(
        &self,
        fingerprint: NetworkFingerprint,
        timeout: Duration,
    ) -> Option<Nat64Prefix> {
        if !fingerprint.is_ipv6_only() {
            return None;
        }
        let now = Instant::now();
        if let Some(cached) = self.get(fingerprint, now) {
            return cached;
        }
        let discovered = match discover_prefix_dns64(timeout).await {
            Ok(prefix) => prefix,
            Err(err) => {
                debug!("NAT64 DNS64 discovery failed on IPv6-only network: {err}");
                None
            }
        };
        self.record_discovery(fingerprint, discovered, Instant::now());
        discovered
    }
}

/// Apply ADR-021 Phase 4C NAT64 candidate synthesis rules.
///
/// - Never synthesizes when the host has native IPv4 reachability
///   (`!fingerprint.is_ipv6_only()`).
/// - Never synthesizes when `candidates` already contain any native IPv6 address.
/// - When the host is IPv6-only, all `candidates` are IPv4, and `prefix` is
///   `Some`, synthesizes RFC 6052 IPv6 socket addresses for all synthesizable
///   IPv4 candidates (deduplicated, preserving order).
#[must_use]
pub fn synthesize_candidates(
    candidates: &[SocketAddr],
    fingerprint: NetworkFingerprint,
    prefix: Option<Nat64Prefix>,
) -> Vec<SocketAddr> {
    if !fingerprint.is_ipv6_only() || candidates.iter().any(SocketAddr::is_ipv6) {
        return candidates.to_vec();
    }
    let Some(prefix) = prefix else {
        return candidates.to_vec();
    };
    let mut synthesized = Vec::with_capacity(candidates.len());
    for &addr in candidates {
        if let SocketAddr::V4(v4) = addr {
            if is_synthesizable_ipv4(*v4.ip()) {
                let v6 = SocketAddr::V6(prefix.synthesize_socket_addr(v4));
                if !synthesized.contains(&v6) {
                    synthesized.push(v6);
                }
            }
        }
    }
    if synthesized.is_empty() {
        candidates.to_vec()
    } else {
        synthesized
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6052_all_six_prefix_lengths_synthesize_and_extract_round_trip() {
        let ipv4 = Ipv4Addr::new(192, 0, 2, 33);
        let vectors: [(Ipv6Addr, Nat64PrefixLength, Ipv6Addr); 6] = [
            (
                "2001:db9::".parse().unwrap(),
                Nat64PrefixLength::Len32,
                "2001:db9:c000:221::".parse().unwrap(),
            ),
            (
                "2001:db9:100::".parse().unwrap(),
                Nat64PrefixLength::Len40,
                "2001:db9:1c0:2:21::".parse().unwrap(),
            ),
            (
                "2001:db9:122::".parse().unwrap(),
                Nat64PrefixLength::Len48,
                "2001:db9:122:c000:2:2100::".parse().unwrap(),
            ),
            (
                "2001:db9:122:300::".parse().unwrap(),
                Nat64PrefixLength::Len56,
                "2001:db9:122:3c0:0:221::".parse().unwrap(),
            ),
            (
                "2001:db9:122:344::".parse().unwrap(),
                Nat64PrefixLength::Len64,
                "2001:db9:122:344:c0:2:2100:0".parse().unwrap(),
            ),
            (
                "64:ff9b::".parse().unwrap(),
                Nat64PrefixLength::Len96,
                "64:ff9b::c000:221".parse().unwrap(),
            ),
        ];

        for (net, len, expected) in vectors {
            let prefix = Nat64Prefix::new(net, len).expect("valid prefix");
            let synth = prefix.synthesize_ipv4(ipv4);
            assert_eq!(synth, expected, "synthesis mismatch for {prefix}");
            assert_eq!(
                prefix.extract_ipv4(synth),
                Some(ipv4),
                "extract mismatch for {prefix}"
            );
            if len != Nat64PrefixLength::Len96 {
                let mut bad_u = synth.octets();
                bad_u[8] = 0x01;
                assert_eq!(prefix.extract_ipv4(Ipv6Addr::from(bad_u)), None);
            }
        }
    }

    #[test]
    fn prefix_validation_rejects_host_bits_and_unsafe_ranges() {
        assert_eq!(
            Nat64Prefix::new("64:ff9b::1".parse().unwrap(), Nat64PrefixLength::Len96),
            Err(Nat64Error::NonZeroHostBits(96))
        );
        for unsafe_net in ["::", "fe80::", "ff02::", "::ffff:0:0", "2001:db8::"] {
            let addr: Ipv6Addr = unsafe_net.parse().unwrap();
            assert!(
                matches!(
                    Nat64Prefix::new(addr, Nat64PrefixLength::Len96),
                    Err(Nat64Error::UnsafePrefix(_))
                ),
                "expected UnsafePrefix for {unsafe_net}"
            );
        }
    }

    #[test]
    fn rfc8781_pref64_ra_option_parses_all_plcs_and_masks_trailing_bits() {
        let mut raw = [0u8; 16];
        raw[0] = PREF64_RA_OPTION_TYPE;
        raw[1] = PREF64_RA_OPTION_LEN_UNITS;
        let scaled_and_plc = 75u16 << 3;
        raw[2..4].copy_from_slice(&scaled_and_plc.to_be_bytes());
        raw[4..8].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b]);
        let opt = parse_pref64_ra_option(&raw).expect("valid WKP RA");
        assert_eq!(opt.prefix, Nat64Prefix::WELL_KNOWN);
        assert_eq!(opt.lifetime, Duration::from_secs(600));

        let mut raw64 = [0u8; 16];
        raw64[0] = PREF64_RA_OPTION_TYPE;
        raw64[1] = PREF64_RA_OPTION_LEN_UNITS;
        raw64[2..4].copy_from_slice(&((10u16 << 3) | 1).to_be_bytes());
        raw64[4..12].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb9, 0x01, 0x22, 0x03, 0x44]);
        raw64[12..16].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let opt64 = parse_pref64_ra_option(&raw64).expect("valid /64 RA");
        assert_eq!(opt64.prefix.prefix_len(), Nat64PrefixLength::Len64);
        assert_eq!(
            opt64.prefix.network(),
            "2001:db9:122:344::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(opt64.lifetime, Duration::from_secs(80));

        let mut bad_plc = raw;
        bad_plc[2..4].copy_from_slice(&((10u16 << 3) | 6).to_be_bytes());
        assert!(matches!(
            parse_pref64_ra_option(&bad_plc),
            Err(Nat64Error::MalformedRaOption(_))
        ));

        assert!(matches!(
            parse_pref64_ra_option(&raw[..12]),
            Err(Nat64Error::MalformedRaOption(_))
        ));
    }

    #[test]
    fn rfc7050_ipv4only_arpa_discovery_handles_consistent_and_conflicting_records() {
        let wkp = Nat64Prefix::WELL_KNOWN;
        let records = [
            wkp.synthesize_ipv4(RFC7050_WKA_1),
            wkp.synthesize_ipv4(RFC7050_WKA_2),
        ];
        assert_eq!(discover_prefix_from_aaaa_records(&records), Ok(Some(wkp)));

        let isp64 = Nat64Prefix::new(
            "2001:db9:abcd:1234::".parse().unwrap(),
            Nat64PrefixLength::Len64,
        )
        .unwrap();
        let records64 = [
            isp64.synthesize_ipv4(RFC7050_WKA_1),
            isp64.synthesize_ipv4(RFC7050_WKA_2),
        ];
        assert_eq!(
            discover_prefix_from_aaaa_records(&records64),
            Ok(Some(isp64))
        );

        let conflicting = [
            wkp.synthesize_ipv4(RFC7050_WKA_1),
            isp64.synthesize_ipv4(RFC7050_WKA_2),
        ];
        assert_eq!(
            discover_prefix_from_aaaa_records(&conflicting),
            Err(Nat64Error::InconsistentPrefix)
        );

        assert_eq!(discover_prefix_from_aaaa_records(&[]), Ok(None));
    }

    #[test]
    fn synthesize_candidates_obeys_adr021_native_v4_and_native_v6_invariants() {
        let v6_only = NetworkFingerprint::new(None, Some("2001:db9::1".parse().unwrap()));
        let dual_stack = NetworkFingerprint::new(
            Some(Ipv4Addr::new(198, 51, 100, 10)),
            Some("2001:db9::1".parse().unwrap()),
        );
        let v4_only = NetworkFingerprint::new(Some(Ipv4Addr::new(198, 51, 100, 10)), None);

        let relay_v4: SocketAddr = "203.0.113.5:5483".parse().unwrap();
        let loopback_v4: SocketAddr = "127.0.0.1:5483".parse().unwrap();
        let peer_v6: SocketAddr = "[2001:db9::99]:5483".parse().unwrap();
        let wkp = Some(Nat64Prefix::WELL_KNOWN);

        assert_eq!(
            synthesize_candidates(&[relay_v4], dual_stack, wkp),
            vec![relay_v4]
        );
        assert_eq!(
            synthesize_candidates(&[relay_v4], v4_only, wkp),
            vec![relay_v4]
        );

        assert_eq!(
            synthesize_candidates(&[relay_v4, peer_v6], v6_only, wkp),
            vec![relay_v4, peer_v6]
        );

        let synth = synthesize_candidates(&[relay_v4, loopback_v4], v6_only, wkp);
        assert_eq!(synth, vec!["[64:ff9b::cb00:7105]:5483".parse().unwrap()]);
    }

    #[test]
    fn nat64_cache_flushes_on_network_change_and_honors_ra_withdrawal() {
        let cache = Nat64PrefixCache::new(Duration::from_secs(60), Duration::from_secs(10));
        let net_a = NetworkFingerprint::new(None, Some("2001:db9::1".parse().unwrap()));
        let net_b = NetworkFingerprint::new(None, Some("2001:db9::2".parse().unwrap()));
        let t0 = Instant::now();

        cache.record_ra_option(
            net_a,
            Pref64RaOption {
                prefix: Nat64Prefix::WELL_KNOWN,
                lifetime: Duration::from_secs(120),
            },
            t0,
        );
        assert_eq!(cache.get(net_a, t0), Some(Some(Nat64Prefix::WELL_KNOWN)));
        assert_eq!(cache.get(net_b, t0), None);
        assert_eq!(cache.get(net_a, t0 + Duration::from_secs(121)), None);

        cache.record_ra_option(
            net_a,
            Pref64RaOption {
                prefix: Nat64Prefix::WELL_KNOWN,
                lifetime: Duration::ZERO,
            },
            t0,
        );
        assert_eq!(cache.get(net_a, t0), Some(None));
    }
}
