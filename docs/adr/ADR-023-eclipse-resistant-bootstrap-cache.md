# ADR-023: Eclipse-Resistant Bootstrap Cache Hardening

- **Status:** Proposed
- **Date:** 2026-11-29
- **Decision owners:** David Irvine
- **Reviewers:** —
- **Supersedes:** none (extends ADR-002)
- **Superseded by:** none
- **Related:** ADR-002, ADR-004, ADR-008, ADR-011, `src/bootstrap_cache/`

## Context

ADR-002 introduced an epsilon-greedy bootstrap cache for selecting known peers
across restarts. Several eclipse-resistance, integrity, and runtime gaps existed
on `master`:

1. **Destructive merge on active connections.** `add_from_connection` replaced
   the existing `CachedPeer` entry via `upsert`, wiping `first_seen`, `stats`,
   `relay_paths`, QUIC `NEW_TOKEN`s, multi-address lists, and outbound-verified
   direct reachability evidence (`reachable_addresses`, `supports_relay`,
   `supports_coordination`).
2. **No Tried / New bucket separation or netgroup admission cap.** Unverified
   peer hints had no distinct admission path from outbound-verified (`Tried`)
   peers, could evict verified entries at capacity, and had no per-netgroup cap
   to resist single-prefix flooding.
3. **Unbounded address lists on insert.** New inserts and hint merges did not
   enforce a strict per-peer address cap or sub-quota, allowing a single hint
   peer to advertise many addresses and claim many netgroup slots.
4. **Persistence blocked the tokio runtime and used `DefaultHasher`.**
   `save()` serialised and wrote synchronously while holding the cache write
   lock, did not `fsync`, and computed integrity checksums with
   `std::collections::hash_map::DefaultHasher` (which is not guaranteed stable
   across Rust toolchains or builds).
5. **No feeler selection API.** Callers had no built-in way to pick a random
   unverified globally-routable peer for background promotion (`New` -> `Tried`)
   with retry cooldown after failures.
6. **Epsilon-greedy with `count == 1` always explored.** Using `ceil(1 * ε)`
   produced `explore_count = 1` for every positive `ε`, so a single-peer query
   never exploited the highest-quality verified peer.

## Decision Drivers

- Resist eclipse and cache-poisoning attacks without breaking local/LAN testing.
- Preserve verified reachability evidence, dual-stack addresses, stats, and
  QUIC tokens across connection refreshes and restarts.
- Keep the async runtime responsive under disk I/O pressure and prevent
  concurrent save races.
- Preserve backwards compatibility when upgrading existing v1 cache files.

## Considered Options

1. **Incremental hardening of the existing ADR-002 bootstrap cache** — add
   non-destructive merging, `Tried`/`New` separation, typed netgroup caps,
   feeler selection, non-blocking persistence, and a stable BLAKE3 v2 checksum
   in-place.
2. **Replace with a separate peer-table subsystem** — rejected: ADR-011 scopes
   `ant-quic` to the transport layer (no structured overlay peer store or
   record-storage semantics).
3. **Move all caching to the application layer** — rejected: `P2pEndpoint`
   needs a persisted known-peer cache during cold start before any
   application-layer protocol is running.

## Decision

We adopt option 1 across six areas:

### 1. Non-destructive connection merge (`add_from_connection`)
`add_from_connection` merges into an existing `CachedPeer` rather than
replacing it: connected addresses are front-inserted (capped at
`MAX_ADDRESSES_PER_PEER = 10` on both new insert and merge), `last_seen` is
refreshed, and non-empty capability fields (`external_addresses`, `protocols`,
`nat_type`, `reachable_addresses` with newer-wins timestamps,
`direct_reachability_scope`, and assist hints) are merged without erasing
existing `first_seen`, `stats`, `relay_paths`, or `token`.

### 2. Typed netgroup keys and all-address admission
`NetgroupKey` is a `pub(crate)` enum with `V4([u8; 2])` (`/16`) and
`V6([u8; 4])` (`/32`) variants so IPv4 and IPv6 prefixes cannot collide.
`admit_by_netgroup` checks every global address of a candidate hint peer against
`BootstrapCacheConfig::max_peers_per_netgroup` (default `32`). A peer is exempt
only when *all* of its addresses are non-global (loopback, private, link-local).

### 3. `Tried` vs `New` separation and hint quotas (`add_unverified_hint`)
`CachedPeer::is_verified_tried()` distinguishes peers with fresh
outbound-verified direct reachability (`Tried`) from unverified entries (`New`).
`add_unverified_hint`:
- Deduplicates and truncates incoming addresses to
  `MAX_HINT_ADDRESSES_PER_PEER = 6` (a crate constant) *before* netgroup
  admission and insertion so one hint peer can neither exceed the sub-quota nor
  occupy more than 6 netgroups.
- Appends hints to existing peers up to the sub-quota without reordering
  verified addresses, and returns without marking dirty or emitting
  `CacheEvent::Updated` on a no-op.
- Never evicts `Tried` peers at capacity (`evict_lowest_quality_unverified`);
  if all slots are `Tried`, the hint is dropped.
- During `select_epsilon_greedy`, exploitation prefers `Tried` peers with
  multi-address netgroup diversity (Pass 1) before remaining `Tried` (Pass 2)
  and `New` (Pass 3) entries.

### 4. Feeler candidate selection (`select_feeler_candidate`)
Returns a random unverified peer with at least one globally routable address,
skipping the local peer and any peer with `failure_count > 0` whose
`last_attempt` was within the 30-minute retry cooldown.

### 5. Non-blocking, serialised persistence and dirty tracking
`BootstrapCache` tracks a `dirty` flag (set on mutations including
`cleanup_stale` when entries are removed) and serialises in-process saves with
an async `save_lock: Arc<tokio::sync::Mutex<()>>`. `save()` takes a snapshot
under a short read lock, swaps `dirty` to `false`, drops the read lock, and
runs compact JSON serialisation + `write_all` + `sync_all` + atomic rename from
a unique per-save temp filename (`<file>.<pid>.<seq>.tmp`) + Unix parent
directory `sync_all` inside `tokio::task::spawn_blocking`. Both I/O errors and
`spawn_blocking` join errors restore `dirty = true`. `EncryptedCachePersistence`
uses the same atomic `fsync` helper and v1->v2 migration.

### 6. Deterministic BLAKE3 v2 checksum and v1 migration
`CacheData::CURRENT_VERSION` is bumped from `1` to `2`. `calculate_checksum`
uses BLAKE3 over `version`, peer count, sorted peer IDs, and each peer's
length-prefixed address list in stored list order with canonical encoding
(1-byte family tag `4`/`6` + raw IP octets + 2-byte LE port), eliminating
`DefaultHasher` cross-toolchain instability.
- On load, v2+ files with a checksum mismatch are rejected (cache starts empty).
- Legacy v1 files are migrated to v2 (warning if the legacy `DefaultHasher`
  checksum differs across toolchains, while preserving parsed peers).

### Additional fix: epsilon-greedy `count == 1`
For `target_count == 1` and `epsilon < 1.0`, `select_epsilon_greedy` clamps
`epsilon` to `[0.0, 1.0]` and explores probabilistically via
`rng.gen_bool(epsilon)` instead of deterministically exploring on every call.

## Consequences

### Positive

- Eclipse attacks via unverified hints must span multiple IPv4 `/16` or IPv6
  `/32` prefixes and cannot evict outbound-verified `Tried` peers.
- Active connections and application-layer gossip/presence hints no longer wipe
  verified reachability evidence, multi-address lists, or QUIC tokens.
- Disk persistence no longer stalls tokio workers or collides across concurrent
  in-process `save()` calls.
- Cache checksums are deterministic across Rust compiler versions and platforms.

### Negative / Trade-offs

- **Hint address sub-quota:** `MAX_HINT_ADDRESSES_PER_PEER` is a compile-time
  constant (`6`); hint peers advertising more than 6 addresses drop the tail.
- **Snapshot memory & flush cadence:** `save()` clones `CacheData` while
  serialising. The default `max_peers` is `30_000` (though typical nodes hold
  tens to hundreds of peers), so a very large, constantly mutating cache will
  clone and fsync on the periodic 15 s dirty flush cadence.
- **Semver (requires `0.34.0`):** Adding public fields
  (`BootstrapCacheConfig::max_peers_per_netgroup` and four fields on
  `NodeConfig`) breaks struct-literal construction for downstream crates.
- **v2 downgrade compatibility:** An older `ant-quic` (`<= 0.33.0`) binary
  reading a v2 cache file will observe a checksum mismatch and start with an
  empty cache; mixed-version binaries should not share the same cache directory.
- **Downstream adoption:** `add_unverified_hint` and `select_feeler_candidate`
  provide the transport primitives; application layers (such as `x0x`) must
  route gossip/presence hints to `add_unverified_hint` and drive feeler probes
  to realise the full eclipse-resistance benefits.

### Neutral / Operational

- Existing v1 cache files (both plaintext and encrypted) auto-migrate to v2 on
  load with no manual operator action.
- `NetgroupKey` is `pub(crate)` and not exposed in the public API.
- `CachedPeer::merge_addresses` is retained to avoid unnecessary public API
  removal.

## Validation

- `bootstrap_cache::selection::tests::test_netgroup_key_v4_v6_no_collision`
- `bootstrap_cache::selection::tests::test_epsilon_greedy_count_one_exploits`
- `bootstrap_cache::cache::tests::admit_by_netgroup_blocks_mixed_private_global_hint`
- `bootstrap_cache::cache::tests::add_unverified_hint_does_not_evict_tried_peers`
- `bootstrap_cache::cache::tests::add_unverified_hint_caps_new_peer_and_netgroups`
- `bootstrap_cache::cache::tests::add_from_connection_caps_new_and_merged_addresses`
- `bootstrap_cache::cache::tests::add_from_connection_puts_connected_address_at_front`
- `bootstrap_cache::cache::tests::add_unverified_hint_respects_sub_quota`
- `bootstrap_cache::cache::tests::add_unverified_hint_noop_does_not_mark_dirty`
- `bootstrap_cache::cache::tests::add_unverified_hint_merge_enforces_netgroup_cap`
- `bootstrap_cache::cache::tests::cleanup_stale_marks_dirty`
- `bootstrap_cache::cache::tests::select_feeler_skips_recently_failed`
- `bootstrap_cache::cache::tests::concurrent_saves_without_file_locking_do_not_collide`
- `bootstrap_cache::cache::tests::save_error_restores_dirty_flag`
- `bootstrap_cache::persistence::tests::test_v1_mismatched_checksum_migrates`
- `bootstrap_cache::persistence::tests::test_v2_corrupted_checksum_rejected`
- `bootstrap_cache::persistence::tests::test_encrypted_v1_migrates_and_resaves_as_v2`
- `python3 scripts/adr-governance.py` and `just full-test`.

## Notes for AI-assisted work

AI tools may help draft this ADR, but **must not mark it Accepted without human
review**. Accepted ADRs are immutable: create a new superseding ADR rather than
editing an Accepted ADR.
