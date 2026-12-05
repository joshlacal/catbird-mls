// src/orchestrator/constants.rs
//! MLS Client Protocol Spec §10 — canonical constants.
//! All platforms MUST use these exact values.
//! Spec: docs/MLS_CLIENT_PROTOCOL.md

use std::time::Duration;

// §10 Recovery
pub const EPOCH_DIVERGENCE_THRESHOLD: u32 = 5;
pub const DECRYPTION_FAILURE_THRESHOLD: u32 = 3;
pub const MAX_REJOIN_ATTEMPTS: u32 = 3;
pub const GROUPINFO_404_CIRCUIT_BREAKER: u32 = 3;
pub const MIN_REJOIN_INTERVAL: Duration = Duration::from_secs(30);

/// Suppress sync-triggered rejoin attempts on a conversation for this duration
/// after a SUCCESSFUL external-commit rejoin. Prevents spirals where a client
/// successfully rejoins, then loses local MLS state (merge persistence bug,
/// SQLCipher transaction rollback, etc.), then sync re-detects `ffi_has_group=false`
/// and rejoins again — each rejoin advances the group epoch, 409-ing every
/// other device's `sendMessage`. Decrypt-triggered rejoins (via
/// `messaging.rs::process_incoming_message` → `join_or_rejoin`) are NOT gated
/// by this, so a legitimate epoch gap on an incoming message still recovers.
pub const SUCCESSFUL_REJOIN_COOLDOWN: Duration = Duration::from_secs(300);

pub const FORK_DETECTION_THRESHOLD: u32 = 2;
pub const FORK_READD_MAX_ATTEMPTS: u32 = 1;

// §10 Own-Commit TTL
pub const OWN_COMMIT_TTL: Duration = Duration::from_secs(300);

// §10 Send Recovery
pub const SEND_SYNC_BATCH_SIZE: u32 = 50;
pub const SEND_SYNC_MAX_ROUNDS: u32 = 3;

// §10 Sync
pub const SYNC_INTERVAL_SECS: u64 = 5;
pub const SYNC_CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
pub const SYNC_CIRCUIT_BREAKER_BASE_SECS: u64 = 30;
pub const SYNC_CIRCUIT_BREAKER_MAX_SECS: u64 = 300;
/// Longest an authenticated-inventory ingest waits for an in-flight sync pass to finish
/// before failing closed.
pub const INVENTORY_SYNC_WAIT_SECS: u64 = 60;

// §10 Key Packages
pub const KEY_PACKAGE_TARGET: u32 = 50;
pub const KEY_PACKAGE_LOW_THRESHOLD: u32 = 10;
pub const KEY_PACKAGE_CHECK_INTERVAL_SECS: u64 = 300;

// §10 Rejoin Backoff — indexed by attempt number (0-based)
pub const REJOIN_BACKOFF: [Duration; 3] = [
    Duration::from_secs(30),
    Duration::from_secs(120), // 2 minutes
    Duration::from_secs(600), // 10 minutes
];

// §10 Epoch Secret Retention
pub const MAX_PAST_EPOCHS_TO_RETAIN: u64 = 5;

/// E7-coordinated TTL for persisted RecoveryTracker state (WS-5.4 / WS-6.4).
/// Persisted per-conversation backoff entries whose `last_attempt_at` is older
/// than this are ignored on hydration. The Swift twin
/// (`MLSRecoveryManager.hydrateFromDatabase`) MUST use the same value.
pub const RECOVERY_BACKOFF_TTL: Duration = Duration::from_secs(24 * 60 * 60);

// §8.8 Sequencer Failover
pub const FAILOVER_MIN_FAILURES: u32 = 3;
pub const FAILOVER_MIN_DURATION: Duration = Duration::from_secs(120);

/// ADR-009 D6: maximum TTL for cached authorized-device-key lookups (WS-3
/// stage 2 credential binding). Positive AND negative results are bounded by
/// this same TTL; a revoked device key may be accepted until the cache
/// expires, after which fresh resolution must reject it.
pub const DEVICE_KEY_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

// Layer 3 Quarantine (defense-in-depth against epoch storms).
/// One peer producing this many peer-bad commit failures triggers quarantine.
pub const QUARANTINE_SINGLE_PEER_HITS: u32 = 3;
/// This many distinct peers within the multi-peer window triggers quarantine.
pub const QUARANTINE_MULTI_PEER_DISTINCT: usize = 2;
/// Window for the multi-peer trigger.
pub const QUARANTINE_MULTI_PEER_WINDOW: Duration = Duration::from_secs(60);
/// This many distinct message IDs failing within the framing window triggers quarantine.
pub const QUARANTINE_FRAMING_DISTINCT_MSGS: usize = 3;
/// Window for the rolling framing trigger (Signal D).
pub const QUARANTINE_FRAMING_WINDOW: Duration = Duration::from_secs(120);
/// Maximum entries kept in the per-conversation peer-bad ring buffer.
pub const QUARANTINE_RING_CAPACITY: usize = 16;

/// D-perf-3 idle skip: how old a `getConversations` freshness hint (`lastSeq`,
/// `pendingLeafRecoveryCount`) may be when phase 3 decides to skip a conversation's entry read.
/// An entry sequenced after the inventory read is not in the hint, so an older hint keeps the
/// full read instead of leaving that entry for the next sync.
pub const INVENTORY_IDLE_HINT_MAX_AGE_MS: i64 = 2_000;
