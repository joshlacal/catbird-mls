//! Unified 15-table per-account SQLite schema (`Spec §6.1`).
//!
//! Shared table set for native SQLCipher 4 (`rusqlite`) and browser WASM
//! `sqlite3mc` (`sqlite-wasm-rs`). Consolidates all OpenMLS state into `openmls_kv`
//! alongside app-facing tables in one Rust-owned database per account.

/// `account_meta` key gating the encrypted client database as one indivisible format.
pub const LOCAL_STATE_FORMAT_KEY: &str = "local_state_format_version";
/// Storage format version 3: conversation-scoped message rows and their outbox and receipt work
/// (PR 48). Version 2 is the OpenMLS 0.10 / draft-ietf-mls-pq-ciphersuites-08 suite `0x0010`
/// cutover and migrates forward in place; version 0 is pre-gate and version 1 is the pre-launch
/// OpenMLS 0.9 / suite `0x004D` generation, both refused for clean-slate reset.
pub const LOCAL_STATE_FORMAT_VERSION: u32 = 3;
/// `account_meta` key recording the active clean-slate data generation.
pub const CHAT_DATA_GENERATION_KEY: &str = "chat_data_generation";
/// Active clean-slate data generation stamp for the OpenMLS 0.10 / suite `0x0010` cutover.
pub const CHAT_DATA_GENERATION: &str = "2026-12-pq0010";

/// Canonical 16 tables in every per-account Catbird MLS database (`Spec §6.1` + Wave 4 OD-1C).
pub const UNIFIED_SCHEMA_TABLES: &[&str; 16] = &[
    "openmls_kv",
    "account_meta",
    "conversations",
    "messages",
    "requests",
    "participant_profiles",
    "group_metadata_cache",
    "epoch_secrets",
    "sequencer_receipts",
    "recovery_state",
    "pending_ops",
    "mutation_journal",
    "routing_cache",
    "labyrinth_state",
    "labyrinth_queue",
    "channel_delegation_leases",
];

/// Base 15 tables required before additive format-3 migrations (such as `channel_delegation_leases`).
pub const BASE_UNIFIED_SCHEMA_TABLE_COUNT: usize = 15;

/// Additive DDL for `channel_delegation_leases` (also included in [`UNIFIED_SCHEMA_DDL`]).
pub const CHANNEL_DELEGATION_LEASES_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS channel_delegation_leases (
    member_did TEXT NOT NULL,
    channel_space_uri TEXT NOT NULL,
    group_did TEXT NOT NULL,
    last_verified_at_ms INTEGER NOT NULL DEFAULT 0,
    lease_expires_at_ms INTEGER NOT NULL DEFAULT 0,
    stale_allow_active INTEGER NOT NULL DEFAULT 0,
    stale_grace_expires_at_ms INTEGER,
    retry_after_until_ms INTEGER,
    retry_after_seconds INTEGER,
    outage_message TEXT,
    refresh_holder_id TEXT,
    refresh_slot_expires_at_ms INTEGER,
    updated_at_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (member_did, channel_space_uri)
);
"#;

/// Public base schema consumed directly by the web storage backend. Its raw SQL also
/// relies on these version-1 keys. Native opens install their versioned overrides first.
pub const UNIFIED_SCHEMA_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS openmls_kv (
    version INTEGER NOT NULL,
    scope TEXT NOT NULL,
    key_bytes BLOB NOT NULL,
    value_bytes BLOB NOT NULL,
    storage_key BLOB GENERATED ALWAYS AS (CAST(scope AS BLOB) || key_bytes) VIRTUAL,
    value BLOB GENERATED ALWAYS AS (value_bytes) VIRTUAL,
    PRIMARY KEY (version, scope, key_bytes)
);

CREATE TABLE IF NOT EXISTS account_meta (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS conversations (
    conversation_id TEXT PRIMARY KEY,
    group_id BLOB NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    epoch INTEGER NOT NULL DEFAULT 0,
    join_method TEXT NOT NULL DEFAULT 'created',
    join_epoch INTEGER NOT NULL DEFAULT 0,
    last_seq INTEGER NOT NULL DEFAULT 0,
    acked_seq INTEGER NOT NULL DEFAULT 0,
    state_tag TEXT NOT NULL DEFAULT 'active',
    state_json TEXT,
    needs_rejoin INTEGER NOT NULL DEFAULT 0,
    sequencer_did TEXT NOT NULL DEFAULT '',
    peer_home_ds_did TEXT,
    space_uri TEXT,
    title TEXT,
    description TEXT,
    avatar_json TEXT,
    unread_count INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_conversations_updated_at
    ON conversations (updated_at_ms DESC, conversation_id ASC);

CREATE TABLE IF NOT EXISTS messages (
    message_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    group_id BLOB NOT NULL,
    epoch INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    sender_did TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    plaintext_json TEXT NOT NULL,
    archive_commitment BLOB,
    receipt_json TEXT,
    created_at_ms INTEGER NOT NULL,
    is_own INTEGER NOT NULL DEFAULT 0,
    is_displayable INTEGER
);

CREATE INDEX IF NOT EXISTS idx_messages_convo_seq
    ON messages (conversation_id, seq DESC);

CREATE INDEX IF NOT EXISTS idx_messages_convo_group_epoch
    ON messages (conversation_id, group_id, epoch);

CREATE TABLE IF NOT EXISTS requests (
    request_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    sender_did TEXT NOT NULL,
    recipient_did TEXT NOT NULL,
    consent TEXT NOT NULL,
    first_message_id TEXT,
    first_message_archived INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_requests_convo
    ON requests (conversation_id);

CREATE TABLE IF NOT EXISTS participant_profiles (
    did TEXT PRIMARY KEY,
    handle TEXT,
    display_name TEXT,
    avatar_url TEXT,
    home_ds_did TEXT,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS group_metadata_cache (
    conversation_id TEXT PRIMARY KEY,
    metadata_version INTEGER NOT NULL DEFAULT 0,
    epoch INTEGER NOT NULL DEFAULT 0,
    title TEXT,
    description TEXT,
    avatar_setter_did TEXT,
    avatar_blob_cid TEXT,
    avatar_sym_key BLOB,
    avatar_sha256 BLOB,
    avatar_mime_type TEXT,
    metadata_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS epoch_secrets (
    group_id_hex TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    secret_bytes BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id_hex, epoch)
);

CREATE TABLE IF NOT EXISTS sequencer_receipts (
    conversation_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    entry_id TEXT NOT NULL DEFAULT '',
    receipt_json TEXT NOT NULL,
    PRIMARY KEY (conversation_id, epoch, entry_id)
);

CREATE TABLE IF NOT EXISTS recovery_state (
    scope_key TEXT PRIMARY KEY,
    failed_rejoin_count INTEGER NOT NULL DEFAULT 0,
    last_attempt_at_ms INTEGER NOT NULL DEFAULT 0,
    quarantined_until_ms INTEGER,
    extra_json TEXT
);

CREATE TABLE IF NOT EXISTS pending_ops (
    op_kind TEXT NOT NULL,
    op_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (op_kind, op_key)
);

CREATE INDEX IF NOT EXISTS idx_pending_ops_kind
    ON pending_ops (op_kind, created_at_ms ASC);

CREATE TABLE IF NOT EXISTS mutation_journal (
    journal_id TEXT PRIMARY KEY,
    op_type TEXT NOT NULL,
    epoch_seq INTEGER NOT NULL DEFAULT 0,
    state_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS routing_cache (
    did TEXT PRIMARY KEY,
    home_ds_did TEXT NOT NULL,
    home_ds_endpoint TEXT,
    pds_endpoint TEXT,
    resolved_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS labyrinth_state (
    state_key TEXT PRIMARY KEY,
    value_bytes BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS labyrinth_queue (
    item_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    group_id_hex TEXT NOT NULL,
    seq INTEGER NOT NULL,
    payload_bytes BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_labyrinth_queue_convo_seq
    ON labyrinth_queue (conversation_id, seq ASC);

CREATE TABLE IF NOT EXISTS channel_delegation_leases (
    member_did TEXT NOT NULL,
    channel_space_uri TEXT NOT NULL,
    group_did TEXT NOT NULL,
    last_verified_at_ms INTEGER NOT NULL DEFAULT 0,
    lease_expires_at_ms INTEGER NOT NULL DEFAULT 0,
    stale_allow_active INTEGER NOT NULL DEFAULT 0,
    stale_grace_expires_at_ms INTEGER,
    retry_after_until_ms INTEGER,
    retry_after_seconds INTEGER,
    outage_message TEXT,
    refresh_holder_id TEXT,
    refresh_slot_expires_at_ms INTEGER,
    updated_at_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (member_did, channel_space_uri)
);
"#;

/// Native-only secondary indexes, created on fresh databases and on first open of an existing one.
/// `idx_pending_ops_kind_conversation` serves the per-conversation `pending_ops` lookups (for
/// example the `native_archive_receipt` ack clamp and live push checks) through the
/// `message_conversation` generated column instead of a full scan that parses every payload.
/// `idx_conversations_updated_at` serves timestamp-ordered conversation listing and pagination,
/// and `idx_messages_convo_group_epoch` covers per-epoch PCS message counts.
#[cfg(not(target_arch = "wasm32"))]
pub(super) const NATIVE_INDEXES_DDL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_pending_ops_kind_conversation
    ON pending_ops (op_kind, message_conversation);
CREATE INDEX IF NOT EXISTS idx_conversations_updated_at
    ON conversations (updated_at_ms DESC, conversation_id ASC);
CREATE INDEX IF NOT EXISTS idx_messages_convo_group_epoch
    ON messages (conversation_id, group_id, epoch);
"#;

/// `account_meta` key naming the `openmls_kv` value codec generation this database may contain.
/// `2` = values may carry the binary codec (`openmls_kv::KV_CODEC_BINARY_V2` prefix); legacy JSON
/// rows stay readable and migrate lazily when rewritten.
pub const KV_CODEC_KEY: &str = "kv_codec";
/// Current `openmls_kv` value codec generation recorded under [`KV_CODEC_KEY`].
pub const KV_CODEC_VERSION: &str = "2";

/// The native driver owns migration and scopes every read or mutation of these tables.
/// The shared DDL subsequently fills in the remaining tables and their indexes.
#[cfg(not(target_arch = "wasm32"))]
pub(super) const NATIVE_MESSAGE_TABLES_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS messages (
    message_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    group_id BLOB NOT NULL,
    epoch INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    sender_did TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    plaintext_json TEXT NOT NULL,
    archive_commitment BLOB,
    receipt_json TEXT,
    created_at_ms INTEGER NOT NULL,
    is_own INTEGER NOT NULL DEFAULT 0,
    is_displayable INTEGER,
    PRIMARY KEY (message_id, conversation_id)
);

CREATE TABLE IF NOT EXISTS pending_ops (
    op_kind TEXT NOT NULL,
    op_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    message_conversation TEXT GENERATED ALWAYS AS (CASE
        WHEN op_kind = 'pending_message' THEN payload_json
        WHEN op_kind = 'application_send' AND json_valid(payload_json)
            THEN COALESCE(json_extract(payload_json, '$.archive.conversation_id'), '')
        WHEN op_kind IN ('native_archive_receipt', 'native_delete_for_me', 'orchestrator_application_send') AND json_valid(payload_json)
            THEN COALESCE(json_extract(payload_json, '$.conversation_id'), '')
        ELSE ''
    END) VIRTUAL,
    UNIQUE (op_kind, op_key, message_conversation)
);

CREATE TABLE IF NOT EXISTS labyrinth_queue (
    item_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    group_id_hex TEXT NOT NULL,
    seq INTEGER NOT NULL,
    payload_bytes BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (item_id, conversation_id)
);
"#;
