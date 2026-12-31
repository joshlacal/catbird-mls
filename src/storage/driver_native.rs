//! Native `rusqlite` + SQLCipher 4 storage driver (`Spec §6.1`, `I7`, `I8`, `I9`).
//!
//! Enforces:
//! - `I8`: 96-hex raw key+HKDF salt (`PRAGMA key = "x'<64-hex><32-hex>'";`)
//!   followed by `PRAGMA cipher_plaintext_header_size = 32;` and
//!   `PRAGMA journal_mode = WAL;` in exact order.
//! - `I7`: `last_reconciled_data_version` checked ONLY inside `BEGIN IMMEDIATE`
//!   (never mutated by `read_tx` paged `SELECT`s) so cross-process NSE commits
//!   always evict stale in-memory `MlsGroup` caches.
//! - `I9`: `prepare_for_background()` stops admissions, sets `busy_timeout = 0`,
//!   runs `PRAGMA wal_checkpoint(PASSIVE)`, and closes the SQLite connection
//!   synchronously (`< 50 ms`, zero open file descriptors).

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::sync_primitives::{
    current_thread_id, AtomicBool, AtomicU64, AtomicUsize, Condvar, Ordering, StdMutex as Mutex,
    ThreadId, TryLockError,
};
use std::time::Duration;

use hkdf::Hkdf;
use rusqlite::ffi::ErrorCode;
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::MLSError;
use crate::keychain::KeychainAccess;
use crate::types::EpochSecretStorage;

use super::openmls_kv::{KvBackend, OpenMlsKvError, OpenMlsKvProvider, OpenMlsKvStorage};
use super::queries::{
    ConversationRow, GroupMetadataRow, LabyrinthQueueRow, MessageRow, MutationJournalRow,
    PairCoordinatorPin, RequestRow, RoutingCacheRow,
};
use super::schema::{
    BASE_UNIFIED_SCHEMA_TABLE_COUNT, CHANNEL_DELEGATION_LEASES_DDL, CHAT_DATA_GENERATION,
    CHAT_DATA_GENERATION_KEY, KV_CODEC_KEY, KV_CODEC_VERSION, LOCAL_STATE_FORMAT_KEY,
    LOCAL_STATE_FORMAT_VERSION, NATIVE_INDEXES_DDL, NATIVE_MESSAGE_TABLES_DDL, UNIFIED_SCHEMA_DDL,
};
use crate::workspaces::od1c::{
    compute_stale_grace_expires_at, evaluate_delegation_refresh_slot, ChannelDelegationLeaseRecord,
    DelegationRefreshSlotAcquisition, CHANNEL_AUTH_OUTAGE_BANNER_DEFAULT_MESSAGE,
    OD1C_PROACTIVE_LEASE_TTL_MS,
};

const SQLCIPHER_SALT_HKDF_INFO: &[u8] = b"catbird-mls-sqlcipher-salt-v1";
const APP_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const EXTENSION_BUSY_TIMEOUT: Duration = Duration::from_millis(1500);
/// Maximum concurrent read-only WAL connections in `OpenMode::App`.
const READER_POOL_MAX_CONNS: usize = 4;
/// Modest per-reader SQLite page cache size in KiB (`PRAGMA cache_size = -1024`, ~1 MiB)
/// to bound SQLCipher memory growth on mobile devices.
const READER_CACHE_SIZE_KIB: i64 = 1024;

/// Execution profile for opening a per-account SQLCipher database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    /// Foreground / desktop / CLI mode (`WAL`, normal page cache, 5s busy timeout).
    App,
    /// iOS NSE / push-extension mode (`cache_size = -512`, `mmap_size = 0`, 1.5s busy timeout).
    PushExtension,
}

/// Telemetry returned by [`MlsAccountDb::prepare_for_background`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct BackgroundCheckpointReport {
    pub busy: i64,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
    pub handle_closed: bool,
}

/// Derive the canonical 96-hex SQLCipher raw key + HKDF salt literal (`I8`):
/// `x'<64-hex key><32-hex HKDF salt>'` (99 ASCII bytes total).
pub fn derive_sqlcipher_96hex_key_spec(db_key_32: &[u8; 32]) -> String {
    let hk = Hkdf::<Sha256>::new(Some(b""), db_key_32);
    let mut salt_16 = [0u8; 16];
    hk.expand(SQLCIPHER_SALT_HKDF_INFO, &mut salt_16)
        .expect("16-byte HKDF-SHA256 output is valid");
    crate::kani_proofs::format_sqlcipher_96hex_key_spec(db_key_32, &salt_16)
}

/// Normalize a caller-provided key string into a 32-byte key (`[u8; 32]`):
/// - If `raw` is 64 ASCII hex characters, decodes the 32 bytes directly.
/// - Otherwise derives `SHA-256(raw.as_bytes())`.
pub fn derive_db_key_32_from_str(raw: &str) -> [u8; 32] {
    if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(decoded) = hex::decode(raw) {
            if let Ok(arr) = <[u8; 32]>::try_from(decoded.as_slice()) {
                return arr;
            }
        }
    }
    Sha256::digest(raw.as_bytes()).into()
}

pub(crate) fn map_rusqlite_err(context: &str, err: &rusqlite::Error) -> MLSError {
    match err {
        rusqlite::Error::SqliteFailure(ffi_err, detail) => {
            let msg = detail.as_deref().unwrap_or("");
            match ffi_err.code {
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => {
                    MLSError::ThreadSafety(format!("{context}: SQLITE_BUSY/LOCKED {msg}"))
                }
                ErrorCode::NotADatabase => MLSError::invalid_input(format!(
                    "{context}: SQLITE_NOTADB (wrong key or corrupt header) {msg}"
                )),
                ErrorCode::ApiMisuse => {
                    MLSError::Internal(format!("{context}: SQLITE_MISUSE {msg}"))
                }
                ErrorCode::OutOfMemory => {
                    MLSError::Internal(format!("{context}: SQLITE_NOMEM {msg}"))
                }
                _ => {
                    MLSError::invalid_input(format!("{context}: sqlite failure {ffi_err:?} {msg}"))
                }
            }
        }
        _ => MLSError::invalid_input(format!("{context}: sqlite error {err}")),
    }
}

fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn open_sqlite_connection(path: &Path) -> Result<Connection, rusqlite::Error> {
    #[cfg(feature = "sim")]
    if let Some(vfs_name) = crate::sim_hooks::sim_sqlite_vfs_name() {
        return Connection::open_with_flags_and_vfs(path, rusqlite::OpenFlags::default(), vfs_name);
    }
    Connection::open(path)
}

fn open_sqlite_connection_with_flags(
    path: &Path,
    flags: rusqlite::OpenFlags,
) -> Result<Connection, rusqlite::Error> {
    #[cfg(feature = "sim")]
    if let Some(vfs_name) = crate::sim_hooks::sim_sqlite_vfs_name() {
        return Connection::open_with_flags_and_vfs(path, flags, vfs_name);
    }
    Connection::open_with_flags(path, flags)
}

fn is_in_memory_path(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        s == ":memory:" || s.starts_with("file::memory:") || s.contains("mode=memory")
    })
}

fn close_connection_quietly(conn: Connection) {
    conn.flush_prepared_statement_cache();
    match conn.close() {
        Ok(()) => {}
        Err((leaked_conn, _)) => drop(leaked_conn),
    }
}

fn open_configured_reader_connection(
    path: &Path,
    db_key_32: &[u8; 32],
) -> Result<Connection, MLSError> {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
        | rusqlite::OpenFlags::SQLITE_OPEN_URI
        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = open_sqlite_connection_with_flags(path, flags)
        .map_err(|e| map_rusqlite_err("reader Connection::open_with_flags", &e))?;

    let key_spec = Zeroizing::new(derive_sqlcipher_96hex_key_spec(db_key_32));
    let _ = crate::kani_proofs::parse_sqlcipher_96hex_key_spec(key_spec.as_str())
        .map_err(|e| MLSError::Internal(format!("invalid SQLCipher key spec: {e}")))?;

    // Open with identical SQLCipher key spec and plaintext header size (`I8`),
    // enforce read-only (`PRAGMA query_only = ON`) and a modest page cache.
    conn.execute_batch(&format!(
        "PRAGMA cipher_memory_security = OFF;\n\
         PRAGMA key = \"{}\";\n\
         PRAGMA cipher_plaintext_header_size = 32;\n\
         PRAGMA query_only = ON;\n\
         PRAGMA cache_size = -{};",
        key_spec.as_str(),
        READER_CACHE_SIZE_KIB,
    ))
    .map_err(|e| map_rusqlite_err("SQLCipher reader init", &e))?;

    conn.set_prepared_statement_cache_capacity(32);
    conn.busy_timeout(APP_BUSY_TIMEOUT)
        .map_err(|e| map_rusqlite_err("reader busy_timeout", &e))?;
    configure_apple_fullfsync(&conn)
        .map_err(|e| map_rusqlite_err("Apple reader fullfsync pragmas", &e))?;

    // Verify key and readability without issuing any writes.
    let _: i64 = conn
        .query_row("SELECT 1 FROM sqlite_master LIMIT 1;", [], |row| row.get(0))
        .optional()
        .map_err(|e| map_rusqlite_err("reader key verification", &e))?
        .unwrap_or(0);

    Ok(conn)
}

/// On Darwin, `synchronous=FULL` controls when SQLite calls `xSync`; these flags select
/// `fcntl(F_FULLFSYNC)` instead of ordinary `fsync` for transactions and WAL checkpoints.
#[cfg(target_vendor = "apple")]
pub(crate) fn configure_apple_fullfsync(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "PRAGMA fullfsync = ON;\n\
         PRAGMA checkpoint_fullfsync = ON;",
    )
}

#[cfg(not(target_vendor = "apple"))]
pub(crate) fn configure_apple_fullfsync(conn: &Connection) -> Result<(), rusqlite::Error> {
    let _ = conn;
    Ok(())
}

/// Under `feature = "sim"`, allow tests and chaos harnesses to toggle
/// `PRAGMA synchronous = FULL|NORMAL` via `CATBIRD_SIM_SQLITE_SYNCHRONOUS`
/// across all `MlsAccountDb::open_native` and `resume_from_background` connections.
#[cfg(feature = "sim")]
fn apply_sim_sqlite_synchronous(conn: &Connection) -> Result<(), MLSError> {
    if let Ok(mode) = std::env::var("CATBIRD_SIM_SQLITE_SYNCHRONOUS") {
        let pragma = match mode.trim().to_ascii_uppercase().as_str() {
            "FULL" => "PRAGMA synchronous = FULL;",
            "NORMAL" => "PRAGMA synchronous = NORMAL;",
            other => {
                return Err(MLSError::invalid_input(format!(
                    "unsupported CATBIRD_SIM_SQLITE_SYNCHRONOUS={other} (expected FULL or NORMAL)"
                )));
            }
        };
        conn.execute_batch(pragma)
            .map_err(|e| map_rusqlite_err("CATBIRD_SIM_SQLITE_SYNCHRONOUS pragma", &e))?;
    }
    Ok(())
}

fn initialize_native_schema(conn: &Connection) -> Result<(), MLSError> {
    conn.execute_batch(NATIVE_MESSAGE_TABLES_DDL)
        .and_then(|()| conn.execute_batch(UNIFIED_SCHEMA_DDL))
        .and_then(|()| conn.execute_batch(NATIVE_INDEXES_DDL))
        .map_err(|e| map_rusqlite_err("initialize native schema", &e))?;
    record_kv_codec(conn)
}

/// Declare that this database may hold `openmls_kv` codec-2 (binary) values. Written once; an
/// existing row is never downgraded.
fn record_kv_codec(conn: &Connection) -> Result<(), MLSError> {
    conn.execute(
        "INSERT OR IGNORE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, ?2, 0)",
        [KV_CODEC_KEY, KV_CODEC_VERSION],
    )
    .map(|_| ())
    .map_err(|e| map_rusqlite_err("record kv_codec", &e))
}

/// Bring an already-initialized database up to the current native indexes, additive columns, and
/// `kv_codec` declaration. Read-only when all are present, so steady-state opens issue no writes.
fn ensure_native_indexes_and_kv_codec(conn: &mut Connection) -> Result<(), MLSError> {
    let present: (i64, i64, i64, i64, i64) = conn
        .query_row(
            "SELECT \
               (SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' \
                  AND name IN ( \
                      'idx_pending_ops_kind_conversation', \
                      'idx_conversations_updated_at', \
                      'idx_messages_convo_group_epoch' \
                  )), \
               (SELECT COUNT(*) FROM account_meta WHERE key = ?1), \
               (SELECT COUNT(*) FROM pragma_table_info('conversations') \
                  WHERE name = 'peer_home_ds_did'), \
               (SELECT COUNT(*) FROM pragma_table_info('messages') \
                  WHERE name = 'is_displayable'), \
               (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' \
                  AND name = 'channel_delegation_leases')",
            [KV_CODEC_KEY],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .map_err(|e| map_rusqlite_err("native index / kv_codec / column check", &e))?;
    if present == (3, 1, 1, 1, 1) {
        return Ok(());
    }
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| map_rusqlite_err("native index BEGIN", &e))?;
    tx.execute_batch(NATIVE_INDEXES_DDL)
        .map_err(|e| map_rusqlite_err("native index CREATE", &e))?;
    tx.execute_batch(CHANNEL_DELEGATION_LEASES_DDL)
        .map_err(|e| map_rusqlite_err("channel_delegation_leases CREATE", &e))?;
    let has_peer_home_col: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('conversations') WHERE name = 'peer_home_ds_did'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| map_rusqlite_err("peer_home_ds_did column recheck", &e))?;
    if has_peer_home_col == 0 {
        tx.execute_batch("ALTER TABLE conversations ADD COLUMN peer_home_ds_did TEXT;")
            .map_err(|e| map_rusqlite_err("add conversations.peer_home_ds_did", &e))?;
    }
    let has_is_displayable_col: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('messages') WHERE name = 'is_displayable'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| map_rusqlite_err("is_displayable column recheck", &e))?;
    if has_is_displayable_col == 0 {
        tx.execute_batch("ALTER TABLE messages ADD COLUMN is_displayable INTEGER;")
            .map_err(|e| map_rusqlite_err("add messages.is_displayable", &e))?;
    }
    record_kv_codec(&tx)?;
    tx.commit()
        .map_err(|e| map_rusqlite_err("native index COMMIT", &e))
}

fn enforce_local_state_format(
    conn: &mut Connection,
    existing_unified_tables: usize,
) -> Result<(), MLSError> {
    if existing_unified_tables == 0 {
        let user_tables: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master \
                 WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                [],
                |row| row.get(0),
            )
            .map_err(|error| map_rusqlite_err("sqlite_master format check", &error))?;
        if user_tables == 0 {
            let version = LOCAL_STATE_FORMAT_VERSION.to_string();
            let transaction = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|error| map_rusqlite_err("storage format BEGIN", &error))?;
            initialize_native_schema(&transaction)?;
            transaction
                .execute(
                    "INSERT OR IGNORE INTO account_meta(key, value_json, updated_at_ms) \
                     VALUES(?1, ?2, 0)",
                    [LOCAL_STATE_FORMAT_KEY, version.as_str()],
                )
                .map_err(|error| map_rusqlite_err("storage format INSERT", &error))?;
            transaction
                .execute(
                    "INSERT OR IGNORE INTO account_meta(key, value_json, updated_at_ms) \
                     VALUES(?1, ?2, 0)",
                    [CHAT_DATA_GENERATION_KEY, CHAT_DATA_GENERATION],
                )
                .map_err(|error| map_rusqlite_err("chat data generation INSERT", &error))?;
            let found = transaction
                .query_row(
                    "SELECT value_json FROM account_meta WHERE key = ?1",
                    [LOCAL_STATE_FORMAT_KEY],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|error| map_rusqlite_err("storage format SELECT", &error))?
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(0);
            let generation = transaction
                .query_row(
                    "SELECT value_json FROM account_meta WHERE key = ?1",
                    [CHAT_DATA_GENERATION_KEY],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|error| map_rusqlite_err("chat data generation SELECT", &error))?;
            if found != LOCAL_STATE_FORMAT_VERSION
                || generation.as_deref() != Some(CHAT_DATA_GENERATION)
            {
                return Err(MLSError::LocalStateFormatUnsupported {
                    found,
                    required: LOCAL_STATE_FORMAT_VERSION,
                });
            }
            transaction
                .commit()
                .map_err(|error| map_rusqlite_err("storage format COMMIT", &error))?;
            return Ok(());
        }
    }

    let (found, generation) = if existing_unified_tables == BASE_UNIFIED_SCHEMA_TABLE_COUNT {
        let found = conn
            .query_row(
                "SELECT value_json FROM account_meta WHERE key = ?1",
                [LOCAL_STATE_FORMAT_KEY],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| map_rusqlite_err("storage format SELECT", &error))?
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(0);
        let generation = conn
            .query_row(
                "SELECT value_json FROM account_meta WHERE key = ?1",
                [CHAT_DATA_GENERATION_KEY],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| map_rusqlite_err("chat data generation SELECT", &error))?;
        (found, generation)
    } else {
        (0, None)
    };
    if found == 2 && generation.as_deref() == Some(CHAT_DATA_GENERATION) {
        return migrate_conversation_message_identity(conn);
    }
    if found != LOCAL_STATE_FORMAT_VERSION || generation.as_deref() != Some(CHAT_DATA_GENERATION) {
        return Err(MLSError::LocalStateFormatUnsupported {
            found,
            required: LOCAL_STATE_FORMAT_VERSION,
        });
    }
    Ok(())
}

/// Rebuild the three version-2 (suite `0x0010` generation) identity constraints together. The foreground app and push
/// extension can open concurrently, so recheck the version after acquiring the writer lock.
fn migrate_conversation_message_identity(conn: &mut Connection) -> Result<(), MLSError> {
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| map_rusqlite_err("message identity migration BEGIN", &e))?;
    let version: String = tx
        .query_row(
            "SELECT value_json FROM account_meta WHERE key = ?1",
            [LOCAL_STATE_FORMAT_KEY],
            |row| row.get(0),
        )
        .map_err(|e| map_rusqlite_err("message identity migration version", &e))?;
    if version == LOCAL_STATE_FORMAT_VERSION.to_string() {
        return Ok(());
    }
    if version != "2" {
        return Err(MLSError::LocalStateFormatUnsupported {
            found: version.parse().unwrap_or(0),
            required: LOCAL_STATE_FORMAT_VERSION,
        });
    }
    tx.execute_batch(
        "DROP INDEX IF EXISTS idx_messages_convo_seq;
         DROP INDEX IF EXISTS idx_pending_ops_kind;
         DROP INDEX IF EXISTS idx_labyrinth_queue_convo_seq;
         ALTER TABLE messages RENAME TO messages_v1;
         ALTER TABLE pending_ops RENAME TO pending_ops_v1;
         ALTER TABLE labyrinth_queue RENAME TO labyrinth_queue_v1;",
    )
    .map_err(|e| map_rusqlite_err("prepare message identity migration", &e))?;
    initialize_native_schema(&tx)?;
    tx.execute_batch(
        "INSERT INTO messages (
             message_id, conversation_id, group_id, epoch, seq, sender_did, sender_device_id,
             plaintext_json, archive_commitment, receipt_json, created_at_ms, is_own)
         SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, sender_device_id,
             plaintext_json, archive_commitment, receipt_json, created_at_ms, is_own FROM messages_v1;
         INSERT INTO pending_ops (op_kind, op_key, payload_json, created_at_ms)
         SELECT op_kind, op_key, payload_json, created_at_ms FROM pending_ops_v1;
         INSERT INTO labyrinth_queue (item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms)
         SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms FROM labyrinth_queue_v1;
         DROP TABLE messages_v1;
         DROP TABLE pending_ops_v1;
         DROP TABLE labyrinth_queue_v1;",
    ).map_err(|e| map_rusqlite_err("copy conversation-scoped message data", &e))?;
    // Legacy orchestrator calls accepted an MLS group ID as a conversation alias.
    // Its pre-format-3 message writer stored the caller's spelling, with no group blob when
    // no conversation row existed at that spelling. Move only those envelopes
    // whose own conversation metadata establishes one unambiguous destination.
    tx.execute_batch(
        "WITH aliases AS (
             SELECT conversation_id, group_id,
                    json_extract(state_json, '$.group_id_str') AS alias
             FROM conversations
             WHERE CASE WHEN json_valid(state_json) THEN
                       json_extract(state_json, '$.view.conversation_id') = conversation_id AND
                       json_extract(state_json, '$.view.group_id') = json_extract(state_json, '$.group_id_str')
                   END
         ), unambiguous AS (
             SELECT alias, min(conversation_id) AS conversation_id, group_id
             FROM aliases GROUP BY alias HAVING count(*) = 1
         )
         UPDATE messages AS m SET conversation_id = a.conversation_id, group_id = a.group_id
         FROM unambiguous AS a
         WHERE m.conversation_id = a.alias AND length(m.group_id) = 0 AND m.sender_device_id = ''
           AND CASE WHEN json_valid(m.plaintext_json)
                    THEN json_type(m.plaintext_json, '$.timestamp_rfc3339') = 'text' END
           AND NOT EXISTS (SELECT 1 FROM conversations c WHERE c.conversation_id = a.alias);",
    ).map_err(|e| map_rusqlite_err("normalize legacy message conversation aliases", &e))?;
    tx.execute(
        "UPDATE account_meta SET value_json = ?1 WHERE key = ?2",
        rusqlite::params![
            LOCAL_STATE_FORMAT_VERSION.to_string(),
            LOCAL_STATE_FORMAT_KEY
        ],
    )
    .map_err(|e| map_rusqlite_err("record message identity migration", &e))?;
    tx.commit()
        .map_err(|e| map_rusqlite_err("message identity migration COMMIT", &e))
}

/// Rewrites stored alpha-form Space URIs (`at://{did}/space/...`) to `at:space/{did}/...`
/// once per database, in one transaction. Only values still in the old form change, so an
/// interrupted run finishes on the next open. Signed or encrypted bytes are never touched.
/// TODO: remove before beta.
fn rewrite_legacy_space_uris(conn: &mut Connection) -> Result<(), MLSError> {
    use super::space_uri_rewrite::{
        from_legacy_space_uri, rewrite_json_space_uris, SPACE_URI_REWRITE_MARKER_KEY,
    };

    let done: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM account_meta WHERE key = ?1)",
            [SPACE_URI_REWRITE_MARKER_KEY],
            |row| row.get(0),
        )
        .map_err(|e| map_rusqlite_err("space uri rewrite marker", &e))?;
    if done {
        return Ok(());
    }
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| map_rusqlite_err("space uri rewrite BEGIN", &e))?;

    // conversations.space_uri: a plain Space URI column.
    let rows: Vec<(String, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT conversation_id, space_uri FROM conversations \
                 WHERE space_uri LIKE 'at://%/space/%'",
            )
            .map_err(|e| map_rusqlite_err("space uri rewrite conversations", &e))?;
        let mapped = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| map_rusqlite_err("space uri rewrite conversations", &e))?;
        mapped
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("space uri rewrite conversations", &e))?
    };
    for (conversation_id, uri) in rows {
        if let Some(new_uri) = from_legacy_space_uri(&uri) {
            tx.execute(
                "UPDATE conversations SET space_uri = ?2 WHERE conversation_id = ?1",
                rusqlite::params![conversation_id, new_uri],
            )
            .map_err(|e| map_rusqlite_err("space uri rewrite conversations", &e))?;
        }
    }

    // pending_ops: the queued archive's `$.archive.space_uri`, nothing else in the payload.
    let rows: Vec<(i64, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT row_id, uri FROM (\
                 SELECT rowid AS row_id, CASE WHEN json_valid(payload_json) \
                 THEN json_extract(payload_json, '$.archive.space_uri') END AS uri \
                 FROM pending_ops) WHERE uri LIKE 'at://%/space/%'",
            )
            .map_err(|e| map_rusqlite_err("space uri rewrite pending_ops", &e))?;
        let mapped = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| map_rusqlite_err("space uri rewrite pending_ops", &e))?;
        mapped
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("space uri rewrite pending_ops", &e))?
    };
    for (row_id, uri) in rows {
        if let Some(new_uri) = from_legacy_space_uri(&uri) {
            tx.execute(
                "UPDATE pending_ops SET payload_json = \
                 json_set(payload_json, '$.archive.space_uri', ?2) \
                 WHERE rowid = ?1",
                rusqlite::params![row_id, new_uri],
            )
            .map_err(|e| map_rusqlite_err("space uri rewrite pending_ops", &e))?;
        }
    }

    // labyrinth_queue: the outbox envelope's top-level `space_uri` only, paged in bounded
    // chunks and filtered in SQLite so legacy checks never load non-legacy payloads into RAM.
    const QUEUE_REWRITE_BATCH: usize = 100;
    const MAX_QUEUE_REWRITE_BATCHES: usize = 1_000;
    for _ in 0..MAX_QUEUE_REWRITE_BATCHES {
        let rows: Vec<(i64, Vec<u8>)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT rowid, payload_bytes FROM labyrinth_queue \
                     WHERE json_valid(CAST(payload_bytes AS TEXT)) \
                       AND json_extract(CAST(payload_bytes AS TEXT), '$.space_uri') LIKE 'at://%/space/%' \
                     LIMIT ?1",
                )
                .map_err(|e| map_rusqlite_err("space uri rewrite labyrinth_queue", &e))?;
            let mapped = stmt
                .query_map([QUEUE_REWRITE_BATCH as i64], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| map_rusqlite_err("space uri rewrite labyrinth_queue", &e))?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("space uri rewrite labyrinth_queue", &e))?
        };
        if rows.is_empty() {
            break;
        }
        let mut updated_any = false;
        for (row_id, payload) in rows {
            let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&payload) else {
                continue;
            };
            let Some(new_uri) = value
                .get("space_uri")
                .and_then(serde_json::Value::as_str)
                .and_then(from_legacy_space_uri)
            else {
                continue;
            };
            value["space_uri"] = serde_json::Value::String(new_uri);
            let encoded = serde_json::to_vec(&value).map_err(|e| {
                MLSError::Internal(format!("space uri rewrite labyrinth_queue: {e}"))
            })?;
            tx.execute(
                "UPDATE labyrinth_queue SET payload_bytes = ?2 WHERE rowid = ?1",
                rusqlite::params![row_id, encoded],
            )
            .map_err(|e| map_rusqlite_err("space uri rewrite labyrinth_queue", &e))?;
            updated_any = true;
        }
        if !updated_any {
            break;
        }
    }

    // Conversation Space pins and writer revision floors: JSON bookkeeping keyed or valued by
    // Space URI, in `labyrinth_state` (native vault) and `account_meta` (MLS placement vault).
    for (select, update) in [
        (
            "SELECT state_key, CAST(value_bytes AS BLOB) FROM labyrinth_state \
             WHERE state_key LIKE 'native.placements:%' \
             OR state_key LIKE 'native.writer_rev_floors:%'",
            "UPDATE labyrinth_state SET value_bytes = ?2 WHERE state_key = ?1",
        ),
        (
            "SELECT key, CAST(value_json AS BLOB) FROM account_meta \
             WHERE key LIKE 'direct_request_value_v2:labyrinthMailboxPlacement:%'",
            "UPDATE account_meta SET value_json = CAST(?2 AS TEXT) WHERE key = ?1",
        ),
    ] {
        let rows: Vec<(String, Vec<u8>)> = {
            let mut stmt = tx
                .prepare(select)
                .map_err(|e| map_rusqlite_err("space uri rewrite pins", &e))?;
            let mapped = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| map_rusqlite_err("space uri rewrite pins", &e))?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("space uri rewrite pins", &e))?
        };
        for (key, raw) in rows {
            let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&raw) else {
                continue;
            };
            if !rewrite_json_space_uris(&mut value) {
                continue;
            }
            let encoded = serde_json::to_vec(&value)
                .map_err(|e| MLSError::Internal(format!("space uri rewrite pins: {e}")))?;
            tx.execute(update, rusqlite::params![key, encoded])
                .map_err(|e| map_rusqlite_err("space uri rewrite pins", &e))?;
        }
    }

    // Staged C33 openings: `account_meta` `c33_pending_opening:{cid}` carries the archive's
    // top-level `space_uri`, which is enqueued unchanged once the opening is accepted.
    let rows: Vec<(String, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT key, uri FROM (\
                 SELECT key, CASE WHEN json_valid(value_json) \
                 THEN json_extract(value_json, '$.space_uri') END AS uri \
                 FROM account_meta WHERE key GLOB 'c33_pending_opening:*') \
                 WHERE uri LIKE 'at://%/space/%'",
            )
            .map_err(|e| map_rusqlite_err("space uri rewrite c33 openings", &e))?;
        let mapped = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| map_rusqlite_err("space uri rewrite c33 openings", &e))?;
        mapped
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("space uri rewrite c33 openings", &e))?
    };
    for (key, uri) in rows {
        if let Some(new_uri) = from_legacy_space_uri(&uri) {
            tx.execute(
                "UPDATE account_meta SET value_json = \
                 json_set(value_json, '$.space_uri', ?2) WHERE key = ?1",
                rusqlite::params![key, new_uri],
            )
            .map_err(|e| map_rusqlite_err("space uri rewrite c33 openings", &e))?;
        }
    }

    tx.execute(
        "INSERT OR REPLACE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, '1', 0)",
        [SPACE_URI_REWRITE_MARKER_KEY],
    )
    .map_err(|e| map_rusqlite_err("space uri rewrite marker", &e))?;
    tx.commit()
        .map_err(|e| map_rusqlite_err("space uri rewrite COMMIT", &e))
}

fn open_configured_connection(
    path: &Path,
    db_key_32: &[u8; 32],
    mode: OpenMode,
) -> Result<(Connection, i64), MLSError> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    MLSError::invalid_input(format!(
                        "failed to create DB parent dir {parent:?}: {e}"
                    ))
                })?;
            }
        }
    }

    let mut conn =
        open_sqlite_connection(path).map_err(|e| map_rusqlite_err("Connection::open", &e))?;

    let key_spec = Zeroizing::new(derive_sqlcipher_96hex_key_spec(db_key_32));
    let _ = crate::kani_proofs::parse_sqlcipher_96hex_key_spec(key_spec.as_str())
        .map_err(|e| MLSError::Internal(format!("invalid SQLCipher key spec: {e}")))?;

    // Exact pragma order mandated by Spec §6.1 / I8:
    // 1. PRAGMA key = "x'<64-hex><32-hex>'";
    // 2. PRAGMA cipher_plaintext_header_size = 32;
    // 3. PRAGMA journal_mode = WAL;
    conn.execute_batch(&format!(
        "PRAGMA cipher_memory_security = OFF;\n\
         PRAGMA key = \"{}\";\n\
         PRAGMA cipher_plaintext_header_size = 32;\n\
         PRAGMA journal_mode = WAL;",
        key_spec.as_str()
    ))
    .map_err(|e| map_rusqlite_err("SQLCipher key+WAL init", &e))?;

    match mode {
        OpenMode::App => {
            conn.set_prepared_statement_cache_capacity(64);
            conn.execute_batch("PRAGMA synchronous = FULL;")
                .map_err(|e| map_rusqlite_err("App pragmas", &e))?;
            conn.busy_timeout(APP_BUSY_TIMEOUT)
                .map_err(|e| map_rusqlite_err("App busy_timeout", &e))?;
        }
        OpenMode::PushExtension => {
            conn.set_prepared_statement_cache_capacity(32);
            conn.execute_batch(
                "PRAGMA cache_size = -512;\n\
                 PRAGMA mmap_size = 0;\n\
                 PRAGMA synchronous = FULL;",
            )
            .map_err(|e| map_rusqlite_err("PushExtension pragmas", &e))?;
            conn.busy_timeout(EXTENSION_BUSY_TIMEOUT)
                .map_err(|e| map_rusqlite_err("PushExtension busy_timeout", &e))?;
        }
    }
    // Freed pages are zeroed, so an erased message (delete for me, unsend) leaves no
    // plaintext in reusable pages of the database file.
    conn.execute_batch("PRAGMA secure_delete = ON;")
        .map_err(|e| map_rusqlite_err("secure_delete pragma", &e))?;
    configure_apple_fullfsync(&conn)
        .map_err(|e| map_rusqlite_err("Apple fullfsync pragmas", &e))?;
    #[cfg(feature = "sim")]
    apply_sim_sqlite_synchronous(&conn)?;

    // Read-only key verification & schema presence check:
    // Fails immediately with SQLITE_NOTADB on wrong key without issuing writes on already-initialized DBs.
    let existing_unified_tables: usize = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN (\
                'openmls_kv','account_meta','conversations','messages','requests',\
                'participant_profiles','group_metadata_cache','epoch_secrets',\
                'sequencer_receipts','recovery_state','pending_ops','mutation_journal',\
                'routing_cache','labyrinth_state','labyrinth_queue'\
             )",
            [],
            |row| row.get(0),
        )
        .map_err(|e| map_rusqlite_err("sqlite_master schema check", &e))?;

    enforce_local_state_format(&mut conn, existing_unified_tables)?;
    ensure_native_indexes_and_kv_codec(&mut conn)?;
    if mode != OpenMode::PushExtension {
        rewrite_legacy_space_uris(&mut conn)?;
    }

    let initial_dv: i64 = conn
        .query_row("PRAGMA data_version;", [], |row| row.get(0))
        .map_err(|e| map_rusqlite_err("initial PRAGMA data_version", &e))?;

    Ok((conn, initial_dv))
}

struct AccountDbConnState {
    conn: Option<Connection>,
    last_reconciled_data_version: i64,
}

struct ReaderPoolState {
    idle: Vec<Connection>,
    in_use: usize,
    max_conns: usize,
    draining: bool,
}

struct ReaderPool {
    enabled: bool,
    state: Mutex<ReaderPoolState>,
    cv: Condvar,
}

impl ReaderPool {
    fn new(enabled: bool, max_conns: usize) -> Self {
        Self {
            enabled,
            state: Mutex::new(ReaderPoolState {
                idle: Vec::new(),
                in_use: 0,
                max_conns,
                draining: false,
            }),
            cv: Condvar::new(),
        }
    }
}

/// Per-account encrypted SQLite database (`Spec §6.1`) with a serialized writer connection
/// and a bounded read-only WAL reader pool in `OpenMode::App`.
pub struct MlsAccountDb {
    path: PathBuf,
    db_key_32: Zeroizing<[u8; 32]>,
    mode: OpenMode,
    suspended: AtomicBool,
    conn_open: AtomicBool,
    active_tx_count: AtomicUsize,
    write_tx_active: AtomicBool,
    tx_owner_threads: Mutex<Vec<ThreadId>>,
    /// Committed write transactions that changed at least one row, i.e. each one a WAL
    /// durability barrier (`synchronous = FULL` + `fullfsync`, `I8`). Diagnostics and tests only.
    durable_commits: AtomicU64,
    state: Mutex<AccountDbConnState>,
    reader_pool: ReaderPool,
    eviction_hooks: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
    keychain: Mutex<Option<Arc<dyn KeychainAccess>>>,
    sync_keychain: Mutex<Option<Arc<dyn crate::keychain::SyncKeychainAccess>>>,
}

/// Alias used by deterministic simulation (`catbird-sim`) and `I6` autocommit probes.
pub type SqlDriver = MlsAccountDb;

impl MlsAccountDb {
    /// Open or create `<did_hash>.db` using SQLCipher 4 96-hex raw key+HKDF salt (`I8`).
    pub fn open_native(
        path: impl AsRef<Path>,
        db_key_32: &[u8; 32],
        mode: OpenMode,
    ) -> Result<Self, MLSError> {
        let path_buf = path.as_ref().to_path_buf();
        let (conn, initial_dv) = open_configured_connection(&path_buf, db_key_32, mode)?;
        let reader_pool_enabled = mode == OpenMode::App && !is_in_memory_path(&path_buf);
        Ok(Self {
            path: path_buf,
            db_key_32: Zeroizing::new(*db_key_32),
            mode,
            suspended: AtomicBool::new(false),
            conn_open: AtomicBool::new(true),
            active_tx_count: AtomicUsize::new(0),
            write_tx_active: AtomicBool::new(false),
            tx_owner_threads: Mutex::new(Vec::new()),
            durable_commits: AtomicU64::new(0),
            state: Mutex::new(AccountDbConnState {
                conn: Some(conn),
                last_reconciled_data_version: initial_dv,
            }),
            reader_pool: ReaderPool::new(reader_pool_enabled, READER_POOL_MAX_CONNS),
            eviction_hooks: Mutex::new(Vec::new()),
            keychain: Mutex::new(None),
            sync_keychain: Mutex::new(None),
        })
    }

    /// Open an isolated in-memory SQLCipher database with the unified schema initialized.
    ///
    /// Intended for fast, deterministic unit and pressure-tank (`I6`) tests without
    /// filesystem setup.
    pub fn open_in_memory_for_test() -> Result<Self, MLSError> {
        let db_key_32 = [0x42u8; 32];
        let conn = Connection::open_in_memory()
            .map_err(|e| map_rusqlite_err("Connection::open_in_memory", &e))?;
        conn.set_prepared_statement_cache_capacity(64);
        let key_spec = Zeroizing::new(derive_sqlcipher_96hex_key_spec(&db_key_32));
        conn.execute_batch(&format!(
            "PRAGMA cipher_memory_security = OFF;\n\
             PRAGMA key = \"{}\";\n\
             PRAGMA synchronous = NORMAL;",
            key_spec.as_str()
        ))
        .map_err(|e| map_rusqlite_err("open_in_memory_for_test SQLCipher init", &e))?;
        initialize_native_schema(&conn)?;
        let initial_dv: i64 = conn
            .query_row("PRAGMA data_version;", [], |row| row.get(0))
            .map_err(|e| map_rusqlite_err("open_in_memory_for_test data_version", &e))?;
        Ok(Self {
            path: PathBuf::from(":memory:"),
            db_key_32: Zeroizing::new(db_key_32),
            mode: OpenMode::App,
            suspended: AtomicBool::new(false),
            conn_open: AtomicBool::new(true),
            active_tx_count: AtomicUsize::new(0),
            write_tx_active: AtomicBool::new(false),
            tx_owner_threads: Mutex::new(Vec::new()),
            durable_commits: AtomicU64::new(0),
            state: Mutex::new(AccountDbConnState {
                conn: Some(conn),
                last_reconciled_data_version: initial_dv,
            }),
            reader_pool: ReaderPool::new(false, 0),
            eviction_hooks: Mutex::new(Vec::new()),
            keychain: Mutex::new(None),
            sync_keychain: Mutex::new(None),
        })
    }

    /// Number of committed `write_tx` calls that changed at least one row since open. Each is
    /// one WAL commit and so one `F_FULLFSYNC` durability barrier under `I8`; a `write_tx` that
    /// wrote nothing commits without appending WAL frames and is not counted.
    pub fn durable_commit_count(&self) -> u64 {
        self.durable_commits.load(Ordering::SeqCst)
    }

    /// Attach a platform `KeychainAccess` so `SignatureKeyPair` reads/writes route through Keychain.
    pub fn set_keychain(&self, keychain: Arc<dyn KeychainAccess>) {
        if let Ok(mut guard) = self.keychain.lock() {
            *guard = Some(keychain);
        }
        if let Ok(mut guard) = self.sync_keychain.lock() {
            *guard = None;
        }
    }

    pub(crate) fn set_sync_keychain(
        &self,
        sync_keychain: Arc<dyn crate::keychain::SyncKeychainAccess>,
    ) {
        let async_kc: Arc<dyn KeychainAccess> = sync_keychain.clone();
        if let Ok(mut guard) = self.keychain.lock() {
            *guard = Some(async_kc);
        }
        if let Ok(mut guard) = self.sync_keychain.lock() {
            *guard = Some(sync_keychain);
        }
    }

    pub fn keychain(&self) -> Option<Arc<dyn KeychainAccess>> {
        self.keychain.lock().ok().and_then(|g| g.clone())
    }

    pub(crate) fn sync_keychain(&self) -> Option<Arc<dyn crate::keychain::SyncKeychainAccess>> {
        self.sync_keychain.lock().ok().and_then(|g| g.clone())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn mode(&self) -> OpenMode {
        self.mode
    }

    /// Register a callback invoked inside `BEGIN IMMEDIATE` whenever `PRAGMA data_version`
    /// has advanced relative to `last_reconciled_data_version` (`I7`).
    pub fn register_cache_eviction_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut hooks) = self.eviction_hooks.lock() {
            hooks.push(hook);
        }
    }

    fn fire_eviction_hooks(&self) {
        let hooks: Vec<Arc<dyn Fn() + Send + Sync>> = self
            .eviction_hooks
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        for hook in hooks {
            hook();
        }
    }

    /// Returns `true` when the database handle is open and accepting admissions.
    /// Lock-free (`AtomicBool`) so `@MainActor` handle checks never contend on `self.state`.
    pub fn is_open(&self) -> bool {
        !self.suspended.load(Ordering::SeqCst) && self.conn_open.load(Ordering::SeqCst)
    }

    fn record_tx_start(&self) {
        self.active_tx_count.fetch_add(1, Ordering::SeqCst);
        let me = current_thread_id();
        match self.tx_owner_threads.lock() {
            Ok(mut owners) => owners.push(me),
            Err(poisoned) => poisoned.into_inner().push(me),
        }
    }

    fn record_tx_end(&self) {
        let mut cur = self.active_tx_count.load(Ordering::SeqCst);
        while cur > 0 {
            match self.active_tx_count.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
        let me = current_thread_id();
        let remove_one = |owners: &mut Vec<ThreadId>| {
            if let Some(pos) = owners.iter().rposition(|tid| *tid == me) {
                owners.swap_remove(pos);
            }
        };
        match self.tx_owner_threads.lock() {
            Ok(mut owners) => remove_one(&mut owners),
            Err(poisoned) => remove_one(&mut poisoned.into_inner()),
        }
    }

    fn acquire_reader(&self) -> Result<Connection, MLSError> {
        loop {
            let need_open = {
                let mut st = self
                    .reader_pool
                    .state
                    .lock()
                    .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.reader_pool"))?;
                if st.draining || self.suspended.load(Ordering::SeqCst) {
                    return Err(MLSError::ContextClosed);
                }
                if let Some(conn) = st.idle.pop() {
                    st.in_use += 1;
                    return Ok(conn);
                }
                if st.in_use < st.max_conns {
                    st.in_use += 1;
                    true
                } else {
                    drop(
                        self.reader_pool
                            .cv
                            .wait(st)
                            .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.reader_pool"))?,
                    );
                    false
                }
            };

            if need_open {
                match open_configured_reader_connection(&self.path, &self.db_key_32) {
                    Ok(conn) => {
                        let closing = {
                            let st =
                                self.reader_pool.state.lock().map_err(|_| {
                                    MLSError::lock_poisoned("MlsAccountDb.reader_pool")
                                })?;
                            st.draining || self.suspended.load(Ordering::SeqCst)
                        };
                        if closing {
                            close_connection_quietly(conn);
                            let mut st = match self.reader_pool.state.lock() {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                            st.in_use = st.in_use.saturating_sub(1);
                            self.reader_pool.cv.notify_all();
                            return Err(MLSError::ContextClosed);
                        }
                        return Ok(conn);
                    }
                    Err(e) => {
                        let mut st = match self.reader_pool.state.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        st.in_use = st.in_use.saturating_sub(1);
                        self.reader_pool.cv.notify_all();
                        return Err(e);
                    }
                }
            }
        }
    }

    fn release_reader(&self, conn: Connection) {
        let should_close = {
            let mut st = match self.reader_pool.state.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if st.draining || self.suspended.load(Ordering::SeqCst) {
                // Keep `in_use` elevated until `conn` is fully closed so
                // `prepare_for_background` never returns with an open reader FD.
                true
            } else {
                st.idle.push(conn);
                st.in_use = st.in_use.saturating_sub(1);
                self.reader_pool.cv.notify_all();
                return;
            }
        };
        if should_close {
            close_connection_quietly(conn);
            let mut st = match self.reader_pool.state.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            st.in_use = st.in_use.saturating_sub(1);
            self.reader_pool.cv.notify_all();
        }
    }

    fn drain_reader_pool(&self) -> Result<(), MLSError> {
        if !self.reader_pool.enabled {
            return Ok(());
        }
        let idle = {
            let mut st = self
                .reader_pool
                .state
                .lock()
                .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.reader_pool"))?;
            st.draining = true;
            self.reader_pool.cv.notify_all();
            std::mem::take(&mut st.idle)
        };
        for conn in idle {
            close_connection_quietly(conn);
        }
        let mut st = self
            .reader_pool
            .state
            .lock()
            .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.reader_pool"))?;
        while st.in_use > 0 {
            st = self
                .reader_pool
                .cv
                .wait(st)
                .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.reader_pool"))?;
        }
        let leftover = std::mem::take(&mut st.idle);
        drop(st);
        for conn in leftover {
            close_connection_quietly(conn);
        }
        Ok(())
    }

    /// Returns `true` when any SQLite connection (reader or writer) on this database is
    /// currently inside an active transaction (`!conn.is_autocommit()`), using safe
    /// `rusqlite::Connection::is_autocommit()` exclusively (zero `unsafe`).
    ///
    /// Safe to call both from outside a transaction (e.g. inside `PlatformTransport::execute_http`
    /// to assert `I6`) and re-entrantly from inside `read_tx` / `write_tx` on the same thread.
    pub fn is_in_transaction(&self) -> bool {
        if !self.is_open() {
            return false;
        }
        if self.active_tx_count.load(Ordering::SeqCst) > 0 {
            return true;
        }
        match self.state.try_lock() {
            Ok(guard) => guard
                .conn
                .as_ref()
                .is_some_and(|conn| !conn.is_autocommit()),
            Err(TryLockError::WouldBlock) => self.active_tx_count.load(Ordering::SeqCst) > 0,
            Err(TryLockError::Poisoned(poisoned)) => poisoned
                .into_inner()
                .conn
                .as_ref()
                .is_some_and(|conn| !conn.is_autocommit()),
        }
    }

    /// Returns `true` when the database is currently inside an active `BEGIN IMMEDIATE`
    /// write transaction (`write_tx`).
    pub fn is_in_write_transaction(&self) -> bool {
        self.is_open() && self.write_tx_active.load(Ordering::SeqCst) && self.is_in_transaction()
    }

    /// Returns `true` when the calling thread currently owns an open SQLite transaction
    /// on this database (`I6`/`O1` thread-scoped check free of cross-thread false positives)
    /// across both reader and writer connections.
    pub fn is_current_thread_in_transaction(&self) -> bool {
        let me = current_thread_id();
        self.tx_owner_threads
            .lock()
            .map(|g| g.contains(&me))
            .unwrap_or(false)
    }

    /// Build a cloneable [`crate::sim_hooks::TxAutocommitProbe`] bound to this database handle
    /// so `PlatformTransport::execute_http` implementations can assert `I6` (`!probe.is_in_transaction()`).
    pub fn autocommit_probe(self: &Arc<Self>) -> crate::sim_hooks::TxAutocommitProbe {
        let weak = Arc::downgrade(self);
        crate::sim_hooks::TxAutocommitProbe::new(Arc::new(move || {
            weak.upgrade().is_some_and(|db| db.is_in_transaction())
        }))
    }

    /// Build a thread-scoped [`crate::sim_hooks::TxAutocommitProbe`] checking whether the
    /// calling thread itself holds an open SQLite transaction on this database (`I6`/`O1`),
    /// safe under multi-threaded concurrent Shuttle schedules without TOCTOU races.
    pub fn current_thread_autocommit_probe(
        self: &Arc<Self>,
    ) -> crate::sim_hooks::TxAutocommitProbe {
        let weak = Arc::downgrade(self);
        crate::sim_hooks::TxAutocommitProbe::new(Arc::new(move || {
            weak.upgrade()
                .is_some_and(|db| db.is_current_thread_in_transaction())
        }))
    }

    /// Obtain a SQLite interrupt handle if the connection is currently open.
    pub fn get_interrupt_handle(&self) -> Option<rusqlite::InterruptHandle> {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.conn.as_ref().map(Connection::get_interrupt_handle))
    }

    /// Execute a read-only snapshot without updating `last_reconciled_data_version` (`I7`).
    ///
    /// In `OpenMode::App` on a file-backed WAL database, executes on a dedicated read-only
    /// connection from the bounded reader pool without acquiring the writer mutex (`self.state`).
    /// In `OpenMode::PushExtension` or `:memory:` databases, falls back to the single writer
    /// connection with `PRAGMA query_only = ON` enforced for the duration of the transaction.
    pub fn read_tx<T>(
        &self,
        f: impl FnOnce(&SqlReadTx<'_>) -> Result<T, MLSError>,
    ) -> Result<T, MLSError> {
        if self.suspended.load(Ordering::SeqCst) {
            return Err(MLSError::ContextClosed);
        }
        let keychain = self.keychain();
        let sync_keychain = self.sync_keychain();

        if self.reader_pool.enabled {
            let conn = self.acquire_reader()?;
            struct PooledReadGuard<'a> {
                db: &'a MlsAccountDb,
                conn: Option<Connection>,
                tx_started: bool,
            }
            impl Drop for PooledReadGuard<'_> {
                fn drop(&mut self) {
                    if let Some(conn) = self.conn.take() {
                        if !conn.is_autocommit() {
                            let _ = conn.execute_batch("ROLLBACK;");
                        }
                        if self.tx_started {
                            self.db.record_tx_end();
                            self.tx_started = false;
                        }
                        self.db.release_reader(conn);
                    }
                }
            }
            let mut guard = PooledReadGuard {
                db: self,
                conn: Some(conn),
                tx_started: false,
            };
            {
                let conn = guard.conn.as_ref().expect("reader connection present");
                conn.prepare_cached("BEGIN DEFERRED;")
                    .and_then(|mut s| s.execute([]))
                    .map_err(|e| map_rusqlite_err("read_tx BEGIN DEFERRED", &e))?;
                if !conn.is_autocommit() {
                    self.record_tx_start();
                    guard.tx_started = true;
                }
                let rx = SqlReadTx {
                    conn,
                    keychain,
                    sync_keychain,
                };
                let out = f(&rx)?;
                conn.prepare_cached("COMMIT;")
                    .and_then(|mut s| s.execute([]))
                    .map_err(|e| map_rusqlite_err("read_tx COMMIT", &e))?;
                if guard.tx_started {
                    self.record_tx_end();
                    guard.tx_started = false;
                }
                return Ok(out);
            }
        }

        let guard = self
            .state
            .lock()
            .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.state"))?;
        if self.suspended.load(Ordering::SeqCst) {
            return Err(MLSError::ContextClosed);
        }
        let conn = guard.conn.as_ref().ok_or(MLSError::ContextClosed)?;

        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|e| map_rusqlite_err("read_tx PRAGMA query_only = ON", &e))?;
        struct EndFallbackRead<'a> {
            db: &'a MlsAccountDb,
            conn: &'a Connection,
            tx_started: bool,
        }
        impl Drop for EndFallbackRead<'_> {
            fn drop(&mut self) {
                if !self.conn.is_autocommit() {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                }
                let _ = self.conn.execute_batch("PRAGMA query_only = OFF;");
                if self.tx_started {
                    self.db.record_tx_end();
                    self.tx_started = false;
                }
            }
        }
        let mut end_guard = EndFallbackRead {
            db: self,
            conn,
            tx_started: false,
        };
        conn.prepare_cached("BEGIN DEFERRED;")
            .and_then(|mut s| s.execute([]))
            .map_err(|e| map_rusqlite_err("read_tx BEGIN DEFERRED", &e))?;
        if !conn.is_autocommit() {
            self.record_tx_start();
            end_guard.tx_started = true;
        }
        let rx = SqlReadTx {
            conn,
            keychain,
            sync_keychain,
        };
        let out = f(&rx)?;
        conn.prepare_cached("COMMIT;")
            .and_then(|mut s| s.execute([]))
            .map_err(|e| map_rusqlite_err("read_tx COMMIT", &e))?;
        let _ = conn.execute_batch("PRAGMA query_only = OFF;");
        if end_guard.tx_started {
            self.record_tx_end();
            end_guard.tx_started = false;
        }
        std::mem::forget(end_guard);
        Ok(out)
    }

    /// Execute an atomic `BEGIN IMMEDIATE` write transaction enforcing `I7`
    /// (`last_reconciled_data_version` check + cache eviction BEFORE running `f`).
    pub fn write_tx<T>(
        &self,
        f: impl FnOnce(&SqlTx<'_>) -> Result<T, MLSError>,
    ) -> Result<T, MLSError> {
        if self.suspended.load(Ordering::SeqCst) {
            return Err(MLSError::ContextClosed);
        }
        let keychain = self.keychain();
        let sync_keychain = self.sync_keychain();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.state"))?;
        if self.suspended.load(Ordering::SeqCst) || guard.conn.is_none() {
            return Err(MLSError::ContextClosed);
        }

        let current_dv = {
            let conn = guard.conn.as_ref().ok_or(MLSError::ContextClosed)?;
            conn.prepare_cached("BEGIN IMMEDIATE;")
                .and_then(|mut s| s.execute([]))
                .map_err(|e| map_rusqlite_err("write_tx BEGIN IMMEDIATE", &e))?;
            self.record_tx_start();
            self.write_tx_active.store(true, Ordering::SeqCst);
            match conn
                .prepare_cached("PRAGMA data_version;")
                .and_then(|mut s| s.query_row([], |r| r.get::<_, i64>(0)))
            {
                Ok(dv) => dv,
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    self.write_tx_active.store(false, Ordering::SeqCst);
                    self.record_tx_end();
                    return Err(map_rusqlite_err("write_tx PRAGMA data_version", &e));
                }
            }
        };

        if current_dv != guard.last_reconciled_data_version
            && !crate::planted::is_planted_bug_active(
                crate::planted::PlantedBug::P10SkipDataVersionCheckAfterNseAdvance,
            )
        {
            self.fire_eviction_hooks();
        }

        let changes_before = guard.conn.as_ref().map_or(0, Connection::total_changes);
        let result = {
            let conn = guard.conn.as_ref().ok_or(MLSError::ContextClosed)?;
            struct UnwindWrite<'a> {
                db: &'a MlsAccountDb,
                conn: &'a Connection,
                disarmed: bool,
            }
            impl Drop for UnwindWrite<'_> {
                fn drop(&mut self) {
                    if !self.disarmed {
                        if !self.conn.is_autocommit() {
                            let _ = self.conn.execute_batch("ROLLBACK;");
                        }
                        self.db.write_tx_active.store(false, Ordering::SeqCst);
                        self.db.record_tx_end();
                    }
                }
            }
            let mut unwind_guard = UnwindWrite {
                db: self,
                conn,
                disarmed: false,
            };
            let tx = SqlTx {
                read: SqlReadTx {
                    conn,
                    keychain,
                    sync_keychain,
                },
            };
            let res = f(&tx);
            unwind_guard.disarmed = true;
            res
        };

        match result {
            Ok(val) => {
                let post_dv = {
                    let conn = guard.conn.as_ref().ok_or(MLSError::ContextClosed)?;
                    if let Err(e) = conn
                        .prepare_cached("COMMIT;")
                        .and_then(|mut s| s.execute([]))
                    {
                        let _ = conn.execute_batch("ROLLBACK;");
                        self.write_tx_active.store(false, Ordering::SeqCst);
                        self.record_tx_end();
                        guard.last_reconciled_data_version = 0;
                        self.fire_eviction_hooks();
                        return Err(map_rusqlite_err("write_tx COMMIT", &e));
                    }
                    self.write_tx_active.store(false, Ordering::SeqCst);
                    self.record_tx_end();
                    if conn.total_changes() != changes_before {
                        self.durable_commits.fetch_add(1, Ordering::SeqCst);
                    }
                    conn.prepare_cached("PRAGMA data_version;")
                        .and_then(|mut s| s.query_row([], |r| r.get::<_, i64>(0)))
                        .unwrap_or(current_dv)
                };
                guard.last_reconciled_data_version = post_dv;
                Ok(val)
            }
            Err(err) => {
                if let Some(conn) = guard.conn.as_ref() {
                    let _ = conn.execute_batch("ROLLBACK;");
                }
                self.write_tx_active.store(false, Ordering::SeqCst);
                self.record_tx_end();
                guard.last_reconciled_data_version = 0;
                self.fire_eviction_hooks();
                Err(err)
            }
        }
    }

    /// Low-level direct connection access used internally by `MLSContext` / `ManifestStorage`.
    /// Rejects calls when backgrounded (`I9`) and never mutates `last_reconciled_data_version`
    /// outside `BEGIN IMMEDIATE` (`I7`).
    pub(crate) fn with_raw_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, MLSError>,
    ) -> Result<T, MLSError> {
        if self.suspended.load(Ordering::SeqCst) {
            return Err(MLSError::ContextClosed);
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.state"))?;
        let conn = guard.conn.as_ref().ok_or(MLSError::ContextClosed)?;
        f(conn)
    }

    /// Reconcile `PRAGMA data_version` under `BEGIN IMMEDIATE` (`I7`) before `MLSContext`
    /// touches its in-memory `MlsGroup` cache. Returns `true` if external commits occurred.
    #[cfg(feature = "legacy-orchestrator")]
    pub(crate) fn reconcile_before_group_op(&self) -> Result<bool, MLSError> {
        let mut evicted = false;
        self.write_tx(|_tx| {
            let _ = &mut evicted;
            Ok(())
        })?;
        Ok(evicted)
    }

    /// Non-blocking suspend path (`I9` — eliminates iOS `0xdead10cc` kills):
    /// 1. Stop new read and write admissions (`suspended = true`).
    /// 2. Wait for active writer and all pooled reader transactions to finish and close all reader handles.
    /// 3. Set `busy_timeout = 0` and run `PRAGMA wal_checkpoint(PASSIVE)` (never `TRUNCATE` or `RESTART`).
    /// 4. Flush statement cache and close the writer SQLite handle synchronously so zero FDs remain.
    pub fn prepare_for_background(&self) -> Result<BackgroundCheckpointReport, MLSError> {
        self.suspended.store(true, Ordering::SeqCst);
        let mut guard = self
            .state
            .lock()
            .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.state"))?;
        self.drain_reader_pool()?;
        guard.last_reconciled_data_version = 0;

        let Some(conn) = guard.conn.take() else {
            self.active_tx_count.store(0, Ordering::SeqCst);
            self.write_tx_active.store(false, Ordering::SeqCst);
            if let Ok(mut owners) = self.tx_owner_threads.lock() {
                owners.clear();
            }
            self.conn_open.store(false, Ordering::SeqCst);
            drop(guard);
            self.fire_eviction_hooks();
            return Ok(BackgroundCheckpointReport {
                busy: 0,
                log_frames: 0,
                checkpointed_frames: 0,
                handle_closed: true,
            });
        };

        let _ = conn.busy_timeout(Duration::ZERO);
        let (busy, log_frames, checkpointed_frames) =
            if crate::buggify!("before_wal_passive_checkpoint") {
                (1, 0, 0)
            } else {
                conn.query_row("PRAGMA main.wal_checkpoint(PASSIVE);", [], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .unwrap_or((1, 0, 0))
            };

        close_connection_quietly(conn);
        self.active_tx_count.store(0, Ordering::SeqCst);
        self.write_tx_active.store(false, Ordering::SeqCst);
        if let Ok(mut owners) = self.tx_owner_threads.lock() {
            owners.clear();
        }
        self.conn_open.store(false, Ordering::SeqCst);

        drop(guard);
        self.fire_eviction_hooks();

        Ok(BackgroundCheckpointReport {
            busy,
            log_frames,
            checkpointed_frames,
            handle_closed: true,
        })
    }

    /// Reopen `<did_hash>.db` on foreground resume after [`Self::prepare_for_background`].
    ///
    /// Reopens the writer connection immediately and re-enables the bounded reader pool
    /// (which reopens read-only WAL connections lazily on subsequent `read_tx` calls)
    /// before re-enabling admissions.
    pub fn resume_from_background(&self) -> Result<(), MLSError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.state"))?;
        if guard.conn.is_none() {
            let (conn, _dv) = open_configured_connection(&self.path, &self.db_key_32, self.mode)?;
            guard.conn = Some(conn);
            // Force first post-resume write_tx to reconcile against any NSE writes made while closed.
            guard.last_reconciled_data_version = 0;
        }
        if self.reader_pool.enabled {
            let mut st = self
                .reader_pool
                .state
                .lock()
                .map_err(|_| MLSError::lock_poisoned("MlsAccountDb.reader_pool"))?;
            st.draining = false;
            self.reader_pool.cv.notify_all();
        }
        self.conn_open.store(true, Ordering::SeqCst);
        self.suspended.store(false, Ordering::SeqCst);
        drop(guard);
        self.fire_eviction_hooks();
        Ok(())
    }

    /// Non-blocking passive checkpoint for foreground durability checks.
    pub fn passive_checkpoint(&self) -> Result<(), MLSError> {
        if crate::buggify!("before_wal_passive_checkpoint") {
            return Err(MLSError::Internal(
                "sim buggify: before_wal_passive_checkpoint".to_string(),
            ));
        }
        self.with_raw_conn(|conn| {
            let _ = conn.query_row("PRAGMA main.wal_checkpoint(PASSIVE);", [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            });
            Ok(())
        })
    }

    /// Test helper pinning an active WAL read snapshot while `f` executes (`I9` verification).
    pub fn hold_read_snapshot_for_test(&self, f: impl FnOnce()) -> Result<(), MLSError> {
        self.read_tx(|rx| {
            let _: i64 = rx
                .conn
                .query_row("SELECT COUNT(*) FROM messages;", [], |r| r.get(0))
                .map_err(|e| map_rusqlite_err("hold_read_snapshot_for_test", &e))?;
            f();
            Ok(())
        })
    }

    /// Simulation-only helper to switch `PRAGMA synchronous` outside any active transaction
    /// (used by `torn_write_sqlcipher_durability` to compare `FULL` vs. `NORMAL` for `ctl #57`).
    #[cfg(feature = "sim")]
    pub fn set_synchronous_for_test(&self, mode: &str) -> Result<(), MLSError> {
        assert!(
            matches!(mode, "OFF" | "NORMAL" | "FULL" | "EXTRA"),
            "invalid SQLite synchronous mode: {mode}"
        );
        self.with_raw_conn(|conn| {
            conn.execute_batch(&format!("PRAGMA synchronous = {mode};"))
                .map_err(|e| map_rusqlite_err("set_synchronous_for_test", &e))
        })
    }

    /// Simulation-only read of one pragma from the writer connection. `read_tx` may use a
    /// pooled read-only connection, whose pragmas say nothing about how writes are made durable.
    #[cfg(feature = "sim")]
    pub fn writer_pragma_for_test<T: rusqlite::types::FromSql>(
        &self,
        sql: &str,
    ) -> Result<T, MLSError> {
        self.with_raw_conn(|conn| {
            conn.query_row(sql, [], |row| row.get(0))
                .map_err(|e| map_rusqlite_err("writer_pragma_for_test", &e))
        })
    }
}

/// `KvBackend` over a borrowed `rusqlite::Connection` (inside an active transaction or raw call).
#[derive(Clone, Copy)]
pub struct RusqliteKvBackend<'a>(pub &'a Connection);

impl KvBackend for RusqliteKvBackend<'_> {
    fn kv_get(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, OpenMlsKvError> {
        let mut stmt = self
            .0
            .prepare_cached(
                "SELECT value_bytes FROM openmls_kv WHERE version = ?1 AND scope = ?2 AND key_bytes = ?3",
            )
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        stmt.query_row(rusqlite::params![i64::from(version), scope, key], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|e| OpenMlsKvError::Sql(e.to_string()))
    }

    fn kv_put(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), OpenMlsKvError> {
        let mut stmt = self
            .0
            .prepare_cached(
                "INSERT OR REPLACE INTO openmls_kv (version, scope, key_bytes, value_bytes) VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        stmt.execute(rusqlite::params![i64::from(version), scope, key, value])
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        Ok(())
    }

    fn kv_delete(&self, version: u16, scope: &str, key: &[u8]) -> Result<(), OpenMlsKvError> {
        let mut stmt = self
            .0
            .prepare_cached(
                "DELETE FROM openmls_kv WHERE version = ?1 AND scope = ?2 AND key_bytes = ?3",
            )
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        stmt.execute(rusqlite::params![i64::from(version), scope, key])
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        Ok(())
    }

    fn kv_list_keys_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, OpenMlsKvError> {
        let mut stmt = self
            .0
            .prepare_cached("SELECT key_bytes FROM openmls_kv WHERE version = ?1 AND scope = ?2")
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params![i64::from(version), scope], |row| {
                row.get(0)
            })
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))
    }

    fn kv_list_entries_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError> {
        let mut stmt = self
            .0
            .prepare_cached(
                "SELECT key_bytes, value_bytes FROM openmls_kv WHERE version = ?1 AND scope = ?2",
            )
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params![i64::from(version), scope], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))
    }

    fn kv_count_all(&self) -> Result<usize, OpenMlsKvError> {
        let mut stmt = self
            .0
            .prepare_cached("SELECT COUNT(*) FROM openmls_kv")
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        stmt.query_row([], |row| row.get(0))
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))
    }
}

/// `KvBackend` delegating through a shared `Arc<MlsAccountDb>`.
#[derive(Clone)]
pub struct SharedAccountDbKvBackend(pub Arc<MlsAccountDb>);

impl KvBackend for SharedAccountDbKvBackend {
    fn kv_get(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, OpenMlsKvError> {
        let mut result = None;
        self.0
            .with_raw_conn(|conn| {
                result = RusqliteKvBackend(conn)
                    .kv_get(version, scope, key)
                    .map_err(|e| MLSError::invalid_input(e.to_string()))?;
                Ok(())
            })
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        Ok(result)
    }

    fn kv_put(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), OpenMlsKvError> {
        self.0
            .with_raw_conn(|conn| {
                RusqliteKvBackend(conn)
                    .kv_put(version, scope, key, value)
                    .map_err(|e| MLSError::invalid_input(e.to_string()))
            })
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))
    }

    fn kv_delete(&self, version: u16, scope: &str, key: &[u8]) -> Result<(), OpenMlsKvError> {
        self.0
            .with_raw_conn(|conn| {
                RusqliteKvBackend(conn)
                    .kv_delete(version, scope, key)
                    .map_err(|e| MLSError::invalid_input(e.to_string()))
            })
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))
    }

    fn kv_list_keys_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, OpenMlsKvError> {
        let mut out = Vec::new();
        self.0
            .with_raw_conn(|conn| {
                out = RusqliteKvBackend(conn)
                    .kv_list_keys_in_scope(version, scope)
                    .map_err(|e| MLSError::invalid_input(e.to_string()))?;
                Ok(())
            })
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        Ok(out)
    }

    fn kv_list_entries_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError> {
        let mut out = Vec::new();
        self.0
            .with_raw_conn(|conn| {
                out = RusqliteKvBackend(conn)
                    .kv_list_entries_in_scope(version, scope)
                    .map_err(|e| MLSError::invalid_input(e.to_string()))?;
                Ok(())
            })
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        Ok(out)
    }

    fn kv_count_all(&self) -> Result<usize, OpenMlsKvError> {
        let mut count = 0;
        self.0
            .with_raw_conn(|conn| {
                count = RusqliteKvBackend(conn)
                    .kv_count_all()
                    .map_err(|e| MLSError::invalid_input(e.to_string()))?;
                Ok(())
            })
            .map_err(|e| OpenMlsKvError::Sql(e.to_string()))?;
        Ok(count)
    }
}

/// Read-only transaction handle over [`MlsAccountDb`].
pub struct SqlReadTx<'a> {
    conn: &'a Connection,
    keychain: Option<Arc<dyn KeychainAccess>>,
    sync_keychain: Option<Arc<dyn crate::keychain::SyncKeychainAccess>>,
}

impl<'a> SqlReadTx<'a> {
    pub fn conn(&self) -> &'a Connection {
        self.conn
    }

    pub fn list_table_names(&self) -> Result<Vec<String>, MLSError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
            )
            .map_err(|e| map_rusqlite_err("list_table_names.prepare", &e))?;
        let rows = stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| map_rusqlite_err("list_table_names.query", &e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("list_table_names.collect", &e))
    }

    pub fn count_openmls_kv_rows(&self) -> Result<usize, MLSError> {
        self.conn
            .prepare_cached("SELECT COUNT(*) FROM openmls_kv")
            .and_then(|mut stmt| stmt.query_row([], |row| row.get(0)))
            .map_err(|e| map_rusqlite_err("count_openmls_kv_rows", &e))
    }

    pub fn get_account_meta(&self, key: &str) -> Result<Option<String>, MLSError> {
        self.conn
            .prepare_cached("SELECT value_json FROM account_meta WHERE key = ?1")
            .and_then(|mut stmt| stmt.query_row([key], |row| row.get(0)).optional())
            .map_err(|e| map_rusqlite_err("get_account_meta", &e))
    }

    pub fn list_account_meta_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, String)>, MLSError> {
        let pattern = format!("{prefix}%");
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT key, value_json FROM account_meta WHERE key LIKE ?1 ORDER BY key ASC",
            )
            .map_err(|e| map_rusqlite_err("list_account_meta_prefix.prepare", &e))?;
        let rows = stmt
            .query_map([pattern], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| map_rusqlite_err("list_account_meta_prefix.query", &e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("list_account_meta_prefix.collect", &e))
    }

    pub fn get_conversation(
        &self,
        conversation_id: &str,
    ) -> Result<Option<ConversationRow>, MLSError> {
        self.conn
            .prepare_cached(
                "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, \
                        space_uri, title, unread_count, updated_at_ms \
                 FROM conversations WHERE conversation_id = ?1",
            )
            .and_then(|mut stmt| {
                stmt.query_row([conversation_id], |row| {
                    Ok(ConversationRow {
                        conversation_id: row.get(0)?,
                        group_id: row.get(1)?,
                        generation: row.get(2)?,
                        epoch: row.get(3)?,
                        last_seq: row.get(4)?,
                        sequencer_did: row.get(5)?,
                        space_uri: row.get(6)?,
                        title: row.get(7)?,
                        unread_count: row.get(8)?,
                        updated_at_ms: row.get(9)?,
                    })
                })
                .optional()
            })
            .map_err(|e| map_rusqlite_err("get_conversation", &e))
    }

    pub fn pair_coordinator_pin_key(conversation_id: &str, generation: i64) -> String {
        format!("pair_coordinator_pin:{conversation_id}:{generation}")
    }

    /// Read the immutable 1:1 pair coordinator & peer home DS pin for `(conversation_id, generation)`.
    pub fn get_pair_coordinator_pin(
        &self,
        conversation_id: &str,
        generation: i64,
    ) -> Result<Option<PairCoordinatorPin>, MLSError> {
        let key = Self::pair_coordinator_pin_key(conversation_id, generation);
        let Some(raw) = self.get_account_meta(&key)? else {
            return Ok(None);
        };
        let pin: PairCoordinatorPin = serde_json::from_str(&raw).map_err(|e| {
            MLSError::Cryptography(format!(
                "corrupt pair coordinator pin for ({conversation_id}, gen={generation}): {e}"
            ))
        })?;
        if pin.conversation_id != conversation_id
            || pin.generation != generation
            || pin.coordinator_did.trim().is_empty()
        {
            return Err(MLSError::Cryptography(format!(
                "malformed pair coordinator pin for ({conversation_id}, gen={generation})"
            )));
        }
        Ok(Some(pin))
    }

    /// Return the authoritative sequencer DID for `(conversation_id, generation)`: if an immutable
    /// 1:1 pair coordinator pin exists for that generation it ALWAYS wins over dynamic lookups or
    /// drifted row metadata; otherwise returns `row_sequencer_did`.
    pub fn effective_conversation_sequencer(
        &self,
        conversation_id: &str,
        generation: i64,
        row_sequencer_did: &str,
    ) -> Result<String, MLSError> {
        if let Some(pin) = self.get_pair_coordinator_pin(conversation_id, generation)? {
            return Ok(pin.coordinator_did);
        }
        Ok(row_sequencer_did.to_owned())
    }

    pub fn get_conversation_by_group_id(
        &self,
        group_id: &[u8],
    ) -> Result<Option<ConversationRow>, MLSError> {
        self.conn
            .prepare_cached(
                "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, \
                        space_uri, title, unread_count, updated_at_ms \
                 FROM conversations WHERE group_id = ?1 LIMIT 1",
            )
            .and_then(|mut stmt| {
                stmt.query_row([group_id], |row| {
                    Ok(ConversationRow {
                        conversation_id: row.get(0)?,
                        group_id: row.get(1)?,
                        generation: row.get(2)?,
                        epoch: row.get(3)?,
                        last_seq: row.get(4)?,
                        sequencer_did: row.get(5)?,
                        space_uri: row.get(6)?,
                        title: row.get(7)?,
                        unread_count: row.get(8)?,
                        updated_at_ms: row.get(9)?,
                    })
                })
                .optional()
            })
            .map_err(|e| map_rusqlite_err("get_conversation_by_group_id", &e))
    }

    pub fn list_conversations(
        &self,
        before_updated_ms: Option<i64>,
        limit: usize,
    ) -> Result<Vec<ConversationRow>, MLSError> {
        let cap = limit.min(500) as i64;
        let sql = if before_updated_ms.is_some() {
            "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, \
                    space_uri, title, unread_count, updated_at_ms \
             FROM conversations WHERE updated_at_ms < ?1 \
             ORDER BY updated_at_ms DESC, conversation_id ASC LIMIT ?2"
        } else {
            "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, \
                    space_uri, title, unread_count, updated_at_ms \
             FROM conversations \
             ORDER BY updated_at_ms DESC, conversation_id ASC LIMIT ?1"
        };
        let mut stmt = self
            .conn
            .prepare_cached(sql)
            .map_err(|e| map_rusqlite_err("list_conversations.prepare", &e))?;
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(ConversationRow {
                conversation_id: row.get(0)?,
                group_id: row.get(1)?,
                generation: row.get(2)?,
                epoch: row.get(3)?,
                last_seq: row.get(4)?,
                sequencer_did: row.get(5)?,
                space_uri: row.get(6)?,
                title: row.get(7)?,
                unread_count: row.get(8)?,
                updated_at_ms: row.get(9)?,
            })
        };
        let rows = if let Some(cursor) = before_updated_ms {
            stmt.query_map(rusqlite::params![cursor, cap], map_row)
        } else {
            stmt.query_map(rusqlite::params![cap], map_row)
        }
        .map_err(|e| map_rusqlite_err("list_conversations.query", &e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("list_conversations.collect", &e))
    }

    /// Stable keyset pagination for conversation scans. The cursor is the
    /// final `(updated_at_ms, conversation_id)` from the previous page,
    /// matching this query's descending-time, ascending-id order.
    pub fn list_conversations_page(
        &self,
        before: Option<(i64, &str)>,
        limit: usize,
    ) -> Result<Vec<ConversationRow>, MLSError> {
        let cap = limit.min(500) as i64;
        let sql = if before.is_some() {
            "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, \
                    space_uri, title, unread_count, updated_at_ms \
             FROM conversations \
             WHERE updated_at_ms <= ?1 AND (updated_at_ms < ?1 OR conversation_id > ?2) \
             ORDER BY updated_at_ms DESC, conversation_id ASC LIMIT ?3"
        } else {
            "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, \
                    space_uri, title, unread_count, updated_at_ms \
             FROM conversations \
             ORDER BY updated_at_ms DESC, conversation_id ASC LIMIT ?1"
        };
        let mut stmt = self
            .conn
            .prepare_cached(sql)
            .map_err(|e| map_rusqlite_err("list_conversations_page.prepare", &e))?;
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(ConversationRow {
                conversation_id: row.get(0)?,
                group_id: row.get(1)?,
                generation: row.get(2)?,
                epoch: row.get(3)?,
                last_seq: row.get(4)?,
                sequencer_did: row.get(5)?,
                space_uri: row.get(6)?,
                title: row.get(7)?,
                unread_count: row.get(8)?,
                updated_at_ms: row.get(9)?,
            })
        };
        let rows = if let Some((updated_at_ms, conversation_id)) = before {
            stmt.query_map(
                rusqlite::params![updated_at_ms, conversation_id, cap],
                map_row,
            )
        } else {
            stmt.query_map(rusqlite::params![cap], map_row)
        }
        .map_err(|e| map_rusqlite_err("list_conversations_page.query", &e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("list_conversations_page.collect", &e))
    }

    fn has_conversation_erase_markers(&self, conversation_id: &str) -> Result<bool, MLSError> {
        let unsent_lo = format!("native.unsent:{conversation_id}:");
        let unsent_hi = format!("native.unsent:{conversation_id};");
        let deleted_lo = format!("native.deleted:{conversation_id}:");
        let deleted_hi = format!("native.deleted:{conversation_id};");
        self.conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM labyrinth_state \
                 WHERE (state_key >= ?1 AND state_key < ?2) \
                    OR (state_key >= ?3 AND state_key < ?4))",
            )
            .and_then(|mut stmt| {
                stmt.query_row(
                    rusqlite::params![unsent_lo, unsent_hi, deleted_lo, deleted_hi],
                    |row| row.get::<_, i64>(0),
                )
            })
            .map(|exists| exists != 0)
            .map_err(|e| map_rusqlite_err("has_conversation_erase_markers", &e))
    }

    pub fn list_messages(
        &self,
        conversation_id: &str,
        before_seq: Option<i64>,
        limit: usize,
    ) -> Result<Vec<MessageRow>, MLSError> {
        let cap = limit.min(500) as i64;
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(MessageRow {
                message_id: row.get(0)?,
                conversation_id: row.get(1)?,
                group_id: row.get(2)?,
                epoch: row.get(3)?,
                seq: row.get(4)?,
                sender_did: row.get(5)?,
                sender_device_id: row.get(6)?,
                plaintext_json: row.get(7)?,
                created_at_ms: row.get(8)?,
                is_own: row.get::<_, i64>(9)? != 0,
            })
        };
        let p6 = crate::planted::is_planted_bug_active(
            crate::planted::PlantedBug::P6OrderTimelineByEpochSeq,
        );
        let has_erase = self.has_conversation_erase_markers(conversation_id)?;
        if let Some(before) = before_seq {
            let sql = match (has_erase, p6) {
                (false, false) => LIST_MESSAGES_BEFORE_FAST_SEQ,
                (false, true) => LIST_MESSAGES_BEFORE_FAST_EPOCH_SEQ,
                (true, false) => &format!(
                    "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, \
                            sender_device_id, plaintext_json, created_at_ms, is_own \
                     FROM messages WHERE conversation_id = ?1 AND seq < ?2 \
                     AND {ERASED_ROW_FILTER} \
                     ORDER BY seq DESC LIMIT ?3"
                ),
                (true, true) => &format!(
                    "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, \
                            sender_device_id, plaintext_json, created_at_ms, is_own \
                     FROM messages WHERE conversation_id = ?1 AND seq < ?2 \
                     AND {ERASED_ROW_FILTER} \
                     ORDER BY epoch DESC, seq DESC LIMIT ?3"
                ),
            };
            let mut stmt = self
                .conn
                .prepare_cached(sql)
                .map_err(|e| map_rusqlite_err("list_messages.prepare", &e))?;
            let rows = stmt
                .query_map(rusqlite::params![conversation_id, before, cap], map_row)
                .map_err(|e| map_rusqlite_err("list_messages.query", &e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("list_messages.collect", &e))
        } else {
            let sql = match (has_erase, p6) {
                (false, false) => LIST_MESSAGES_FAST_SEQ,
                (false, true) => LIST_MESSAGES_FAST_EPOCH_SEQ,
                (true, false) => &format!(
                    "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, \
                            sender_device_id, plaintext_json, created_at_ms, is_own \
                     FROM messages WHERE conversation_id = ?1 \
                     AND {ERASED_ROW_FILTER} \
                     ORDER BY seq DESC LIMIT ?2"
                ),
                (true, true) => &format!(
                    "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, \
                            sender_device_id, plaintext_json, created_at_ms, is_own \
                     FROM messages WHERE conversation_id = ?1 \
                     AND {ERASED_ROW_FILTER} \
                     ORDER BY epoch DESC, seq DESC LIMIT ?2"
                ),
            };
            let mut stmt = self
                .conn
                .prepare_cached(sql)
                .map_err(|e| map_rusqlite_err("list_messages.prepare", &e))?;
            let rows = stmt
                .query_map(rusqlite::params![conversation_id, cap], map_row)
                .map_err(|e| map_rusqlite_err("list_messages.query", &e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("list_messages.collect", &e))
        }
    }

    /// Compatibility lookup for callers that only hold a message ID. A colliding ID has no
    /// unambiguous result. Conversation-bound operations use `get_conversation_message`.
    pub fn get_message(&self, message_id: &str) -> Result<Option<MessageRow>, MLSError> {
        let cid: Option<String> = self.conn.query_row(
            "SELECT conversation_id FROM messages WHERE message_id = ?1 GROUP BY message_id HAVING count(*) = 1",
            [message_id], |row| row.get(0),
        ).optional().map_err(|e| map_rusqlite_err("resolve unique message ID", &e))?;
        match cid {
            Some(cid) => self.get_conversation_message(&cid, message_id),
            None => Ok(None),
        }
    }

    pub fn get_conversation_message(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<Option<MessageRow>, MLSError> {
        self.conn
            .prepare_cached(
                "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, \
                        sender_device_id, plaintext_json, created_at_ms, is_own \
                 FROM messages WHERE conversation_id = ?1 AND message_id = ?2",
            )
            .and_then(|mut stmt| {
                stmt.query_row([conversation_id, message_id], |row| {
                    Ok(MessageRow {
                        message_id: row.get(0)?,
                        conversation_id: row.get(1)?,
                        group_id: row.get(2)?,
                        epoch: row.get(3)?,
                        seq: row.get(4)?,
                        sender_did: row.get(5)?,
                        sender_device_id: row.get(6)?,
                        plaintext_json: row.get(7)?,
                        created_at_ms: row.get(8)?,
                        is_own: row.get::<_, i64>(9)? != 0,
                    })
                })
                .optional()
            })
            .map_err(|e| map_rusqlite_err("get_message", &e))
    }

    pub fn get_request(&self, request_id: &str) -> Result<Option<RequestRow>, MLSError> {
        self.conn
            .prepare_cached(
                "SELECT request_id, conversation_id, sender_did, recipient_did, consent, \
                        first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                 FROM requests WHERE request_id = ?1",
            )
            .and_then(|mut stmt| {
                stmt.query_row([request_id], |row| {
                    Ok(RequestRow {
                        request_id: row.get(0)?,
                        conversation_id: row.get(1)?,
                        sender_did: row.get(2)?,
                        recipient_did: row.get(3)?,
                        consent: row.get(4)?,
                        first_message_id: row.get(5)?,
                        first_message_archived: row.get::<_, i64>(6)? != 0,
                        payload_json: row.get(7)?,
                        expires_at_ms: row.get(8)?,
                        updated_at_ms: row.get(9)?,
                    })
                })
                .optional()
            })
            .map_err(|e| map_rusqlite_err("get_request", &e))
    }

    pub fn list_requests(&self, consent_filter: Option<&str>) -> Result<Vec<RequestRow>, MLSError> {
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(RequestRow {
                request_id: row.get(0)?,
                conversation_id: row.get(1)?,
                sender_did: row.get(2)?,
                recipient_did: row.get(3)?,
                consent: row.get(4)?,
                first_message_id: row.get(5)?,
                first_message_archived: row.get::<_, i64>(6)? != 0,
                payload_json: row.get(7)?,
                expires_at_ms: row.get(8)?,
                updated_at_ms: row.get(9)?,
            })
        };
        if let Some(consent) = consent_filter {
            let matching_states: Option<&[&str]> = match consent {
                "pending" => Some(&[
                    "pending",
                    "incomingPending",
                    "outgoingPending",
                    "incoming_pending",
                    "outgoing_pending",
                ]),
                "incomingPending" | "incoming_pending" => {
                    Some(&["incomingPending", "incoming_pending"])
                }
                "outgoingPending" | "outgoing_pending" => {
                    Some(&["outgoingPending", "outgoing_pending"])
                }
                "declined" | "closed" => Some(&["declined", "closed"]),
                _ => None,
            };
            if let Some(states) = matching_states {
                let placeholders: Vec<String> =
                    (1..=states.len()).map(|i| format!("?{i}")).collect();
                let sql = format!(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, \
                            first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent IN ({}) ORDER BY updated_at_ms DESC, request_id ASC",
                    placeholders.join(", ")
                );
                let mut stmt = self
                    .conn
                    .prepare_cached(&sql)
                    .map_err(|e| map_rusqlite_err("list_requests.prepare", &e))?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(states.iter()), map_row)
                    .map_err(|e| map_rusqlite_err("list_requests.query", &e))?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(|e| map_rusqlite_err("list_requests.collect", &e))
            } else {
                let mut stmt = self
                    .conn
                    .prepare_cached(
                        "SELECT request_id, conversation_id, sender_did, recipient_did, consent, \
                                first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                         FROM requests WHERE consent = ?1 ORDER BY updated_at_ms DESC, request_id ASC",
                    )
                    .map_err(|e| map_rusqlite_err("list_requests.prepare", &e))?;
                let rows = stmt
                    .query_map([consent], map_row)
                    .map_err(|e| map_rusqlite_err("list_requests.query", &e))?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(|e| map_rusqlite_err("list_requests.collect", &e))
            }
        } else {
            let mut stmt = self
                .conn
                .prepare_cached(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, \
                            first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests ORDER BY updated_at_ms DESC, request_id ASC",
                )
                .map_err(|e| map_rusqlite_err("list_requests.prepare", &e))?;
            let rows = stmt
                .query_map([], map_row)
                .map_err(|e| map_rusqlite_err("list_requests.query", &e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("list_requests.collect", &e))
        }
    }

    pub fn get_group_metadata(
        &self,
        conversation_id: &str,
    ) -> Result<Option<GroupMetadataRow>, MLSError> {
        self.conn
            .prepare_cached(
                "SELECT conversation_id, metadata_version, epoch, title, description, \
                        avatar_setter_did, avatar_blob_cid, avatar_sym_key, avatar_sha256, \
                        avatar_mime_type, metadata_json, updated_at_ms \
                 FROM group_metadata_cache WHERE conversation_id = ?1",
            )
            .and_then(|mut stmt| {
                stmt.query_row([conversation_id], |row| {
                    Ok(GroupMetadataRow {
                        conversation_id: row.get(0)?,
                        metadata_version: row.get(1)?,
                        epoch: row.get(2)?,
                        title: row.get(3)?,
                        description: row.get(4)?,
                        avatar_setter_did: row.get(5)?,
                        avatar_blob_cid: row.get(6)?,
                        avatar_sym_key: row.get(7)?,
                        avatar_sha256: row.get(8)?,
                        avatar_mime_type: row.get(9)?,
                        metadata_json: row.get(10)?,
                        updated_at_ms: row.get(11)?,
                    })
                })
                .optional()
            })
            .map_err(|e| map_rusqlite_err("get_group_metadata", &e))
    }

    pub fn get_epoch_secret(
        &self,
        group_id_hex: &str,
        epoch: u64,
    ) -> Result<Option<Vec<u8>>, MLSError> {
        self.conn
            .prepare_cached(
                "SELECT secret_bytes FROM epoch_secrets WHERE group_id_hex = ?1 AND epoch = ?2",
            )
            .and_then(|mut stmt| {
                stmt.query_row(rusqlite::params![group_id_hex, epoch as i64], |row| {
                    row.get(0)
                })
                .optional()
            })
            .map_err(|e| map_rusqlite_err("get_epoch_secret", &e))
    }

    pub fn get_pending_op(&self, op_kind: &str, op_key: &str) -> Result<Option<String>, MLSError> {
        self.conn
            .prepare_cached(
                "SELECT payload_json FROM pending_ops WHERE op_kind = ?1 AND op_key = ?2 GROUP BY op_kind, op_key HAVING count(*) = 1",
            )
            .and_then(|mut stmt| {
                stmt.query_row(rusqlite::params![op_kind, op_key], |row| row.get(0))
                    .optional()
            })
            .map_err(|e| map_rusqlite_err("get_pending_op", &e))
    }

    pub fn list_pending_ops_by_kind(
        &self,
        op_kind: &str,
    ) -> Result<Vec<(String, String)>, MLSError> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT op_key, payload_json FROM pending_ops \
                 WHERE op_kind = ?1 ORDER BY created_at_ms ASC",
            )
            .map_err(|e| map_rusqlite_err("list_pending_ops_by_kind.prepare", &e))?;
        let rows = stmt
            .query_map([op_kind], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| map_rusqlite_err("list_pending_ops_by_kind.query", &e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("list_pending_ops_by_kind.collect", &e))
    }

    pub fn get_message_pending_op(
        &self,
        kind: &str,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<Option<String>, MLSError> {
        self.conn.query_row(
            "SELECT payload_json FROM pending_ops WHERE op_kind = ?1 AND message_conversation = ?2 AND op_key = ?3",
            [kind, conversation_id, message_id], |row| row.get(0),
        ).optional().map_err(|e| map_rusqlite_err("get_message_pending_op", &e))
    }

    pub fn list_mutation_journal_pending(&self) -> Result<Vec<MutationJournalRow>, MLSError> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT journal_id, op_type, epoch_seq, state_json, status, created_at_ms, updated_at_ms \
                 FROM mutation_journal WHERE status != 'completed' ORDER BY created_at_ms ASC",
            )
            .map_err(|e| map_rusqlite_err("list_mutation_journal_pending.prepare", &e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(MutationJournalRow {
                    journal_id: row.get(0)?,
                    op_type: row.get(1)?,
                    epoch_seq: row.get::<_, i64>(2)? as u64,
                    state_json: row.get(3)?,
                    status: row.get(4)?,
                    created_at_ms: row.get(5)?,
                    updated_at_ms: row.get(6)?,
                })
            })
            .map_err(|e| map_rusqlite_err("list_mutation_journal_pending.query", &e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("list_mutation_journal_pending.collect", &e))
    }

    pub fn get_routing_cache(&self, did: &str) -> Result<Option<RoutingCacheRow>, MLSError> {
        self.conn
            .prepare_cached(
                "SELECT did, home_ds_did, home_ds_endpoint, pds_endpoint, resolved_at_ms \
                 FROM routing_cache WHERE did = ?1",
            )
            .and_then(|mut stmt| {
                stmt.query_row([did], |row| {
                    Ok(RoutingCacheRow {
                        did: row.get(0)?,
                        home_ds_did: row.get(1)?,
                        home_ds_endpoint: row.get(2)?,
                        pds_endpoint: row.get(3)?,
                        resolved_at_ms: row.get(4)?,
                    })
                })
                .optional()
            })
            .map_err(|e| map_rusqlite_err("get_routing_cache", &e))
    }

    pub fn get_channel_delegation_lease(
        &self,
        member_did: &str,
        channel_space_uri: &str,
    ) -> Result<Option<ChannelDelegationLeaseRecord>, MLSError> {
        self.conn
            .prepare_cached(
                "SELECT member_did, channel_space_uri, group_did, last_verified_at_ms, \
                        lease_expires_at_ms, stale_allow_active, stale_grace_expires_at_ms, \
                        retry_after_until_ms, retry_after_seconds, outage_message, \
                        refresh_holder_id, refresh_slot_expires_at_ms, updated_at_ms \
                 FROM channel_delegation_leases \
                 WHERE member_did = ?1 AND channel_space_uri = ?2",
            )
            .and_then(|mut stmt| {
                stmt.query_row([member_did, channel_space_uri], map_delegation_lease_row)
                    .optional()
            })
            .map_err(|e| map_rusqlite_err("get_channel_delegation_lease", &e))
    }

    pub fn list_channel_delegation_leases(
        &self,
        member_did: &str,
    ) -> Result<Vec<ChannelDelegationLeaseRecord>, MLSError> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT member_did, channel_space_uri, group_did, last_verified_at_ms, \
                        lease_expires_at_ms, stale_allow_active, stale_grace_expires_at_ms, \
                        retry_after_until_ms, retry_after_seconds, outage_message, \
                        refresh_holder_id, refresh_slot_expires_at_ms, updated_at_ms \
                 FROM channel_delegation_leases \
                 WHERE member_did = ?1 \
                 ORDER BY updated_at_ms DESC, channel_space_uri ASC",
            )
            .map_err(|e| map_rusqlite_err("list_channel_delegation_leases.prepare", &e))?;
        let rows = stmt
            .query_map([member_did], map_delegation_lease_row)
            .map_err(|e| map_rusqlite_err("list_channel_delegation_leases.query", &e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("list_channel_delegation_leases.collect", &e))
    }

    pub fn get_labyrinth_state(&self, state_key: &str) -> Result<Option<Vec<u8>>, MLSError> {
        self.conn
            .prepare_cached("SELECT value_bytes FROM labyrinth_state WHERE state_key = ?1")
            .and_then(|mut stmt| stmt.query_row([state_key], |row| row.get(0)).optional())
            .map_err(|e| map_rusqlite_err("get_labyrinth_state", &e))
    }

    pub fn list_labyrinth_queue(
        &self,
        conversation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<LabyrinthQueueRow>, MLSError> {
        let cap = limit.min(500) as i64;
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(LabyrinthQueueRow {
                item_id: row.get(0)?,
                conversation_id: row.get(1)?,
                group_id_hex: row.get(2)?,
                seq: row.get(3)?,
                payload_bytes: row.get(4)?,
                created_at_ms: row.get(5)?,
            })
        };
        if let Some(cid) = conversation_id {
            let mut stmt = self
                .conn
                .prepare_cached(
                    "SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
                     FROM labyrinth_queue WHERE conversation_id = ?1 ORDER BY seq ASC, item_id ASC LIMIT ?2",
                )
                .map_err(|e| map_rusqlite_err("list_labyrinth_queue.prepare", &e))?;
            let rows = stmt
                .query_map(rusqlite::params![cid, cap], map_row)
                .map_err(|e| map_rusqlite_err("list_labyrinth_queue.query", &e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("list_labyrinth_queue.collect", &e))
        } else {
            let mut stmt = self
                .conn
                .prepare_cached(
                    "SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
                     FROM labyrinth_queue ORDER BY created_at_ms ASC, seq ASC, item_id ASC LIMIT ?1",
                )
                .map_err(|e| map_rusqlite_err("list_labyrinth_queue.prepare", &e))?;
            let rows = stmt
                .query_map([cap], map_row)
                .map_err(|e| map_rusqlite_err("list_labyrinth_queue.query", &e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("list_labyrinth_queue.collect", &e))
        }
    }

    /// The next queued rows of one conversation behind `after`, a row's `(seq, item_id)`.
    pub fn list_labyrinth_queue_after(
        &self,
        conversation_id: &str,
        after: Option<&(i64, String)>,
        limit: usize,
    ) -> Result<Vec<LabyrinthQueueRow>, MLSError> {
        let Some((seq, item_id)) = after else {
            return self.list_labyrinth_queue(Some(conversation_id), limit);
        };
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
                 FROM labyrinth_queue WHERE conversation_id = ?1 AND (seq, item_id) > (?2, ?3) \
                 ORDER BY seq ASC, item_id ASC LIMIT ?4",
            )
            .map_err(|e| map_rusqlite_err("list_labyrinth_queue_after.prepare", &e))?;
        let rows = stmt
            .query_map(
                rusqlite::params![conversation_id, seq, item_id, limit.min(500) as i64],
                |row| {
                    Ok(LabyrinthQueueRow {
                        item_id: row.get(0)?,
                        conversation_id: row.get(1)?,
                        group_id_hex: row.get(2)?,
                        seq: row.get(3)?,
                        payload_bytes: row.get(4)?,
                        created_at_ms: row.get(5)?,
                    })
                },
            )
            .map_err(|e| map_rusqlite_err("list_labyrinth_queue_after.query", &e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("list_labyrinth_queue_after.collect", &e))
    }

    /// Return distinct pending `conversation_id`s in oldest-first order so transient
    /// errors on one conversation Space never head-of-line block healthy conversations.
    pub fn list_labyrinth_queue_conversations(&self) -> Result<Vec<String>, MLSError> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT conversation_id FROM labyrinth_queue \
                 GROUP BY conversation_id \
                 ORDER BY MIN(created_at_ms) ASC, conversation_id ASC",
            )
            .map_err(|e| map_rusqlite_err("list_labyrinth_queue_conversations.prepare", &e))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| map_rusqlite_err("list_labyrinth_queue_conversations.query", &e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_rusqlite_err("list_labyrinth_queue_conversations.collect", &e))
    }
}

/// Read-write atomic SQLite transaction over [`MlsAccountDb`].
pub struct SqlTx<'a> {
    read: SqlReadTx<'a>,
}

impl<'a> Deref for SqlTx<'a> {
    type Target = SqlReadTx<'a>;

    fn deref(&self) -> &Self::Target {
        &self.read
    }
}

impl<'a> SqlTx<'a> {
    /// Construct an `OpenMlsProvider` backed by `openmls_kv` inside this active transaction.
    pub fn openmls_provider(&self) -> OpenMlsKvProvider<RusqliteKvBackend<'a>> {
        OpenMlsKvProvider::new(self.openmls_storage()).expect("LibcruxCrypto initialization")
    }

    pub fn openmls_storage(&self) -> OpenMlsKvStorage<RusqliteKvBackend<'a>> {
        let backend = RusqliteKvBackend(self.read.conn);
        if let Some(sync_kc) = &self.read.sync_keychain {
            return OpenMlsKvStorage::with_sync_keychain(backend, Arc::clone(sync_kc));
        }
        match &self.read.keychain {
            Some(kc) => OpenMlsKvStorage::with_keychain(backend, Arc::clone(kc)),
            None => OpenMlsKvStorage::new(backend),
        }
    }

    pub fn put_account_meta(
        &self,
        key: &str,
        value_json: &str,
        updated_at_ms: i64,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO account_meta (key, value_json, updated_at_ms) VALUES (?1, ?2, ?3)",
            )
            .and_then(|mut stmt| stmt.execute(rusqlite::params![key, value_json, updated_at_ms]))
            .map_err(|e| map_rusqlite_err("put_account_meta", &e))?;
        Ok(())
    }

    pub fn delete_account_meta(&self, key: &str) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached("DELETE FROM account_meta WHERE key = ?1")
            .and_then(|mut stmt| stmt.execute([key]))
            .map_err(|e| map_rusqlite_err("delete_account_meta", &e))?;
        Ok(())
    }

    pub fn upsert_conversation(&self, row: &ConversationRow) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT INTO conversations (\
                    conversation_id, group_id, generation, epoch, last_seq, \
                    sequencer_did, space_uri, title, unread_count, updated_at_ms\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
                 ON CONFLICT(conversation_id) DO UPDATE SET \
                    group_id = excluded.group_id, \
                    generation = excluded.generation, \
                    epoch = excluded.epoch, \
                    last_seq = MAX(conversations.last_seq, excluded.last_seq), \
                    sequencer_did = excluded.sequencer_did, \
                    space_uri = COALESCE(excluded.space_uri, conversations.space_uri), \
                    title = COALESCE(excluded.title, conversations.title), \
                    unread_count = excluded.unread_count, \
                    updated_at_ms = excluded.updated_at_ms",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    row.conversation_id,
                    row.group_id,
                    row.generation,
                    row.epoch,
                    row.last_seq,
                    row.sequencer_did,
                    row.space_uri,
                    row.title,
                    row.unread_count,
                    row.updated_at_ms,
                ])
            })
            .map_err(|e| map_rusqlite_err("upsert_conversation", &e))?;
        Ok(())
    }

    pub fn delete_conversation(&self, conversation_id: &str) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached("DELETE FROM conversations WHERE conversation_id = ?1")
            .and_then(|mut stmt| stmt.execute([conversation_id]))
            .map_err(|e| map_rusqlite_err("delete_conversation", &e))?;
        Ok(())
    }

    /// Persist `(coordinator_did, peer_home_ds_did)` immutably for `(conversation_id, generation)`.
    ///
    /// Once pinned for a `(conversation_id, generation)`, a conflicting `coordinator_did` or
    /// non-empty `peer_home_ds_did` is refused with `MLSError::Cryptography` so live declaration
    /// migrations can never split an active 1:1 generation.
    pub fn pin_pair_coordinator_immutable(
        &self,
        pin: &PairCoordinatorPin,
    ) -> Result<PairCoordinatorPin, MLSError> {
        let coordinator = pin.coordinator_did.trim();
        if coordinator.is_empty() {
            return Err(MLSError::invalid_input(
                "pair coordinator pin requires non-empty coordinator_did",
            ));
        }
        let peer_home = pin.peer_home_ds_did.trim();
        let key = SqlReadTx::pair_coordinator_pin_key(&pin.conversation_id, pin.generation);
        if let Some(mut existing) = self
            .read
            .get_pair_coordinator_pin(&pin.conversation_id, pin.generation)?
        {
            if existing.coordinator_did != coordinator {
                return Err(MLSError::Cryptography(format!(
                    "immutable pair coordinator pin conflict for ({}, gen={}): pinned `{}` != `{coordinator}`",
                    pin.conversation_id, pin.generation, existing.coordinator_did
                )));
            }
            if !existing.peer_home_ds_did.is_empty()
                && !peer_home.is_empty()
                && existing.peer_home_ds_did != peer_home
            {
                return Err(MLSError::Cryptography(format!(
                    "immutable peer home DS pin conflict for ({}, gen={}): pinned `{}` != `{peer_home}`",
                    pin.conversation_id, pin.generation, existing.peer_home_ds_did
                )));
            }
            if existing.peer_home_ds_did.is_empty() && !peer_home.is_empty() {
                existing.peer_home_ds_did = peer_home.to_owned();
                if existing.peer_did.is_none() {
                    existing.peer_did = pin.peer_did.clone();
                }
                let encoded = serde_json::to_string(&existing)
                    .map_err(|e| MLSError::Internal(format!("encode pair coordinator pin: {e}")))?;
                self.put_account_meta(&key, &encoded, pin.pinned_at_ms)?;
                self.sync_conversation_peer_home_ds(
                    &existing.conversation_id,
                    existing.generation,
                    &existing.peer_home_ds_did,
                )?;
            }
            return Ok(existing);
        }
        let normalized = PairCoordinatorPin {
            conversation_id: pin.conversation_id.clone(),
            generation: pin.generation,
            coordinator_did: coordinator.to_owned(),
            peer_home_ds_did: peer_home.to_owned(),
            peer_did: pin.peer_did.clone(),
            pinned_at_ms: pin.pinned_at_ms,
        };
        let encoded = serde_json::to_string(&normalized)
            .map_err(|e| MLSError::Internal(format!("encode pair coordinator pin: {e}")))?;
        self.put_account_meta(&key, &encoded, normalized.pinned_at_ms)?;
        if !normalized.peer_home_ds_did.is_empty() {
            self.sync_conversation_peer_home_ds(
                &normalized.conversation_id,
                normalized.generation,
                &normalized.peer_home_ds_did,
            )?;
        }
        Ok(normalized)
    }

    /// Update a 1:1 pair coordinator pin for `(conversation_id, generation)` ONLY after
    /// cryptographically verifying an admin-signed sequencer migration or deterministic
    /// equal-`(generation, sequencer_term)` equivocation tie-break (`P2-5a`).
    ///
    /// Preserves any previously pinned `peer_home_ds_did` / `peer_did` when the incoming
    /// record leaves them empty. Ordinary callers MUST continue using
    /// [`Self::pin_pair_coordinator_immutable`].
    pub(crate) fn supersede_pair_coordinator_pin_for_verified_migration(
        &self,
        pin: &PairCoordinatorPin,
    ) -> Result<PairCoordinatorPin, MLSError> {
        let coordinator = pin.coordinator_did.trim();
        if coordinator.is_empty() {
            return Err(MLSError::invalid_input(
                "verified migration pair coordinator pin requires non-empty coordinator_did",
            ));
        }
        let existing = self
            .read
            .get_pair_coordinator_pin(&pin.conversation_id, pin.generation)?;
        let peer_home = if !pin.peer_home_ds_did.trim().is_empty() {
            pin.peer_home_ds_did.trim().to_owned()
        } else {
            existing
                .as_ref()
                .map(|p| p.peer_home_ds_did.clone())
                .unwrap_or_default()
        };
        let peer_did = pin
            .peer_did
            .clone()
            .or_else(|| existing.and_then(|p| p.peer_did));
        let normalized = PairCoordinatorPin {
            conversation_id: pin.conversation_id.clone(),
            generation: pin.generation,
            coordinator_did: coordinator.to_owned(),
            peer_home_ds_did: peer_home,
            peer_did,
            pinned_at_ms: pin.pinned_at_ms,
        };
        let key = SqlReadTx::pair_coordinator_pin_key(&pin.conversation_id, pin.generation);
        let encoded = serde_json::to_string(&normalized)
            .map_err(|e| MLSError::Internal(format!("encode pair coordinator pin: {e}")))?;
        self.put_account_meta(&key, &encoded, normalized.pinned_at_ms)?;
        if !normalized.peer_home_ds_did.is_empty() {
            self.sync_conversation_peer_home_ds(
                &normalized.conversation_id,
                normalized.generation,
                &normalized.peer_home_ds_did,
            )?;
        }
        Ok(normalized)
    }

    fn sync_conversation_peer_home_ds(
        &self,
        conversation_id: &str,
        generation: i64,
        peer_home_ds_did: &str,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "UPDATE conversations SET peer_home_ds_did = ?2 \
                 WHERE conversation_id = ?1 AND generation = ?3 \
                   AND (peer_home_ds_did IS NULL OR peer_home_ds_did = '')",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    conversation_id,
                    peer_home_ds_did,
                    generation
                ])
            })
            .map_err(|e| map_rusqlite_err("sync_conversation_peer_home_ds", &e))?;
        Ok(())
    }

    pub fn insert_message(&self, row: &MessageRow) -> Result<(), MLSError> {
        self.insert_message_with_commitment(row, None, None)
    }

    pub fn insert_message_with_commitment(
        &self,
        row: &MessageRow,
        archive_commitment: Option<&[u8]>,
        receipt_json: Option<&str>,
    ) -> Result<(), MLSError> {
        let is_displayable = crate::messaging::receive::classify_canonical_message_body(
            row.plaintext_json.as_bytes(),
        )
        .map(|parsed| parsed.is_displayable)?;
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO messages (\
                    message_id, conversation_id, group_id, epoch, seq, \
                    sender_did, sender_device_id, plaintext_json, \
                    archive_commitment, receipt_json, created_at_ms, is_own, is_displayable\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    row.message_id,
                    row.conversation_id,
                    row.group_id,
                    row.epoch,
                    row.seq,
                    row.sender_did,
                    row.sender_device_id,
                    row.plaintext_json,
                    archive_commitment,
                    receipt_json,
                    row.created_at_ms,
                    i64::from(row.is_own),
                    i64::from(is_displayable),
                ])
            })
            .map_err(|e| map_rusqlite_err("insert_message", &e))?;
        Ok(())
    }

    /// Purge all locally stored messages from `sender_did` (`I13` `accountDeleted` compliance).
    pub fn purge_messages_from_sender(
        &self,
        conversation_id: Option<&str>,
        sender_did: &str,
    ) -> Result<usize, MLSError> {
        if let Some(cid) = conversation_id {
            self.read
                .conn
                .prepare_cached(
                    "DELETE FROM messages WHERE conversation_id = ?1 AND sender_did = ?2",
                )
                .and_then(|mut stmt| stmt.execute(rusqlite::params![cid, sender_did]))
                .map_err(|e| map_rusqlite_err("purge_messages_from_sender(convo)", &e))
        } else {
            self.read
                .conn
                .prepare_cached("DELETE FROM messages WHERE sender_did = ?1")
                .and_then(|mut stmt| stmt.execute([sender_did]))
                .map_err(|e| map_rusqlite_err("purge_messages_from_sender(all)", &e))
        }
    }

    pub fn upsert_request(&self, row: &RequestRow) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO requests (\
                    request_id, conversation_id, sender_did, recipient_did, consent, \
                    first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    row.request_id,
                    row.conversation_id,
                    row.sender_did,
                    row.recipient_did,
                    row.consent,
                    row.first_message_id,
                    i64::from(row.first_message_archived),
                    row.payload_json,
                    row.expires_at_ms,
                    row.updated_at_ms,
                ])
            })
            .map_err(|e| map_rusqlite_err("upsert_request", &e))?;
        Ok(())
    }

    pub fn mark_request_first_message_archived(
        &self,
        request_id: &str,
        updated_at_ms: i64,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "UPDATE requests SET first_message_archived = 1, updated_at_ms = ?2 WHERE request_id = ?1",
            )
            .and_then(|mut stmt| stmt.execute(rusqlite::params![request_id, updated_at_ms]))
            .map_err(|e| map_rusqlite_err("mark_request_first_message_archived", &e))?;
        Ok(())
    }

    pub fn upsert_group_metadata(&self, row: &GroupMetadataRow) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO group_metadata_cache (\
                    conversation_id, metadata_version, epoch, title, description, \
                    avatar_setter_did, avatar_blob_cid, avatar_sym_key, avatar_sha256, \
                    avatar_mime_type, metadata_json, updated_at_ms\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    row.conversation_id,
                    row.metadata_version,
                    row.epoch,
                    row.title,
                    row.description,
                    row.avatar_setter_did,
                    row.avatar_blob_cid,
                    row.avatar_sym_key,
                    row.avatar_sha256,
                    row.avatar_mime_type,
                    row.metadata_json,
                    row.updated_at_ms,
                ])
            })
            .map_err(|e| map_rusqlite_err("upsert_group_metadata", &e))?;
        Ok(())
    }

    pub fn put_epoch_secret(
        &self,
        group_id_hex: &str,
        epoch: u64,
        secret_bytes: &[u8],
        created_at_ms: i64,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO epoch_secrets (group_id_hex, epoch, secret_bytes, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    group_id_hex,
                    epoch as i64,
                    secret_bytes,
                    created_at_ms
                ])
            })
            .map_err(|e| map_rusqlite_err("put_epoch_secret", &e))?;
        Ok(())
    }

    pub fn delete_epoch_secret(&self, group_id_hex: &str, epoch: u64) -> Result<bool, MLSError> {
        let changed = self
            .read
            .conn
            .prepare_cached("DELETE FROM epoch_secrets WHERE group_id_hex = ?1 AND epoch = ?2")
            .and_then(|mut stmt| stmt.execute(rusqlite::params![group_id_hex, epoch as i64]))
            .map_err(|e| map_rusqlite_err("delete_epoch_secret", &e))?;
        Ok(changed > 0)
    }

    pub fn delete_epoch_secrets_before(
        &self,
        group_id_hex: &str,
        cutoff_epoch: u64,
    ) -> Result<u32, MLSError> {
        let deleted = self
            .read
            .conn
            .prepare_cached("DELETE FROM epoch_secrets WHERE group_id_hex = ?1 AND epoch < ?2")
            .and_then(|mut stmt| stmt.execute(rusqlite::params![group_id_hex, cutoff_epoch as i64]))
            .map_err(|e| map_rusqlite_err("delete_epoch_secrets_before", &e))?;
        Ok(deleted as u32)
    }

    pub fn put_sequencer_receipt(
        &self,
        conversation_id: &str,
        epoch: i64,
        seq: i64,
        entry_id: &str,
        receipt_json: &str,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO sequencer_receipts \
                 (conversation_id, epoch, seq, entry_id, receipt_json) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    conversation_id,
                    epoch,
                    seq,
                    entry_id,
                    receipt_json
                ])
            })
            .map_err(|e| map_rusqlite_err("put_sequencer_receipt", &e))?;
        Ok(())
    }

    pub fn clear_sequencer_receipts(&self, conversation_id: &str) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached("DELETE FROM sequencer_receipts WHERE conversation_id = ?1")
            .and_then(|mut stmt| stmt.execute([conversation_id]))
            .map_err(|e| map_rusqlite_err("clear_sequencer_receipts", &e))?;
        Ok(())
    }

    pub fn put_pending_op(
        &self,
        op_kind: &str,
        op_key: &str,
        payload_json: &str,
        created_at_ms: i64,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO pending_ops (op_kind, op_key, payload_json, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    op_kind,
                    op_key,
                    payload_json,
                    created_at_ms
                ])
            })
            .map_err(|e| map_rusqlite_err("put_pending_op", &e))?;
        Ok(())
    }

    pub fn compare_exchange_pending_op(
        &self,
        op_kind: &str,
        op_key: &str,
        expected_payload: Option<&str>,
        payload_json: &str,
        created_at_ms: i64,
    ) -> Result<bool, MLSError> {
        let changed = match expected_payload {
            Some(expected) => self
                .read
                .conn
                .prepare_cached(
                    "UPDATE pending_ops SET payload_json = ?1, created_at_ms = ?2 \
                     WHERE op_kind = ?3 AND op_key = ?4 AND payload_json = ?5",
                )
                .and_then(|mut stmt| {
                    stmt.execute(rusqlite::params![
                        payload_json,
                        created_at_ms,
                        op_kind,
                        op_key,
                        expected
                    ])
                }),
            None => self
                .read
                .conn
                .prepare_cached(
                    "INSERT INTO pending_ops (op_kind, op_key, payload_json, created_at_ms) \
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT(op_kind, op_key, message_conversation) DO NOTHING",
                )
                .and_then(|mut stmt| {
                    stmt.execute(rusqlite::params![
                        op_kind,
                        op_key,
                        payload_json,
                        created_at_ms
                    ])
                }),
        }
        .map_err(|e| map_rusqlite_err("compare_exchange_pending_op", &e))?;
        Ok(changed == 1)
    }

    pub fn delete_pending_op_if_payload(
        &self,
        op_kind: &str,
        op_key: &str,
        expected_payload: &str,
    ) -> Result<bool, MLSError> {
        self.read
            .conn
            .prepare_cached(
                "DELETE FROM pending_ops \
                 WHERE op_kind = ?1 AND op_key = ?2 AND payload_json = ?3",
            )
            .and_then(|mut stmt| stmt.execute(rusqlite::params![op_kind, op_key, expected_payload]))
            .map(|changed| changed == 1)
            .map_err(|e| map_rusqlite_err("delete_pending_op_if_payload", &e))
    }

    pub fn delete_pending_op(&self, op_kind: &str, op_key: &str) -> Result<usize, MLSError> {
        self.read
            .conn
            .prepare_cached(
                "DELETE FROM pending_ops WHERE op_kind = ?1 AND op_key = ?2 AND
                 (SELECT count(*) FROM pending_ops WHERE op_kind = ?1 AND op_key = ?2) = 1",
            )
            .and_then(|mut stmt| stmt.execute(rusqlite::params![op_kind, op_key]))
            .map_err(|e| map_rusqlite_err("delete_pending_op", &e))
    }

    pub fn delete_message_pending_op(
        &self,
        kind: &str,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<usize, MLSError> {
        self.read.conn.execute(
            "DELETE FROM pending_ops WHERE op_kind = ?1 AND message_conversation = ?2 AND op_key = ?3",
            [kind, conversation_id, message_id],
        ).map_err(|e| map_rusqlite_err("delete_message_pending_op", &e))
    }

    pub fn upsert_mutation_journal(&self, row: &MutationJournalRow) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO mutation_journal \
                 (journal_id, op_type, epoch_seq, state_json, status, created_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    row.journal_id,
                    row.op_type,
                    row.epoch_seq as i64,
                    row.state_json,
                    row.status,
                    row.created_at_ms,
                    row.updated_at_ms,
                ])
            })
            .map_err(|e| map_rusqlite_err("upsert_mutation_journal", &e))?;
        Ok(())
    }

    pub fn delete_mutation_journal(&self, journal_id: &str) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached("DELETE FROM mutation_journal WHERE journal_id = ?1")
            .and_then(|mut stmt| stmt.execute([journal_id]))
            .map_err(|e| map_rusqlite_err("delete_mutation_journal", &e))?;
        Ok(())
    }

    pub fn upsert_routing_cache(&self, row: &RoutingCacheRow) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO routing_cache \
                 (did, home_ds_did, home_ds_endpoint, pds_endpoint, resolved_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    row.did,
                    row.home_ds_did,
                    row.home_ds_endpoint,
                    row.pds_endpoint,
                    row.resolved_at_ms,
                ])
            })
            .map_err(|e| map_rusqlite_err("upsert_routing_cache", &e))?;
        Ok(())
    }

    pub fn upsert_channel_delegation_lease(
        &self,
        row: &ChannelDelegationLeaseRecord,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO channel_delegation_leases ( \
                     member_did, channel_space_uri, group_did, last_verified_at_ms, \
                     lease_expires_at_ms, stale_allow_active, stale_grace_expires_at_ms, \
                     retry_after_until_ms, retry_after_seconds, outage_message, \
                     refresh_holder_id, refresh_slot_expires_at_ms, updated_at_ms \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    row.member_did,
                    row.channel_space_uri,
                    row.group_did,
                    row.last_verified_at_ms,
                    row.lease_expires_at_ms,
                    i64::from(row.stale_allow_active),
                    row.stale_grace_expires_at_ms,
                    row.retry_after_until_ms,
                    row.retry_after_seconds.map(|s| s as i64),
                    row.outage_message,
                    row.refresh_holder_id,
                    row.refresh_slot_expires_at_ms,
                    row.updated_at_ms,
                ])
            })
            .map_err(|e| map_rusqlite_err("upsert_channel_delegation_lease", &e))?;
        Ok(())
    }

    pub fn delete_channel_delegation_lease(
        &self,
        member_did: &str,
        channel_space_uri: &str,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "DELETE FROM channel_delegation_leases \
                 WHERE member_did = ?1 AND channel_space_uri = ?2",
            )
            .and_then(|mut stmt| stmt.execute([member_did, channel_space_uri]))
            .map_err(|e| map_rusqlite_err("delete_channel_delegation_lease", &e))?;
        Ok(())
    }

    /// Atomically acquire (inside SQLCipher `BEGIN IMMEDIATE`) the per-`(member_did, channel_space_uri)`
    /// cold-cache delegation refresh slot for cross-process coordination (e.g. main iOS app +
    /// iOS Share Extension over shared App Group SQLCipher WAL).
    pub fn try_acquire_delegation_refresh_slot(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        holder_id: &str,
        now_ms: i64,
        slot_ttl_ms: i64,
    ) -> Result<DelegationRefreshSlotAcquisition, MLSError> {
        let existing = self
            .read
            .get_channel_delegation_lease(member_did, channel_space_uri)?;
        let decision =
            evaluate_delegation_refresh_slot(existing.as_ref(), holder_id, now_ms, slot_ttl_ms);
        if decision.acquired {
            let mut next = existing.unwrap_or_else(|| ChannelDelegationLeaseRecord {
                member_did: member_did.to_owned(),
                channel_space_uri: channel_space_uri.to_owned(),
                group_did: group_did.to_owned(),
                last_verified_at_ms: 0,
                lease_expires_at_ms: 0,
                stale_allow_active: false,
                stale_grace_expires_at_ms: None,
                retry_after_until_ms: None,
                retry_after_seconds: None,
                outage_message: None,
                refresh_holder_id: None,
                refresh_slot_expires_at_ms: None,
                updated_at_ms: now_ms,
            });
            next.group_did = group_did.to_owned();
            next.refresh_holder_id = Some(decision.holder_id.clone());
            next.refresh_slot_expires_at_ms = Some(decision.slot_expires_at_ms);
            next.updated_at_ms = now_ms;
            self.upsert_channel_delegation_lease(&next)?;
        }
        Ok(decision)
    }

    /// Release a previously acquired delegation refresh slot if still held by `holder_id`.
    pub fn release_delegation_refresh_slot(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        holder_id: &str,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let Some(mut row) = self
            .read
            .get_channel_delegation_lease(member_did, channel_space_uri)?
        else {
            return Ok(());
        };
        if row.refresh_holder_id.as_deref() == Some(holder_id) {
            row.refresh_holder_id = None;
            row.refresh_slot_expires_at_ms = None;
            row.updated_at_ms = now_ms;
            self.upsert_channel_delegation_lease(&row)?;
        }
        Ok(())
    }

    /// Record a freshly verified OD-1C delegation lease (`~4.5m` proactive hint), clearing any
    /// stale-allow outage banner, `429 Retry-After` backoff, and active refresh slot.
    pub fn record_delegation_lease(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        now_ms: i64,
        lease_ttl_ms: Option<i64>,
    ) -> Result<ChannelDelegationLeaseRecord, MLSError> {
        let ttl = lease_ttl_ms
            .unwrap_or(OD1C_PROACTIVE_LEASE_TTL_MS)
            .max(1_000);
        let row = ChannelDelegationLeaseRecord {
            member_did: member_did.to_owned(),
            channel_space_uri: channel_space_uri.to_owned(),
            group_did: group_did.to_owned(),
            last_verified_at_ms: now_ms,
            lease_expires_at_ms: now_ms.saturating_add(ttl),
            stale_allow_active: false,
            stale_grace_expires_at_ms: None,
            retry_after_until_ms: None,
            retry_after_seconds: None,
            outage_message: None,
            refresh_holder_id: None,
            refresh_slot_expires_at_ms: None,
            updated_at_ms: now_ms,
        };
        self.upsert_channel_delegation_lease(&row)?;
        Ok(row)
    }

    /// Record a Policy B stale-allow outage response on `sendMessage` (without extending the
    /// positive proactive lease).
    pub fn record_channel_auth_stale_allow(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        now_ms: i64,
        message: Option<&str>,
    ) -> Result<ChannelDelegationLeaseRecord, MLSError> {
        let existing = self
            .read
            .get_channel_delegation_lease(member_did, channel_space_uri)?;
        let last_verified = existing
            .as_ref()
            .map(|r| r.last_verified_at_ms)
            .unwrap_or(0);
        let grace_expires_at = existing
            .as_ref()
            .filter(|r| r.stale_allow_active)
            .and_then(|r| r.stale_grace_expires_at_ms)
            .unwrap_or_else(|| compute_stale_grace_expires_at(last_verified, now_ms));
        let row = ChannelDelegationLeaseRecord {
            member_did: member_did.to_owned(),
            channel_space_uri: channel_space_uri.to_owned(),
            group_did: group_did.to_owned(),
            last_verified_at_ms: last_verified,
            lease_expires_at_ms: existing
                .as_ref()
                .map(|r| r.lease_expires_at_ms)
                .unwrap_or(0),
            stale_allow_active: true,
            stale_grace_expires_at_ms: Some(grace_expires_at),
            retry_after_until_ms: None,
            retry_after_seconds: None,
            outage_message: Some(
                message
                    .unwrap_or(CHANNEL_AUTH_OUTAGE_BANNER_DEFAULT_MESSAGE)
                    .to_owned(),
            ),
            refresh_holder_id: None,
            refresh_slot_expires_at_ms: None,
            updated_at_ms: now_ms,
        };
        self.upsert_channel_delegation_lease(&row)?;
        Ok(row)
    }

    /// Clear an active stale-allow outage banner after a healthy non-stale-allow response.
    pub fn clear_channel_auth_outage_if_active(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let Some(mut row) = self
            .read
            .get_channel_delegation_lease(member_did, channel_space_uri)?
        else {
            return Ok(());
        };
        if row.stale_allow_active
            || row.stale_grace_expires_at_ms.is_some()
            || row.retry_after_until_ms.is_some()
        {
            row.stale_allow_active = false;
            row.stale_grace_expires_at_ms = None;
            row.retry_after_until_ms = None;
            row.retry_after_seconds = None;
            row.outage_message = None;
            row.updated_at_ms = now_ms;
            self.upsert_channel_delegation_lease(&row)?;
        }
        Ok(())
    }

    /// Record a `429 RateLimitExceeded` / `RateLimited` backoff respecting `Retry-After`
    /// (NEVER activates stale-allow!).
    pub fn record_channel_auth_rate_limited(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        now_ms: i64,
        retry_after_secs: u64,
    ) -> Result<ChannelDelegationLeaseRecord, MLSError> {
        let clamped_secs = retry_after_secs.max(1);
        let existing = self
            .read
            .get_channel_delegation_lease(member_did, channel_space_uri)?;
        let row = ChannelDelegationLeaseRecord {
            member_did: member_did.to_owned(),
            channel_space_uri: channel_space_uri.to_owned(),
            group_did: group_did.to_owned(),
            last_verified_at_ms: existing
                .as_ref()
                .map(|r| r.last_verified_at_ms)
                .unwrap_or(0),
            lease_expires_at_ms: 0,
            stale_allow_active: false,
            stale_grace_expires_at_ms: None,
            retry_after_until_ms: Some(
                now_ms.saturating_add((clamped_secs as i64).saturating_mul(1_000)),
            ),
            retry_after_seconds: Some(clamped_secs),
            outage_message: None,
            refresh_holder_id: None,
            refresh_slot_expires_at_ms: None,
            updated_at_ms: now_ms,
        };
        self.upsert_channel_delegation_lease(&row)?;
        Ok(row)
    }

    /// Invalidate a local proactive lease on `ChannelAuthorizationRequired`,
    /// `ChannelAccessDenied`, or `DelegationTokenRejected`.
    pub fn invalidate_channel_delegation_lease(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let existing = self
            .read
            .get_channel_delegation_lease(member_did, channel_space_uri)?;
        let row = ChannelDelegationLeaseRecord {
            member_did: member_did.to_owned(),
            channel_space_uri: channel_space_uri.to_owned(),
            group_did: existing
                .as_ref()
                .map(|r| r.group_did.clone())
                .unwrap_or_else(|| group_did.to_owned()),
            last_verified_at_ms: existing
                .as_ref()
                .map(|r| r.last_verified_at_ms)
                .unwrap_or(0),
            lease_expires_at_ms: 0,
            stale_allow_active: false,
            stale_grace_expires_at_ms: None,
            retry_after_until_ms: None,
            retry_after_seconds: None,
            outage_message: None,
            refresh_holder_id: None,
            refresh_slot_expires_at_ms: None,
            updated_at_ms: now_ms,
        };
        self.upsert_channel_delegation_lease(&row)
    }

    pub fn put_labyrinth_state(
        &self,
        state_key: &str,
        value_bytes: &[u8],
        updated_at_ms: i64,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO labyrinth_state (state_key, value_bytes, updated_at_ms) \
                 VALUES (?1, ?2, ?3)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![state_key, value_bytes, updated_at_ms])
            })
            .map_err(|e| map_rusqlite_err("put_labyrinth_state", &e))?;
        Ok(())
    }

    pub fn enqueue_labyrinth_item(&self, row: &LabyrinthQueueRow) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "INSERT OR REPLACE INTO labyrinth_queue \
                 (item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    row.item_id,
                    row.conversation_id,
                    row.group_id_hex,
                    row.seq,
                    row.payload_bytes,
                    row.created_at_ms,
                ])
            })
            .map_err(|e| map_rusqlite_err("enqueue_labyrinth_item", &e))?;
        Ok(())
    }

    pub fn dequeue_labyrinth_item(&self, item_id: &str) -> Result<(), MLSError> {
        self.read
            .conn
            .prepare_cached(
                "DELETE FROM labyrinth_queue WHERE item_id = ?1 AND
                  (SELECT count(*) FROM labyrinth_queue WHERE item_id = ?1) = 1",
            )
            .and_then(|mut stmt| stmt.execute([item_id]))
            .map_err(|e| map_rusqlite_err("dequeue_labyrinth_item", &e))?;
        Ok(())
    }

    pub fn dequeue_conversation_item(
        &self,
        conversation_id: &str,
        item_id: &str,
    ) -> Result<(), MLSError> {
        self.read
            .conn
            .execute(
                "DELETE FROM labyrinth_queue WHERE conversation_id = ?1 AND item_id = ?2",
                [conversation_id, item_id],
            )
            .map_err(|e| map_rusqlite_err("dequeue_conversation_item", &e))?;
        Ok(())
    }

    pub fn purge_labyrinth_queue_from_sender(
        &self,
        conversation_id: &str,
        sender_did: &str,
    ) -> Result<usize, MLSError> {
        self.read
            .conn
            .prepare_cached(
                "DELETE FROM labyrinth_queue WHERE conversation_id = ?1 \
                 AND json_extract(CAST(payload_bytes AS TEXT), '$.sender_did') = ?2",
            )
            .and_then(|mut stmt| stmt.execute(rusqlite::params![conversation_id, sender_did]))
            .map_err(|e| map_rusqlite_err("purge_labyrinth_queue_from_sender", &e))
    }
}

fn map_delegation_lease_row(
    row: &rusqlite::Row<'_>,
) -> Result<ChannelDelegationLeaseRecord, rusqlite::Error> {
    Ok(ChannelDelegationLeaseRecord {
        member_did: row.get(0)?,
        channel_space_uri: row.get(1)?,
        group_did: row.get(2)?,
        last_verified_at_ms: row.get(3)?,
        lease_expires_at_ms: row.get(4)?,
        stale_allow_active: row.get::<_, i64>(5)? != 0,
        stale_grace_expires_at_ms: row.get(6)?,
        retry_after_until_ms: row.get(7)?,
        retry_after_seconds: row
            .get::<_, Option<i64>>(8)?
            .and_then(|v| (v >= 0).then_some(v as u64)),
        outage_message: row.get(9)?,
        refresh_holder_id: row.get(10)?,
        refresh_slot_expires_at_ms: row.get(11)?,
        updated_at_ms: row.get(12)?,
    })
}

/// Rust-internal [`EpochSecretStorage`] backed directly by the `epoch_secrets` table in [`MlsAccountDb`].
#[async_trait::async_trait]
impl EpochSecretStorage for MlsAccountDb {
    async fn store_epoch_secret(
        &self,
        conversation_id: String,
        epoch: u64,
        secret_data: Vec<u8>,
    ) -> bool {
        let now = unix_now_ms();
        self.with_raw_conn(|conn| {
            conn.prepare_cached(
                "INSERT OR REPLACE INTO epoch_secrets (group_id_hex, epoch, secret_bytes, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .and_then(|mut stmt| {
                stmt.execute(rusqlite::params![
                    conversation_id,
                    epoch as i64,
                    secret_data,
                    now
                ])
            })
            .map_err(|e| map_rusqlite_err("EpochSecretStorage::store", &e))?;
            Ok(())
        })
        .is_ok()
    }

    async fn get_epoch_secret(&self, conversation_id: String, epoch: u64) -> Option<Vec<u8>> {
        let mut out = None;
        let _ = self.with_raw_conn(|conn| {
            out = conn
                .prepare_cached(
                    "SELECT secret_bytes FROM epoch_secrets WHERE group_id_hex = ?1 AND epoch = ?2",
                )
                .and_then(|mut stmt| {
                    stmt.query_row(rusqlite::params![conversation_id, epoch as i64], |row| {
                        row.get(0)
                    })
                    .optional()
                })
                .map_err(|e| map_rusqlite_err("EpochSecretStorage::get", &e))?;
            Ok(())
        });
        out
    }

    async fn delete_epoch_secret(&self, conversation_id: String, epoch: u64) -> bool {
        self.with_raw_conn(|conn| {
            conn.prepare_cached("DELETE FROM epoch_secrets WHERE group_id_hex = ?1 AND epoch = ?2")
                .and_then(|mut stmt| stmt.execute(rusqlite::params![conversation_id, epoch as i64]))
                .map_err(|e| map_rusqlite_err("EpochSecretStorage::delete", &e))?;
            Ok(())
        })
        .is_ok()
    }

    async fn delete_epochs_before(&self, conversation_id: String, cutoff_epoch: u64) -> u32 {
        let mut deleted = 0u32;
        let _ = self.with_raw_conn(|conn| {
            let count = conn
                .prepare_cached("DELETE FROM epoch_secrets WHERE group_id_hex = ?1 AND epoch < ?2")
                .and_then(|mut stmt| {
                    stmt.execute(rusqlite::params![conversation_id, cutoff_epoch as i64])
                })
                .map_err(|e| map_rusqlite_err("EpochSecretStorage::delete_before", &e))?;
            deleted = count as u32;
            Ok(())
        });
        deleted
    }
}

const LIST_MESSAGES_FAST_SEQ: &str =
    "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, \
            sender_device_id, plaintext_json, created_at_ms, is_own \
     FROM messages WHERE conversation_id = ?1 \
     ORDER BY seq DESC LIMIT ?2";

const LIST_MESSAGES_FAST_EPOCH_SEQ: &str =
    "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, \
            sender_device_id, plaintext_json, created_at_ms, is_own \
     FROM messages WHERE conversation_id = ?1 \
     ORDER BY epoch DESC, seq DESC LIMIT ?2";

const LIST_MESSAGES_BEFORE_FAST_SEQ: &str =
    "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, \
            sender_device_id, plaintext_json, created_at_ms, is_own \
     FROM messages WHERE conversation_id = ?1 AND seq < ?2 \
     ORDER BY seq DESC LIMIT ?3";

const LIST_MESSAGES_BEFORE_FAST_EPOCH_SEQ: &str =
    "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, \
            sender_device_id, plaintext_json, created_at_ms, is_own \
     FROM messages WHERE conversation_id = ?1 AND seq < ?2 \
     ORDER BY epoch DESC, seq DESC LIMIT ?3";

/// A display row is hidden when an erase marker (`client::message_erase`) covers its sender.
/// Markers are JSON: an unsent marker lists `senders` (empty: every sender) and a
/// delete-for-me marker names `sender_did` (empty: every sender). A non-JSON (legacy) value
/// covers every sender. DIDs never contain a double quote, so the substring tests are exact.
const ERASED_ROW_FILTER: &str = "NOT EXISTS (SELECT 1 FROM labyrinth_state AS state \
     WHERE (state.state_key = 'native.unsent:' || messages.conversation_id || ':' || messages.message_id \
            AND (substr(CAST(state.value_bytes AS TEXT), 1, 1) <> '{' \
                 OR instr(CAST(state.value_bytes AS TEXT), '\"senders\":[]') > 0 \
                 OR instr(CAST(state.value_bytes AS TEXT), '\"' || messages.sender_did || '\"') > 0)) \
        OR (state.state_key = 'native.deleted:' || messages.conversation_id || ':' || messages.message_id \
            AND (substr(CAST(state.value_bytes AS TEXT), 1, 1) <> '{' \
                 OR instr(CAST(state.value_bytes AS TEXT), '\"sender_did\":\"\"') > 0 \
                 OR instr(CAST(state.value_bytes AS TEXT), '\"sender_did\":\"' || messages.sender_did || '\"') > 0)))";
