//! Concurrency of `sync()` read-ahead (chat latency v1, lane D).

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openmls::prelude::SignatureScheme;
use openmls_basic_credential::SignatureKeyPair;
use serde_json::json;

use super::{bounded_parallel_map, InventoryHint, PrefetchedEntryPage, READ_AHEAD_CONCURRENCY};
use crate::client::config::CatbirdMlsClientConfig;
use crate::client::native_client::CatbirdMlsClient;
use crate::client::traits::{
    PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore,
    PlatformTransport,
};
use crate::error::MLSError;
use crate::storage::ConversationRow;

const DID: &str = "did:plc:prefetchunitaaaaaaaaaaaa";
const DEV: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const DS_DID: &str = "did:web:sequencer.example.com";
const DS_URL: &str = "https://sequencer.example.com";
const ENTRY_DELAY: Duration = Duration::from_millis(40);

/// Peak number of calls inside `f` at once.
#[derive(Default)]
struct InFlight {
    now: AtomicUsize,
    peak: AtomicUsize,
    total: AtomicUsize,
}

impl InFlight {
    fn run<R>(&self, f: impl FnOnce() -> R) -> R {
        let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        self.total.fetch_add(1, Ordering::SeqCst);
        let out = f();
        self.now.fetch_sub(1, Ordering::SeqCst);
        out
    }
    fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }
    fn total(&self) -> usize {
        self.total.load(Ordering::SeqCst)
    }
}

#[test]
fn bounded_parallel_map_overlaps_up_to_the_limit_and_keeps_order() {
    let items: Vec<usize> = (0..20).collect();
    let gauge = InFlight::default();
    let out = bounded_parallel_map(&items, 4, |i| {
        gauge.run(|| {
            std::thread::sleep(Duration::from_millis(15));
            i * 10
        })
    });
    assert_eq!(out, items.iter().map(|i| i * 10).collect::<Vec<_>>());
    assert_eq!(gauge.total(), 20);
    assert!(gauge.peak() > 1, "no overlap: peak {}", gauge.peak());
    assert!(gauge.peak() <= 4, "limit exceeded: peak {}", gauge.peak());

    let serial = InFlight::default();
    let out = bounded_parallel_map(&items, 1, |i| serial.run(|| *i));
    assert_eq!(out, items);
    assert_eq!(serial.peak(), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn bounded_parallel_map_shares_single_two_worker_runtime() {
    use std::collections::HashSet;

    let items: Vec<usize> = (0..12).collect();
    let results = bounded_parallel_map(&items, READ_AHEAD_CONCURRENCY, |_| {
        crate::async_runtime::block_on(async {
            let rt_id = tokio::runtime::Handle::current().id();
            let (worker_tid, worker_name) = tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let current = std::thread::current();
                (current.id(), current.name().unwrap_or_default().to_string())
            })
            .await
            .expect("spawned worker task");
            (rt_id, worker_tid, worker_name)
        })
    });

    let runtime_ids: HashSet<_> = results.iter().map(|(rt_id, _, _)| *rt_id).collect();
    let worker_tids: HashSet<_> = results.iter().map(|(_, tid, _)| *tid).collect();
    assert_eq!(
        runtime_ids.len(),
        1,
        "all parallel bounded_parallel_map callers must share one Tokio runtime"
    );
    assert!(
        worker_tids.len() <= 2,
        "shared runtime must stay bounded to 2 worker threads, observed {}",
        worker_tids.len()
    );
    for (_, _, name) in &results {
        assert_eq!(name, "catbird-mls-io");
    }
}

/// Counts concurrent `getEntries` reads, each taking [`ENTRY_DELAY`]; an empty page each.
struct SlowEntriesTransport {
    entries: InFlight,
    seen_after: Mutex<Vec<String>>,
}

impl PlatformTransport for SlowEntriesTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        let json_response = |status: u16, body: serde_json::Value| PlatformHttpResponse {
            status,
            headers: vec![PlatformHttpHeader {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            body: serde_json::to_vec(&body).unwrap(),
        };
        if request.url.contains("/xrpc/blue.catbird.chat.getEntries") {
            assert_eq!(request.method, "GET");
            let after = request
                .url
                .split(['?', '&'])
                .find_map(|kv| kv.strip_prefix("afterSeq="))
                .unwrap_or_default()
                .to_owned();
            self.seen_after.lock().unwrap().push(after);
            return Ok(self.entries.run(|| {
                std::thread::sleep(ENTRY_DELAY);
                json_response(200, json!({ "entries": [] }))
            }));
        }
        Ok(json_response(
            404,
            json!({ "error": "NotFound", "message": "unexpected request in this test" }),
        ))
    }

    fn connect_realtime_stream(&self, _url: String, _cursor: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

struct MemKeyStore(Mutex<HashMap<String, Vec<u8>>>);

impl PlatformKeyStore for MemKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x42; 32])
            .clone())
    }
    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.0.lock().unwrap().get(&key_id).cloned())
    }
    fn store_signature_keypair(&self, key_id: String, bytes: Vec<u8>) -> Result<(), MLSError> {
        self.0.lock().unwrap().insert(key_id, bytes);
        Ok(())
    }
    fn delete_account_keys(&self, _account_did_hash: String) -> Result<(), MLSError> {
        Ok(())
    }
    fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
        Ok(None)
    }
    fn store_cached_chat_dpop_token(&self, _: String, _: String, _: i64) -> Result<(), MLSError> {
        Ok(())
    }
}

fn open_client(tmp: &tempfile::TempDir) -> (Arc<CatbirdMlsClient>, Arc<SlowEntriesTransport>) {
    let transport = Arc::new(SlowEntriesTransport {
        entries: InFlight::default(),
        seen_after: Mutex::new(Vec::new()),
    });
    let client = CatbirdMlsClient::open_with_hooks(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().to_string_lossy().into_owned(),
            account_did: DID.into(),
            device_id: DEV.into(),
            home_ds_did: DS_DID.into(),
            home_ds_endpoint: DS_URL.into(),
            pds_endpoint: "https://pds.example.com".into(),
        },
        Arc::new(MemKeyStore(Mutex::new(HashMap::new()))),
        transport.clone(),
        None,
        crate::sim_hooks::SimClientHooks::system_default(),
    )
    .expect("open client");
    (client, transport)
}

fn conversations(client: &CatbirdMlsClient, n: usize) -> Vec<ConversationRow> {
    let rows: Vec<ConversationRow> = (0..n)
        .map(|i| ConversationRow {
            conversation_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            group_id: vec![i as u8; 32],
            generation: 0,
            epoch: 1,
            last_seq: 10 + i as i64,
            sequencer_did: DS_DID.into(),
            space_uri: None,
            title: None,
            unread_count: 0,
            updated_at_ms: 1_000 + i as i64,
        })
        .collect();
    client
        .db
        .write_tx(|tx| {
            for row in &rows {
                tx.upsert_conversation(row)?;
            }
            Ok(())
        })
        .unwrap();
    rows
}

/// The read-ahead overlaps the conversations' first `getEntries` pages, bounded by
/// [`READ_AHEAD_CONCURRENCY`], and each serial apply consumes its page instead of re-reading.
#[test]
fn entry_read_ahead_overlaps_requests_and_each_apply_reuses_its_page() {
    let tmp = tempfile::tempdir().unwrap();
    let (client, transport) = open_client(&tmp);
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    let rows = conversations(&client, 12);
    let refs: Vec<&ConversationRow> = rows.iter().collect();

    let started = Instant::now();
    let mut pages = client.prefetch_entry_pages(DEV, &signer, &refs);
    let elapsed = started.elapsed();

    assert_eq!(pages.len(), rows.len());
    assert_eq!(transport.entries.total(), rows.len());
    let peak = transport.entries.peak();
    assert!(peak > 1, "getEntries never overlapped (peak {peak})");
    assert!(peak <= READ_AHEAD_CONCURRENCY, "peak {peak} over the bound");
    let serial = ENTRY_DELAY * rows.len() as u32;
    eprintln!(
        "entry read-ahead: {} conversations, peak in-flight {peak}, {elapsed:?} (serial {serial:?})",
        rows.len()
    );
    assert!(
        elapsed < serial,
        "read-ahead took {elapsed:?}, no faster than serial {serial:?}"
    );
    for row in &rows {
        let page = &pages[&row.conversation_id];
        assert_eq!(page.after_seq, row.last_seq);
        assert_eq!(page.deletions_after, "0");
    }

    for row in &rows {
        let page = pages.remove(&row.conversation_id);
        let (applied, _) = client
            .sync_conversation_entries_prefetched(DEV, &signer, row, page)
            .expect("apply prefetched page");
        assert_eq!(applied, 0);
    }
    assert_eq!(
        transport.entries.total(),
        rows.len(),
        "an apply re-read a page it was handed"
    );

    // A page for another position is ignored: the apply reads its own.
    let stale = PrefetchedEntryPage {
        after_seq: rows[0].last_seq - 1,
        deletions_after: "0".into(),
        response: Ok(Some(json!({ "entries": [] }))),
    };
    client
        .sync_conversation_entries_prefetched(DEV, &signer, &rows[0], Some(stale))
        .unwrap();
    assert_eq!(transport.entries.total(), rows.len() + 1);
    assert_eq!(
        transport
            .seen_after
            .lock()
            .unwrap()
            .last()
            .map(String::as_str),
        Some(rows[0].last_seq.to_string().as_str())
    );
}

/// A closed or non-UUIDv4 conversation, and in an entries-only pass one this device holds no
/// active leaf of, never gets a read-ahead request.
#[test]
fn read_ahead_skips_conversations_the_pass_would_not_read() {
    let tmp = tempfile::tempdir().unwrap();
    let (client, _transport) = open_client(&tmp);
    let mut rows = conversations(&client, 1);
    let mut row = rows.remove(0);
    // No roster: retired in a full pass, not joined in an entries-only pass.
    assert!(!client.entry_read_ahead_eligible(&row, DEV, false).unwrap());
    assert!(!client.entry_read_ahead_eligible(&row, DEV, true).unwrap());
    row.conversation_id = "not-a-uuid".into();
    assert!(!client.entry_read_ahead_eligible(&row, DEV, false).unwrap());
}

#[test]
fn inventory_hint_reads_item_or_state_fields_and_ignores_invalid_values() {
    let top = InventoryHint::from_item(&json!({
        "lastSeq": 7, "pendingLeafRecoveryCount": 0, "state": { "lastSeq": 99 }
    }));
    assert_eq!(top.last_seq, Some(7));
    assert_eq!(top.pending_leaf_recoveries, Some(0));
    let nested = InventoryHint::from_item(&json!({
        "state": { "lastSeq": 3, "pendingLeafRecoveryCount": 2 }
    }));
    assert_eq!(nested.last_seq, Some(3));
    assert_eq!(nested.pending_leaf_recoveries, Some(2));
    let invalid =
        InventoryHint::from_item(&json!({ "lastSeq": -1, "pendingLeafRecoveryCount": "0" }));
    assert_eq!(invalid, InventoryHint::default());
    assert_eq!(
        InventoryHint::from_item(&json!({ "state": {} })),
        InventoryHint::default()
    );
}

/// Idle only when the server's `lastSeq` is at or below the local cursor, no leaf recovery is
/// open, and no local journal would make the pass act; otherwise the full read stays.
#[test]
fn inventory_idle_requires_fresh_cursor_no_recoveries_and_no_local_journal() {
    let tmp = tempfile::tempdir().unwrap();
    let (client, transport) = open_client(&tmp);
    let rows = conversations(&client, 1);
    let row = &rows[0];
    let hint = |last_seq: Option<i64>, pending: Option<i64>| InventoryHint {
        last_seq,
        pending_leaf_recoveries: pending,
        read_at_ms: None,
    };
    // Stamps the hint as just read, so only the field under test decides.
    let idle = |h: Option<InventoryHint>| {
        let h = h.map(|h| InventoryHint {
            read_at_ms: Some(client.hooks.now_ms()),
            ..h
        });
        client.inventory_says_idle(row, h.as_ref()).unwrap()
    };

    assert!(idle(Some(hint(Some(row.last_seq), Some(0)))));
    let read_at = |read_at_ms: Option<i64>| InventoryHint {
        read_at_ms,
        ..hint(Some(row.last_seq), Some(0))
    };
    assert!(
        !client
            .inventory_says_idle(row, Some(&read_at(None)))
            .unwrap(),
        "a hint without its read time keeps the read"
    );
    assert!(
        !client
            .inventory_says_idle(
                row,
                Some(&read_at(Some(
                    client.hooks.now_ms()
                        - crate::orchestrator::constants::INVENTORY_IDLE_HINT_MAX_AGE_MS
                        - 1_000
                ))),
            )
            .unwrap(),
        "a hint older than the freshness bound keeps the read"
    );
    assert!(
        !client
            .inventory_says_idle(row, Some(&read_at(Some(client.hooks.now_ms() + 60_000))))
            .unwrap(),
        "a hint stamped in the future keeps the read"
    );
    assert!(idle(Some(hint(Some(row.last_seq - 3), Some(0)))));
    assert!(!idle(None), "absent hint keeps the read");
    assert!(
        !idle(Some(hint(None, Some(0)))),
        "absent lastSeq keeps the read"
    );
    assert!(
        !idle(Some(hint(Some(row.last_seq), None))),
        "absent recovery count keeps the read"
    );
    assert!(
        !idle(Some(hint(Some(row.last_seq + 1), Some(0)))),
        "a newer entry is read"
    );
    assert!(
        !idle(Some(hint(Some(row.last_seq), Some(1)))),
        "an open leaf recovery is read"
    );

    let fresh = Some(hint(Some(row.last_seq), Some(0)));
    let marker_seq = (row.last_seq + 1).to_string();
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(
                crate::push::NSE_DEFERRED_CONTROL_OP,
                &row.conversation_id,
                &marker_seq,
                1,
            )
        })
        .unwrap();
    assert!(
        !idle(fresh),
        "an NSE deferred-control marker keeps the read"
    );
    client
        .db
        .write_tx(|tx| {
            tx.delete_pending_op(crate::push::NSE_DEFERRED_CONTROL_OP, &row.conversation_id)
        })
        .unwrap();
    assert!(idle(fresh));

    let payload = json!({ "conversation_id": row.conversation_id, "target_did": "did:plc:x" });
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(
                crate::client::live_plane::PARTICIPANT_REMOVAL_OP,
                "removal-1",
                &payload.to_string(),
                1,
            )
        })
        .unwrap();
    assert!(!idle(fresh), "a participant-removal intent keeps the read");

    assert_eq!(
        transport.entries.total(),
        0,
        "the idle check reads nothing remote"
    );
}
