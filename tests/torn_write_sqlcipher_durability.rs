//! Torn-write, sector-reordering, and power-loss torture suite over real `bundled-sqlcipher`
//! WAL connections (`Verification v2 §5.1`, `ctl #260` & empirical receipt for `ctl #57`).
//!
//! Runs unmodified `MlsAccountDb` (`OpenMode::App` and `OpenMode::PushExtension`) atop
//! `catbird_torn_vfs` (`sim_hooks::set_sim_sqlite_vfs_name`), exercising both `512 B` and
//! `4,096 B` physical sector modes across:
//! 1. `ctl #57` direct empirical comparison: `PRAGMA synchronous = FULL` (+ `fullfsync`) vs.
//!    `PRAGMA synchronous = NORMAL` under power loss before WAL checkpoint.
//! 2. Mid-commit ordinal power cuts (`1..=N`) with half-torn sub-sectors across `send_message`
//!    2xx -> `pending_ops` clear, `StagedCommit` -> `openmls_kv` codec-2 writes, and Labyrinth
//!    `mutation_journal` rotation.
//! 3. Two-process Host (`OpenMode::App`) + iOS NSE (`OpenMode::PushExtension`) interleavings,
//!    `I7` `PRAGMA data_version` cache eviction, `I9` `prepare_for_background()` passive WAL
//!    checkpoint, and zero leaked SQLite FDs (`0xdead10cc` safety).
//! 4. 100 seeded non-barrier write-reordering & half-torn WAL sub-sector power cuts.
#![cfg(all(feature = "sim", unix, not(target_arch = "wasm32")))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use catbird_mls::storage::openmls_kv::{
    decode_kv_value, encode_kv_value, KvBackend, SCOPE_EPOCH_SECRETS, SCOPE_TREE,
};
use catbird_mls::storage::torn_write_vfs::{CrashPolicy, SectorMode, TornWriteVfs};
use catbird_mls::storage::{
    MessageRow, MlsAccountDb, MutationJournalRow, OpenMode, RusqliteKvBackend,
};
use tempfile::TempDir;

const TEST_DB_KEY: [u8; 32] = [0xA7; 32];

fn assert_integrity_ok(db: &MlsAccountDb, context: &str) {
    let verdict: String = db
        .read_tx(|rx| {
            rx.conn()
                .query_row("PRAGMA integrity_check;", [], |r| r.get::<_, String>(0))
                .map_err(|e| catbird_mls::MLSError::Internal(format!("integrity_check: {e}")))
        })
        .unwrap_or_else(|e| panic!("{context}: PRAGMA integrity_check query failed: {e}"));
    assert_eq!(
        verdict, "ok",
        "{context}: SQLCipher DB failed integrity_check: {verdict}"
    );
}

fn make_message(seq: i64, epoch: i64) -> MessageRow {
    MessageRow {
        message_id: format!("msg-seq-{seq}"),
        conversation_id: "convo-torn-01".to_string(),
        group_id: vec![0x11; 16],
        epoch,
        seq,
        sender_did: "did:plc:alice".to_string(),
        sender_device_id: "dev-1".to_string(),
        plaintext_json: format!(r#"{{"text":"durable-payload-{seq}","sendCounter":{seq}}}"#),
        created_at_ms: 1_765_000_000_000 + seq,
        is_own: true,
    }
}

fn make_journal(id: &str, epoch_seq: u64, status: &str) -> MutationJournalRow {
    MutationJournalRow {
        journal_id: id.to_string(),
        op_type: "rotate_mailbox_epoch".to_string(),
        epoch_seq,
        state_json: format!(r#"{{"epoch":{epoch_seq},"status":"{status}"}}"#),
        status: status.to_string(),
        created_at_ms: 1_765_000_000_000,
        updated_at_ms: 1_765_000_000_000 + epoch_seq as i64,
    }
}

/// Empirical receipt settling `ctl #57` (`synchronous = FULL` vs. `synchronous = NORMAL`).
///
/// Proves across BOTH `512 B` and `4,096 B` sector modes that:
/// - Production `MlsAccountDb::open_native` (`PRAGMA synchronous = FULL` + `fullfsync`) issues an
///   `xSync` barrier on every committed write transaction (`SQLITE_SYNC_FULL` on Darwin) and
///   preserves 100% of acknowledged commits across sudden power loss (0 lost acks, 0 corruption).
/// - Relaxing to `PRAGMA synchronous = NORMAL` skips WAL `xSync` barriers on commit, so sudden
///   power loss before WAL checkpoint **silently loses already-acknowledged commits** (rolling back
///   `openmls_kv` ratchet advancement, `messages`, `pending_ops` clearance, and `send_counter`
///   watermarks — violating `I8` / `I14` and risking `(epoch, sendCounter)` nonce reuse).
#[test]
fn ctl_57_empirical_receipt_synchronous_full_vs_normal() {
    for sector_mode in [SectorMode::Bytes512, SectorMode::Bytes4096] {
        // --- Part A: Production `synchronous = FULL` (+ `fullfsync` on Apple) ---
        let dir_full = TempDir::new().expect("tempdir full");
        let db_path_full = dir_full.path().join("account_full.db");
        let vfs_full = TornWriteVfs::for_db(&db_path_full, sector_mode);

        let db = MlsAccountDb::open_native(&db_path_full, &TEST_DB_KEY, OpenMode::App)
            .expect("open full");
        // Seed initial pending outbox item.
        db.write_tx(|tx| {
            tx.put_pending_op("send_message", "op-1", r#"{"seq":1,"counter":1}"#, 1000)?;
            tx.put_account_meta("send_counter:convo-torn-01", "0", 1000)?;
            Ok(())
        })
        .expect("seed full");

        let syncs_before = vfs_full.stats().wal_xsync_calls;
        let full_syncs_before = vfs_full.stats().wal_xsync_full_calls;

        // Commit acknowledged 2xx transition: clear pending_op + persist message + advance openmls_kv.
        let kv_val = encode_kv_value(&vec![0xDEu8, 0xAD, 0xBE, 0xEF, 0x01]).expect("encode kv");
        db.write_tx(|tx| {
            tx.delete_pending_op("send_message", "op-1")?;
            tx.insert_message(&make_message(1, 2))?;
            tx.put_account_meta("send_counter:convo-torn-01", "1", 1001)?;
            RusqliteKvBackend(tx.conn())
                .kv_put(1, SCOPE_TREE, b"group:convo-torn-01", &kv_val)
                .map_err(catbird_mls::MLSError::from)?;
            Ok(())
        })
        .expect("commit full");

        let stats_after_full = vfs_full.stats();
        assert!(
            stats_after_full.wal_xsync_calls > syncs_before,
            "{sector_mode:?} FULL mode MUST issue WAL xSync on commit (before={syncs_before}, after={})",
            stats_after_full.wal_xsync_calls
        );
        #[cfg(target_vendor = "apple")]
        assert!(
            stats_after_full.wal_xsync_full_calls > full_syncs_before,
            "{sector_mode:?} FULL mode on Darwin MUST request SQLITE_SYNC_FULL (F_FULLFSYNC)"
        );
        #[cfg(not(target_vendor = "apple"))]
        let _ = full_syncs_before;
        // Note: With `xDeviceCharacteristics() == 0` (no POWERSAFE_OVERWRITE), SQLite WAL
        // `synchronous=FULL` pads the commit frame to the next sector boundary, calls `xSync`
        // at that sector boundary (making the full commit frame durable), and then writes the
        // trailing bytes of the duplicate padding frame past the sync point. Dropping that
        // un-synced padding tail on power loss MUST still recover 100% of the acked commit!

        // Sudden power cut immediately after acked commit (zero graceful close / zero checkpoint).
        vfs_full.cut_power_now();
        drop(db);
        let outcome_full = vfs_full
            .materialize_crash(CrashPolicy::DropAllUnsynced, 0x5701)
            .expect("materialize full crash");

        let reopened_full = MlsAccountDb::open_native(&db_path_full, &TEST_DB_KEY, OpenMode::App)
            .expect("reopen full");
        assert_integrity_ok(&reopened_full, "FULL post-power-loss");
        reopened_full
            .read_tx(|rx| {
                assert!(
                    rx.get_pending_op("send_message", "op-1")?.is_none(),
                    "FULL mode lost pending_op clearance"
                );
                assert!(
                    rx.get_message("msg-seq-1")?.is_some(),
                    "FULL mode lost acked message row"
                );
                assert_eq!(
                    rx.get_account_meta("send_counter:convo-torn-01")?
                        .as_deref(),
                    Some("1"),
                    "FULL mode lost send_counter watermark"
                );
                let got_kv = RusqliteKvBackend(rx.conn())
                    .kv_get(1, SCOPE_TREE, b"group:convo-torn-01")
                    .map_err(catbird_mls::MLSError::from)?
                    .expect("FULL mode lost openmls_kv codec-2 row");
                let decoded: Vec<u8> =
                    decode_kv_value(&got_kv).map_err(catbird_mls::MLSError::from)?;
                assert_eq!(decoded, vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
                Ok(())
            })
            .expect("verify full");
        drop(reopened_full);
        TornWriteVfs::evict_under(dir_full.path());

        // --- Part B: Relaxed `synchronous = NORMAL` (`ctl #57` candidate) ---
        let dir_norm = TempDir::new().expect("tempdir normal");
        let db_path_norm = dir_norm.path().join("account_normal.db");
        let vfs_norm = TornWriteVfs::for_db(&db_path_norm, sector_mode);

        let db = MlsAccountDb::open_native(&db_path_norm, &TEST_DB_KEY, OpenMode::App)
            .expect("open normal");
        // Establish synced baseline (under FULL) first, then switch to NORMAL just as `ctl #57` proposes.
        db.write_tx(|tx| {
            tx.put_pending_op("send_message", "op-1", r#"{"seq":1,"counter":1}"#, 1000)?;
            tx.put_account_meta("send_counter:convo-torn-01", "0", 1000)?;
            Ok(())
        })
        .expect("seed normal baseline");
        db.set_synchronous_for_test("NORMAL")
            .expect("switch to synchronous=NORMAL");

        let norm_syncs_before = vfs_norm.stats().wal_xsync_calls;

        // Commit acknowledged 2xx transition under `synchronous = NORMAL`.
        db.write_tx(|tx| {
            tx.delete_pending_op("send_message", "op-1")?;
            tx.insert_message(&make_message(1, 2))?;
            tx.put_account_meta("send_counter:convo-torn-01", "1", 1001)?;
            RusqliteKvBackend(tx.conn())
                .kv_put(1, SCOPE_TREE, b"group:convo-torn-01", &kv_val)
                .map_err(catbird_mls::MLSError::from)?;
            Ok(())
        })
        .expect("commit normal");

        let stats_after_norm = vfs_norm.stats();
        assert_eq!(
            stats_after_norm.wal_xsync_calls, norm_syncs_before,
            "{sector_mode:?} NORMAL mode unexpectedly called WAL xSync on commit"
        );
        assert!(
            stats_after_norm.wal_pending_writes > 0,
            "{sector_mode:?} NORMAL mode must have un-synced WAL frames after commit"
        );

        // Sudden power cut before WAL checkpoint drops un-synced volatile cache.
        vfs_norm.cut_power_now();
        drop(db);
        let outcome_norm = vfs_norm
            .materialize_crash(CrashPolicy::DropAllUnsynced, 0x5702)
            .expect("materialize normal crash");

        let reopened_norm = MlsAccountDb::open_native(&db_path_norm, &TEST_DB_KEY, OpenMode::App)
            .expect("reopen normal");
        assert_integrity_ok(&reopened_norm, "NORMAL post-power-loss");

        // Empirical proof of regression: under `synchronous = NORMAL`, the already-acked commit
        // VANISHED across power loss — resurrecting `pending_ops["op-1"]`, losing `msg-seq-1`,
        // reverting `send_counter` back to "0" (nonce reuse hazard!), and losing `openmls_kv`!
        let (acked_msg_survived, resurrected_pending, reverted_counter, kv_survived) =
            reopened_norm
                .read_tx(|rx| {
                    let msg = rx.get_message("msg-seq-1")?.is_some();
                    let pending = rx.get_pending_op("send_message", "op-1")?.is_some();
                    let counter = rx
                        .get_account_meta("send_counter:convo-torn-01")?
                        .unwrap_or_default();
                    let kv = RusqliteKvBackend(rx.conn())
                        .kv_get(1, SCOPE_TREE, b"group:convo-torn-01")
                        .map_err(catbird_mls::MLSError::from)?
                        .is_some();
                    Ok((msg, pending, counter, kv))
                })
                .expect("inspect normal post-crash");

        assert!(
            !acked_msg_survived && resurrected_pending && reverted_counter == "0" && !kv_survived,
            "Expected synchronous=NORMAL power cut to drop un-fsynced acked commit; got msg={acked_msg_survived} pending={resurrected_pending} counter={reverted_counter} kv={kv_survived}"
        );

        eprintln!(
            "[CTL #57 RECEIPT][{sector_mode:?}] synchronous=FULL: wal_xsyncs_delta={} wal_pending_after_commit={} acked_commit_survived=true (rejected_post_crash={}) | synchronous=NORMAL: wal_xsyncs_delta=0 wal_pending_lost={} acked_commit_survived=FALSE (resurrected_pending=true, send_counter_reverted=1->0) => POLICY: synchronous=NORMAL FORBIDDEN on MLS/Labyrinth DBs",
            stats_after_full.wal_xsync_calls - syncs_before,
            stats_after_full.wal_pending_writes,
            outcome_full.rejected_post_crash_ops,
            outcome_norm.wal_pending_writes_before_crash,
        );

        drop(reopened_norm);
        TornWriteVfs::evict_under(dir_norm.path());
    }
}

/// Sweeps mid-commit WAL write ordinals `k = 1..=8` across BOTH `512 B` and `4,096 B` sector modes
/// injecting half-torn encrypted SQLCipher WAL frames during multi-table commits (`send_message`
/// 2xx -> `pending_ops` clear, `StagedCommit` merge -> `openmls_kv`, and Labyrinth `mutation_journal`
/// rotation). Asserts strict all-or-nothing atomicity and `PRAGMA integrity_check == "ok"`.
#[test]
fn mid_commit_ordinal_power_cut_atomicity_512b_and_4096b() {
    for sector_mode in [SectorMode::Bytes512, SectorMode::Bytes4096] {
        let mut mid_write_cuts_triggered = 0usize;

        for ordinal in 1u64..=8 {
            let dir = TempDir::new().expect("tempdir ordinal");
            let db_path = dir.path().join(format!("ordinal_{ordinal}.db"));
            let vfs = TornWriteVfs::for_db(&db_path, sector_mode);

            let db =
                MlsAccountDb::open_native(&db_path, &TEST_DB_KEY, OpenMode::App).expect("open db");

            // Baseline committed state (epoch 4, staged op + pending rotation journal).
            let pre_tree = encode_kv_value(&vec![0x10u8; 64]).expect("encode pre tree");
            db.write_tx(|tx| {
                tx.put_pending_op("send_message", "op-42", r#"{"epoch":4,"counter":7}"#, 2000)?;
                tx.put_account_meta("epoch:convo-torn-01", "4", 2000)?;
                tx.upsert_mutation_journal(&make_journal("rot-4", 4, "pending"))?;
                RusqliteKvBackend(tx.conn())
                    .kv_put(1, SCOPE_TREE, b"tree:convo-torn-01", &pre_tree)
                    .map_err(catbird_mls::MLSError::from)?;
                Ok(())
            })
            .expect("seed baseline");

            // Arm half-torn sector power cut at WAL write ordinal `ordinal`.
            vfs.arm_power_cut_at_wal_write(ordinal, 0xA000 + ordinal);

            // Multi-table atomic transition: clear pending_op, insert message, merge openmls_kv
            // tree + epoch_secrets, advance epoch metadata, rotate mutation_journal (`rot-4` -> `rot-5`).
            let post_tree = encode_kv_value(&vec![0x20u8; 64]).expect("encode post tree");
            let post_secret = encode_kv_value(&vec![0x99u8; 32]).expect("encode post secret");
            let commit_res = db.write_tx(|tx| {
                tx.delete_pending_op("send_message", "op-42")?;
                tx.insert_message(&make_message(42, 5))?;
                tx.put_account_meta("epoch:convo-torn-01", "5", 2001)?;
                tx.delete_mutation_journal("rot-4")?;
                tx.upsert_mutation_journal(&make_journal("rot-5", 5, "committed"))?;
                RusqliteKvBackend(tx.conn())
                    .kv_put(1, SCOPE_TREE, b"tree:convo-torn-01", &post_tree)
                    .map_err(catbird_mls::MLSError::from)?;
                RusqliteKvBackend(tx.conn())
                    .kv_put(1, SCOPE_EPOCH_SECRETS, b"sec:convo-torn-01:5", &post_secret)
                    .map_err(catbird_mls::MLSError::from)?;
                Ok(())
            });

            let cut_happened = vfs.stats().power_cut;
            if cut_happened {
                mid_write_cuts_triggered += 1;
                assert!(
                    commit_res.is_err(),
                    "mid-write power cut at ordinal {ordinal} ({sector_mode:?}) must fail write_tx"
                );
            } else {
                // Ordinal exceeded the transaction's WAL write count; commit succeeded cleanly.
                assert!(commit_res.is_ok());
                vfs.cut_power_now();
            }

            drop(db);
            let policy = if cut_happened {
                CrashPolicy::KeepMidWriteTear
            } else {
                CrashPolicy::DropAllUnsynced
            };
            let _outcome = vfs
                .materialize_crash(policy, 0xB000 + ordinal)
                .expect("materialize ordinal crash");

            // Reopen fresh handle and assert zero corruption + strict all-or-nothing atomicity.
            let reopened = MlsAccountDb::open_native(&db_path, &TEST_DB_KEY, OpenMode::App)
                .expect("reopen after mid-commit tear");
            assert_integrity_ok(&reopened, &format!("{sector_mode:?} ordinal={ordinal}"));

            reopened
                .read_tx(|rx| {
                    let pending_exists = rx.get_pending_op("send_message", "op-42")?.is_some();
                    let msg_exists = rx.get_message("msg-seq-42")?.is_some();
                    let epoch_meta = rx
                        .get_account_meta("epoch:convo-torn-01")?
                        .expect("epoch meta present");
                    let journals = rx.list_mutation_journal_pending()?;
                    let tree_bytes = RusqliteKvBackend(rx.conn())
                        .kv_get(1, SCOPE_TREE, b"tree:convo-torn-01")
                        .map_err(catbird_mls::MLSError::from)?
                        .expect("tree kv present");
                    let tree_decoded: Vec<u8> =
                        decode_kv_value(&tree_bytes).map_err(catbird_mls::MLSError::from)?;
                    let secret_exists = RusqliteKvBackend(rx.conn())
                        .kv_get(1, SCOPE_EPOCH_SECRETS, b"sec:convo-torn-01:5")
                        .map_err(catbird_mls::MLSError::from)?
                        .is_some();

                    if cut_happened {
                        // Power cut mid-write before xSync: MUST see 100% intact pre-commit state.
                        assert!(
                            pending_exists,
                            "torn mid-write dropped pre-commit pending_op"
                        );
                        assert!(!msg_exists, "torn mid-write leaked uncommitted message");
                        assert_eq!(epoch_meta, "4", "torn mid-write leaked epoch=5");
                        assert_eq!(tree_decoded, vec![0x10u8; 64], "openmls_kv skewed");
                        assert!(!secret_exists, "torn mid-write leaked epoch_secrets");
                        assert_eq!(journals.len(), 1);
                        assert_eq!(journals[0].journal_id, "rot-4");
                    } else {
                        // Commit completed & synced before cut: MUST see 100% intact post-commit state.
                        assert!(!pending_exists, "synced commit resurrected pending_op");
                        assert!(msg_exists, "synced commit lost message");
                        assert_eq!(epoch_meta, "5");
                        assert_eq!(tree_decoded, vec![0x20u8; 64]);
                        assert!(secret_exists);
                        assert!(journals.is_empty());
                    }
                    Ok(())
                })
                .expect("verify atomic invariant");

            drop(reopened);
            TornWriteVfs::evict_under(dir.path());
        }

        assert!(
            mid_write_cuts_triggered >= 2,
            "{sector_mode:?}: expected at least 2 mid-write WAL tears across ordinals 1..=8, got {mid_write_cuts_triggered}"
        );
    }
}

/// Exercises two-process Host (`OpenMode::App`) + iOS NSE (`OpenMode::PushExtension`) concurrency
/// on the same SQLCipher WAL database through `TornWriteVfs`:
/// - `I7`: verifies `PRAGMA data_version` triggers Host cache eviction hooks after an NSE write.
/// - `I9`: verifies `prepare_for_background()` runs non-blocking passive WAL checkpoint and closes
///   all SQLite file descriptors (`open_files == 0` -> zero `0xdead10cc` risk).
/// - Power loss across Host+NSE interleavings preserves 100% of acked rows from both processes.
#[test]
fn two_process_host_and_nse_interleaving_i7_i9_and_zero_fd() {
    let dir = TempDir::new().expect("tempdir host+nse");
    let db_path = dir.path().join("shared_app_group.db");
    let vfs = TornWriteVfs::for_db(&db_path, SectorMode::Bytes512);

    let host = MlsAccountDb::open_native(&db_path, &TEST_DB_KEY, OpenMode::App).expect("open host");
    let host_evictions = Arc::new(AtomicUsize::new(0));
    {
        let counter = Arc::clone(&host_evictions);
        host.register_cache_eviction_hook(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
    }

    // Host commits seq 1.
    host.write_tx(|tx| {
        tx.insert_message(&make_message(1, 1))?;
        tx.put_account_meta("last_seq", "1", 3000)?;
        Ok(())
    })
    .expect("host commit seq 1");
    let evictions_after_host = host_evictions.load(Ordering::SeqCst);

    // NSE opens the same encrypted App Group DB concurrently and commits seq 2.
    let nse = MlsAccountDb::open_native(&db_path, &TEST_DB_KEY, OpenMode::PushExtension)
        .expect("open nse");
    nse.write_tx(|tx| {
        tx.insert_message(&make_message(2, 1))?;
        tx.put_account_meta("last_seq", "2", 3001)?;
        Ok(())
    })
    .expect("nse commit seq 2");

    // Host runs write_tx: `PRAGMA data_version` MUST detect NSE's commit and fire `I7` eviction!
    host.write_tx(|tx| {
        let seen_seq = tx.get_account_meta("last_seq")?;
        assert_eq!(seen_seq.as_deref(), Some("2"));
        tx.insert_message(&make_message(3, 1))?;
        tx.put_account_meta("last_seq", "3", 3002)?;
        Ok(())
    })
    .expect("host commit seq 3");
    assert!(
        host_evictions.load(Ordering::SeqCst) > evictions_after_host,
        "I7 violation: Host write_tx failed to fire cache eviction hook after NSE commit"
    );

    // `I9`: Host enters background while NSE holds a read snapshot — passive checkpoint must NOT
    // block or fail, and Host must still drop its SQLite handle cleanly (`handle_closed == true`).
    let mut bg_report = None;
    nse.hold_read_snapshot_for_test(|| {
        bg_report = Some(
            host.prepare_for_background()
                .expect("prepare_for_background under NSE reader"),
        );
    })
    .expect("nse snapshot");
    let report = bg_report.expect("bg report");
    assert!(
        report.handle_closed,
        "I9 violation: Host did not close handle"
    );
    assert!(!host.is_open(), "I9 violation: Host still reports open");

    // Close NSE as well and prove ZERO SQLite file descriptors remain tracked in the VFS!
    let nse_bg = nse
        .prepare_for_background()
        .expect("nse prepare_for_background");
    assert!(nse_bg.handle_closed);
    assert_eq!(
        vfs.stats().open_files,
        0,
        "I9 / 0xdead10cc violation: SQLite VFS still has {} open files after Host+NSE background",
        vfs.stats().open_files
    );

    // Resume Host, commit seq 4, inject sudden power cut with reordered/dropped volatile tail.
    host.resume_from_background().expect("host resume");
    host.write_tx(|tx| {
        tx.insert_message(&make_message(4, 2))?;
        tx.put_account_meta("last_seq", "4", 3003)?;
        Ok(())
    })
    .expect("host commit seq 4");

    vfs.cut_power_now();
    drop(host);
    drop(nse);
    let _ = vfs
        .materialize_crash(CrashPolicy::ReorderAndDropSubset, 0xC0DE)
        .expect("materialize host+nse crash");

    let recovered = MlsAccountDb::open_native(&db_path, &TEST_DB_KEY, OpenMode::App)
        .expect("reopen after host+nse power cut");
    assert_integrity_ok(&recovered, "Host+NSE post-power-loss");
    recovered
        .read_tx(|rx| {
            for seq in 1..=4 {
                assert!(
                    rx.get_message(&format!("msg-seq-{seq}"))?.is_some(),
                    "missing acked Host+NSE message seq={seq}"
                );
            }
            assert_eq!(rx.get_account_meta("last_seq")?.as_deref(), Some("4"));
            Ok(())
        })
        .expect("verify all 4 Host+NSE commits survived");

    drop(recovered);
    TornWriteVfs::evict_under(dir.path());
}

/// 100 deterministic seeds across `512 B` and `4,096 B` sector modes injecting non-barrier sector
/// reordering (`ReorderAndDropSubset`) and half-torn `512 B`/`4,096 B` sub-sectors inside
/// un-synced encrypted SQLCipher WAL frames (`TornSubSectorInWalFrame`) during interrupted commits.
#[test]
fn seeded_non_barrier_reorder_and_torn_wal_frame_torture() {
    let dir = TempDir::new().expect("tempdir 100 seeds");
    for seed in 0u64..100 {
        let sector_mode = if seed % 2 == 0 {
            SectorMode::Bytes512
        } else {
            SectorMode::Bytes4096
        };
        let policy = if seed % 3 == 0 {
            CrashPolicy::TornSubSectorInWalFrame
        } else {
            CrashPolicy::ReorderAndDropSubset
        };
        let db_path = dir.path().join(format!("seed_{seed}.db"));
        let vfs = TornWriteVfs::for_db(&db_path, sector_mode);

        let db = MlsAccountDb::open_native(&db_path, &TEST_DB_KEY, OpenMode::App)
            .expect("open seeded db");
        // Commit 1 (durable baseline under FULL).
        let kv_v1 = encode_kv_value(&vec![0x11u8; 48]).expect("encode v1");
        db.write_tx(|tx| {
            tx.insert_message(&make_message(1, 1))?;
            tx.put_pending_op("send_message", "op-next", r#"{"seq":2}"#, 4000)?;
            tx.upsert_mutation_journal(&make_journal("j-1", 1, "pending"))?;
            RusqliteKvBackend(tx.conn())
                .kv_put(1, SCOPE_TREE, b"tree:seed", &kv_v1)
                .map_err(catbird_mls::MLSError::from)?;
            Ok(())
        })
        .expect("commit durable baseline");

        // Switch to an un-synced pending WAL write burst (simulating power cut before `xSync`
        // finishes, leaving multiple dirty WAL frames in volatile cache to reorder or tear!).
        db.set_synchronous_for_test("OFF")
            .expect("stage unsynced frames");
        let kv_v2 = encode_kv_value(&vec![0x22u8; 48]).expect("encode v2");
        db.write_tx(|tx| {
            tx.delete_pending_op("send_message", "op-next")?;
            tx.insert_message(&make_message(2, 2))?;
            tx.delete_mutation_journal("j-1")?;
            tx.upsert_mutation_journal(&make_journal("j-2", 2, "pending"))?;
            RusqliteKvBackend(tx.conn())
                .kv_put(1, SCOPE_TREE, b"tree:seed", &kv_v2)
                .map_err(catbird_mls::MLSError::from)?;
            Ok(())
        })
        .expect("write unsynced txn 2");

        // Cut power with reordered or torn un-synced WAL frames on disk.
        vfs.cut_power_now();
        drop(db);
        let outcome = vfs
            .materialize_crash(policy, 0xD000 + seed)
            .expect("materialize seeded crash");
        assert!(
            outcome.wal_writes_reordered_or_dropped > 0,
            "seed {seed}: crash policy {policy:?} did not disturb any un-synced WAL writes"
        );

        let reopened = MlsAccountDb::open_native(&db_path, &TEST_DB_KEY, OpenMode::App)
            .expect("reopen seeded db");
        assert_integrity_ok(
            &reopened,
            &format!("seed={seed} {sector_mode:?} {policy:?}"),
        );

        // Must observe strictly atomic state: EITHER complete tx1 baseline OR complete tx2,
        // NEVER half-committed rows or corrupt pages.
        reopened
            .read_tx(|rx| {
                assert!(
                    rx.get_message("msg-seq-1")?.is_some(),
                    "seed {seed}: durable baseline msg-seq-1 lost!"
                );
                let msg2 = rx.get_message("msg-seq-2")?.is_some();
                let pending_next = rx.get_pending_op("send_message", "op-next")?.is_some();
                let tree_bytes = RusqliteKvBackend(rx.conn())
                    .kv_get(1, SCOPE_TREE, b"tree:seed")
                    .map_err(catbird_mls::MLSError::from)?
                    .expect("tree:seed present");
                let tree: Vec<u8> =
                    decode_kv_value(&tree_bytes).map_err(catbird_mls::MLSError::from)?;
                let journals = rx.list_mutation_journal_pending()?;

                if msg2 {
                    assert!(
                        !pending_next,
                        "seed {seed}: partial commit (msg2 + pending_next)"
                    );
                    assert_eq!(
                        tree,
                        vec![0x22u8; 48],
                        "seed {seed}: openmls_kv skewed vs msg2"
                    );
                    assert_eq!(journals.len(), 1);
                    assert_eq!(journals[0].journal_id, "j-2");
                } else {
                    assert!(
                        pending_next,
                        "seed {seed}: partial commit (no msg2, missing pending)"
                    );
                    assert_eq!(
                        tree,
                        vec![0x11u8; 48],
                        "seed {seed}: openmls_kv skewed vs baseline"
                    );
                    assert_eq!(journals.len(), 1);
                    assert_eq!(journals[0].journal_id, "j-1");
                }
                Ok(())
            })
            .expect("verify seeded atomic invariant");

        drop(reopened);
    }
    TornWriteVfs::evict_under(dir.path());
}
