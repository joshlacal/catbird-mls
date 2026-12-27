//! A device removal whose backup key change fails partway is finished later, through the real
//! native client: by the background flush, by asking for a recovery code, or by a retry.

use super::*;
use std::sync::atomic::AtomicBool;

use catbird_mls::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks, SimClock as _};
use labyrinth::vault_key_table::VaultKeyTable;

/// Longer than both the failed-refresh backoff and the idle refresh interval.
const LATER_MS: i64 = 11 * 60 * 1000;

/// Refuses every write that would create a new backup epoch while `armed`, and every backup
/// request once a device revocation was published while `cut_after_publish` is set.
struct EpochWriteOutage {
    inner: Arc<dyn PlatformTransport>,
    armed: AtomicBool,
    cut_after_publish: AtomicBool,
    cut: AtomicBool,
    refused: AtomicUsize,
}

impl PlatformTransport for EpochWriteOutage {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, catbird_mls::PlatformCallbackError> {
        let body = String::from_utf8_lossy(request.body.as_deref().unwrap_or_default());
        let epoch_write = request.url.ends_with("/xrpc/com.atproto.space.applyWrites")
            && body.contains("partridge.epochMember");
        let publishes = request.url.contains("/xrpc/com.atproto.repo.")
            && body.contains("blue.catbird.chat.deviceRevocation");
        let cut =
            self.cut.load(Ordering::SeqCst) && request.url.contains("/xrpc/com.atproto.space.");
        if publishes && self.cut_after_publish.load(Ordering::SeqCst) {
            self.cut.store(true, Ordering::SeqCst);
        }
        if cut || (self.armed.load(Ordering::SeqCst) && epoch_write) {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Ok(PlatformHttpResponse {
                status: 500,
                headers: Vec::new(),
                body: br#"{"error":"InternalServerError","message":"injected"}"#.to_vec(),
            });
        }
        self.inner.execute_http(request)
    }

    fn connect_realtime_stream(&self, url: String, cursor: Option<i64>) -> Result<(), catbird_mls::PlatformCallbackError> {
        self.inner.connect_realtime_stream(url, cursor)
    }

    fn disconnect_realtime_stream(&self) -> Result<(), catbird_mls::PlatformCallbackError> {
        self.inner.disconnect_realtime_stream()
    }
}

struct Fixture {
    _tmp: tempfile::TempDir,
    ds: Arc<SharedMockDs>,
    clock: Arc<FixedStepClock>,
    outage: Arc<EpochWriteOutage>,
    alice: Arc<CatbirdMlsClient>,
    lost_device: String,
    old_code: String,
}

fn client(
    tmp: &tempfile::TempDir,
    clock: &Arc<FixedStepClock>,
    name: &str,
    device_id: &str,
    transport: Arc<dyn PlatformTransport>,
) -> Arc<CatbirdMlsClient> {
    let client = CatbirdMlsClient::open_with_hooks(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join(name).to_string_lossy().into_owned(),
            account_did: ALICE_DID.to_string(),
            device_id: device_id.to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new()),
        transport,
        None,
        SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy)),
    )
    .expect("open client");
    client.enroll_device(&oauth_scopes()).expect("enroll");
    client
}

/// Alice removed a lost device; the new backup keys could not be written.
fn interrupted_removal() -> Fixture {
    let f = before_removal();
    f.outage.armed.store(true, Ordering::SeqCst);
    f.alice
        .revoke_device(&f.lost_device)
        .expect_err("the key change was refused");
    assert!(f.outage.refused.load(Ordering::SeqCst) > 0);
    f
}

fn before_removal() -> Fixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FixedStepClock::new(
        chrono::Utc::now().timestamp_millis(),
        0,
    ));
    let ds = SharedMockDs::new_with_now_fn(Arc::new({
        let clock = clock.clone();
        move || clock.now_ms()
    }));
    let outage = Arc::new(EpochWriteOutage {
        inner: ds.for_account(ALICE_DID),
        armed: AtomicBool::new(false),
        cut_after_publish: AtomicBool::new(false),
        cut: AtomicBool::new(false),
        refused: AtomicUsize::new(0),
    });
    let alice = client(
        &tmp,
        &clock,
        "alice",
        &new_id(),
        catbird_mls::client::traits::in_memory_public_reads(outage.clone()),
    );
    let receipt = alice.setup_recovery_code_with_receipt().expect("code");
    alice
        .acknowledge_recovery_generation(receipt.recovery_generation)
        .expect("acknowledge");
    let lost_device = new_id();
    let lost = client(
        &tmp,
        &clock,
        "lost",
        &lost_device,
        ds.for_account(ALICE_DID),
    );
    lost.restore_with_recovery_code(&receipt.code)
        .expect("lost device joins the backup");
    // Past the cached device directory, which does not list the second device yet.
    clock.advance_ms(LATER_MS);
    alice.flush_labyrinth_queue().expect("alice catches up");

    Fixture {
        _tmp: tmp,
        ds,
        clock,
        outage,
        alice,
        lost_device,
        old_code: receipt.code,
    }
}

impl Fixture {
    fn end_outage(&self) {
        self.outage.armed.store(false, Ordering::SeqCst);
        self.outage.cut_after_publish.store(false, Ordering::SeqCst);
        self.outage.cut.store(false, Ordering::SeqCst);
    }

    fn restores(&self, name: &str, code: &str) -> bool {
        client(
            &self._tmp,
            &self.clock,
            name,
            &new_id(),
            self.ds.for_account(ALICE_DID),
        )
        .restore_with_recovery_code(code)
        .is_ok()
    }
}

#[test]
fn background_flush_finishes_an_interrupted_removal() {
    let f = interrupted_removal();
    let epoch = f.alice.labyrinth_status().unwrap().epoch_seq;

    // Still failing: backup itself goes on, and the removal stays pending.
    f.clock.advance_ms(LATER_MS);
    assert!(f.alice.flush_labyrinth_queue().is_err());
    assert_eq!(f.alice.labyrinth_status().unwrap().epoch_seq, epoch);

    f.end_outage();
    f.clock.advance_ms(LATER_MS);
    f.alice.flush_labyrinth_queue().expect("finishes");
    let status = f.alice.labyrinth_status().unwrap();
    assert_eq!(status.epoch_seq, epoch + 1);
    assert!(
        status.recovery_needs_attention,
        "nobody has seen the replacement code"
    );
    assert!(!f.restores("old-code", &f.old_code));

    // The user is asked for a new code, and that one works.
    let code = f.alice.setup_recovery_code().expect("new code");
    assert!(f.restores("new-code", &code));
}

#[test]
fn asking_for_a_recovery_code_finishes_an_interrupted_removal() {
    let f = interrupted_removal();
    let epoch = f.alice.labyrinth_status().unwrap().epoch_seq;
    f.end_outage();
    let code = f.alice.setup_recovery_code().expect("new code");
    assert_eq!(f.alice.labyrinth_status().unwrap().epoch_seq, epoch + 1);
    assert!(!f.restores("old-code", &f.old_code));
    assert!(f.restores("new-code", &code));
}

#[test]
fn retrying_an_interrupted_removal_returns_the_new_code() {
    let f = interrupted_removal();
    f.end_outage();
    let report = f.alice.revoke_device(&f.lost_device).expect("retry");
    assert!(report.labyrinth_rotated);
    let code = report.rekeyed_recovery_code.expect("replacement code");
    assert!(f.restores("new-code", &code));
}

#[test]
fn the_old_code_works_while_a_removal_is_interrupted() {
    let f = interrupted_removal();
    assert!(f.restores("old-code", &f.old_code));
}

/// Peers must stop trusting the removed device even when the key change fails.
#[test]
fn an_interrupted_removal_already_published_the_device_revocation() {
    let f = interrupted_removal();
    let state = f.ds.inner.lock().unwrap();
    assert!(state.http_log.iter().any(|(_, url, body)| {
        let body = String::from_utf8_lossy(body);
        url.contains("/xrpc/com.atproto.repo.")
            && body.contains("blue.catbird.chat.deviceRevocation")
            && body.contains(&f.lost_device)
    }));
}

/// Restoring with the old code takes the lost device out but keeps the code. The removal still has
/// to replace it.
#[test]
fn a_restore_with_the_old_code_does_not_complete_the_removal() {
    for retry in [false, true] {
        let f = interrupted_removal();
        f.end_outage();
        assert!(f.restores("old-code", &f.old_code));
        f.clock.advance_ms(LATER_MS);
        if retry {
            let report = f.alice.revoke_device(&f.lost_device).expect("retry");
            let code = report.rekeyed_recovery_code.expect("replacement code");
            assert!(f.restores("new-code", &code));
        } else {
            f.alice.flush_labyrinth_queue().expect("finishes");
            assert!(f.alice.labyrinth_status().unwrap().recovery_needs_attention);
        }
        assert!(!f.restores("old-code-again", &f.old_code));
    }
}

/// The removed device is listed only on the PDS, and the backup becomes unreachable right after its
/// revocation is published there. Nothing lists the device any more, so only the saved removal can
/// finish it.
fn removal_cut_off_after_publishing() -> Fixture {
    let f = before_removal();
    // A device the delivery service does not know cannot have signed the current epoch, so another
    // one signs it.
    assert!(f.restores("tablet", &f.old_code));
    f.clock.advance_ms(LATER_MS);
    f.alice.flush_labyrinth_queue().expect("alice catches up");
    f.ds.inner
        .lock()
        .unwrap()
        .device_keys
        .remove(&(ALICE_DID.to_owned(), f.lost_device.clone()))
        .expect("listed by the delivery service");
    f.clock.advance_ms(LATER_MS);
    let listed = f.alice.list_devices().expect("list devices");
    let lost = listed.iter().find(|d| d.device_id == f.lost_device);
    assert_eq!(lost.expect("listed").status, "pds_only");
    f.outage.cut_after_publish.store(true, Ordering::SeqCst);
    f.alice
        .revoke_device(&f.lost_device)
        .expect_err("the backup is unreachable");
    assert!(f.outage.cut.load(Ordering::SeqCst), "it was published");
    f.end_outage();
    f.clock.advance_ms(LATER_MS);
    f
}

#[test]
fn background_flush_finishes_a_removal_cut_off_after_publishing() {
    let f = removal_cut_off_after_publishing();
    let epoch = f.alice.labyrinth_status().unwrap().epoch_seq;
    f.alice.flush_labyrinth_queue().expect("finishes");
    let status = f.alice.labyrinth_status().unwrap();
    assert_eq!(status.epoch_seq, epoch + 1);
    assert!(status.recovery_needs_attention);
    assert!(!f.restores("old-code", &f.old_code));

    // Finished once: the next pass changes nothing.
    f.clock.advance_ms(LATER_MS);
    f.alice.flush_labyrinth_queue().expect("idle");
    assert_eq!(f.alice.labyrinth_status().unwrap().epoch_seq, epoch + 1);
}

#[test]
fn retrying_a_removal_cut_off_after_publishing_works() {
    let f = removal_cut_off_after_publishing();
    let report = f.alice.revoke_device(&f.lost_device).expect("retry");
    let code = report.rekeyed_recovery_code.expect("replacement code");
    assert!(f.restores("new-code", &code));
    assert!(!f.restores("old-code", &f.old_code));
}

/// The vault cut replaces the passkey as part of finishing the removal, so the status must not
/// offer it any more.
#[test]
fn hard_shred_after_an_interrupted_removal_reports_the_passkey_as_gone() {
    let f = before_removal();
    f.alice
        .register_passkey_prf(b"credential".to_vec(), vec![7; 32])
        .expect("passkey");
    assert!(f.alice.labyrinth_status().unwrap().has_passkey_prf);
    f.outage.armed.store(true, Ordering::SeqCst);
    f.alice
        .revoke_device(&f.lost_device)
        .expect_err("the key change was refused");
    f.end_outage();
    f.alice
        .hard_shred_partridge_vault(&VaultKeyTable::new())
        .expect("hard shred");
    let status = f.alice.labyrinth_status().unwrap();
    assert!(!status.has_passkey_prf);
    assert!(status.recovery_needs_attention);
}

/// The owner's copy of a story would still open on the lost device.
#[test]
fn no_story_is_sealed_before_an_interrupted_removal_is_finished() {
    for f in [interrupted_removal(), removal_cut_off_after_publishing()] {
        let err = seal_a_story(&f.alice);
        assert!(err.contains("still being removed"), "{err}");
        f.end_outage();
        f.clock.advance_ms(LATER_MS);
        f.alice.flush_labyrinth_queue().expect("finishes");
        // The next obstacle: this account has confirmed no Circle.
        let err = seal_a_story(&f.alice);
        assert!(!err.contains("still being removed"), "{err}");
    }
}

fn seal_a_story(alice: &CatbirdMlsClient) -> String {
    use catbird_mls::ffi::circle_story_ffi::{CircleStoryPicture, CircleStorySealRequest};
    alice
        .circle_story_seal(CircleStorySealRequest {
            circle_id: "3kcircle".into(),
            space_uri: format!("at:space/{ALICE_DID}/blue.catbird.circle.encrypted/3kcircle"),
            story_uri: format!("at://{ALICE_DID}/example.test.story/3kstory000001"),
            created_at: "2026-11-07T12:00:00.000Z".into(),
            expires_at: "2026-11-08T12:00:00.000Z".into(),
            picture: CircleStoryPicture {
                cid: "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                key: vec![0xa7; 32],
                iv: vec![0xb8; 12],
                sha256: "11".repeat(32),
                mime_type: "image/jpeg".into(),
                alt: None,
                width: None,
                height: None,
            },
            server_member_dids: vec![],
            server_highest_key_version: 0,
            now_ms: 1_794_052_800_000,
        })
        .expect_err("not sealed")
        .to_string()
}
