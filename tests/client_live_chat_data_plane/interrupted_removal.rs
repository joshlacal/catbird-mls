//! A device removal whose backup key change fails partway is finished later, through the real
//! native client: by the background flush, by asking for a recovery code, or by a retry.

use super::*;
use std::sync::atomic::AtomicBool;

use catbird_mls::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks, SimClock as _};

/// Longer than both the failed-refresh backoff and the idle refresh interval.
const LATER_MS: i64 = 11 * 60 * 1000;

/// Refuses every write that would create a new backup epoch while `armed`.
struct EpochWriteOutage {
    inner: Arc<dyn PlatformTransport>,
    armed: AtomicBool,
    refused: AtomicUsize,
}

impl PlatformTransport for EpochWriteOutage {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        if self.armed.load(Ordering::SeqCst)
            && request.url.ends_with("/xrpc/com.atproto.space.applyWrites")
            && request
                .body
                .as_deref()
                .is_some_and(|body| String::from_utf8_lossy(body).contains("partridge.epochMember"))
        {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Ok(PlatformHttpResponse {
                status: 500,
                headers: Vec::new(),
                body: br#"{"error":"InternalServerError","message":"injected"}"#.to_vec(),
            });
        }
        self.inner.execute_http(request)
    }

    fn connect_realtime_stream(&self, url: String, cursor: Option<i64>) -> Result<(), MLSError> {
        self.inner.connect_realtime_stream(url, cursor)
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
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

    outage.armed.store(true, Ordering::SeqCst);
    alice
        .revoke_device(&lost_device)
        .expect_err("the key change was refused");
    assert!(outage.refused.load(Ordering::SeqCst) > 0);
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
