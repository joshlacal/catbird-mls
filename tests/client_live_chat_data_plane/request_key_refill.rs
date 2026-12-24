//! A device keeps enough request keys on `mls-ds` for new one-to-one chats to reach it.
//!
//! Every clock here is injected: no test sleeps.

use super::*;
use catbird_mls::client::{extract_leaf_partridge_epoch_floor, PartridgeEpochFloorExt};
use catbird_mls::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks, SimClock as _};
use openmls::prelude::tls_codec::Deserialize as _;

const PUBLISH_KEYS: &str = "/xrpc/blue.catbird.chat.publishDirectRequestKeys";
const MINUTE_MS: i64 = 60_000;
const DAY_MS: i64 = 86_400_000;
/// Keys published at enrollment, and held after a refill.
const ENROLLED: usize = 8;
const REFILLED: usize = 32;

struct Fixture {
    tmp: tempfile::TempDir,
    ds: Arc<SharedMockDs>,
    clock: Arc<FixedStepClock>,
    bob: Arc<CatbirdMlsClient>,
    bob_dev: String,
}

/// Bob, freshly enrolled, on a clock that moves only when the test moves it.
fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ds = SharedMockDs::new();
    // An hour behind the strangers' real clocks, so a test can move Bob's clock and still have
    // them accept the lifetime of the keys he publishes then.
    let start_ms = chrono::Utc::now().timestamp_millis() - 60 * MINUTE_MS;
    let clock = Arc::new(FixedStepClock::new(start_ms, 0));
    let bob_dev = new_id();
    let bob = CatbirdMlsClient::open_with_hooks(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("bob").to_string_lossy().into_owned(),
            account_did: BOB_DID.to_string(),
            device_id: bob_dev.clone(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new()),
        ds.for_account(BOB_DID),
        None,
        SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy)),
    )
    .expect("open bob");
    bob.enroll_device(&oauth_scopes()).expect("enroll bob");
    Fixture {
        tmp,
        ds,
        clock,
        bob,
        bob_dev,
    }
}

impl Fixture {
    fn keys_left(&self) -> usize {
        self.ds.inner.lock().unwrap().dr_keys[BOB_DID].len()
    }

    fn publications(&self) -> usize {
        let g = self.ds.inner.lock().unwrap();
        g.http_log
            .iter()
            .filter(|(who, url, _)| who == BOB_DID && url.ends_with(PUBLISH_KEYS))
            .count()
    }

    fn revision(&self) -> i64 {
        self.ds.inner.lock().unwrap().dr_revisions[&(BOB_DID.to_string(), self.bob_dev.clone())]
    }

    fn advance(&self, ms: i64) {
        self.clock.advance_ms(ms);
        self.ds.inner.lock().unwrap().dr_pool_now_ms = Some(self.clock.now_ms());
    }

    /// The DS hands out `count` of Bob's keys to chats that never reach him.
    fn use_up(&self, count: usize) {
        let mut g = self.ds.inner.lock().unwrap();
        let keys = g.dr_keys.get_mut(BOB_DID).unwrap();
        keys.truncate(keys.len() - count);
    }

    /// A new person starts a one-to-one chat with Bob.
    fn stranger_writes(&self, n: usize) -> String {
        let did = format!(
            "did:plc:stranger{}aaaaaaaaaaaaaaa",
            (b'a' + n as u8) as char
        );
        let stranger = live_client(
            self.tmp.path(),
            &self.ds,
            &format!("stranger-{n}"),
            &did,
            &new_id(),
            &Arc::new(MemKeyStore::new()),
        );
        stranger
            .enroll_device(&oauth_scopes())
            .expect("enroll stranger");
        let cid = new_id();
        stranger
            .create_group(
                &cid,
                DS_DID,
                vec![BOB_DID.to_string()],
                None,
                Some(format!("hello from {n}")),
            )
            .expect("the DS still has a key for Bob");
        cid
    }
}

/// Bob enrolls with eight keys. The tenth person to write to him still gets through, and he can
/// read each opening, including the ones made with keys from the refill.
#[test]
fn more_people_can_start_a_chat_than_the_first_batch_of_keys_allows() {
    let f = fixture();
    for n in 0..ENROLLED + 2 {
        let cid = f.stranger_writes(n);
        f.bob.sync().expect("bob syncs");
        assert!(
            f.bob
                .list_messages(&cid, None, 20)
                .unwrap()
                .iter()
                .any(|m| m.plaintext_json.contains(&format!("hello from {n}"))),
            "bob reads opening {n}"
        );
    }
    assert_eq!(
        f.publications(),
        2,
        "one refill after the enrollment's batch"
    );
    assert_eq!(f.revision(), 2);
    assert_eq!(f.keys_left(), REFILLED - (ENROLLED + 1));
}

#[test]
fn a_full_pool_is_left_alone() {
    let f = fixture();
    for _ in 0..3 {
        f.bob.sync().expect("sync");
        f.advance(16 * MINUTE_MS);
    }
    assert_eq!(f.publications(), 1);
    assert_eq!(f.keys_left(), ENROLLED);
}

/// A device that enrolled long ago and ran out before this upkeep existed recovers by itself.
#[test]
fn an_empty_pool_is_refilled_at_the_next_check() {
    let f = fixture();
    f.bob.sync().expect("a first check finds enough keys");
    f.use_up(ENROLLED);
    f.bob.sync().expect("inside the check interval");
    assert_eq!(f.publications(), 1);
    f.advance(16 * MINUTE_MS);
    f.bob.sync().expect("the next check");
    assert_eq!(f.keys_left(), REFILLED);
    let cid = f.stranger_writes(0);
    f.bob.sync().expect("bob imports the opening");
    assert!(!f.bob.list_messages(&cid, None, 20).unwrap().is_empty());
}

/// Nobody wrote for three weeks: the DS no longer counts the old keys, so Bob publishes new ones
/// while they could still be handed out.
#[test]
fn keys_that_are_running_out_of_time_are_replaced() {
    let f = fixture();
    f.advance(20 * DAY_MS);
    f.bob.sync().expect("sync");
    assert_eq!(f.publications(), 1, "eight days left is enough");
    f.advance(2 * DAY_MS);
    f.bob.sync().expect("sync");
    assert_eq!(f.publications(), 2);
    assert_eq!(f.keys_left(), ENROLLED + REFILLED);
}

#[test]
fn a_pool_that_was_switched_off_stays_off() {
    let f = fixture();
    f.use_up(ENROLLED);
    f.ds.inner.lock().unwrap().dr_pool_disabled = true;
    f.bob.sync().expect("sync");
    assert_eq!(f.publications(), 1);
}

/// The DS took the new keys but its answer was lost: the next check sees them and adds none, and
/// the keys it did take can be opened.
#[test]
fn a_lost_answer_never_doubles_the_refill() {
    let f = fixture();
    f.use_up(ENROLLED);
    f.ds.inner.lock().unwrap().lose_next_dr_keys_response = true;
    f.bob.sync().expect("a lost answer never fails a sync");
    assert_eq!(f.keys_left(), REFILLED);
    f.advance(2 * MINUTE_MS);
    f.bob.sync().expect("sync");
    assert_eq!(f.publications(), 2);
    assert_eq!(f.revision(), 2);
    let cid = f.stranger_writes(0);
    f.bob.sync().expect("bob imports the opening");
    assert!(!f.bob.list_messages(&cid, None, 20).unwrap().is_empty());
}

/// Refusals never fail a sync, and each one doubles the wait before the next attempt.
#[test]
fn a_refused_refill_waits_longer_each_time() {
    let f = fixture();
    f.use_up(ENROLLED);
    let refuse = || {
        f.ds.inner.lock().unwrap().xrpc_failures.push((
            PUBLISH_KEYS,
            503,
            "CapacityUnavailable",
            None,
        ))
    };
    refuse();
    f.bob.sync().expect("a refusal never fails a sync");
    assert_eq!(f.publications(), 2);
    f.bob.sync().expect("inside the wait");
    assert_eq!(f.publications(), 2);
    refuse();
    f.advance(MINUTE_MS);
    f.bob.sync().expect("second refusal");
    assert_eq!(f.publications(), 3);
    f.advance(MINUTE_MS);
    f.bob.sync().expect("inside the longer wait");
    assert_eq!(f.publications(), 3);
    f.advance(MINUTE_MS);
    f.bob.sync().expect("the third attempt lands");
    assert_eq!(f.publications(), 4);
    assert_eq!(f.keys_left(), REFILLED);
}

/// The `0xFF02` leaf extension of every key the DS holds for Bob.
fn leaf_exts(f: &Fixture) -> Vec<Option<PartridgeEpochFloorExt>> {
    f.ds.inner.lock().unwrap().dr_keys[BOB_DID]
        .iter()
        .map(|(_, package, _)| {
            let bytes = STANDARD.decode(package["bytes"].as_str().unwrap()).unwrap();
            let message = MlsMessageIn::tls_deserialize(&mut bytes.as_slice()).unwrap();
            let MlsMessageBodyIn::KeyPackage(package) = message.extract() else {
                panic!("not a KeyPackage");
            };
            let package = package
                .validate(
                    openmls_rust_crypto::OpenMlsRustCrypto::default().crypto(),
                    ProtocolVersion::Mls10,
                )
                .unwrap();
            extract_leaf_partridge_epoch_floor(package.leaf_node()).unwrap()
        })
        .collect()
}

/// Bob set up his backup after he enrolled. The keys a refill adds carry his epoch floor, like
/// every other leaf of his, and an opening made with one still reaches him.
#[test]
fn refilled_keys_carry_the_epoch_floor() {
    let f = fixture();
    let ext = PartridgeEpochFloorExt::from_epoch_material(&[0x5a; 32], 7, &[0xa5; 1216]).unwrap();
    f.bob
        .set_own_partridge_epoch_floor_ext(&ext)
        .expect("bob's backup epoch");
    f.use_up(ENROLLED);
    f.bob.sync().expect("sync");
    assert_eq!(leaf_exts(&f), vec![Some(ext); REFILLED]);

    let cid = f.stranger_writes(0);
    f.bob.sync().expect("bob imports the opening");
    assert!(!f.bob.list_messages(&cid, None, 20).unwrap().is_empty());
}
