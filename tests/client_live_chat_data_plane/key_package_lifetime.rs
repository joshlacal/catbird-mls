//! Key-package lifetimes against late delivery (RFC 9420 Section 7.3).
//!
//! A key package lives 29 days. The sender of an Add MUST check it; a receiver's check is only
//! RECOMMENDED, "because the LeafNode might have expired in the time between when the message
//! was sent and when it was received". A device that syncs or joins late must therefore not be
//! locked out by a lifetime that ran out after the sequencer accepted the Add.
//!
//! Every clock here is injected: no test sleeps.

use super::*;
use catbird_mls::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks};

const DAY_MS: i64 = 86_400_000;

/// A device on the shared injected `clock`.
fn clocked(
    tmp: &tempfile::TempDir,
    ds: &Arc<SharedMockDs>,
    clock: &Arc<FixedStepClock>,
    name: &str,
    did: &str,
) -> Arc<CatbirdMlsClient> {
    CatbirdMlsClient::open_with_hooks(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join(name).to_string_lossy().into_owned(),
            account_did: did.to_string(),
            device_id: new_id(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new()),
        ds.for_account(did),
        None,
        // No automatic self-update: a leaf changes only when a test says so.
        SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy)).with_pcs_policy(0, 0),
    )
    .expect("open clocked client")
}

fn enrolled_clocked(
    tmp: &tempfile::TempDir,
    ds: &Arc<SharedMockDs>,
    clock: &Arc<FixedStepClock>,
    name: &str,
    did: &str,
) -> Arc<CatbirdMlsClient> {
    let client = clocked(tmp, ds, clock, name, did);
    client.enroll_device(&oauth_scopes()).expect("enroll");
    client
}

fn epoch(client: &CatbirdMlsClient, cid: &str) -> i64 {
    client
        .db()
        .read_tx(|tx| tx.get_conversation(cid))
        .unwrap()
        .unwrap()
        .epoch
}

fn members(client: &CatbirdMlsClient, cid: &str) -> BTreeSet<String> {
    client.list_members(cid).unwrap().into_iter().collect()
}

/// Alice invites `invitee`, who accepts on one of its enrolled key packages; Alice's next sync
/// then sequences the Commit that adds that key package and delivers the Welcome.
fn invite_accept_and_add(
    ds: &SharedMockDs,
    alice: &CatbirdMlsClient,
    invitee: &CatbirdMlsClient,
    invitee_did: &str,
    cid: &str,
) {
    alice
        .add_group_members(cid, vec![invitee_did.to_string()])
        .expect("alice invites");
    // The mock sequences the invitation but, unlike mls-ds, does not list the invitee.
    {
        let mut g = ds.inner.lock().unwrap();
        let provenance = g.entries[cid].last().unwrap()["signedRequest"]["body"]
            ["participantChanges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|change| change["userDid"] == invitee_did)
            .expect("the invitation names the invitee")["invitationProvenance"]
            .clone();
        g.conversations.get_mut(cid).unwrap()["participants"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "userDid": invitee_did, "role": "member", "status": "pending",
                "leafCount": 0, "invitationProvenance": provenance,
            }));
    }
    invitee.sync().expect("the invitee accepts");
    alice
        .sync()
        .expect("alice sequences the Add of the invitee's key package");
}

/// The last Commit in `cid` that adds a leaf, as mls-ds holds it: `(index, entry)`.
fn last_add_commit(ds: &SharedMockDs, cid: &str) -> (usize, Value) {
    let g = ds.inner.lock().unwrap();
    let index = g.entries[cid]
        .iter()
        .rposition(|entry| {
            matches!(
                chat_wire::signed_entry_kind(entry),
                Ok(SignedMutationKind::LeafRecoveryFulfillment)
            )
        })
        .expect("a Commit adding a leaf");
    (index, g.entries[cid][index].clone())
}

/// Alice and Bob in a synced group at the clock's start; Carol enrolled at the same instant.
struct LateSync {
    _tmp: tempfile::TempDir,
    ds: Arc<SharedMockDs>,
    clock: Arc<FixedStepClock>,
    alice: Arc<CatbirdMlsClient>,
    bob: Arc<CatbirdMlsClient>,
    carol: Arc<CatbirdMlsClient>,
    cid: String,
}

impl LateSync {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let ds = SharedMockDs::new();
        let clock = Arc::new(FixedStepClock::new(
            chrono::Utc::now().timestamp_millis(),
            0,
        ));
        let alice = enrolled_clocked(&tmp, &ds, &clock, "kpl-alice", ALICE_DID);
        let bob = enrolled_clocked(&tmp, &ds, &clock, "kpl-bob", BOB_DID);
        let carol = enrolled_clocked(&tmp, &ds, &clock, "kpl-carol", CAROL_DID);
        let cid = new_id();
        alice
            .create_group(
                &cid,
                DS_DID,
                vec![BOB_DID.to_string()],
                Some("Lifetimes".into()),
                Some("group".into()),
            )
            .expect("create group");
        bob.sync().expect("bob accepts");
        alice.sync().expect("alice adds bob");
        bob.sync().expect("bob joins");
        alice.sync().expect("alice reaches the DS head");
        Self {
            _tmp: tmp,
            ds,
            clock,
            alice,
            bob,
            carol,
            cid,
        }
    }
}

/// Fleets Run 2, High: Alice adds Carol while Carol's key package is valid, and the sequencer
/// signs the Add at that time. Bob is offline until the key package has run out. His sync must
/// still apply the Add; refusing it would fail at this entry on every later sync, because the
/// server keeps the entry.
#[test]
fn peer_add_applies_when_synced_after_the_added_key_package_expired() {
    let f = LateSync::new();
    let before = epoch(&f.bob, &f.cid);
    invite_accept_and_add(&f.ds, &f.alice, &f.carol, CAROL_DID, &f.cid);
    assert_eq!(
        epoch(&f.alice, &f.cid),
        before + 1,
        "the Add is sequenced while carol's key package is valid"
    );

    f.clock.advance_ms(30 * DAY_MS);
    f.bob
        .sync()
        .expect("a late sync applies an Add sequenced while the key package was valid");

    assert_eq!(epoch(&f.bob, &f.cid), before + 1);
    assert!(members(&f.bob, &f.cid).contains(CAROL_DID));
    // The conversation still works for the late device.
    f.bob
        .send_message(&f.cid, &new_id(), "back after a month")
        .expect("late device sends at the new epoch");
}

/// The check moved, it was not removed: an Add the sequencer accepted after the key package
/// ran out is still refused, whatever the receiving device's own clock says.
#[test]
fn peer_add_sequenced_after_the_key_package_expired_is_refused() {
    let f = LateSync::new();
    let before = epoch(&f.bob, &f.cid);
    invite_accept_and_add(&f.ds, &f.alice, &f.carol, CAROL_DID, &f.cid);
    // The sequencer's signed receipt now says it accepted the Add 30 days later.
    let (index, mut entry) = last_add_commit(&f.ds, &f.cid);
    {
        let mut g = f.ds.inner.lock().unwrap();
        let sequenced_at = chrono::DateTime::from_timestamp_millis(f.clock.peek_ms() + 30 * DAY_MS)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        entry["receivedAt"] = json!(sequenced_at);
        let next = entry["signedRequest"]["body"]["next"].clone();
        entry["sequencerReceipt"] = control_sequencer_receipt(&g, &entry, &next);
        g.entries.get_mut(&f.cid).unwrap()[index] = entry;
    }

    // Bob's clock still reads a time at which the key package is valid.
    let error = f
        .bob
        .sync()
        .expect_err("an Add sequenced after the key package expired stays refused");
    assert!(
        matches!(&error, MLSError::SyncIncomplete { failures, .. }
            if failures.len() == 1
                && matches!(&*failures[0].error, MLSError::Cryptography(message)
                    if message.contains("process Commit") && message.contains("Expired"))),
        "{error:?}"
    );
    assert_eq!(epoch(&f.bob, &f.cid), before);
}

/// Fleets Run 2, High: Bob joined from a key package and has not committed since, so his leaf
/// still carries that key package's lifetime. A month later Alice adds Carol with a fresh key
/// package. Carol must be able to join: Bob's stale lifetime is his to refresh, and refusing the
/// Welcome over it would keep every new device out of the conversation.
#[test]
fn welcome_joins_a_group_whose_idle_member_still_holds_an_expired_key_package_leaf() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let clock = Arc::new(FixedStepClock::new(
        chrono::Utc::now().timestamp_millis(),
        0,
    ));
    let alice = enrolled_clocked(&tmp, &ds, &clock, "kpl-join-alice", ALICE_DID);
    let bob = enrolled_clocked(&tmp, &ds, &clock, "kpl-join-bob", BOB_DID);
    let cid = new_id();
    alice
        .create_group(
            &cid,
            DS_DID,
            vec![BOB_DID.to_string()],
            Some("Idle member".into()),
            Some("group".into()),
        )
        .expect("create group");
    bob.sync().expect("bob accepts");
    alice.sync().expect("alice adds bob");
    bob.sync().expect("bob joins from his key package");
    alice.sync().expect("alice reaches the DS head");

    // Bob does nothing for 30 days; his leaf's key-package lifetime (29 days) runs out.
    clock.advance_ms(30 * DAY_MS);
    let carol = enrolled_clocked(&tmp, &ds, &clock, "kpl-join-carol", CAROL_DID);
    invite_accept_and_add(&ds, &alice, &carol, CAROL_DID, &cid);

    carol
        .sync()
        .expect("carol joins although an existing member's leaf lifetime ran out");
    assert_eq!(
        members(&carol, &cid),
        BTreeSet::from([
            ALICE_DID.to_string(),
            BOB_DID.to_string(),
            CAROL_DID.to_string()
        ])
    );
    carol
        .send_message(&cid, &new_id(), "joined a month-old group")
        .expect("the new member sends");
    alice
        .sync()
        .expect("alice receives the new member's message");
    assert!(alice
        .list_messages(&cid, None, 10)
        .unwrap()
        .iter()
        .any(|message| message.plaintext_json.contains("joined a month-old group")));
    // The idle member catches up too: the Add it missed carries a key package valid when sequenced.
    bob.sync().expect("the idle member applies the Add");
    assert!(members(&bob, &cid).contains(CAROL_DID));
}

/// The check that stays: the joiner's own key package. A device added from a key package that
/// has since run out does not join from that Welcome, however fresh the other leaves are.
#[test]
fn welcome_for_the_joiners_own_expired_key_package_is_still_refused() {
    let f = LateSync::new();
    invite_accept_and_add(&f.ds, &f.alice, &f.carol, CAROL_DID, &f.cid);

    f.clock.advance_ms(30 * DAY_MS);
    let error = f
        .carol
        .sync()
        .expect_err("a Welcome onto the joiner's own expired key package");
    assert!(
        matches!(&error, MLSError::SyncIncomplete { failures, .. }
            if failures.len() == 1
                && matches!(&*failures[0].error, MLSError::Cryptography(message)
                    if message.contains("stage Welcome") && message.contains("Expired"))),
        "{error:?}"
    );
}
