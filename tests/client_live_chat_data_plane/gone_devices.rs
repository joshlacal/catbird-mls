//! A member that is gone must not stop a conversation for everyone who stays.
//!
//! Devices are removed and accounts are deleted while other members are offline. Their earlier
//! entries stay in the log, and their leaves stay in the group until a Commit removes them.

use super::*;
use catbird_mls::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks};

/// Longer than any window in which a verified device directory is reused.
const PAST_DIRECTORY_REUSE_MS: i64 = 6 * 3_600_000;

struct World {
    tmp: tempfile::TempDir,
    ds: Arc<SharedMockDs>,
    clock: Arc<FixedStepClock>,
}

impl World {
    fn new() -> Self {
        let clock = Arc::new(FixedStepClock::new(
            chrono::Utc::now().timestamp_millis(),
            1,
        ));
        let archive_clock = clock.clone();
        Self {
            tmp: tempfile::tempdir().unwrap(),
            ds: SharedMockDs::new_with_now_fn(Arc::new(move || archive_clock.peek_ms())),
            clock,
        }
    }

    /// An enrolled device on the shared clock. A sibling device passes its account's recovery
    /// code; the first device of an account gets one back.
    fn device(
        &self,
        name: &str,
        did: &str,
        device: &str,
        recovery_code: Option<&str>,
    ) -> (Arc<CatbirdMlsClient>, String) {
        let client = CatbirdMlsClient::open_with_hooks(
            CatbirdMlsClientConfig {
                storage_root: self.tmp.path().join(name).to_string_lossy().into_owned(),
                account_did: did.to_string(),
                device_id: device.to_string(),
                home_ds_did: DS_DID.to_string(),
                home_ds_endpoint: DS_URL.to_string(),
                pds_endpoint: PDS_URL.to_string(),
            },
            Arc::new(MemKeyStore::new()),
            self.ds.for_account(did),
            None,
            SimClientHooks::new(self.clock.clone(), Arc::new(OsSimEntropy)).with_pcs_policy(0, 0),
        )
        .expect("open device");
        client.enroll_device(&oauth_scopes()).expect("enroll");
        let code = match recovery_code {
            Some(code) => {
                client
                    .restore_with_recovery_code(code)
                    .expect("sibling joins the account's archive");
                code.to_owned()
            }
            None => client.setup_recovery_code().expect("recovery code"),
        };
        (client, code)
    }

    /// Every client's next directory read proves the directory afresh.
    fn pass_directory_reuse(&self) {
        self.clock.advance_ms(PAST_DIRECTORY_REUSE_MS);
    }

    fn repo_answers(&self, did: &str, status: u16, code: &str) {
        self.ds
            .inner
            .lock()
            .unwrap()
            .pds_repo_status_for
            .insert(did.to_owned(), (status, code.to_owned()));
    }
}

fn settle(creator: &CatbirdMlsClient, invitees: &[&CatbirdMlsClient]) {
    for _ in 0..invitees.len().max(1) {
        for invitee in invitees {
            invitee.sync().expect("invitee requests its leaf");
        }
        creator.sync().expect("creator adds the invitees");
        for invitee in invitees {
            invitee.sync().expect("invitee joins");
        }
    }
    creator.sync().expect("creator reaches the head");
}

/// `inviter` invites `did`. The mock sequences an invitation but, unlike mls-ds, does not list the
/// invitee, so this does.
fn invite(ds: &SharedMockDs, inviter: &CatbirdMlsClient, cid: &str, did: &str) {
    inviter
        .add_group_members(cid, vec![did.to_owned()])
        .expect("invite");
    let mut g = ds.inner.lock().unwrap();
    let provenance = g.entries[cid].last().unwrap()["signedRequest"]["body"]["participantChanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|change| change["userDid"] == did)
        .expect("the invitation names the invitee")["invitationProvenance"]
        .clone();
    g.conversations.get_mut(cid).unwrap()["participants"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "userDid": did, "role": "member", "status": "pending",
            "leafCount": 0, "invitationProvenance": provenance,
        }));
}

fn has_message(client: &CatbirdMlsClient, cid: &str, id: &str) -> bool {
    client
        .list_messages(cid, None, 200)
        .unwrap()
        .iter()
        .any(|message| message.message_id == id)
}

/// The `did#device` identity of every leaf in this device's local group.
fn leaf_devices(client: &CatbirdMlsClient, cid: &str) -> BTreeSet<String> {
    client
        .db()
        .write_tx(|tx| {
            let convo = tx.get_conversation(cid)?.unwrap();
            let provider = tx.openmls_provider();
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                .map_err(|error| MLSError::Internal(format!("{error:?}")))?
                .unwrap();
            Ok(group
                .members()
                .map(|member| {
                    String::from_utf8(member.credential.serialized_content().to_vec()).unwrap()
                })
                .collect())
        })
        .unwrap()
}

/// Alice's first phone and Bob share a group. While Bob is offline Alice's second phone is
/// added, writes and renames the group, and is then removed from her account.
struct RemovedPhone {
    world: World,
    alice: Arc<CatbirdMlsClient>,
    bob: Arc<CatbirdMlsClient>,
    cid: String,
    phone: String,
    message: String,
}

fn removed_phone() -> RemovedPhone {
    let world = World::new();
    let (alice, code) = world.device("gone-a1", ALICE_DID, &new_id(), None);
    let (bob, _) = world.device("gone-b", BOB_DID, &new_id(), None);
    let cid = new_id();
    alice
        .create_group(
            &cid,
            DS_DID,
            vec![BOB_DID.into()],
            Some("Before".into()),
            Some("group".into()),
        )
        .expect("create group");
    settle(&alice, &[&bob]);

    let phone = new_id();
    let (second, _) = world.device("gone-a2", ALICE_DID, &phone, Some(&code));
    settle(&alice, &[&second]);
    let message = new_id();
    second
        .send_message(&cid, &message, "sent from the phone")
        .expect("the phone sends");
    second
        .update_group_metadata(&cid, "Renamed on the phone".into(), String::new(), None)
        .expect("the phone renames the group");
    alice.sync().expect("alice reads her phone's entries");
    world.clock.advance_ms(60_000);
    alice
        .revoke_device(&phone)
        .expect("alice removes the phone");
    RemovedPhone {
        world,
        alice,
        bob,
        cid,
        phone,
        message,
    }
}

#[test]
fn a_member_who_was_offline_reads_a_removed_phones_earlier_entries() {
    let f = removed_phone();
    f.world.pass_directory_reuse();
    f.bob
        .sync()
        .expect("entries the phone signed before its removal still verify");

    assert!(has_message(&f.bob, &f.cid, &f.message));
    assert_eq!(
        f.bob
            .get_group_metadata(&f.cid)
            .unwrap()
            .and_then(|metadata| metadata.title)
            .as_deref(),
        Some("Renamed on the phone")
    );
    assert!(!leaf_devices(&f.bob, &f.cid).contains(&format!("{ALICE_DID}#{}", f.phone)));

    let reply = new_id();
    f.bob
        .send_message(&f.cid, &reply, "caught up")
        .expect("bob sends at the head");
    f.alice.sync().expect("alice reads bob");
    assert!(has_message(&f.alice, &f.cid, &reply));
}

/// Alice, Bob and Carol share a group; then Carol's account goes away with its leaf still there.
struct GoneAccount {
    world: World,
    alice: Arc<CatbirdMlsClient>,
    bob: Arc<CatbirdMlsClient>,
    carol: Arc<CatbirdMlsClient>,
    carol_code: String,
    cid: String,
}

fn three_members() -> GoneAccount {
    let world = World::new();
    let (alice, _) = world.device("gone-a", ALICE_DID, &new_id(), None);
    let (bob, _) = world.device("gone-b", BOB_DID, &new_id(), None);
    let (carol, carol_code) = world.device("gone-c", CAROL_DID, &new_id(), None);
    let cid = new_id();
    alice
        .create_group(
            &cid,
            DS_DID,
            vec![BOB_DID.into(), CAROL_DID.into()],
            Some("Before".into()),
            Some("group".into()),
        )
        .expect("create group");
    settle(&alice, &[&bob, &carol]);
    bob.sync().expect("bob reaches the head");
    carol.sync().expect("carol reaches the head");
    GoneAccount {
        world,
        alice,
        bob,
        carol,
        carol_code,
        cid,
    }
}

#[test]
fn a_chat_keeps_working_after_a_members_account_is_gone() {
    for (status, code) in [
        (400, "RepoNotFound"),
        (400, "RepoDeactivated"),
        (400, "RepoTakendown"),
        (503, "InternalServerError"),
    ] {
        let f = three_members();
        f.world.repo_answers(CAROL_DID, status, code);
        f.world.pass_directory_reuse();

        let message = new_id();
        f.alice
            .send_message(&f.cid, &message, "still here")
            .unwrap_or_else(|error| panic!("{code}: alice sends: {error:?}"));
        f.alice
            .update_group_metadata(&f.cid, "After".into(), String::new(), None)
            .unwrap_or_else(|error| panic!("{code}: alice renames: {error:?}"));
        f.bob
            .sync()
            .unwrap_or_else(|error| panic!("{code}: bob syncs: {error:?}"));
        assert!(has_message(&f.bob, &f.cid, &message), "{code}");

        f.alice
            .remove_group_member(MemberRole::Admin, &f.cid, CAROL_DID)
            .unwrap_or_else(|error| panic!("{code}: alice removes carol: {error:?}"));
        f.world.pass_directory_reuse();
        f.bob
            .sync()
            .unwrap_or_else(|error| panic!("{code}: bob applies the removal: {error:?}"));
        assert!(
            !f.bob
                .list_members(&f.cid)
                .unwrap()
                .iter()
                .any(|did| did == CAROL_DID),
            "{code}"
        );
        let reply = new_id();
        f.bob.send_message(&f.cid, &reply, "yes").unwrap();
        f.alice.sync().unwrap();
        assert!(has_message(&f.alice, &f.cid, &reply), "{code}");
    }
}

/// Without its directory nothing vouches for the gone account's keys, so an entry it signed is
/// not taken on trust; the cursor stays below it.
#[test]
fn an_unreachable_accounts_own_entry_is_never_taken_on_trust() {
    let f = three_members();
    let before = last_seq(&f.bob, &f.cid);
    let message = new_id();
    f.carol
        .send_message(&f.cid, &message, "from carol")
        .expect("carol sends");
    f.world.repo_answers(CAROL_DID, 503, "InternalServerError");
    f.world.pass_directory_reuse();

    let error = f.bob.sync().expect_err("carol's key is unproven");
    assert!(
        format!("{error:?}").contains("HTTP 503"),
        "the directory failure is what is reported: {error:?}"
    );
    assert!(!has_message(&f.bob, &f.cid, &message));
    assert_eq!(last_seq(&f.bob, &f.cid), before);

    f.world
        .ds
        .inner
        .lock()
        .unwrap()
        .pds_repo_status_for
        .remove(CAROL_DID);
    f.bob.sync().expect("the directory answers again");
    assert!(has_message(&f.bob, &f.cid, &message));
}

/// Removing the device ends its key from that moment: what the sequencer accepted later stays
/// refused, whoever still holds the key.
#[test]
fn an_entry_sequenced_after_its_device_was_removed_stays_refused() {
    let f = removed_phone();
    let before = last_seq(&f.bob, &f.cid);
    {
        let mut g = f.world.ds.inner.lock().unwrap();
        let index = g.entries[&f.cid]
            .iter()
            .position(|entry| {
                let body = &entry["signedRequest"]["body"];
                body["actorDeviceId"] == json!(f.phone)
                    && body["$type"] == "blue.catbird.chat.defs#metadataTransitionBody"
            })
            .expect("the phone's rename");
        let mut entry = g.entries[&f.cid][index].clone();
        let sequenced_at =
            chrono::DateTime::from_timestamp_millis(f.world.clock.peek_ms() + 60_000)
                .unwrap()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        entry["receivedAt"] = json!(sequenced_at);
        let next = entry["signedRequest"]["body"]["next"].clone();
        entry["sequencerReceipt"] = control_sequencer_receipt(&g, &entry, &next);
        g.entries.get_mut(&f.cid).unwrap()[index] = entry;
    }
    f.world.pass_directory_reuse();

    f.bob
        .sync()
        .expect_err("the removed phone's key signs nothing after its removal");
    assert!(
        last_seq(&f.bob, &f.cid) > before,
        "its earlier entries apply"
    );
    assert_ne!(
        f.bob
            .get_group_metadata(&f.cid)
            .unwrap()
            .and_then(|metadata| metadata.title)
            .as_deref(),
        Some("Renamed on the phone")
    );
}

/// The `requestLeafRecovery` kinds `device` signed, oldest first.
fn recovery_kinds(ds: &SharedMockDs, device: &str) -> Vec<String> {
    ds.inner
        .lock()
        .unwrap()
        .http_log
        .iter()
        .filter(|(_, url, _)| url.ends_with("/xrpc/blue.catbird.chat.requestLeafRecovery"))
        .map(|(_, _, body)| {
            serde_json::from_slice::<Value>(body).unwrap()["signedRequest"]["body"].take()
        })
        .filter(|body| body["actorDeviceId"] == device)
        .map(|body| body["recoveryKind"].as_str().unwrap().to_owned())
        .collect()
}

/// [`three_members`], where Carol's account goes away right after an entry of hers that Alice
/// has read and Bob has not.
struct StoppedAtGoneAccount {
    chat: GoneAccount,
    /// Carol's message, at which Bob stops.
    unread: String,
    /// Alice's message after it.
    later: String,
    bob_device: String,
    /// The recovery requests Bob signed while he joined.
    asked_before: usize,
}

fn stopped_at_a_gone_account(status: u16, code: &str) -> StoppedAtGoneAccount {
    stop_at_a_gone_account(three_members(), status, code)
}

fn stop_at_a_gone_account(chat: GoneAccount, status: u16, code: &str) -> StoppedAtGoneAccount {
    let unread = new_id();
    chat.carol
        .send_message(&chat.cid, &unread, "from carol")
        .expect("carol sends");
    chat.alice.sync().expect("alice reads carol");
    chat.world.repo_answers(CAROL_DID, status, code);
    chat.world.pass_directory_reuse();
    let later = new_id();
    chat.alice
        .send_message(&chat.cid, &later, "after carol")
        .expect("alice sends");
    let bob_device = leaf_devices(&chat.bob, &chat.cid)
        .into_iter()
        .find_map(|leaf| leaf.strip_prefix(&format!("{BOB_DID}#")).map(str::to_owned))
        .unwrap();
    let asked_before = recovery_kinds(&chat.world.ds, &bob_device).len();
    StoppedAtGoneAccount {
        chat,
        unread,
        later,
        bob_device,
        asked_before,
    }
}

impl StoppedAtGoneAccount {
    /// Bob's next pass stops at Carol's entry, `apart_ms` after the last one.
    fn bob_stops(&self, apart_ms: i64) {
        self.chat.world.clock.advance_ms(apart_ms);
        self.chat
            .bob
            .sync()
            .expect_err("carol's entry stays unproven");
    }

    /// Bob's next lookup of the sequencer fails once.
    fn fail_next_sequencer_lookup(&self) {
        // Its document is remembered for a week.
        self.chat
            .bob
            .db()
            .write_tx(|tx| {
                tx.delete_account_meta(&format!("did_doc:{DS_DID}"))?;
                tx.delete_account_meta(&format!("did_doc_meta:{DS_DID}"))
            })
            .unwrap();
        let mut ds = self.chat.world.ds.inner.lock().unwrap();
        ds.transport_error_next_resolve_for = Some(DS_DID.into());
    }

    fn repairs_asked(&self) -> usize {
        let kinds =
            recovery_kinds(&self.chat.world.ds, &self.bob_device).split_off(self.asked_before);
        assert!(kinds.iter().all(|kind| kind == "replace"), "{kinds:?}");
        kinds.len()
    }
}

const MINUTE_MS: i64 = 60_000;

/// Nothing can prove Carol's entry any more, so Bob's phone asks for a new leaf by itself, Alice
/// grants it on her next sync, and Bob is back without either of them doing anything.
#[test]
fn a_chat_stopped_at_a_gone_accounts_entry_repairs_itself() {
    let f = stopped_at_a_gone_account(400, "RepoNotFound");
    let (cid, alice, bob) = (&f.chat.cid, &f.chat.alice, &f.chat.bob);
    f.bob_stops(0);
    f.bob_stops(4 * MINUTE_MS);
    f.bob_stops(4 * MINUTE_MS);
    assert_eq!(f.repairs_asked(), 0, "a short failure asks for nothing");
    f.bob_stops(4 * MINUTE_MS);
    assert_eq!(f.repairs_asked(), 1);
    f.bob_stops(1);
    assert_eq!(f.repairs_asked(), 1, "an open request is not repeated");

    alice.sync().expect("alice replaces bob's leaf");
    bob.sync().expect("bob resumes from the replacement");
    assert_eq!(leaf_devices(bob, cid), leaf_devices(alice, cid));
    assert!(!has_message(bob, cid, &f.unread), "never taken on trust");
    assert!(
        !has_message(bob, cid, &f.later),
        "entries before the replacement are not readable over MLS"
    );

    let (to_bob, from_bob) = (new_id(), new_id());
    alice.send_message(cid, &to_bob, "are you back?").unwrap();
    bob.sync().expect("bob syncs as usual");
    assert!(has_message(bob, cid, &to_bob));
    bob.send_message(cid, &from_bob, "I am").unwrap();
    alice.sync().unwrap();
    assert!(has_message(alice, cid, &from_bob));

    alice
        .remove_group_member(MemberRole::Admin, cid, CAROL_DID)
        .expect("alice removes carol");
    bob.sync().expect("bob applies the removal");
    assert_eq!(leaf_devices(bob, cid), leaf_devices(alice, cid));
    assert_eq!(f.repairs_asked(), 1);
}

/// A server that is only down comes back, and a repair would lose what it still can prove.
#[test]
fn a_chat_waits_a_day_for_a_server_that_is_down() {
    let f = stopped_at_a_gone_account(503, "InternalServerError");
    for _ in 0..5 {
        f.bob_stops(4 * 60 * MINUTE_MS);
    }
    assert_eq!(f.repairs_asked(), 0);
    f.bob_stops(8 * 60 * MINUTE_MS);
    assert_eq!(f.repairs_asked(), 1, "an account unreachable for a day");
}

/// Carol's server answers again after Bob's leaf was already replaced: his phone reads up to the
/// replacement first, so nothing is skipped.
#[test]
fn a_repair_skips_nothing_that_can_be_read_after_all() {
    let f = stopped_at_a_gone_account(400, "RepoDeactivated");
    let (cid, alice, bob) = (&f.chat.cid, &f.chat.alice, &f.chat.bob);
    for _ in 0..3 {
        f.bob_stops(6 * MINUTE_MS);
    }
    assert_eq!(f.repairs_asked(), 1);
    alice.sync().expect("alice replaces bob's leaf");
    f.chat
        .world
        .ds
        .inner
        .lock()
        .unwrap()
        .pds_repo_status_for
        .remove(CAROL_DID);

    bob.sync().expect("bob reads on and joins again");
    assert!(has_message(bob, cid, &f.unread));
    assert!(has_message(bob, cid, &f.later));
    assert_eq!(leaf_devices(bob, cid), leaf_devices(alice, cid));
    let to_bob = new_id();
    alice.send_message(cid, &to_bob, "hello again").unwrap();
    bob.sync().unwrap();
    assert!(has_message(bob, cid, &to_bob));
}

/// A failure of the network or the service says nothing about the entry, however long it lasts.
#[test]
fn a_failing_service_never_asks_for_a_repair() {
    let f = three_members();
    let device = leaf_devices(&f.bob, &f.cid)
        .into_iter()
        .find_map(|leaf| leaf.strip_prefix(&format!("{BOB_DID}#")).map(str::to_owned))
        .unwrap();
    f.alice
        .send_message(&f.cid, &new_id(), "waiting")
        .expect("alice sends");
    let asked = recovery_kinds(&f.world.ds, &device).len();
    for _ in 0..6 {
        f.world.pass_directory_reuse();
        f.world.ds.inner.lock().unwrap().xrpc_failures.push((
            "/xrpc/blue.catbird.chat.getEntries".into(),
            503,
            "ServiceUnavailable".into(),
            None,
        ));
        f.bob.sync().expect_err("the service is down");
    }
    assert_eq!(recovery_kinds(&f.world.ds, &device).len(), asked);
    f.world.ds.inner.lock().unwrap().xrpc_failures.clear();
    f.bob.sync().expect("the service answers again");
}

/// Alice removes Carol, whose account's server answers `status` and `code`, while Bob is offline.
/// Bob's next pass stops at that entry, which names Carol but needs no key of hers.
fn stopped_at_an_entry_naming_a_gone_account(status: u16, code: &str) -> StoppedAtGoneAccount {
    let chat = three_members();
    chat.world.repo_answers(CAROL_DID, status, code);
    chat.world.pass_directory_reuse();
    chat.alice
        .remove_group_member(MemberRole::Admin, &chat.cid, CAROL_DID)
        .expect("alice removes carol");
    let bob_device = leaf_devices(&chat.bob, &chat.cid)
        .into_iter()
        .find_map(|leaf| leaf.strip_prefix(&format!("{BOB_DID}#")).map(str::to_owned))
        .unwrap();
    let asked_before = recovery_kinds(&chat.world.ds, &bob_device).len();
    StoppedAtGoneAccount {
        chat,
        unread: String::new(),
        later: String::new(),
        bob_device,
        asked_before,
    }
}

/// Bob cannot resolve the sequencer for a while. The entry he stops at names an account that is
/// gone, which is not why he stops, so he keeps reading from there once the network is back.
#[test]
fn a_passing_failure_at_an_entry_naming_a_gone_account_never_asks_for_a_repair() {
    let f = stopped_at_an_entry_naming_a_gone_account(400, "RepoNotFound");
    let bob = &f.chat.bob;
    for _ in 0..6 {
        f.chat.world.pass_directory_reuse();
        f.fail_next_sequencer_lookup();
        let error = bob.sync().expect_err("the sequencer cannot be resolved");
        assert!(
            format!("{error:?}").contains("injected DID resolution transport error"),
            "{error:?}"
        );
    }
    assert_eq!(f.repairs_asked(), 0);
    bob.sync().expect("the network is back");
    assert_eq!(
        leaf_devices(bob, &f.chat.cid),
        leaf_devices(&f.chat.alice, &f.chat.cid)
    );
}

/// The entry itself is refused. That it names an account whose server is down does not make Bob
/// wait a day for that server.
#[test]
fn a_refused_entry_naming_an_unreachable_account_is_repaired_as_refused() {
    let f = stopped_at_an_entry_naming_a_gone_account(503, "InternalServerError");
    {
        let mut g = f.chat.world.ds.inner.lock().unwrap();
        let entry = g.entries.get_mut(&f.chat.cid).unwrap().last_mut().unwrap();
        entry["signedRequest"]["signature"] = json!({ "$bytes": "AAAA" });
    }
    for _ in 0..4 {
        f.bob_stops(4 * MINUTE_MS);
    }
    assert_eq!(f.repairs_asked(), 1);
}

/// Bob's replacement is ready when the service fails him once. That pass does not show that the
/// entry still stops him, so he joins from the replacement only after one that does.
#[test]
fn a_passing_failure_does_not_confirm_that_a_repair_is_needed() {
    let f = stopped_at_a_gone_account(400, "RepoNotFound");
    let (cid, alice, bob) = (&f.chat.cid, &f.chat.alice, &f.chat.bob);
    for _ in 0..3 {
        f.bob_stops(6 * MINUTE_MS);
    }
    alice.sync().expect("alice replaces bob's leaf");
    let before = last_seq(bob, cid);
    let ds = &f.chat.world.ds;
    // This service lists a Welcome once; mls-ds lists it until it is acknowledged.
    let welcomes = ds.inner.lock().unwrap().pending_welcomes.clone();
    ds.inner.lock().unwrap().xrpc_failures.push((
        "/xrpc/blue.catbird.chat.getEntries".into(),
        503,
        "ServiceUnavailable".into(),
        None,
    ));
    bob.sync().expect_err("the service is down");
    assert_eq!(last_seq(bob, cid), before, "the replacement stays pending");
    let mut answering = ds.inner.lock().unwrap();
    answering.xrpc_failures.clear();
    answering.pending_welcomes = welcomes;
    drop(answering);

    bob.sync().expect("bob joins from the replacement");
    assert_eq!(leaf_devices(bob, cid), leaf_devices(alice, cid));
}

/// Bob's phone holds no record of the request that a Welcome says it answers. Such a Welcome
/// never replaces the group he still has; he asks, and joins from the answer to that.
#[test]
fn a_replacement_this_device_has_no_request_for_is_not_joined() {
    for own_request in [None, Some(json!({ "recoveryRequestId": new_id() }))] {
        let f = stopped_at_a_gone_account(400, "RepoNotFound");
        let (cid, alice, bob) = (&f.chat.cid, &f.chat.alice, &f.chat.bob);
        for _ in 0..3 {
            f.bob_stops(6 * MINUTE_MS);
        }
        assert_eq!(f.repairs_asked(), 1);
        alice.sync().expect("alice replaces bob's leaf");
        let key = catbird_mls::client::chat_wire::own_leaf_recovery_key(cid);
        bob.db()
            .write_tx(|tx| match &own_request {
                Some(own) => {
                    let mut record: Value =
                        serde_json::from_str(&tx.get_account_meta(&key)?.unwrap())?;
                    record["recoveryRequestId"] = own["recoveryRequestId"].clone();
                    record["expiresAtMs"] = json!(0);
                    tx.put_account_meta(&key, &record.to_string(), 0)
                }
                None => tx.delete_account_meta(&key),
            })
            .unwrap();
        let before = last_seq(bob, cid);

        let _ = bob.sync();
        assert_eq!(last_seq(bob, cid), before, "bob keeps the group he has");
        assert_eq!(f.repairs_asked(), 2, "and asks for himself");

        alice.sync().expect("alice answers bob's own request");
        bob.sync().expect("bob joins from it");
        assert_eq!(leaf_devices(bob, cid), leaf_devices(alice, cid));
        let to_bob = new_id();
        alice.send_message(cid, &to_bob, "are you back?").unwrap();
        bob.sync().unwrap();
        assert!(has_message(bob, cid, &to_bob));
    }
}

/// The phone invited Carol while Bob was offline and was then removed; Carol accepted only after
/// that. Bob still proves the invitation her acceptance rests on.
#[test]
fn an_acceptance_after_the_inviting_device_was_removed_still_applies() {
    let world = World::new();
    let (alice, code) = world.device("gone-a1", ALICE_DID, &new_id(), None);
    let (bob, _) = world.device("gone-b", BOB_DID, &new_id(), None);
    let (carol, _) = world.device("gone-c", CAROL_DID, &new_id(), None);
    let cid = new_id();
    alice
        .create_group(
            &cid,
            DS_DID,
            vec![BOB_DID.into()],
            Some("Before".into()),
            Some("group".into()),
        )
        .expect("create group");
    settle(&alice, &[&bob]);
    let phone = new_id();
    let (second, _) = world.device("gone-a2", ALICE_DID, &phone, Some(&code));
    settle(&alice, &[&second]);
    invite(&world.ds, &second, &cid, CAROL_DID);
    alice.sync().expect("alice reads the invitation");
    world.clock.advance_ms(60_000);
    alice
        .revoke_device(&phone)
        .expect("alice removes the phone");
    settle(&alice, &[&carol]);

    world.pass_directory_reuse();
    bob.sync().expect("bob catches up");
    let leaves = leaf_devices(&alice, &cid);
    assert!(leaves.iter().any(|leaf| leaf.starts_with(CAROL_DID)));
    assert_eq!(leaf_devices(&bob, &cid), leaves);
    let message = new_id();
    carol.send_message(&cid, &message, "hello").unwrap();
    bob.sync().unwrap();
    assert!(has_message(&bob, &cid, &message));
}

/// Alice's phone and Bob's two phones share a group, and Bob erases the second one while
/// nobody else is syncing: its leaf is still in everybody's group.
struct ErasedPhone {
    world: World,
    alice: Arc<CatbirdMlsClient>,
    bob: Arc<CatbirdMlsClient>,
    cid: String,
    erased: String,
}

fn erased_phone() -> ErasedPhone {
    let world = World::new();
    let (alice, _) = world.device("gone-a", ALICE_DID, &new_id(), None);
    let (bob, code) = world.device("gone-b1", BOB_DID, &new_id(), None);
    let cid = new_id();
    alice
        .create_group(
            &cid,
            DS_DID,
            vec![BOB_DID.into()],
            Some("Chat".into()),
            Some("group".into()),
        )
        .expect("create group");
    settle(&alice, &[&bob]);
    let device = new_id();
    let (second, _) = world.device("gone-b2", BOB_DID, &device, Some(&code));
    settle(&alice, &[&second]);
    bob.sync().expect("bob reaches the head");
    second.retire_current_device().expect("bob erases it");
    world.pass_directory_reuse();
    let erased = format!("{BOB_DID}#{device}");
    assert!(leaf_devices(&alice, &cid).contains(&erased));
    ErasedPhone {
        world,
        alice,
        bob,
        cid,
        erased,
    }
}

impl ErasedPhone {
    /// Carol is invited and accepts, and Alice adds her next to the erased phone's leaf.
    fn carol_is_added(&self) -> Arc<CatbirdMlsClient> {
        let (carol, _) = self.world.device("gone-c", CAROL_DID, &new_id(), None);
        invite(&self.world.ds, &self.alice, &self.cid, CAROL_DID);
        carol.sync().expect("carol accepts");
        self.alice.sync().expect("alice adds carol");
        carol
    }
}

#[test]
fn a_new_member_joins_a_group_an_erased_phone_was_in() {
    let f = erased_phone();
    let carol = f.carol_is_added();
    carol.sync().expect("carol joins");
    let message = new_id();
    carol
        .send_message(&f.cid, &message, "hello from carol")
        .expect("carol sends");
    for client in [&f.alice, &f.bob, &carol] {
        client.sync().expect("everyone reads on");
    }
    f.bob.sync().expect("bob reaches the head");
    carol.sync().expect("carol reaches the head");
    for (name, client) in [("alice", &f.alice), ("bob", &f.bob), ("carol", &carol)] {
        assert!(has_message(client, &f.cid, &message), "{name}");
        let leaves = leaf_devices(client, &f.cid);
        assert!(!leaves.contains(&f.erased), "{name}: nobody had to act");
        assert_eq!(leaves.len(), 3, "{name}");
    }
}

/// The leaf is accepted for the revocation its account signed. Without one, a leaf its account
/// does not list is refused as before.
#[test]
fn a_new_member_still_refuses_a_leaf_nobody_vouches_for() {
    let f = erased_phone();
    let device = f.erased.split_once('#').unwrap().1.to_owned();
    // Carol sees neither the phone's enrollment nor its revocation.
    {
        let mut g = f.world.ds.inner.lock().unwrap();
        for collection in [
            "blue.catbird.chat.device",
            "blue.catbird.chat.deviceRevocation",
        ] {
            g.pds_records
                .remove(&(BOB_DID.into(), collection.into(), device.clone()))
                .expect("the phone's record");
        }
    }
    let carol = f.carol_is_added();
    carol
        .sync()
        .expect_err("carol cannot tell whose leaf that is");
    assert!(carol
        .db()
        .read_tx(|tx| tx.get_conversation(&f.cid))
        .unwrap()
        .is_none());
}

/// How many leaf-removing Commits `device` submitted.
fn leaf_removals(ds: &SharedMockDs, device: &str) -> usize {
    ds.inner
        .lock()
        .unwrap()
        .http_log
        .iter()
        .filter(|(_, url, _)| url.ends_with("/xrpc/blue.catbird.chat.submitTransition"))
        .map(|(_, _, body)| {
            serde_json::from_slice::<Value>(body).unwrap()["signedRequest"]["body"].take()
        })
        .filter(|body| {
            body["actorDeviceId"] == device
                && body["$type"] == "blue.catbird.chat.defs#commitTransitionBody"
                && body["manifest"]["leafChanges"]
                    .as_array()
                    .is_some_and(|changes| !changes.is_empty())
        })
        .count()
}

fn device_of(client: &CatbirdMlsClient) -> String {
    client
        .list_devices()
        .expect("own devices")
        .into_iter()
        .find(|device| device.is_current_device)
        .expect("this device")
        .device_id
}

/// Bob is no admin, but the erased phone was his own.
#[test]
fn the_same_accounts_other_phone_removes_an_erased_phones_leaf() {
    let f = erased_phone();
    let message = new_id();
    f.bob.list_devices().expect("bob's phone sees the erasure");
    f.bob.send_message(&f.cid, &message, "still here").unwrap();
    f.bob.sync().expect("bob's phone removes the leaf");
    assert!(!leaf_devices(&f.bob, &f.cid).contains(&f.erased));
    assert_eq!(leaf_removals(&f.world.ds, &device_of(&f.bob)), 1);
    f.bob.sync().expect("nothing is left to remove");
    assert_eq!(leaf_removals(&f.world.ds, &device_of(&f.bob)), 1);
    f.alice.sync().expect("alice applies the removal");
    assert!(has_message(&f.alice, &f.cid, &message));
    assert_eq!(leaf_devices(&f.alice, &f.cid), leaf_devices(&f.bob, &f.cid));
    assert_eq!(leaf_removals(&f.world.ds, &device_of(&f.alice)), 0);
}

/// The chat is idle, and the server refuses the first removal: the sync still succeeds, and the
/// next try waits an hour.
#[test]
fn a_refused_removal_waits_and_never_fails_a_sync() {
    let f = erased_phone();
    let device = device_of(&f.bob);
    f.world.ds.inner.lock().unwrap().xrpc_failures.push((
        "/xrpc/blue.catbird.chat.submitTransition",
        403,
        "NotAuthorized",
        None,
    ));
    for _ in 0..3 {
        f.bob.sync().expect("a refused removal is not an error");
        assert!(leaf_devices(&f.bob, &f.cid).contains(&f.erased));
        assert_eq!(leaf_removals(&f.world.ds, &device), 1);
    }
    f.world.clock.advance_ms(3_600_000);
    f.bob.sync().expect("bob's phone tries again");
    assert!(!leaf_devices(&f.bob, &f.cid).contains(&f.erased));
    assert_eq!(leaf_removals(&f.world.ds, &device), 2);
}

/// Carol, a member, learns that the phone was erased. Only an admin or the phone's own account
/// removes its leaf, so she leaves it to Alice.
#[test]
fn a_member_who_is_no_admin_leaves_another_accounts_leaf_alone() {
    let f = erased_phone();
    let (carol, _) = f.world.device("gone-c", CAROL_DID, &new_id(), None);
    invite(&f.world.ds, &f.alice, &f.cid, CAROL_DID);
    // Alice adds Carol while her own removal of the leaf is refused.
    carol.sync().expect("carol accepts");
    f.alice
        .db()
        .write_tx(|tx| {
            let now_ms = f.world.clock.peek_ms();
            tx.put_account_meta(
                &format!("retired_leaf_removal_retry_at:{}", f.cid),
                &(now_ms + 3_000_000).to_string(),
                now_ms,
            )
        })
        .unwrap();
    f.alice.sync().expect("alice adds carol");
    carol.sync().expect("carol joins");
    for _ in 0..2 {
        carol
            .send_message(&f.cid, &new_id(), "hello")
            .expect("carol sends");
        carol.sync().expect("carol syncs");
    }
    assert!(leaf_devices(&carol, &f.cid).contains(&f.erased));
    assert_eq!(leaf_removals(&f.world.ds, &device_of(&carol)), 0);

    f.world.clock.advance_ms(3_600_000);
    f.alice.sync().expect("alice removes the leaf");
    carol.sync().expect("carol applies the removal");
    assert!(!leaf_devices(&carol, &f.cid).contains(&f.erased));
}

/// Bob's only phone is erased without leaving the group. New members join next to its leaf, and
/// it stays until his next phone is in: it is what lets that phone back in.
#[test]
fn an_erased_only_phone_keeps_its_place_until_the_next_one_joins() {
    let world = World::new();
    let (alice, _) = world.device("gone-a", ALICE_DID, &new_id(), None);
    let old = new_id();
    let (bob, code) = world.device("gone-b1", BOB_DID, &old, None);
    let cid = new_id();
    alice
        .create_group(
            &cid,
            DS_DID,
            vec![BOB_DID.into()],
            Some("Chat".into()),
            Some("group".into()),
        )
        .expect("create group");
    settle(&alice, &[&bob]);
    // The phone cannot tell that it is the only one, so it does not leave its groups first.
    world.ds.inner.lock().unwrap().xrpc_failures.push((
        "/xrpc/blue.catbird.chat.getOwnDevices",
        503,
        "ServiceUnavailable",
        None,
    ));
    bob.retire_current_device().expect("bob erases it");
    world.pass_directory_reuse();
    let erased = format!("{BOB_DID}#{old}");

    let (carol, _) = world.device("gone-c", CAROL_DID, &new_id(), None);
    invite(&world.ds, &alice, &cid, CAROL_DID);
    settle(&alice, &[&carol]);
    let message = new_id();
    carol.send_message(&cid, &message, "hello").unwrap();
    alice.sync().unwrap();
    assert!(has_message(&alice, &cid, &message));
    assert!(leaf_devices(&alice, &cid).contains(&erased));

    let new = new_id();
    let (bob, _) = world.device("gone-b2", BOB_DID, &new, Some(&code));
    settle(&alice, &[&bob]);
    for client in [&alice, &carol, &bob] {
        client.sync().expect("everyone reads on");
    }
    let leaves = leaf_devices(&alice, &cid);
    assert!(leaves.contains(&format!("{BOB_DID}#{new}")));
    assert!(!leaves.contains(&erased));
    assert_eq!(leaf_devices(&carol, &cid), leaves);
    assert_eq!(leaf_devices(&bob, &cid), leaves);
    let reply = new_id();
    bob.send_message(&cid, &reply, "back on a new phone")
        .unwrap();
    carol.sync().unwrap();
    assert!(has_message(&carol, &cid, &reply));
}

/// [`stopped_at_a_gone_account`], repaired: Bob is back, without what was written meanwhile.
/// Alice's phone can back that up only if it backed `chat` up before Carol's account went away.
fn repaired_after_a_gone_account(
    chat: GoneAccount,
    status: u16,
    code: &str,
) -> StoppedAtGoneAccount {
    let f = stop_at_a_gone_account(chat, status, code);
    for _ in 0..4 {
        f.bob_stops(9 * 60 * MINUTE_MS);
    }
    f.chat.alice.sync().expect("alice replaces bob's leaf");
    f.chat.bob.sync().expect("bob resumes");
    assert!(!has_message(&f.chat.bob, &f.chat.cid, &f.later));
    f
}

impl StoppedAtGoneAccount {
    /// Bob's phone runs its backup, `after_ms` after the last time.
    fn bob_backs_up(&self, after_ms: i64) {
        self.chat.world.clock.advance_ms(after_ms);
        self.chat.bob.flush_labyrinth_queue().expect("bob backs up");
    }

    fn bob_has(&self, message: &str) -> bool {
        has_message(&self.chat.bob, &self.chat.cid, message)
    }

    fn still_looking(&self) -> bool {
        self.chat
            .bob
            .db()
            .read_tx(|tx| tx.get_account_meta("native.missed_entries"))
            .unwrap()
            .is_some()
    }

    fn carol_is_back(&self) {
        let mut ds = self.chat.world.ds.inner.lock().unwrap();
        ds.pds_repo_status_for.remove(CAROL_DID);
    }
}

/// What Alice wrote while Bob's chat was stopped is in the backup when he is back.
#[test]
fn a_repaired_phone_loads_what_it_missed_from_the_backup() {
    let f = repaired_after_a_gone_account(backed_up_chat(), 400, "RepoNotFound");
    f.chat
        .alice
        .flush_labyrinth_queue()
        .expect("alice backs up");
    f.bob_backs_up(0);
    assert!(f.bob_has(&f.later));
    assert!(
        !f.bob_has(&f.unread),
        "a deleted account's messages stay hidden"
    );

    f.bob_backs_up(11 * MINUTE_MS);
    assert!(f.still_looking(), "her account may come back");

    f.carol_is_back();
    f.bob_backs_up(21 * MINUTE_MS);
    assert!(
        f.bob_has(&f.unread),
        "her account was not deleted after all"
    );
    assert!(!f.still_looking(), "nothing is missing any more");
}

/// Alice's phone backs up only after Bob's first looked.
#[test]
fn a_repaired_phone_keeps_looking_for_what_is_not_backed_up_yet() {
    let f = repaired_after_a_gone_account(backed_up_chat(), 400, "RepoNotFound");
    f.bob_backs_up(0);
    assert!(!f.bob_has(&f.later));

    f.chat
        .alice
        .flush_labyrinth_queue()
        .expect("alice backs up");
    f.bob_backs_up(5 * MINUTE_MS);
    assert!(
        !f.bob_has(&f.later),
        "every flush would read the whole archive"
    );
    f.bob_backs_up(6 * MINUTE_MS);
    assert!(f.bob_has(&f.later));
}

/// Alice's phone cannot back the chat up while Carol's server is down, which can last for days.
#[test]
fn a_repaired_phone_finds_what_it_missed_once_a_server_is_back() {
    let f = repaired_after_a_gone_account(three_members(), 503, "InternalServerError");
    for hours in [0, 1, 24] {
        f.chat
            .alice
            .flush_labyrinth_queue()
            .expect_err("carol's devices are unproven");
        f.bob_backs_up(hours * 60 * MINUTE_MS);
    }
    assert!(!f.bob_has(&f.later));

    f.carol_is_back();
    f.chat
        .alice
        .flush_labyrinth_queue()
        .expect("alice backs up");
    f.bob_backs_up(24 * 60 * MINUTE_MS);
    assert!(f.bob_has(&f.later) && f.bob_has(&f.unread));
    assert!(!f.still_looking());
}

/// Some entries are never backed up, so the search ends. A phone that was off for longer than
/// that still looks.
#[test]
fn a_repaired_phone_looks_for_a_month_of_use() {
    let f = repaired_after_a_gone_account(backed_up_chat(), 400, "RepoNotFound");
    f.bob_backs_up(0);
    f.bob_backs_up(60 * 24 * 60 * MINUTE_MS);
    assert!(f.still_looking());
    let mut looks = 1;
    while f.still_looking() {
        assert!(looks < 40, "it never ends");
        f.bob_backs_up(24 * 60 * MINUTE_MS);
        looks += 1;
    }
    assert!(looks > 30, "{looks} looks");
}

#[test]
fn a_repaired_phone_stops_looking_once_its_account_left_the_chat() {
    let f = repaired_after_a_gone_account(backed_up_chat(), 400, "RepoNotFound");
    f.bob_backs_up(0);
    f.chat
        .bob
        .leave_conversation(&f.chat.cid)
        .expect("bob asks to leave");
    f.chat
        .alice
        .fulfill_pending_group_leaves()
        .expect("alice removes bob");
    f.chat.bob.sync().expect("bob learns that he is out");
    f.bob_backs_up(11 * MINUTE_MS);
    assert!(!f.still_looking());
}

/// How an account's server stops answering for it.
const STOPPED_SERVERS: [(u16, &str); 6] = [
    (503, "InternalServerError"),
    (429, "RateLimitExceeded"),
    (400, "RepoDeactivated"),
    (400, "RepoSuspended"),
    (400, "RepoTakendown"),
    (400, "RepoNotFound"),
];

impl GoneAccount {
    /// Alice writes `text`, and her phone queues it for the backup.
    fn alice_writes(&self, text: &str) -> String {
        let id = new_id();
        self.alice
            .send_message(&self.cid, &id, text)
            .unwrap_or_else(|error| panic!("alice sends {text:?}: {error:?}"));
        id
    }

    /// The messages Alice's phone has still to back up, oldest first.
    fn alice_still_holds(&self) -> Vec<String> {
        self.alice
            .list_pending_labyrinth_queue(Some(&self.cid), 500)
            .unwrap()
            .into_iter()
            .map(|item| item.message_id)
            .collect()
    }

    fn carols_server_answers(&self, status: u16, code: &'static str) {
        self.world.repo_answers(CAROL_DID, status, code);
        self.world.pass_directory_reuse();
    }

    fn carol_is_back(&self) {
        self.world
            .ds
            .inner
            .lock()
            .unwrap()
            .pds_repo_status_for
            .remove(CAROL_DID);
        self.world.pass_directory_reuse();
    }

    /// Alice's phone cannot back up `held`, and can once Carol's server is back.
    fn alice_waits_for_carol(&self, held: &[String], why: &str) {
        self.alice.flush_labyrinth_queue().expect_err(why);
        assert_eq!(self.alice_still_holds(), held, "{why}");
        self.carol_is_back();
        self.alice
            .flush_labyrinth_queue()
            .expect("carol's server is back");
        assert!(self.alice_still_holds().is_empty());
    }
}

/// [`three_members`], where Alice's phone and Bob's have each backed the chat up once.
fn backed_up_chat() -> GoneAccount {
    let f = three_members();
    f.alice_writes("everyone is here");
    f.alice.flush_labyrinth_queue().expect("alice backs up");
    f.bob.sync().expect("bob reads alice");
    f.bob.flush_labyrinth_queue().expect("bob backs up");
    f
}

/// One member's server going down must not stop the backup for everyone else in the chat, and
/// that member still finds in the backup what was written meanwhile.
#[test]
fn a_chat_is_still_backed_up_while_a_members_server_is_down() {
    for (status, code) in STOPPED_SERVERS {
        let f = backed_up_chat();
        f.carols_server_answers(status, code);
        let meanwhile = f.alice_writes("carol's server is down");
        f.alice
            .update_group_metadata(&f.cid, "Meanwhile".into(), String::new(), None)
            .expect("alice renames the chat");
        f.alice
            .flush_labyrinth_queue()
            .unwrap_or_else(|error| panic!("{code}: alice still backs up: {error:?}"));
        assert!(f.alice_still_holds().is_empty(), "{code}");
        let markers = f
            .alice
            .db()
            .read_tx(|tx| tx.list_pending_ops_by_kind("labyrinth_control_marker"))
            .unwrap();
        assert!(markers.is_empty(), "{code}: {markers:?}");

        f.carol_is_back();
        let (next, _) = f
            .world
            .device("gone-c2", CAROL_DID, &new_id(), Some(&f.carol_code));
        next.restore_conversation_from_owner_mailbox(&f.cid)
            .unwrap_or_else(|error| panic!("{code}: carol's next phone: {error:?}"));
        assert!(has_message(&next, &f.cid, &meanwhile), "{code}");
    }
}

/// Carol wrote from her second phone, whose key is not the one behind her backup keys. Once she
/// removes it, her new keys are good for an outage as soon as Alice's phone has used them.
#[test]
fn a_member_with_two_phones_does_not_stop_the_backup() {
    let f = three_members();
    let phone = new_id();
    let (second, _) = f
        .world
        .device("gone-c2", CAROL_DID, &phone, Some(&f.carol_code));
    settle(&f.alice, &[&f.carol, &second]);
    f.alice_writes("everyone is here");
    f.alice.flush_labyrinth_queue().expect("alice backs up");
    second.sync().expect("carol's second phone reads alice");
    for (from, text) in [(&second, "from the second"), (&f.carol, "from the first")] {
        from.send_message(&f.cid, &new_id(), text)
            .expect("carol writes");
        f.alice.sync().expect("alice reads carol");
    }
    assert_eq!(f.alice_still_holds().len(), 2, "for the backup too");

    f.carols_server_answers(503, "InternalServerError");
    f.alice_writes("carol's server is down");
    f.alice
        .flush_labyrinth_queue()
        .expect("carol's phones are in the chat");
    assert!(f.alice_still_holds().is_empty());

    f.carol_is_back();
    f.carol
        .revoke_device(&phone)
        .expect("carol removes a phone");
    settle(&f.alice, &[&f.carol]);
    f.alice_writes("after the removal");
    f.alice
        .flush_labyrinth_queue()
        .expect("alice uses carol's new keys");
    f.carols_server_answers(503, "InternalServerError");
    f.alice_writes("down again");
    f.alice
        .flush_labyrinth_queue()
        .expect("carol's new keys are confirmed");
    assert!(f.alice_still_holds().is_empty());
}

/// Only Carol's server can prove a phone that left the chat before her keys were last used. What
/// it wrote waits, and nothing else does.
#[test]
fn a_message_from_an_unproven_phone_waits_alone() {
    let f = three_members();
    let phone = new_id();
    let (second, _) = f
        .world
        .device("gone-c2", CAROL_DID, &phone, Some(&f.carol_code));
    settle(&f.alice, &[&f.carol, &second]);
    f.alice.flush_labyrinth_queue().expect("alice backs up");
    let unproven = new_id();
    second
        .send_message(&f.cid, &unproven, "from the second")
        .expect("carol writes");
    f.alice.sync().expect("alice reads carol");
    let queued = f
        .alice
        .db()
        .read_tx(|tx| tx.list_labyrinth_queue(Some(&f.cid), 500))
        .unwrap();
    let row = &queued[0];
    assert_eq!(row.item_id, unproven);
    f.carol.sync().expect("carol reads it too");
    f.carol.revoke_device(&phone).expect("carol removes it");
    settle(&f.alice, &[&f.carol]);
    {
        let mut ds = f.world.ds.inner.lock().unwrap();
        let key = ds.device_keys[&(CAROL_DID.to_owned(), phone)];
        let removed_at = ds.entries[&f.cid].len();
        ds.removed_member_devices.insert(key, removed_at);
    }
    f.alice_writes("after the removal");
    f.alice
        .flush_labyrinth_queue()
        .expect("alice uses carol's new keys");

    // As if Alice's phone had neither backed that message up nor learned that the phone is gone.
    let forget = || {
        f.alice
            .db()
            .write_tx(|tx| {
                tx.enqueue_labyrinth_item(row)?;
                let cutoffs = format!("native.verified_archive_key_cutoff:{CAROL_DID}:");
                for (key, _) in tx.list_account_meta_prefix(&cutoffs)? {
                    tx.delete_account_meta(&key)?;
                }
                Ok(())
            })
            .unwrap();
    };
    forget();
    f.alice_writes("both servers report carol's keys");
    f.alice.flush_labyrinth_queue().expect("alice backs up");
    forget();

    f.carols_server_answers(503, "InternalServerError");
    f.alice_writes("one");
    f.alice_writes("two");
    f.alice_waits_for_carol(&[unproven], "nobody vouches for the phone");
}

/// The relay still reads Carol's server, which refuses Alice's phone the proof.
#[test]
fn a_server_that_withholds_a_proof_does_not_leave_its_account_out() {
    let f = backed_up_chat();
    f.world.pass_directory_reuse();
    let held = [f.alice_writes("where is the proof?")];
    let refuse_proof = |fault| f.world.ds.archive_auth.set_repo_proof_fault(fault);
    refuse_proof(Some((
        CAROL_DID,
        labyrinth::records::nsid::MAILBOX_KEYS,
        "http_429",
    )));
    f.alice
        .flush_labyrinth_queue()
        .expect_err("carol is not left out of the backup");
    assert_eq!(f.alice_still_holds(), held);

    refuse_proof(None);
    f.alice.flush_labyrinth_queue().expect("carol is proven");
    assert!(f.alice_still_holds().is_empty());
}

/// Alice's phone never saw Carol's backup keys, and only `mls-ds` can tell it what they are.
#[test]
fn a_member_never_addressed_before_waits_for_their_server() {
    for (status, code) in STOPPED_SERVERS {
        let f = three_members();
        f.carols_server_answers(status, code);
        let held = [f.alice_writes("not yet")];
        f.alice_waits_for_carol(&held, code);
    }
}

/// While Carol's server is down only `mls-ds` reports that her keys changed.
#[test]
fn keys_that_changed_are_not_taken_on_one_servers_word() {
    let f = three_members();
    let phone = new_id();
    let (_second, _) = f
        .world
        .device("gone-c2", CAROL_DID, &phone, Some(&f.carol_code));
    settle(&f.alice, &[&f.carol]);
    f.alice_writes("everyone is here");
    f.alice.flush_labyrinth_queue().expect("alice backs up");
    f.carol
        .revoke_device(&phone)
        .expect("carol removes a phone, which changes her keys");
    settle(&f.alice, &[&f.carol]);

    f.carols_server_answers(503, "InternalServerError");
    let held = [f.alice_writes("after the change")];
    f.alice_waits_for_carol(&held, "carol's new keys are unproven");
}

/// `mls-ds` reports that Carol's only device was removed, so her keys are not addressed any more.
#[test]
fn keys_of_a_removed_device_are_not_used_during_an_outage() {
    let f = backed_up_chat();
    let slot = (CAROL_DID.to_owned(), device_of(&f.carol));
    f.carols_server_answers(503, "InternalServerError");
    let held = [f.alice_writes("after the removal")];
    let before = f
        .world
        .ds
        .inner
        .lock()
        .unwrap()
        .device_statuses
        .insert(slot.clone(), "revoked".into());
    f.alice
        .flush_labyrinth_queue()
        .expect_err("nothing vouches for carol's keys");
    assert_eq!(f.alice_still_holds(), held);

    let mut ds = f.world.ds.inner.lock().unwrap();
    match before {
        Some(status) => ds.device_statuses.insert(slot, status),
        None => ds.device_statuses.remove(&slot),
    };
    drop(ds);
    f.alice
        .flush_labyrinth_queue()
        .expect("her device is current again");
}

/// `mls-ds` says that it cannot read Carol's server, which answers Alice's phone.
#[test]
fn one_servers_word_that_another_is_down_changes_nothing() {
    let f = backed_up_chat();
    f.world.pass_directory_reuse();
    let held = [f.alice_writes("is it down?")];
    let mut ds = f.world.ds.inner.lock().unwrap();
    for _ in 0..10 {
        ds.xrpc_failures.push((
            "/xrpc/blue.catbird.partridge.getMailboxKeysRecord",
            503,
            "RelayUnavailable",
            None,
        ));
    }
    drop(ds);
    f.alice
        .flush_labyrinth_queue()
        .expect_err("carol's server is fine");
    assert_eq!(f.alice_still_holds(), held);
}

/// What Carol's server holds up is only what was written while she was in the chat, however much
/// of it there is.
#[test]
fn messages_after_a_removal_do_not_wait_for_the_removed_members_server() {
    let f = three_members();
    f.carols_server_answers(503, "InternalServerError");
    let mut held: Vec<String> = (0..101)
        .map(|n| f.alice_writes(&format!("with carol {n}")))
        .collect();
    f.alice
        .remove_group_member(MemberRole::Admin, &f.cid, CAROL_DID)
        .expect("alice removes carol");
    f.alice_writes("without carol");
    f.alice
        .flush_labyrinth_queue()
        .expect_err("the earlier messages wait");
    held.sort();
    let mut left = f.alice_still_holds();
    left.sort();
    assert_eq!(left, held, "only the earlier messages wait");

    f.carol_is_back();
    f.alice
        .flush_labyrinth_queue()
        .expect("carol's server is back");
    assert!(f.alice_still_holds().is_empty());
}
