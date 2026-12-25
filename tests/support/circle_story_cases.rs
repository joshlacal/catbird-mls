//! Circle stories through the FFI: who can open one, for how long, and what
//! is refused.

use catbird_mls::ffi::circle_story_ffi::{
    open_circle_story_for_session, seal_circle_story_for_session, CircleStoryOpenRequest,
    CircleStoryPicture, CircleStorySealRequest, CircleStorySealResult,
};

use super::*;

/// The form in use today. Stories don't accept the older `at://` form.
const SPACE: &str =
    "at:space/did:plc:circleowner00000000000000/blue.catbird.circle.encrypted/3kcircle";

/// `CREATED` in Unix milliseconds.
const CREATED_MS: u64 = 1_794_052_800_000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const ENDS: &str = "2026-11-08T12:00:00.000Z";
const ALT: &str = "a catbird on the fence";

/// Not the real collection: any collection in the owner's repo works.
fn story_uri(owner: &str) -> String {
    format!("at://{owner}/example.test.story/3kstory000001")
}

fn picture() -> CircleStoryPicture {
    CircleStoryPicture {
        cid: "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key: vec![0xa7; 32],
        iv: vec![0xb8; 12],
        sha256: "11".repeat(32),
        mime_type: "image/jpeg".into(),
        alt: Some(ALT.into()),
        width: Some(1080),
        height: Some(1920),
    }
}

fn seal_story_request(listed: &[&str], highest: u64) -> CircleStorySealRequest {
    CircleStorySealRequest {
        circle_id: CIRCLE_ID.into(),
        space_uri: SPACE.into(),
        story_uri: story_uri(OWNER),
        created_at: CREATED.into(),
        expires_at: ENDS.into(),
        picture: picture(),
        server_member_dids: owned(listed),
        server_highest_key_version: highest,
        now_ms: CREATED_MS,
    }
}

fn open_story_request(sealed: &CircleStorySealResult) -> CircleStoryOpenRequest {
    CircleStoryOpenRequest {
        sealed_json: sealed.sealed_json.clone(),
        circle_id: CIRCLE_ID.into(),
        space_uri: SPACE.into(),
        story_uri: story_uri(OWNER),
        author_did: OWNER.into(),
        created_at: CREATED.into(),
        expires_at: ENDS.into(),
        service_half: sealed.service_half.clone(),
        now_ms: CREATED_MS + 1000,
    }
}

fn confirm_request(approved: &[&str], highest: u64) -> CircleRosterConfirmRequest {
    CircleRosterConfirmRequest {
        space_uri: SPACE.into(),
        ..super::confirm_request(approved, highest)
    }
}

fn live_space() -> String {
    format!("at:space/{LIVE_OWNER}/blue.catbird.circle.encrypted/3kcircle")
}

async fn confirm(owner: &mut LabyrinthSession, approved: &[&str]) {
    confirm_circle_roster_for_session(owner, confirm_request(approved, 0))
        .await
        .expect("confirm");
}

async fn seal_for(owner: &mut LabyrinthSession, listed: &[&str]) -> CircleStorySealResult {
    seal_circle_story_for_session(owner, seal_story_request(listed, 0))
        .await
        .expect("seal")
}

async fn open(
    session: &mut LabyrinthSession,
    req: CircleStoryOpenRequest,
) -> Result<Option<CircleStoryPicture>, CircleFfiError> {
    open_circle_story_for_session(session, req).await
}

/// The owner and one approved member, with a story sealed for both.
async fn sealed_world() -> (
    World,
    LabyrinthSession,
    LabyrinthSession,
    CircleStorySealResult,
) {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let member = world.enroll(MEMBER, 22).await;
    confirm(&mut owner, &[MEMBER]).await;
    let sealed = seal_for(&mut owner, &[MEMBER]).await;
    (world, owner, member, sealed)
}

#[tokio::test]
async fn the_owner_and_approved_members_open_a_story() {
    let (_world, mut owner, mut member, sealed) = sealed_world().await;
    assert_eq!(sealed.recipient_dids, owned(&[MEMBER]));
    assert_eq!(sealed.service_half.len(), 32);
    assert!(sealed.unapproved.is_empty() && sealed.missing.is_empty());
    assert!(sealed.excluded_dids.is_empty() && sealed.excluded_reasons.is_empty());
    for session in [&mut member, &mut owner] {
        let opened = open(session, open_story_request(&sealed)).await.unwrap();
        assert!(opened == Some(picture()), "{}", session.did());
    }
}

/// The server can add an account to its list, but not to the story.
#[tokio::test]
async fn an_account_that_only_the_server_lists_gets_nothing() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let mut member = world.enroll(MEMBER, 22).await;
    let mut outsider = world.enroll(OUTSIDER, 33).await;
    confirm(&mut owner, &[MEMBER]).await;

    let sealed = seal_for(&mut owner, &[MEMBER, OUTSIDER]).await;
    assert_eq!(sealed.recipient_dids, owned(&[MEMBER]));
    let unapproved: Vec<_> = sealed.unapproved.iter().map(|a| a.did.as_str()).collect();
    assert_eq!(unapproved, [OUTSIDER]);
    let opened = open(&mut outsider, open_story_request(&sealed)).await;
    assert!(opened.unwrap().is_none());
    let opened = open(&mut member, open_story_request(&sealed)).await;
    assert!(opened.unwrap().is_some());
}

#[tokio::test]
async fn a_member_who_was_removed_is_left_out_of_the_next_story() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let mut member = world.enroll(MEMBER, 22).await;
    let mut removed = world.enroll(OUTSIDER, 33).await;
    confirm(&mut owner, &[MEMBER, OUTSIDER]).await;

    let before = seal_for(&mut owner, &[MEMBER, OUTSIDER]).await;
    let opened = open(&mut removed, open_story_request(&before)).await;
    assert!(opened.unwrap().is_some(), "still a member at that time");

    // The server stopped listing them.
    let narrowed = seal_for(&mut owner, &[MEMBER]).await;
    assert_eq!(narrowed.recipient_dids, owned(&[MEMBER]));
    assert_eq!(narrowed.missing, owned(&[OUTSIDER]));
    let opened = open(&mut removed, open_story_request(&narrowed)).await;
    assert!(opened.unwrap().is_none());
    let opened = open(&mut member, open_story_request(&narrowed)).await;
    assert!(opened.unwrap().is_some());

    // The owner removed them, and the server lists them all the same.
    confirm_circle_roster_for_session(
        &mut owner,
        CircleRosterConfirmRequest {
            rejected_dids: owned(&[OUTSIDER]),
            server_member_dids: owned(&[MEMBER, OUTSIDER]),
            ..confirm_request(&[MEMBER], 0)
        },
    )
    .await
    .expect("remove");
    let after = seal_for(&mut owner, &[MEMBER, OUTSIDER]).await;
    assert_eq!(after.recipient_dids, owned(&[MEMBER]));
    let opened = open(&mut removed, open_story_request(&after)).await;
    assert!(opened.unwrap().is_none());
}

#[tokio::test]
async fn nothing_is_sealed_before_the_owner_confirms_the_members() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    world.enroll(MEMBER, 22).await;
    seal_circle_story_for_session(&mut owner, seal_story_request(&[MEMBER], 0))
        .await
        .expect_err("no confirmed members");
    // A key version that the list doesn't mention: it may be out of date.
    confirm(&mut owner, &[MEMBER]).await;
    seal_circle_story_for_session(&mut owner, seal_story_request(&[MEMBER], 7))
        .await
        .expect_err("unknown key version");
    seal_for(&mut owner, &[MEMBER]).await;
}

/// Sealing a story reads the list as if for the next Circle key, so check
/// that no key version is used up.
#[tokio::test]
async fn sealing_a_story_does_not_use_up_a_key_version() {
    let (_world, mut owner, _member, _sealed) = sealed_world().await;
    let roster = circle_roster_for_session(&mut owner, CIRCLE_ID, &owned(&[MEMBER]), 0)
        .await
        .expect("roster");
    assert_eq!(roster.uncommitted_key_version, None);
    assert_eq!(roster.current_key_version, 0);
    let wrapped = wrap_circle_key_for_session(
        &mut owner,
        CircleKeyWrapRequest {
            space_uri: SPACE.into(),
            ..wrap_request(&[MEMBER], 0)
        },
        circle_key_generate_bytes(),
    )
    .await
    .expect("wrap");
    assert_eq!(wrapped.rkey, "000001");
}

#[tokio::test]
async fn an_approved_member_with_no_keys_is_left_out_with_a_reason() {
    let missing_keys = "did:plc:notenrolled000000000000";
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    world.enroll(MEMBER, 22).await;
    confirm(&mut owner, &[MEMBER, missing_keys]).await;
    let sealed = seal_for(&mut owner, &[MEMBER, missing_keys]).await;
    assert_eq!(sealed.recipient_dids, owned(&[MEMBER]));
    assert_eq!(sealed.excluded_dids, owned(&[missing_keys]));
    assert_eq!(sealed.excluded_reasons.len(), 1);
    // Trying again would not help.
    assert!(sealed.unreachable_dids.is_empty());

    // With nobody else left, a story would be of no use.
    let err = seal_circle_story_for_session(&mut owner, seal_story_request(&[missing_keys], 0))
        .await
        .expect_err("nobody to seal for");
    assert!(err.to_string().contains("usable keys"), "{err}");
}

/// Publishes a next epoch for `did`, signed by one of its chat devices.
async fn publish_next_epoch(
    world: &World,
    did: &str,
    seed: u8,
    keys: &MailboxKeys,
    prev_head: [u8; 32],
    prev_secret: &labyrinth::sign::XSigningKey,
) {
    let next = EpochPublic::sign(
        did,
        1,
        keys,
        [0; 32],
        Some(prev_head),
        Some(prev_secret),
        &TestTransportSigner(SigningKey::from_bytes(&[seed; 32])),
    )
    .unwrap();
    assert_eq!(world.latest_epoch(did).await.seq, 0);
    let mut ds = world.ds.lock().unwrap();
    let heads = ds.heads.get_mut(did).unwrap();
    heads.push(EpochPublicDef::from_public(&next));
    let record = MailboxKeysRecord::from_public(&next, None, CREATED.to_owned());
    for rkey in ["self", "000000000001"] {
        world.pds.force_overwrite(did, rkey, &record);
    }
}

/// The new epoch does not continue from the epoch before it.
async fn break_key_history(world: &World, did: &str, seed: u8) {
    let keys = MailboxKeys::derive(&[0x5b; 32], 1);
    publish_next_epoch(world, did, seed, &keys, [7; 32], &keys.sig_secret).await;
}

/// The new epoch passes every check on its history, but one of its two
/// encryption keys takes part in no key agreement.
async fn publish_unusable_keys(world: &World, member: &mut LabyrinthSession, seed: u8) {
    let did = member.did().to_owned();
    let (_, head, current) = member.recent_mailbox_keys(1).await.unwrap().remove(0);
    let mut keys = MailboxKeys::derive(&[0x5b; 32], 1);
    keys.enc_public.x25519 = labyrinth::hpke::X25519Public([0; 32]);
    publish_next_epoch(world, &did, seed, &keys, head, &current.sig_secret).await;
}

struct TestTransportSigner(SigningKey);

impl TransportSigner for TestTransportSigner {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

/// A member whose keys fail a check is left out, and trying again would not
/// help.
#[tokio::test]
async fn a_member_with_a_broken_key_history_is_not_called_unreachable() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    world.enroll(MEMBER, 22).await;
    world.enroll(OUTSIDER, 33).await;
    let both = [MEMBER, OUTSIDER];
    confirm(&mut owner, &both).await;
    let sealed = seal_for(&mut owner, &both).await;
    assert_eq!(sealed.recipient_dids, owned(&both));

    break_key_history(&world, MEMBER, 22).await;
    let sealed = seal_for(&mut owner, &both).await;
    assert_eq!(sealed.recipient_dids, owned(&[OUTSIDER]));
    assert_eq!(sealed.excluded_dids, owned(&[MEMBER]));
    let reason = &sealed.excluded_reasons[0];
    assert!(reason.contains("prev_head link broken"), "{reason}");
    assert!(sealed.unreachable_dids.is_empty());
}

/// Members choose their own keys, so one of them must not be able to stop the
/// owner's stories and Circle keys for everyone.
#[tokio::test]
async fn a_member_with_unusable_keys_stops_nobody_else() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let mut member = world.enroll(MEMBER, 22).await;
    let mut other = world.enroll(OUTSIDER, 33).await;
    let both = [MEMBER, OUTSIDER];
    confirm(&mut owner, &both).await;
    publish_unusable_keys(&world, &mut member, 22).await;

    let sealed = seal_for(&mut owner, &both).await;
    assert_eq!(sealed.recipient_dids, owned(&[OUTSIDER]));
    assert_eq!(sealed.excluded_dids, owned(&[MEMBER]));
    let reason = &sealed.excluded_reasons[0];
    assert!(reason.contains("nothing can be encrypted to"), "{reason}");
    assert!(sealed.unreachable_dids.is_empty());
    let opened = open(&mut other, open_story_request(&sealed)).await;
    assert!(opened.unwrap() == Some(picture()));

    let wrapped = wrap_circle_key_for_session(
        &mut owner,
        CircleKeyWrapRequest {
            space_uri: SPACE.into(),
            ..wrap_request(&both, 0)
        },
        circle_key_generate_bytes(),
    )
    .await
    .expect("wrap");
    assert_eq!(wrapped.excluded_dids, owned(&[MEMBER]));

    // With nobody else left, a story would be of no use.
    let err = seal_circle_story_for_session(&mut owner, seal_story_request(&[MEMBER], 0))
        .await
        .expect_err("nobody to seal for");
    assert!(err.to_string().contains("usable keys"), "{err}");
}

/// An error page in place of an answer says nothing about the account.
#[tokio::test]
async fn an_unreadable_answer_is_not_a_failed_check() {
    let (world, mut owner, mut member, sealed) = sealed_world().await;
    world.enroll(OUTSIDER, 33).await;
    let both = [MEMBER, OUTSIDER];
    confirm(&mut owner, &both).await;
    let garble = |did: &str| world.ds.lock().unwrap().garbled.insert(did.to_owned());
    garble(MEMBER);
    let without = seal_for(&mut owner, &both).await;
    assert_eq!(without.recipient_dids, owned(&[OUTSIDER]));
    assert_eq!(without.unreachable_dids, owned(&[MEMBER]));

    garble(OWNER);
    let err = open(&mut member, open_story_request(&sealed))
        .await
        .expect_err("no answer about the owner");
    assert!(matches!(err, CircleFfiError::Unavailable { .. }), "{err:?}");
}

#[tokio::test]
async fn a_story_from_an_owner_with_a_broken_key_history_is_untrusted() {
    let (world, _owner, mut member, sealed) = sealed_world().await;
    let opened = open(&mut member, open_story_request(&sealed)).await;
    assert!(opened.unwrap().is_some());
    break_key_history(&world, OWNER, 11).await;
    let err = open(&mut member, open_story_request(&sealed))
        .await
        .expect_err("broken history");
    assert!(matches!(err, CircleFfiError::Untrusted { .. }), "{err:?}");
}

/// A member whose keys can't be looked up doesn't stop the story, but the
/// owner learns that trying again may help.
#[test]
fn a_member_who_cannot_be_looked_up_is_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let world = circles_live_platform::LiveWorld::default();
    let (owner, _member) = live_pair(&world, tmp.path());
    let seal = |approved: &[&str]| {
        owner
            .confirm_circle_roster(CircleRosterConfirmRequest {
                space_uri: live_space(),
                ..confirm_request(approved, 0)
            })
            .expect("confirm");
        owner.circle_story_seal(CircleStorySealRequest {
            space_uri: live_space(),
            story_uri: story_uri(LIVE_OWNER),
            ..seal_story_request(approved, 0)
        })
    };
    let third = "did:plc:thirdlivecirclescccccccc";
    let client = world.client(third, &tmp.path().join("third"));
    enable_live(&client);
    let sealed = seal(&[LIVE_MEMBER, third]).expect("seal");
    assert_eq!(sealed.recipient_dids, owned(&[LIVE_MEMBER, third]));
    assert!(sealed.unreachable_dids.is_empty());

    let fail_for = |did: &str| {
        let mut state = world.state.lock().unwrap();
        state.fail_device_keys_for.insert(did.to_owned());
    };
    fail_for(LIVE_MEMBER);
    let sealed = seal(&[LIVE_MEMBER, third]).expect("seal without the member");
    assert_eq!(sealed.recipient_dids, owned(&[third]));
    assert_eq!(sealed.excluded_dids, owned(&[LIVE_MEMBER]));
    assert_eq!(sealed.unreachable_dids, owned(&[LIVE_MEMBER]));

    // With nobody left, a story would be of no use.
    fail_for(third);
    let err = seal(&[LIVE_MEMBER, third]).expect_err("nobody to seal for");
    assert!(matches!(err, CircleFfiError::Unavailable { .. }), "{err:?}");
}

/// The server drops the only member. The owner must not take the story for one
/// that somebody can see.
#[tokio::test]
async fn a_story_is_refused_when_the_server_lists_no_approved_member() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    world.enroll(MEMBER, 22).await;
    confirm(&mut owner, &[MEMBER]).await;
    let err = seal_circle_story_for_session(&mut owner, seal_story_request(&[], 0))
        .await
        .expect_err("nobody to seal for");
    assert!(matches!(err, CircleFfiError::Unavailable { .. }), "{err:?}");
}

/// A Circle can have no members yet. The owner still sees the story.
#[tokio::test]
async fn an_owner_without_members_can_post() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    confirm(&mut owner, &[]).await;
    let sealed = seal_for(&mut owner, &[]).await;
    assert!(sealed.recipient_dids.is_empty());
    let opened = open(&mut owner, open_story_request(&sealed)).await;
    assert!(opened.unwrap() == Some(picture()));
}

#[tokio::test]
async fn only_the_owner_posts_stories() {
    let (_world, mut owner, mut member, sealed) = sealed_world().await;
    // A member seals in the owner's Circle.
    let err = seal_circle_story_for_session(&mut member, seal_story_request(&[MEMBER], 0))
        .await
        .expect_err("not the owner");
    assert!(matches!(err, CircleFfiError::Untrusted { .. }), "{err:?}");
    // The server says that another member wrote the owner's story.
    let mut req = open_story_request(&sealed);
    req.author_did = MEMBER.into();
    let err = open(&mut owner, req).await.expect_err("not the owner");
    assert!(matches!(err, CircleFfiError::Untrusted { .. }), "{err:?}");
}

#[tokio::test]
async fn a_story_ends_and_starts_on_time() {
    let (_world, _owner, mut member, sealed) = sealed_world().await;
    let at = |now_ms| {
        let mut req = open_story_request(&sealed);
        req.now_ms = now_ms;
        req
    };
    let opened = open(&mut member, at(CREATED_MS + DAY_MS - 1)).await;
    assert!(opened.unwrap().is_some(), "the last millisecond");
    let err = open(&mut member, at(CREATED_MS + DAY_MS))
        .await
        .expect_err("ended");
    assert!(matches!(err, CircleFfiError::NotOpenable { .. }), "{err:?}");
    open(&mut member, at(CREATED_MS - DAY_MS))
        .await
        .expect_err("not started");
}

#[tokio::test]
async fn a_story_needs_the_services_half() {
    let (_world, _owner, mut member, sealed) = sealed_world().await;
    let mut wrong = open_story_request(&sealed);
    wrong.service_half[0] ^= 1;
    let err = open(&mut member, wrong).await.expect_err("wrong half");
    assert!(matches!(err, CircleFfiError::NotOpenable { .. }), "{err:?}");
    for len in [0, 31, 33] {
        let mut short = open_story_request(&sealed);
        short.service_half.resize(len, 0);
        let err = open(&mut member, short).await.expect_err("wrong length");
        assert!(matches!(err, CircleFfiError::Malformed { .. }), "{err:?}");
    }
}

/// The owner makes a new epoch when they remove a lost device. That device
/// can still sign with the old epoch, so its stories are refused.
#[tokio::test]
async fn a_story_from_an_epoch_the_owner_left_is_refused() {
    let (_world, mut owner, mut member, sealed) = sealed_world().await;
    owner.rotate_epoch().await.expect("rotate");
    for session in [&mut member, &mut owner] {
        let err = open(session, open_story_request(&sealed))
            .await
            .expect_err("old epoch");
        assert!(matches!(err, CircleFfiError::Untrusted { .. }), "{err:?}");
    }
    let mut again = seal_story_request(&[MEMBER], 0);
    again.story_uri.push('2');
    let sealed = seal_circle_story_for_session(&mut owner, again)
        .await
        .expect("seal under the new epoch");
    let mut req = open_story_request(&sealed);
    req.story_uri.push('2');
    assert!(open(&mut member, req).await.unwrap().is_some());
}

/// A member's own new epoch must not lock them out of today's stories.
#[tokio::test]
async fn a_member_still_opens_a_story_after_their_own_new_epoch() {
    let (_world, _owner, mut member, sealed) = sealed_world().await;
    member.rotate_epoch().await.expect("rotate");
    let opened = open(&mut member, open_story_request(&sealed)).await;
    assert!(opened.unwrap() == Some(picture()));
}

#[tokio::test]
async fn a_changed_story_is_refused() {
    type Change = fn(&mut CircleStoryOpenRequest);
    let changes: [(&str, Change); 5] = [
        ("circle", |r| r.circle_id.push('x')),
        ("address", |r| r.story_uri.push('x')),
        ("start", |r| {
            r.created_at = "2026-11-07T12:00:00.001Z".into();
        }),
        ("end", |r| r.expires_at = "2026-11-08T11:59:59.999Z".into()),
        ("space", |r| {
            r.space_uri = format!("at:space/{OWNER}/blue.catbird.circle.encrypted/3kother");
        }),
    ];
    let (_world, _owner, mut member, sealed) = sealed_world().await;
    for (what, change) in changes {
        let mut req = open_story_request(&sealed);
        change(&mut req);
        assert!(open(&mut member, req).await.is_err(), "{what}");
    }

    let flip = |bytes: &mut Value| {
        let mut raw = STANDARD_NO_PAD
            .decode(bytes["$bytes"].as_str().unwrap())
            .unwrap();
        raw[0] ^= 1;
        bytes["$bytes"] = json!(STANDARD_NO_PAD.encode(raw));
    };
    let body: Value = serde_json::from_str(&sealed.sealed_json).unwrap();
    for field in ["serviceHalfCommitment", "ciphertext", "sig", "recipients"] {
        let mut body = body.clone();
        match field {
            "recipients" => flip(&mut body[field][0]),
            _ => flip(&mut body[field]),
        }
        let mut req = open_story_request(&sealed);
        req.sealed_json = body.to_string();
        assert!(open(&mut member, req).await.is_err(), "{field}");
    }
    let mut fewer = body.clone();
    fewer["recipients"].as_array_mut().unwrap().pop();
    let mut extra = body.clone();
    extra["note"] = json!("x");
    let mut short_sig = body;
    short_sig["sig"] = json!({ "$bytes": "AAAA" });
    for (what, json) in [
        ("fewer wraps", fewer.to_string()),
        ("an extra field", extra.to_string()),
        ("a short signature", short_sig.to_string()),
        ("not JSON", "{".to_owned()),
    ] {
        let mut req = open_story_request(&sealed);
        req.sealed_json = json;
        let err = open(&mut member, req).await.expect_err(what);
        assert!(matches!(err, CircleFfiError::Malformed { .. }), "{err:?}");
    }
    let opened = open(&mut member, open_story_request(&sealed)).await;
    assert!(opened.unwrap().is_some(), "the unchanged story still opens");
}

/// The caller gets the public part as its own string, so check what is in it.
#[tokio::test]
async fn the_public_part_and_debug_output_hold_no_secret() {
    let (_world, _owner, _member, sealed) = sealed_world().await;
    let body: Value = serde_json::from_str(&sealed.sealed_json).unwrap();
    let mut fields: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    fields.sort();
    assert_eq!(
        fields,
        [
            "authorEpoch",
            "ciphertext",
            "recipients",
            "serviceHalfCommitment",
            "sig"
        ]
    );
    assert!(!sealed
        .sealed_json
        .contains(&STANDARD_NO_PAD.encode(&sealed.service_half)));

    let seal_request = seal_story_request(&[MEMBER], 0);
    let half = format!("{:?}", sealed.service_half);
    for text in [
        format!("{sealed:?}"),
        format!("{seal_request:?}"),
        format!("{:?}", open_story_request(&sealed)),
        format!("{:?}", picture()),
    ] {
        assert!(text.contains("<redacted>"), "{text}");
        for secret in [half.as_str(), "167, 167", "184, 184", ALT] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}

#[tokio::test]
async fn a_story_the_app_filled_in_wrong_is_not_sealed() {
    type Change = fn(&mut CircleStorySealRequest);
    let changes: [(&str, Change); 7] = [
        ("already over", |r| r.now_ms = CREATED_MS + DAY_MS),
        ("not started for readers", |r| {
            r.now_ms = CREATED_MS - DAY_MS
        }),
        ("key length", |r| r.picture.key.truncate(16)),
        ("iv length", |r| r.picture.iv.push(0)),
        ("longer than a day", |r| {
            r.expires_at = "2026-11-08T12:00:00.001Z".into();
        }),
        ("ends before it starts", |r| r.expires_at = CREATED.into()),
        ("another account's address", |r| {
            r.story_uri = r.story_uri.replace(OWNER, MEMBER);
        }),
    ];
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    world.enroll(MEMBER, 22).await;
    confirm(&mut owner, &[MEMBER]).await;
    for (what, change) in changes {
        let mut req = seal_story_request(&[MEMBER], 0);
        change(&mut req);
        let err = seal_circle_story_for_session(&mut owner, req)
            .await
            .expect_err(what);
        assert!(
            matches!(err, CircleFfiError::Malformed { .. }),
            "{what}: {err:?}"
        );
    }
}

/// The exported methods, on clients that talk to a server.
#[test]
fn clients_seal_and_open_a_story() {
    let tmp = tempfile::tempdir().unwrap();
    let world = circles_live_platform::LiveWorld::default();
    let (owner, member) = live_pair(&world, tmp.path());
    owner
        .confirm_circle_roster(CircleRosterConfirmRequest {
            space_uri: live_space(),
            ..confirm_request(&[LIVE_MEMBER], 0)
        })
        .expect("confirm");
    let uri = story_uri(LIVE_OWNER);
    let sealed = owner
        .circle_story_seal(CircleStorySealRequest {
            space_uri: live_space(),
            story_uri: uri.clone(),
            ..seal_story_request(&[LIVE_MEMBER], 0)
        })
        .expect("seal");
    assert_eq!(sealed.recipient_dids, owned(&[LIVE_MEMBER]));
    let request = || {
        let mut req = open_story_request(&sealed);
        req.space_uri = live_space();
        req.story_uri = uri.clone();
        req.author_did = LIVE_OWNER.into();
        req
    };
    for client in [&member, &owner] {
        let opened = client.circle_story_open(request()).expect("open");
        assert!(opened == Some(picture()));
    }

    // An account that isn't the owner is refused before any request.
    let before = world.state.lock().unwrap().log.len();
    let mut bogus = request();
    bogus.author_did = "did:plc:bogusownerzzzzzzzzzzzzzz".into();
    let err = member.circle_story_open(bogus).expect_err("bogus owner");
    assert!(matches!(err, CircleFfiError::Untrusted { .. }), "{err:?}");
    assert_eq!(world.state.lock().unwrap().log.len(), before);
}

/// Like `ffi_error_unavailable_without_live_session`.
#[test]
fn stories_are_unavailable_without_a_session() {
    let tmp = tempfile::tempdir().unwrap();
    let world = circles_live_platform::LiveWorld::default();
    let client = world.client(LIVE_OWNER, tmp.path());
    let err = client
        .circle_story_seal(CircleStorySealRequest {
            space_uri: live_space(),
            story_uri: story_uri(LIVE_OWNER),
            ..seal_story_request(&[LIVE_MEMBER], 0)
        })
        .expect_err("no session");
    assert!(matches!(err, CircleFfiError::Unavailable { .. }), "{err:?}");

    // A story that is over is refused as such, also without a session.
    let mut req = CircleStoryOpenRequest {
        sealed_json: "{}".into(),
        circle_id: CIRCLE_ID.into(),
        space_uri: live_space(),
        story_uri: story_uri(LIVE_OWNER),
        author_did: LIVE_OWNER.into(),
        created_at: CREATED.into(),
        expires_at: ENDS.into(),
        service_half: vec![0; 32],
        now_ms: CREATED_MS + DAY_MS,
    };
    let err = client.circle_story_open(req.clone()).expect_err("over");
    assert!(matches!(err, CircleFfiError::NotOpenable { .. }), "{err:?}");
    req.now_ms -= 1;
    let err = client.circle_story_open(req).expect_err("no session");
    assert!(matches!(err, CircleFfiError::Unavailable { .. }), "{err:?}");
}
