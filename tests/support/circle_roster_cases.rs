//! The owner-approved member list decides who receives a Circle key.
//!
//! Tests that show an account receives nothing also wrap to the server's list
//! directly, to show the same account would have opened that record.

use std::sync::atomic::{AtomicU64, Ordering};

use catbird_mls::ffi::circle_roster_ffi::{
    approve_circle_member_for_session, check_circle_key_recipient_for_session,
    circle_roster_for_session, CircleConfirmationReason, CircleRoster,
};
use catbird_mls::labyrinth::session::circle_roster::UNRECORDED_VERSION_WAIT_MS;

use super::*;

/// Wraps to exactly `members`, without asking the approved list.
async fn wrap_to_given_list(
    world: &World,
    owner: &mut LabyrinthSession,
    members: &[&str],
    key_version: u64,
    key: &[u8],
) -> String {
    let latest = owner.latest_public().unwrap();
    let mine = owner.mailbox_keys_current_and_previous().await.unwrap();
    let (_, _, keys) = mine.iter().find(|(s, _, _)| *s == latest.seq).unwrap();
    let mut recipients = vec![catbird_mls::circles::keys::VerifiedRecipient {
        did: OWNER.into(),
        epoch: latest.clone(),
    }];
    for did in members {
        recipients.push(catbird_mls::circles::keys::VerifiedRecipient {
            did: (*did).into(),
            epoch: world.latest_epoch(did).await,
        });
    }
    let body = catbird_mls::circles::keys::wrap_circle_key(
        &key.to_vec().try_into().unwrap(),
        &catbird_mls::circles::keys::CircleKeyParams {
            circle_id: CIRCLE_ID.into(),
            key_version,
            space_uri: SPACE.into(),
            reason: "created".into(),
        },
        OWNER,
        keys,
        &latest,
        &recipients,
        CREATED,
    )
    .unwrap();
    serde_json::to_string(&catbird_mls::circles::records::CircleKeyRecord::from_body(
        &body,
    ))
    .unwrap()
}

async fn opens(session: &mut LabyrinthSession, record_json: &str) -> bool {
    open_circle_key_for_session(session, record_json, SPACE, OWNER)
        .await
        .expect("a verifiable record")
        .is_some()
}

async fn roster(owner: &mut LabyrinthSession, listed: &[&str], highest: u64) -> CircleRoster {
    circle_roster_for_session(owner, CIRCLE_ID, &owned(listed), highest)
        .await
        .expect("roster")
}

#[tokio::test]
async fn an_account_only_the_server_lists_receives_no_key() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let mut member = world.enroll(MEMBER, 22).await;
    let mut outsider = world.enroll(OUTSIDER, 33).await;
    let key = circle_key_generate_bytes();

    // The same server list, wrapped to as given, reaches the outsider.
    let as_given = wrap_to_given_list(&world, &mut owner, &[MEMBER, OUTSIDER], 1, &key).await;
    assert!(opens(&mut outsider, &as_given).await);

    confirm_circle_roster_for_session(&mut owner, confirm_request(&[MEMBER], 0))
        .await
        .unwrap();
    let wrapped = wrap_circle_key_for_session(
        &mut owner,
        wrap_request(&[MEMBER, OUTSIDER], 0),
        key.clone(),
    )
    .await
    .unwrap();
    assert!(opens(&mut member, &wrapped.record_json).await);
    assert!(!opens(&mut outsider, &wrapped.record_json).await);
    assert_eq!(wrapped.recipient_dids, [MEMBER]);
    assert_eq!(wrapped.unapproved.len(), 1);
    assert_eq!(wrapped.unapproved[0].did, OUTSIDER);
    assert!(!wrapped.unapproved[0].previously_removed);
    assert_eq!((wrapped.key_version, wrapped.creates_version), (1, true));
}

#[tokio::test]
async fn a_removed_account_the_server_lists_again_receives_no_key() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let mut member = world.enroll(MEMBER, 22).await;
    let key = circle_key_generate_bytes();
    confirm_and_wrap(&mut owner, &[MEMBER], 0, key.clone()).await;

    let state = owner.remove_circle_member(CIRCLE_ID, MEMBER).await.unwrap();
    owner
        .settle_circle_member(CIRCLE_ID, MEMBER, state.roster[MEMBER].seq)
        .await
        .unwrap();

    // Both the next version and the one the account once had.
    for key_version in [None, Some(1)] {
        let mut req = wrap_request(&[MEMBER], 1);
        req.key_version = key_version;
        let wrapped = wrap_circle_key_for_session(&mut owner, req, key.clone())
            .await
            .unwrap();
        assert!(!opens(&mut member, &wrapped.record_json).await);
        assert!(wrapped.recipient_dids.is_empty());
        assert!(wrapped.unapproved[0].previously_removed);
        assert!(wrapped.unapproved[0].removed_at.is_some());
    }
    let as_given = wrap_to_given_list(&world, &mut owner, &[MEMBER], 2, &key).await;
    assert!(opens(&mut member, &as_given).await);
}

#[tokio::test]
async fn nothing_is_wrapped_before_the_owner_confirmed_a_list() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let _member = world.enroll(MEMBER, 22).await;
    let err = wrap_circle_key_for_session(
        &mut owner,
        wrap_request(&[MEMBER], 0),
        circle_key_generate_bytes(),
    )
    .await
    .unwrap_err();
    let no_list = |e: &CircleFfiError| {
        matches!(
            e,
            CircleFfiError::NeedsConfirmation {
                confirmation: CircleConfirmationReason::NoList
            }
        )
    };
    assert!(no_list(&err), "{err:?}");
    let err = approve_circle_member_for_session(&mut owner, CIRCLE_ID, MEMBER, false)
        .await
        .unwrap_err();
    assert!(no_list(&err), "{err:?}");

    // The server's list is offered as a proposal, not as members.
    let seen = roster(&mut owner, &[MEMBER], 0).await;
    assert_eq!(
        seen.needs_confirmation,
        Some(CircleConfirmationReason::NoList)
    );
    assert!(seen.members.is_empty());
    assert_eq!(seen.unapproved[0].did, MEMBER);
}

#[tokio::test]
async fn an_approved_account_the_server_dropped_is_reported() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let mut member = world.enroll(MEMBER, 22).await;
    let key = circle_key_generate_bytes();
    confirm_and_wrap(&mut owner, &[MEMBER], 0, key.clone()).await;

    owner.replace_circle_key(CIRCLE_ID, 1).await.unwrap();
    let wrapped = wrap_circle_key_for_session(&mut owner, wrap_request(&[], 1), key)
        .await
        .unwrap();
    assert_eq!(wrapped.missing, [MEMBER]);
    assert!(!opens(&mut member, &wrapped.record_json).await);
    assert_eq!(roster(&mut owner, &[], 1).await.missing, [MEMBER]);
}

#[tokio::test]
async fn the_history_choice_bounds_which_versions_a_new_member_receives() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let _member = world.enroll(MEMBER, 22).await;
    let mut late = world.enroll(OUTSIDER, 33).await;
    let key = circle_key_generate_bytes();
    confirm_and_wrap(&mut owner, &[MEMBER], 0, key.clone()).await;

    // Without access to earlier posts: a new version, and nothing older.
    let plan = approve_circle_member_for_session(&mut owner, CIRCLE_ID, OUTSIDER, false)
        .await
        .unwrap();
    assert!(plan.needs_new_key_version && !plan.previously_removed);
    assert_eq!((plan.history_from, plan.key_version), (2, 2));
    let created = wrap_circle_key_for_session(&mut owner, wrap_request(&[MEMBER], 1), key.clone())
        .await
        .unwrap();
    // The grant is still on its way, and the newest version already includes it.
    assert_eq!(created.key_version, 2);
    assert!(opens(&mut late, &created.record_json).await);
    record_circle_key_version_for_session(&mut owner, CIRCLE_ID, &created.record_json)
        .await
        .unwrap();
    owner
        .settle_circle_member(CIRCLE_ID, OUTSIDER, plan.seq)
        .await
        .unwrap();

    let mut again = wrap_request(&[MEMBER, OUTSIDER], 2);
    again.key_version = Some(1);
    let first = wrap_circle_key_for_session(&mut owner, again, key)
        .await
        .unwrap();
    assert!(!first.creates_version);
    assert_eq!(first.excluded_dids, [OUTSIDER]);
    assert!(!opens(&mut late, &first.record_json).await);
}

#[tokio::test]
async fn a_version_is_recorded_only_from_the_record_this_device_created() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let _member = world.enroll(MEMBER, 22).await;
    let key = circle_key_generate_bytes();
    confirm_circle_roster_for_session(&mut owner, confirm_request(&[MEMBER], 0))
        .await
        .unwrap();
    let wrapped = wrap_circle_key_for_session(&mut owner, wrap_request(&[MEMBER], 0), key.clone())
        .await
        .unwrap();

    // Published, answer lost: this device knows the version is its own.
    let seen = roster(&mut owner, &[MEMBER], 1).await;
    assert_eq!(seen.uncommitted_key_version, Some(1));
    assert_eq!(seen.current_key_version, 0);

    let other = wrap_to_given_list(&world, &mut owner, &[MEMBER], 1, &key).await;
    let err = record_circle_key_version_for_session(&mut owner, CIRCLE_ID, &other)
        .await
        .unwrap_err();
    assert!(matches!(err, CircleFfiError::Malformed { .. }), "{err:?}");

    // Read back with other whitespace and member order.
    let read_back: Value = serde_json::from_str(&wrapped.record_json).unwrap();
    let read_back = serde_json::to_string_pretty(&read_back).unwrap();
    for _ in 0..2 {
        let recorded = record_circle_key_version_for_session(&mut owner, CIRCLE_ID, &read_back)
            .await
            .unwrap();
        assert_eq!(recorded.current_key_version, 1);
        assert!(!recorded.needs_new_key_version);
    }
    let seen = roster(&mut owner, &[MEMBER], 1).await;
    assert_eq!(seen.uncommitted_key_version, None);
    assert_eq!(seen.unrecorded_key_version, None);
}

struct SteppedClock(Arc<AtomicU64>);

impl labyrinth::client::Clock for SteppedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn an_unrecorded_version_stops_wraps_until_the_owner_replaces_it() {
    let world = World::new();
    let now = Arc::new(AtomicU64::new(1_800_000_000_000));
    let mut owner = world
        .deps(OWNER, 11, Arc::new(SteppedClock(now.clone())))
        .enable()
        .await
        .unwrap();
    let mut member = world.enroll(MEMBER, 22).await;
    let key = circle_key_generate_bytes();
    confirm_and_wrap(&mut owner, &[MEMBER], 0, key.clone()).await;

    // The server names version 5; the list knows version 1.
    for (advance, expected) in [
        (0, false),
        (UNRECORDED_VERSION_WAIT_MS - 1, false),
        (1, true),
    ] {
        now.fetch_add(advance, Ordering::SeqCst);
        for key_version in [None, Some(1)] {
            let mut req = wrap_request(&[MEMBER], 5);
            req.key_version = key_version;
            let err = wrap_circle_key_for_session(&mut owner, req, key.clone())
                .await
                .unwrap_err();
            assert!(
                matches!(err, CircleFfiError::UnrecordedKeyVersion { version: 5, ask_owner }
                    if ask_owner == expected),
                "{err:?}"
            );
        }
        let seen = roster(&mut owner, &[MEMBER], 5).await;
        assert_eq!(seen.unrecorded_key_version, Some(5));
        assert_eq!(seen.ask_owner_to_replace_key, expected);
        if !expected {
            assert!(owner.replace_circle_key(CIRCLE_ID, 5).await.is_err());
        }
    }

    owner.replace_circle_key(CIRCLE_ID, 5).await.unwrap();
    let wrapped = wrap_circle_key_for_session(&mut owner, wrap_request(&[MEMBER], 5), key)
        .await
        .unwrap();
    assert_eq!(wrapped.key_version, 6);
    assert!(opens(&mut member, &wrapped.record_json).await);
}

#[tokio::test]
async fn a_mailbox_rotation_keeps_the_confirmed_list_usable() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let _member = world.enroll(MEMBER, 22).await;
    confirm_and_wrap(&mut owner, &[MEMBER], 0, circle_key_generate_bytes()).await;

    owner.rotate_epoch().await.unwrap();
    let seen = roster(&mut owner, &[MEMBER], 1).await;
    assert_eq!(seen.needs_confirmation, None);
    assert!(seen.members[0].approved);
    // Nobody lost access, so no key version is owed.
    assert!(!seen.needs_new_key_version);
}

#[tokio::test]
async fn checking_a_recipient_wraps_nothing_and_says_why_not() {
    let world = World::new();
    let mut owner = world.enroll(OWNER, 11).await;
    let _member = world.enroll(MEMBER, 22).await;
    let yes = check_circle_key_recipient_for_session(&mut owner, MEMBER)
        .await
        .unwrap();
    assert!(yes.can_receive_key && yes.reason.is_none());
    let no = check_circle_key_recipient_for_session(&mut owner, "did:plc:notenrolled000000000000")
        .await
        .unwrap();
    assert!(!no.can_receive_key && no.reason.is_some());
}

/// The interface has no way to name a recipient. Destructuring without `..`
/// stops compiling when a field is added; the scan covers added functions.
#[test]
fn no_exported_wrap_takes_a_recipient_list() {
    let CircleKeyWrapRequest {
        circle_id: _,
        key_version: _,
        space_uri: _,
        reason: _,
        server_member_dids: _,
        server_highest_key_version: _,
        created_at: _,
    } = wrap_request(&[], 0);

    let exports = [
        include_str!("../../src/ffi/uniffi_exports.rs"),
        include_str!("../../src/ffi/circle_roster_ffi.rs"),
        include_str!("../../src/ffi/circles_ffi.rs"),
        include_str!("../../src/client/mod.rs"),
    ];
    let mut wraps = 0;
    for (index, source) in exports.iter().enumerate() {
        for tail in source.split("pub fn ").skip(1) {
            let signature = tail.split('{').next().unwrap();
            let name = signature.split('(').next().unwrap();
            if !name.contains("circle") || !name.contains("wrap") {
                continue;
            }
            wraps += 1;
            assert!(
                signature.contains("CircleKeyWrapRequest") && !signature.contains("Vec<String>"),
                "file {index}: {signature}"
            );
        }
    }
    assert!(wraps > 0, "the scan found no wrap function");
}

/// Whoever held the removed recovery method could have read the Circle keys.
#[test]
fn removing_a_recovery_method_keeps_the_list_and_owes_a_new_version() {
    let tmp = tempfile::tempdir().unwrap();
    let world = circles_live_platform::LiveWorld::default();
    let (owner, _member) = live_pair(&world, tmp.path());
    live_wrap(&owner, 0, owner.circle_key_generate());
    let read = || {
        owner
            .circle_roster(CIRCLE_ID.into(), vec![LIVE_MEMBER.into()], 1)
            .unwrap()
    };
    assert!(!read().needs_new_key_version);

    let methods = owner.list_recovery_methods().unwrap();
    owner
        .remove_recovery_method(methods[0].vdevice_id.clone())
        .unwrap();
    let after = read();
    assert_eq!(after.needs_confirmation, None);
    assert!(after.members[0].approved);
    assert!(after.needs_new_key_version);

    let wrapped = owner
        .circle_key_wrap(
            CircleKeyWrapRequest {
                space_uri: live_space(),
                ..wrap_request(&[LIVE_MEMBER], 1)
            },
            owner.circle_key_generate(),
        )
        .unwrap();
    assert_eq!(wrapped.key_version, 2);
    assert_eq!(wrapped.recipient_dids, [LIVE_MEMBER]);
}

#[test]
fn the_cached_list_is_readable_without_any_request() {
    let tmp = tempfile::tempdir().unwrap();
    let world = circles_live_platform::LiveWorld::default();
    let (owner, _member) = live_pair(&world, tmp.path());
    assert_eq!(owner.cached_circle_roster(CIRCLE_ID.into()).unwrap(), None);
    live_wrap(&owner, 0, owner.circle_key_generate());
    let before = world.state.lock().unwrap().log.len();
    let cached = owner
        .cached_circle_roster(CIRCLE_ID.into())
        .unwrap()
        .unwrap();
    assert_eq!(cached.members[0].did, LIVE_MEMBER);
    assert_eq!(cached.current_key_version, 1);
    assert_eq!(world.state.lock().unwrap().log.len(), before);
}
