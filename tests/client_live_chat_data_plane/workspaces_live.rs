//! Live multi-client OpenMLS `0x0010` + SQLCipher + I13 receipt end-to-end tests for
//! Atmosphere Groups Workspaces & MLS Channels (`Task W1-2`).

use super::*;
use catbird_mls::client::{CreateInviteLinkInput, InviteLinkModeDto};
use catbird_mls::metadata::{ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBinding};
use catbird_mls::workspaces::{
    build_channels_space_policy, channels_space_uri, CHANNEL_COLLECTION, DEFAULT_CHANNELS_SKEY,
    SPACE_POLICY_COLLECTION,
};

const WS_GROUP_DID: &str = "did:plc:liveworkspaceaaaaaaaaaaa";
const WS_HOST_ORIGIN: &str = "https://groups.live.example.test";
const WS_HOST_DID: &str = "did:web:groups.live.example.test";

/// Wraps `SharedMockDs` transport so `org.atgrp.*` and `com.atproto.space.*` calls for a test
/// group-host route to an in-memory Atmosphere Group state while all `blue.catbird.chat.*` and
/// PDS calls pass straight through to `SharedMockDs`.
struct GroupHostOverlayTransport {
    actor_did: String,
    inner: Arc<dyn PlatformTransport>,
    members: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
    space_policies: Arc<Mutex<BTreeMap<String, Value>>>,
    space_channels: Arc<Mutex<BTreeMap<String, Vec<(String, Value)>>>>,
}

impl PlatformTransport for GroupHostOverlayTransport {
    fn execute_http(&self, req: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        let path = req.url.split('?').next().unwrap_or(&req.url);
        if path.ends_with("/xrpc/com.atproto.server.getServiceAuth")
            && req.url.contains("groups.live.example.test")
        {
            let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT"}"#);
            let pay = URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&json!({"iss": self.actor_did})).unwrap());
            let sig = URL_SAFE_NO_PAD.encode(b"mock-sig");
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: vec![],
                body: serde_json::to_vec(&json!({"token": format!("{hdr}.{pay}.{sig}")})).unwrap(),
            });
        }
        if path.ends_with("/xrpc/com.atproto.space.getDelegationToken")
            && req.url.contains("groups.live.example.test")
        {
            let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT"}"#);
            let pay = URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&json!({"iss": self.actor_did})).unwrap());
            let sig = URL_SAFE_NO_PAD.encode(b"mock-del-sig");
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: vec![],
                body: serde_json::to_vec(&json!({"token": format!("{hdr}.{pay}.{sig}")})).unwrap(),
            });
        }
        if req.url.starts_with(WS_HOST_ORIGIN) {
            if path.ends_with("/xrpc/org.atgrp.internal.listMembers") {
                let members_arr: Vec<Value> = self
                    .members
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(did, roles)| {
                        json!({
                            "actor": { "did": did },
                            "roles": roles.iter().map(|r| json!({ "role": r })).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: serde_json::to_vec(&json!({"members": members_arr})).unwrap(),
                });
            }
            if path.ends_with("/xrpc/org.atgrp.internal.getGroup") {
                let spaces_arr: Vec<Value> = self
                    .space_policies
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(uri, policy)| {
                        json!({
                            "uri": uri,
                            "spaceType": "blue.catbird.chat.channels",
                            "policy": policy,
                        })
                    })
                    .collect();
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: serde_json::to_vec(&json!({
                        "group": {
                            "did": WS_GROUP_DID,
                            "handle": "live.groups.example.test",
                            "displayName": "Live Workspace",
                            "memberCount": self.members.lock().unwrap().len(),
                            "viewer": {
                                "member": true,
                                "roles": [{ "role": "admin" }],
                                "actions": [],
                            },
                        },
                        "spaces": spaces_arr,
                    }))
                    .unwrap(),
                });
            }
            if path.ends_with("/xrpc/org.atgrp.internal.listSpaceRecords") {
                let space = req
                    .url
                    .split("space=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .map(url_decode_simple)
                    .unwrap_or_default();
                let mut records = Vec::new();
                if req.url.contains(SPACE_POLICY_COLLECTION) {
                    if let Some(policy) = self.space_policies.lock().unwrap().get(&space) {
                        records.push(json!({
                            "uri": format!("at://{WS_GROUP_DID}/{SPACE_POLICY_COLLECTION}/self"),
                            "cid": "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                            "repo": WS_GROUP_DID,
                            "value": policy,
                            "createdAt": "2026-12-28T00:00:00.000Z",
                        }));
                    }
                } else if req.url.contains(CHANNEL_COLLECTION) {
                    if let Some(chans) = self.space_channels.lock().unwrap().get(&space) {
                        for (rkey, rec) in chans {
                            records.push(json!({
                                "uri": format!("at://{WS_GROUP_DID}/{CHANNEL_COLLECTION}/{rkey}"),
                                "cid": "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                                "repo": WS_GROUP_DID,
                                "value": rec,
                                "createdAt": "2026-12-28T00:00:00.000Z",
                            }));
                        }
                    }
                }
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: serde_json::to_vec(&json!({"records": records})).unwrap(),
                });
            }
        }
        self.inner.execute_http(req)
    }

    fn connect_realtime_stream(&self, url: String, cursor: Option<i64>) -> Result<(), MLSError> {
        self.inner.connect_realtime_stream(url, cursor)
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        self.inner.disconnect_realtime_stream()
    }
}

fn url_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn open_overlay_client(
    tmp: &tempfile::TempDir,
    ds: &Arc<SharedMockDs>,
    name: &str,
    did: &str,
    members: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
    space_policies: Arc<Mutex<BTreeMap<String, Value>>>,
    space_channels: Arc<Mutex<BTreeMap<String, Vec<(String, Value)>>>>,
) -> Arc<CatbirdMlsClient> {
    let overlay = Arc::new(GroupHostOverlayTransport {
        actor_did: did.to_owned(),
        inner: ds.for_account(did),
        members,
        space_policies,
        space_channels,
    });
    let client = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join(name).to_string_lossy().into_owned(),
            account_did: did.to_owned(),
            device_id: new_id(),
            home_ds_did: DS_DID.to_owned(),
            home_ds_endpoint: DS_URL.to_owned(),
            pds_endpoint: PDS_URL.to_owned(),
        },
        Arc::new(MemKeyStore::new()),
        catbird_mls::client::traits::in_memory_public_reads(overlay),
        None,
    )
    .unwrap();
    client.enroll_device(&oauth_scopes()).unwrap();
    client
        .cache_workspace_host_hint(WS_GROUP_DID, WS_HOST_ORIGIN, WS_HOST_DID)
        .unwrap();
    client
}

#[test]
fn live_channel_post_policy_historical_role_preserved_and_violation_advances_ratchet() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let members = Arc::new(Mutex::new(BTreeMap::from([
        (ALICE_DID.to_owned(), vec!["admin".to_owned()]),
        (BOB_DID.to_owned(), vec!["member".to_owned()]),
    ])));
    let channel_space = channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY);
    let space_policies = Arc::new(Mutex::new(BTreeMap::from([(
        channel_space.clone(),
        serde_json::to_value(
            build_channels_space_policy(DEFAULT_CHANNELS_SKEY, false, &["member".into()], &[])
                .unwrap(),
        )
        .unwrap(),
    )])));
    let space_channels: Arc<Mutex<BTreeMap<String, Vec<(String, Value)>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    let alice = open_overlay_client(
        &tmp,
        &ds,
        "alice",
        ALICE_DID,
        members.clone(),
        space_policies.clone(),
        space_channels.clone(),
    );
    let bob = open_overlay_client(
        &tmp,
        &ds,
        "bob",
        BOB_DID,
        members.clone(),
        space_policies.clone(),
        space_channels.clone(),
    );

    let binding = WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: channel_space.clone(),
        channel_rkey: "rk-announcements".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::FromJoin,
        post_policy: ChannelPostPolicy::AdminsOnly,
        predecessor_conversation_id: None,
    };

    let cid = alice
        .create_channel_conversation(
            &new_id(),
            DS_DID,
            vec![],
            Some("#announcements".into()),
            Some("Admin broadcasts".into()),
            binding,
        )
        .unwrap()
        .conversation_id;

    space_channels
        .lock()
        .unwrap()
        .entry(channel_space.clone())
        .or_default()
        .push((
            "rk-announcements".to_owned(),
            json!({
                "$type": CHANNEL_COLLECTION,
                "channelMode": "mls",
                "conversationId": cid,
                "sequencerDid": DS_DID,
                "name": "announcements",
                "order": 100,
                "historyVisibility": { "$type": "blue.catbird.chat.channel#historyFromJoin" },
                "postPolicy": "adminsOnly",
                "createdAt": "2026-12-28T00:00:00.000Z",
            }),
        ));

    // Bob joins via open channel invite link; Alice fulfills (passes §5.5 Check (a)).
    let link = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: None,
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("#announcements".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();
    bob.redeem_invite_link(link.invite_url.as_deref().unwrap())
        .unwrap();
    alice.sync().unwrap();
    bob.sync().unwrap();

    // 1. Alice promotes Bob to Admin; Bob sends valid M1 while Admin.
    alice
        .change_participant_role(&cid, BOB_DID, MemberRole::Admin)
        .unwrap();
    bob.sync().unwrap();

    let m1_id = new_id();
    bob.send_message(&cid, &m1_id, "Valid announcement while Admin")
        .unwrap();
    alice.sync().unwrap();
    let alice_msgs_after_m1 = alice.list_messages(&cid, None, 50).unwrap();
    assert!(
        alice_msgs_after_m1.iter().any(|m| m.message_id == m1_id),
        "Alice must accept Bob's valid Admin message M1"
    );

    // 2. Alice demotes Bob to Member; Bob syncs.
    alice
        .change_participant_role(&cid, BOB_DID, MemberRole::Member)
        .unwrap();
    bob.sync().unwrap();

    // 3. Bob sends unauthorized live message M2 violating `adminsOnly`.
    let m2_id = new_id();
    bob.send_message(&cid, &m2_id, "Unauthorized spam after demotion")
        .unwrap();
    let seq_before_m2 = alice.list_conversations(None, 20).unwrap()[0].last_seq;
    alice.sync().unwrap();
    let seq_after_m2 = alice.list_conversations(None, 20).unwrap()[0].last_seq;

    // Alice's cursor & MLS ratchet MUST advance past M2 without wedging!
    assert!(
        seq_after_m2 > seq_before_m2,
        "live postPolicy violation MUST advance last_seq ({seq_before_m2} -> {seq_after_m2})"
    );
    // M2 MUST NOT be stored in messages, while M1 MUST still be preserved!
    let alice_msgs_after_m2 = alice.list_messages(&cid, None, 50).unwrap();
    assert!(
        alice_msgs_after_m2.iter().any(|m| m.message_id == m1_id),
        "valid pre-demotion historical message M1 must remain preserved"
    );
    assert!(
        !alice_msgs_after_m2.iter().any(|m| m.message_id == m2_id),
        "unauthorized post-demotion message M2 must be rejected from messages"
    );
    let rejections = alice.list_post_policy_rejections(&cid).unwrap();
    assert_eq!(rejections.len(), 1);
    assert_eq!(rejections[0].message_id, m2_id);
    assert_eq!(rejections[0].sender_did, BOB_DID);
    assert_eq!(rejections[0].sender_role_at_seq, Some(MemberRole::Member));
    assert_eq!(rejections[0].required_policy, ChannelPostPolicy::AdminsOnly);

    // 4. Prove Bob's MLS sender ratchet stayed in lockstep (never wedged!):
    //    Alice re-promotes Bob to Admin; Bob sends M3; Alice decrypts M3 cleanly!
    alice
        .change_participant_role(&cid, BOB_DID, MemberRole::Admin)
        .unwrap();
    bob.sync().unwrap();
    let m3_id = new_id();
    bob.send_message(
        &cid,
        &m3_id,
        "Follow-up after re-promotion proves ratchet never wedged",
    )
    .unwrap();
    alice.sync().unwrap();
    let alice_msgs_after_m3 = alice.list_messages(&cid, None, 50).unwrap();
    assert!(
        alice_msgs_after_m3.iter().any(|m| m.message_id == m3_id),
        "subsequent Bob message M3 must decrypt cleanly, proving M2 advanced Bob's MLS ratchet"
    );

    // 5. Verify local Bluesky block collapsing flag for channel messages.
    alice
        .set_local_blocked_dids(vec![BOB_DID.to_owned()])
        .unwrap();
    let m4_alice = new_id();
    alice
        .send_message(&cid, &m4_alice, "Alice admin post")
        .unwrap();
    let annotated = alice
        .list_channel_messages_with_block_flags(&cid, None, 50)
        .unwrap();
    let bob_row = annotated
        .iter()
        .find(|r| r.message.message_id == m1_id)
        .unwrap();
    let alice_row = annotated
        .iter()
        .find(|r| r.message.message_id == m4_alice)
        .unwrap();
    assert!(bob_row.collapsed_by_local_block);
    assert!(!alice_row.collapsed_by_local_block);
}

#[test]
fn live_channel_fulfiller_refuses_ejected_member_join_add_and_moderator_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let members = Arc::new(Mutex::new(BTreeMap::from([
        (ALICE_DID.to_owned(), vec!["admin".to_owned()]),
        (
            BOB_DID.to_owned(),
            vec!["member".to_owned(), "moderator".to_owned()],
        ),
        (EVE_DID.to_owned(), vec!["member".to_owned()]),
    ])));
    let eng_space = channels_space_uri(WS_GROUP_DID, "eng");
    let space_policies = Arc::new(Mutex::new(BTreeMap::from([(
        eng_space.clone(),
        serde_json::to_value(
            build_channels_space_policy("eng", false, &["member".into()], &[]).unwrap(),
        )
        .unwrap(),
    )])));
    let space_channels: Arc<Mutex<BTreeMap<String, Vec<(String, Value)>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    let alice = open_overlay_client(
        &tmp,
        &ds,
        "alice",
        ALICE_DID,
        members.clone(),
        space_policies.clone(),
        space_channels.clone(),
    );
    let bob = open_overlay_client(
        &tmp,
        &ds,
        "bob",
        BOB_DID,
        members.clone(),
        space_policies.clone(),
        space_channels.clone(),
    );
    let eve = open_overlay_client(
        &tmp,
        &ds,
        "eve",
        EVE_DID,
        members.clone(),
        space_policies.clone(),
        space_channels.clone(),
    );

    let binding = WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: eng_space.clone(),
        channel_rkey: "rk-eng".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::FromJoin,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
    };

    let cid = alice
        .create_channel_conversation(
            &new_id(),
            DS_DID,
            vec![],
            Some("#engineering".into()),
            None,
            binding.clone(),
        )
        .unwrap()
        .conversation_id;

    space_channels
        .lock()
        .unwrap()
        .entry(eng_space.clone())
        .or_default()
        .push((
            "rk-eng".to_owned(),
            json!({
                "$type": CHANNEL_COLLECTION,
                "channelMode": "mls",
                "conversationId": cid,
                "sequencerDid": DS_DID,
                "name": "engineering",
                "order": 100,
                "historyVisibility": { "$type": "blue.catbird.chat.channel#historyFromJoin" },
                "postPolicy": "allMembers",
                "createdAt": "2026-12-28T00:00:00.000Z",
            }),
        ));

    let link = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: None,
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("#engineering".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();

    // 1. Bob joins #engineering and is promoted to Moderator.
    bob.redeem_invite_link(link.invite_url.as_deref().unwrap())
        .unwrap();
    alice.sync().unwrap();
    bob.sync().unwrap();
    alice
        .change_participant_role(&cid, BOB_DID, MemberRole::Moderator)
        .unwrap();
    bob.sync().unwrap();

    // Moderator CANNOT move workspaceBinding space or remove Admin Alice!
    let moved_binding = WorkspaceBinding {
        channel_space_uri: channels_space_uri(WS_GROUP_DID, "hijacked"),
        ..binding
    };
    assert!(
        bob.update_channel_workspace_binding(&cid, moved_binding)
            .is_err(),
        "moderator MUST NOT move channel workspaceBinding"
    );
    assert!(
        bob.remove_group_member(MemberRole::Moderator, &cid, ALICE_DID)
            .is_err(),
        "moderator MUST NOT remove channel Admin"
    );
    // Moderator CAN rotate/create channel invite links!
    let rotated = bob
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: None,
            expires_at: None,
            replace_invite_link_id: Some(link.invite_link_id.clone()),
            preview_title: Some("#engineering".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .expect("channel moderator must be able to rotate channel invite link");
    alice.sync().unwrap();

    // 2. Eve redeems the channel invite link (creating a pending `joinAdd`), AND is then ejected
    //    from `org.atgrp.members` BEFORE Alice runs `sync()` to fulfill `joinAdd`!
    eve.redeem_invite_link(rotated.invite_url.as_deref().unwrap())
        .unwrap();
    members.lock().unwrap().remove(EVE_DID);

    // Alice syncs: §5.5 OD-1A Check (a) MUST refuse to fulfill ejected Eve's `joinAdd`!
    alice.sync().unwrap();
    eve.sync().unwrap();
    assert!(
        eve.list_conversations(None, 20).unwrap().is_empty(),
        "§5.5 Check (a) MUST refuse to admit ejected Eve into #engineering via harvested channel secret"
    );
}
