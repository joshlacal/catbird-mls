//! End-to-end live data-plane tests for zero-trust group invite links & join requests
//! (`Spec §5.1–§5.5`, `D1`, `I13`, `I14`, `O8`, `O13`, `0xff01` late-joiner attestation).

use super::*;
use catbird_mls::client::invite_link::{self, InviteLinkProofInput, VerifiedInviteLinkTable};
use catbird_mls::client::{
    CreateInviteLinkInput, InviteLinkModeDto, PlatformChangeEvent, PlatformChangeObserver,
    RedeemInviteLinkOutcomeDto,
};

fn stored_table(client: &CatbirdMlsClient, cid: &str) -> VerifiedInviteLinkTable {
    client
        .db()
        .read_tx(|tx| tx.get_account_meta(&invite_link::verified_invite_links_key(cid)))
        .unwrap()
        .map(|raw| serde_json::from_str(&raw).unwrap())
        .unwrap_or_default()
}

struct DeferredInviteAnswer {
    endpoint: &'static str,
    after_acceptance: Box<dyn FnOnce() + Send>,
}

struct InviteAnswerTransport {
    inner: Arc<dyn PlatformTransport>,
    deferred: Mutex<Option<DeferredInviteAnswer>>,
}

impl PlatformTransport for InviteAnswerTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        let deferred = {
            let mut pending = self.deferred.lock().unwrap();
            if pending
                .as_ref()
                .is_some_and(|answer| request.url.ends_with(answer.endpoint))
            {
                pending.take()
            } else {
                None
            }
        };
        let response = self.inner.execute_http(request)?;
        if let Some(answer) = deferred {
            assert_eq!(response.status, 200);
            (answer.after_acceptance)();
        }
        Ok(response)
    }

    fn connect_realtime_stream(&self, url: String, cursor: Option<i64>) -> Result<(), MLSError> {
        self.inner.connect_realtime_stream(url, cursor)
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        self.inner.disconnect_realtime_stream()
    }
}

#[test]
fn delayed_invite_creation_answer_keeps_newer_synced_state() {
    assert_delayed_invite_answer_keeps_synced_state("createInviteLink");
}

#[test]
fn delayed_invite_revocation_answer_keeps_newer_synced_state() {
    assert_delayed_invite_answer_keeps_synced_state("revokeInviteLink");
}

#[test]
fn delayed_invite_approval_answer_keeps_newer_synced_state() {
    assert_delayed_invite_answer_keeps_synced_state("resolveJoinRequest");
}

fn assert_delayed_invite_answer_keeps_synced_state(endpoint: &'static str) {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let transport = Arc::new(InviteAnswerTransport {
        inner: ds.for_account(ALICE_DID),
        deferred: Mutex::new(None),
    });
    let alice = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("alice").to_string_lossy().into_owned(),
            account_did: ALICE_DID.into(),
            device_id: new_id(),
            home_ds_did: DS_DID.into(),
            home_ds_endpoint: DS_URL.into(),
            pds_endpoint: PDS_URL.into(),
        },
        Arc::new(MemKeyStore::new()),
        catbird_mls::client::traits::in_memory_public_reads(transport.clone()),
        None,
    )
    .unwrap();
    alice.enroll_device(&oauth_scopes()).unwrap();
    let cid = alice
        .create_group(&new_id(), DS_DID, vec![], Some("Book Club".into()), None)
        .unwrap()
        .conversation_id;
    let input = CreateInviteLinkInput {
        conversation_id: cid.clone(),
        mode: InviteLinkModeDto::ApprovalRequired,
        allowed_dids: None,
        max_uses: Some(5),
        expires_at: None,
        replace_invite_link_id: None,
        preview_title: None,
        preview_description: None,
        inviter_handle: None,
    };
    let link =
        (endpoint != "createInviteLink").then(|| alice.create_invite_link(input.clone()).unwrap());
    let request = (endpoint == "resolveJoinRequest").then(|| {
        let bob = enrolled(&tmp, &ds, "bob", BOB_DID, &new_id());
        bob.redeem_invite_link(link.as_ref().unwrap().invite_url.as_deref().unwrap())
            .unwrap()
            .join_request
            .unwrap()
    });
    let after_sync = Arc::new(Mutex::new(None));
    let synced = after_sync.clone();
    let client = Arc::downgrade(&alice);
    let sync_cid = cid.clone();
    *transport.deferred.lock().unwrap() = Some(DeferredInviteAnswer {
        endpoint,
        after_acceptance: Box::new(move || {
            let client = client.upgrade().unwrap();
            client.sync().unwrap();
            client
                .update_group_metadata(&sync_cid, "After sync".into(), String::new(), None)
                .unwrap();
            *synced.lock().unwrap() = Some(invite_projection(&client, &sync_cid));
        }),
    });

    match endpoint {
        "createInviteLink" => assert!(alice
            .create_invite_link(input)
            .unwrap()
            .invite_url
            .is_some()),
        "revokeInviteLink" => alice
            .revoke_invite_link(&cid, &link.unwrap().invite_link_id)
            .unwrap(),
        "resolveJoinRequest" => assert!(
            alice
                .resolve_join_request(&cid, &request.unwrap().join_request_id, true)
                .unwrap()
                .approved
        ),
        _ => unreachable!(),
    }

    assert_eq!(
        invite_projection(&alice, &cid),
        after_sync.lock().unwrap().take().expect("deferred answer was delivered"),
        "an accepted invite response cannot overwrite the newer verified coordinate or replay its effects",
    );
}

fn invite_projection(client: &CatbirdMlsClient, cid: &str) -> (String, String, i64) {
    client
        .db()
        .read_tx(|tx| {
            Ok((
                tx.get_account_meta(&format!("conversation_coords:{cid}"))?
                    .unwrap(),
                tx.get_account_meta(&invite_link::verified_invite_links_key(cid))?
                    .unwrap(),
                tx.get_conversation(cid)?.unwrap().last_seq,
            ))
        })
        .unwrap()
}

#[test]
fn create_invite_link_can_restart_after_a_terminal_expiry() {
    assert_invite_create_can_restart_after_expiry(false);
}

#[test]
fn expired_create_preserves_a_secret_in_the_verified_welcome_baseline() {
    assert_invite_create_can_restart_after_expiry(true);
}

fn assert_invite_create_can_restart_after_expiry(verified_baseline: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let alice = enrolled(&tmp, &ds, "alice", ALICE_DID, &new_id());
    let cid = alice
        .create_group(&new_id(), DS_DID, vec![], Some("Book Club".into()), None)
        .unwrap()
        .conversation_id;
    let input = CreateInviteLinkInput {
        conversation_id: cid.clone(),
        mode: InviteLinkModeDto::Open,
        allowed_dids: None,
        max_uses: None,
        expires_at: None,
        replace_invite_link_id: None,
        preview_title: None,
        preview_description: None,
        inviter_handle: None,
    };
    let pending_key = invite_link::pending_invite_link_create_key(&cid);
    let account_meta = |key: &str| alice.db().read_tx(|tx| tx.get_account_meta(key)).unwrap();

    ds.inner.lock().unwrap().xrpc_failures.push((
        "/blue.catbird.chat.createInviteLink",
        503,
        "CapacityUnavailable",
        None,
    ));
    assert!(matches!(
        alice.create_invite_link(input.clone()),
        Err(ref err)
            if matches!(err, MLSError::Transport { status: Some(503), retryable: true, .. })
                && err.protocol_code() == Some("CapacityUnavailable")
    ));
    let staged: invite_link::PendingInviteLinkCreate =
        serde_json::from_str(&account_meta(&pending_key).expect("retained staged submission"))
            .unwrap();
    let staged_secret = invite_link::local_invite_link_secret_key(&staged.invite_link_id);
    assert!(account_meta(&staged_secret).is_some());

    if verified_baseline {
        // A verified Welcome can install this link before its create echo.
        let link = invite_link::VerifiedActiveInviteLink::from_create_body(
            &staged.submitted["signedRequest"]["body"],
            2,
        )
        .unwrap();
        let table = VerifiedInviteLinkTable::from_baseline(vec![link]).unwrap();
        alice
            .db()
            .write_tx(|tx| {
                tx.put_account_meta(
                    &invite_link::verified_invite_links_key(&cid),
                    &serde_json::to_string(&table)?,
                    0,
                )
            })
            .unwrap();
    }

    ds.inner.lock().unwrap().xrpc_failures.push((
        "/blue.catbird.chat.createInviteLink",
        400,
        "SignedOperationExpired",
        None,
    ));
    assert!(matches!(
        alice.create_invite_link(input.clone()),
        Err(MLSError::InvalidState(code)) if code == "SignedOperationExpired"
    ));
    assert!(
        account_meta(&pending_key).is_none(),
        "retire the expired stage"
    );
    assert_eq!(account_meta(&staged_secret).is_some(), verified_baseline);

    let created = alice.create_invite_link(input).unwrap();
    assert_ne!(created.invite_link_id, staged.invite_link_id);
    assert!(created.invite_url.is_some());
}

#[test]
fn open_invite_link_full_lifecycle_preview_redeem_sync_join_add_and_message() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let alice = enrolled(&tmp, &ds, "alice", ALICE_DID, &new_id());
    let bob = enrolled(&tmp, &ds, "bob", BOB_DID, &new_id());

    let group = alice
        .create_group(&new_id(), DS_DID, vec![], Some("Book Club".into()), None)
        .unwrap();
    let cid = group.conversation_id.clone();

    let created = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: Some(3),
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("Book Club".into()),
            preview_description: Some("Monthly sci-fi picks".into()),
            inviter_handle: Some("alice.bsky.social".into()),
        })
        .unwrap();
    let invite_url = created
        .invite_url
        .clone()
        .expect("admin create returns canonical invite URL");
    assert!(invite_url.starts_with("https://catbird.blue/join#"));
    assert_eq!(created.mode, InviteLinkModeDto::Open);
    assert_eq!(created.max_uses, Some(3));
    assert_eq!(created.use_count, 0);

    // Admin list_invite_links hydrates the shareable invite_url from local storage.
    let listed = alice.list_invite_links(&cid, false).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].invite_url.as_deref(), Some(invite_url.as_str()));

    // Preview decrypts locally and NEVER transmits `inviteSecret` over HTTP.
    let decoded = invite_link::decode_invite_link_url(&invite_url).unwrap();
    let preview = bob.preview_invite_link(&invite_url).unwrap();
    assert!(preview.active);
    assert_eq!(preview.conversation_id.as_deref(), Some(cid.as_str()));
    assert_eq!(preview.title.as_deref(), Some("Book Club"));
    assert_eq!(preview.description.as_deref(), Some("Monthly sci-fi picks"));
    assert_eq!(preview.inviter_handle.as_deref(), Some("alice.bsky.social"));
    let secret_b64 = STANDARD.encode(*decoded.invite_secret);
    let secret_url_b64 = URL_SAFE_NO_PAD.encode(*decoded.invite_secret);
    for (_, url, body) in &ds.inner.lock().unwrap().http_log {
        let body_str = String::from_utf8_lossy(body);
        assert!(
            !url.contains(&secret_b64) && !url.contains(&secret_url_b64),
            "inviteSecret must never appear in HTTP URLs"
        );
        assert!(
            !body_str.contains(&secret_b64) && !body_str.contains(&secret_url_b64),
            "inviteSecret must never appear in HTTP request bodies"
        );
    }

    // Bob redeems the open link -> joinedAwaitingLeaf with verified I13 redeem commitment.
    let redeemed = bob.redeem_invite_link(&invite_url).unwrap();
    assert_eq!(
        redeemed.outcome,
        RedeemInviteLinkOutcomeDto::JoinedAwaitingLeaf
    );
    assert_eq!(redeemed.conversation_id, cid);
    assert!(redeemed.recovery_request_id.is_some());

    // Alice syncs -> verifies #inviteLinkRedemptionEntry (O8) and fulfills Bob's joinAdd Welcome
    // with 0xff01 activeInviteLinks baseline.
    alice.sync().unwrap();
    let alice_table = stored_table(&alice, &cid);
    assert_eq!(
        alice_table.active[&created.invite_link_id].use_count, 1,
        "Alice tracks incremented useCount"
    );
    assert!(
        alice_table.pending_join_adds.is_empty(),
        "Alice consumed Bob's joinAdd after fulfillment"
    );

    // Bob syncs -> joins Welcome, installs 0xff01 activeInviteLinks baseline with use_count = 1!
    bob.sync().unwrap();
    let bob_table = stored_table(&bob, &cid);
    assert_eq!(
        bob_table
            .active
            .get(&created.invite_link_id)
            .expect("Bob received 0xff01 activeInviteLinks snapshot")
            .use_count,
        1
    );

    // End-to-end encrypted messaging works between Alice and Bob.
    bob.send_message(&cid, &new_id(), "hello from invite link")
        .unwrap();
    alice.sync().unwrap();
    let msgs = alice.list_messages(&cid, None, 10).unwrap();
    assert!(msgs
        .iter()
        .any(|m| m.plaintext_json.contains("hello from invite link")));

    // Revoking removes the link from local verified table and marks preview inactive.
    alice
        .revoke_invite_link(&cid, &created.invite_link_id)
        .unwrap();
    assert!(stored_table(&alice, &cid).active.is_empty());
    let revoked_preview = bob.preview_invite_link(&invite_url).unwrap();
    assert!(!revoked_preview.active);
    assert_eq!(revoked_preview.inactive_reason.as_deref(), Some("revoked"));
}

#[test]
fn approval_required_knock_approve_immediate_welcome_reject_and_withdraw() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let alice = enrolled(&tmp, &ds, "alice", ALICE_DID, &new_id());
    let bob = enrolled(&tmp, &ds, "bob", BOB_DID, &new_id());
    let carol = enrolled(&tmp, &ds, "carol", CAROL_DID, &new_id());
    let eve = enrolled(&tmp, &ds, "eve", EVE_DID, &new_id());

    let group = alice
        .create_group(&new_id(), DS_DID, vec![], Some("Moderated".into()), None)
        .unwrap();
    let cid = group.conversation_id.clone();

    let link = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::ApprovalRequired,
            allowed_dids: None,
            max_uses: Some(5),
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("Moderated".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();
    let url = link.invite_url.unwrap();
    let sv_before = ds.inner.lock().unwrap().conversations[&cid]["coordinates"]["stateVersion"]
        .as_i64()
        .unwrap();

    // Bob, Carol, Eve all knock -> JoinRequested with ZERO stateVersion bump!
    let bob_res = bob.redeem_invite_link(&url).unwrap();
    let carol_res = carol.redeem_invite_link(&url).unwrap();
    let eve_res = eve.redeem_invite_link(&url).unwrap();
    assert_eq!(bob_res.outcome, RedeemInviteLinkOutcomeDto::JoinRequested);
    assert_eq!(carol_res.outcome, RedeemInviteLinkOutcomeDto::JoinRequested);
    assert_eq!(eve_res.outcome, RedeemInviteLinkOutcomeDto::JoinRequested);
    let sv_after_knocks = ds.inner.lock().unwrap().conversations[&cid]["coordinates"]
        ["stateVersion"]
        .as_i64()
        .unwrap();
    assert_eq!(
        sv_before, sv_after_knocks,
        "approvalRequired knocks must not bump stateVersion"
    );

    // Bob lists own join requests; Carol withdraws hers off-coordinate.
    let bob_own = bob.list_own_join_requests(false).unwrap();
    assert_eq!(bob_own.len(), 1);
    assert_eq!(bob_own[0].status, "pending");

    let carol_jr_id = carol_res.join_request.unwrap().join_request_id;
    let withdrawn = carol
        .withdraw_join_request(&cid, DS_DID, &carol_jr_id)
        .unwrap();
    assert_eq!(withdrawn.status, "withdrawn");
    assert!(carol.list_own_join_requests(false).unwrap().is_empty());

    // Alice lists pending requests -> verifies embedded signedRedemption for both Bob & Eve.
    let pending = alice.list_join_requests(&cid).unwrap();
    assert_eq!(pending.len(), 2);
    assert!(pending.iter().all(|r| r.verified_redemption));

    // Alice rejects Eve off-coordinate (zero stateVersion bump).
    let eve_jr_id = eve_res.join_request.unwrap().join_request_id;
    let rejected = alice.resolve_join_request(&cid, &eve_jr_id, false).unwrap();
    assert!(!rejected.approved);
    assert!(!rejected.fulfilled_welcome);
    assert_eq!(
        ds.inner.lock().unwrap().conversations[&cid]["coordinates"]["stateVersion"]
            .as_i64()
            .unwrap(),
        sv_before
    );

    // Alice approves Bob -> immediate post-approve Welcome fulfillment in the same call!
    let bob_jr_id = bob_res.join_request.unwrap().join_request_id;
    let approved = alice.resolve_join_request(&cid, &bob_jr_id, true).unwrap();
    assert!(approved.approved);
    assert!(
        approved.fulfilled_welcome,
        "resolve_join_request(approve=true) must fulfill Bob's Welcome immediately"
    );

    // Bob syncs and immediately joins the group without Alice needing another sync!
    bob.sync().unwrap();
    bob.send_message(&cid, &new_id(), "approved and in!")
        .unwrap();
    alice.sync().unwrap();
    assert!(alice
        .list_messages(&cid, None, 10)
        .unwrap()
        .iter()
        .any(|m| m.plaintext_json.contains("approved and in!")));
}

#[test]
fn late_joiner_o8_enforces_attested_kicked_member_and_exhaustion_across_hidden_gap() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let alice = enrolled(&tmp, &ds, "alice", ALICE_DID, &new_id());
    let bob = enrolled(&tmp, &ds, "bob", BOB_DID, &new_id());
    let carol = enrolled(&tmp, &ds, "carol", CAROL_DID, &new_id());
    let eve = enrolled(&tmp, &ds, "eve", EVE_DID, &new_id());

    let group = alice
        .create_group(&new_id(), DS_DID, vec![], Some("O8 Test".into()), None)
        .unwrap();
    let cid = group.conversation_id.clone();

    // Link 1: max_uses = 1 (will exhaust when Bob joins).
    let link1 = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: Some(1),
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("Link 1".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();
    let url1 = link1.invite_url.clone().unwrap();

    // Link 2: max_uses = 5 (stays active when Bob is kicked!).
    let link2 = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: Some(5),
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("Link 2".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();
    let url2 = link2.invite_url.clone().unwrap();

    // Bob joins via Link 1 (exhausting Link 1).
    bob.redeem_invite_link(&url1).unwrap();
    alice.sync().unwrap();
    bob.sync().unwrap();
    assert!(
        !stored_table(&alice, &cid)
            .active
            .contains_key(&link1.invite_link_id),
        "Link 1 exhausted and removed from active links"
    );

    // Alice kicks Bob (admin removal) -> records Bob's hashed DID in Link 2's deniedDidHashesAfterCreatedSeq!
    alice
        .remove_group_member(MemberRole::Admin, &cid, BOB_DID)
        .unwrap();
    alice.sync().unwrap();
    assert!(stored_table(&alice, &cid).active[&link2.invite_link_id]
        .is_did_denied(BOB_DID)
        .unwrap());

    // Carol joins via Link 2 as a late joiner: hide all pre-join history from Carol!
    carol.redeem_invite_link(&url2).unwrap();
    alice.sync().unwrap();
    let carol_dev = enrolled_device(&ds, CAROL_DID);
    let join_seq = ds.inner.lock().unwrap().entries[&cid].len() as i64;
    ds.inner
        .lock()
        .unwrap()
        .readable_from
        .insert(carol_dev.clone(), join_seq);
    carol.sync().unwrap();

    // Verify Carol's 0xff01 baseline omits exhausted Link 1 and carries Bob's denied hash on Link 2!
    let carol_table = stored_table(&carol, &cid);
    assert!(!carol_table.active.contains_key(&link1.invite_link_id));
    assert!(carol_table.active[&link2.invite_link_id]
        .is_did_denied(BOB_DID)
        .unwrap());

    // Now a malicious DS tries to inject a signed redemption by kicked Bob on Link 2!
    // Even though Carol NEVER saw Bob's kick entry (pre-join seq hidden), Carol MUST fail closed!
    let bob_signer = enrolled_signer(&bob);
    let bob_dev = enrolled_device(&ds, BOB_DID);
    let parsed2 = invite_link::decode_invite_link_url(&url2).unwrap();
    let keys2 = invite_link::derive_invite_link_keys(&parsed2.invite_secret);
    let fake_trans_id = new_id();
    let fake_rec_id = new_id();
    let fake_kp_ref = [0x55u8; 32];
    let proof_sig = invite_link::sign_invite_link_proof(
        &keys2.signing_seed,
        &InviteLinkProofInput {
            actor_device_id: &bob_dev,
            actor_did: BOB_DID,
            conversation_id: &cid,
            invite_link_id: &link2.invite_link_id,
            key_package_ref: &fake_kp_ref,
            recovery_request_id: &fake_rec_id,
            sequencer_did: DS_DID,
            transition_id: &fake_trans_id,
        },
    )
    .unwrap();
    let red_body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRedemptionBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REDEEM\0",
        "conversationId": cid,
        "sequencerDid": DS_DID,
        "inviteLinkId": link2.invite_link_id,
        "transitionId": fake_trans_id,
        "actorDid": BOB_DID,
        "actorDeviceId": bob_dev,
        "keyId": derive_key_id(bob_signer.public()),
        "authGeneration": 1,
        "recoveryRequestId": fake_rec_id,
        "keyPackageRef": STANDARD.encode(fake_kp_ref),
        "linkProofSignature": STANDARD.encode(proof_sig),
        "idempotencyKey": fake_trans_id,
        "signedAt": chat_wire::now_rfc3339_millis(),
    });
    let signed_red = chat_wire::sign_clean_chat_wrapper(
        BOB_DID,
        &bob_dev,
        Some(1),
        CanonicalOperation::RedeemInviteLink,
        &red_body,
        &bob_signer,
    )
    .unwrap();
    {
        let mut g = ds.inner.lock().unwrap();
        let cur = g.conversations[&cid]["coordinates"].clone();
        let mut next = cur.clone();
        next["stateVersion"] = json!(cur["stateVersion"].as_i64().unwrap() + 1);
        let seq = g.entries[&cid].len() as i64 + 1;
        let rec_view = json!({
            "conversationId": cid,
            "recoveryRequestId": fake_rec_id,
            "requesterDid": BOB_DID,
            "requesterDeviceId": bob_dev,
            "recoveryKind": "joinAdd",
            "boundGeneration": next["generation"],
            "status": "open",
            "requestedAt": red_body["signedAt"],
            "expiresAt": "2027-01-01T00:00:00.000Z",
        });
        let mut forged_entry = json!({
            "$type": "blue.catbird.chat.defs#inviteLinkRedemptionEntry",
            "entryId": fake_trans_id,
            "conversationId": cid,
            "seq": seq,
            "receivedAt": red_body["signedAt"],
            "signedRequest": signed_red,
            "next": next,
            "recovery": rec_view,
        });
        forged_entry["sequencerReceipt"] = control_sequencer_receipt(&g, &forged_entry, &next);
        g.entries.get_mut(&cid).unwrap().push(forged_entry);
    }

    let sync_err = carol
        .sync()
        .expect_err("Carol must reject kicked Bob's redemption via 0xff01 deniedDidHashes");
    let err_msg = sync_err.to_string();
    assert!(
        err_msg.contains("removed") || err_msg.contains("O8") || err_msg.contains("denied"),
        "expected kicked-member O8 refusal, got: {err_msg}"
    );
    // Clean up the injected forged entry, and verify Eve (never kicked) CAN still redeem Link 2.
    ds.inner
        .lock()
        .unwrap()
        .entries
        .get_mut(&cid)
        .unwrap()
        .pop();
    eve.redeem_invite_link(&url2).unwrap();
    carol.sync().unwrap();
    eve.sync().unwrap();
    assert!(eve
        .list_conversations(None, 20)
        .unwrap()
        .iter()
        .any(|c| c.conversation_id == cid));
}

#[test]
fn burst_five_open_redemptions_fulfilled_sequentially_without_supersession() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let alice = enrolled(&tmp, &ds, "alice", ALICE_DID, &new_id());

    let group = alice
        .create_group(&new_id(), DS_DID, vec![], Some("Burst Group".into()), None)
        .unwrap();
    let cid = group.conversation_id.clone();

    let link = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: Some(10),
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("Burst Group".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();
    let url = link.invite_url.unwrap();

    // 5 distinct accounts all redeem in a burst before Alice syncs!
    let mut joiners = Vec::new();
    for i in 0..5 {
        let tag = (b'a' + i as u8) as char;
        let did = format!("did:plc:burstjoineraaaaaaaaaaaa{tag}");
        let client = enrolled(&tmp, &ds, &format!("burst_{i}"), &did, &new_id());
        let res = client.redeem_invite_link(&url).unwrap();
        assert_eq!(res.outcome, RedeemInviteLinkOutcomeDto::JoinedAwaitingLeaf);
        joiners.push(client);
    }

    // One sync pass on Alice fulfills ALL 5 generation-scoped joinAdds sequentially!
    alice.sync().unwrap();
    assert!(
        stored_table(&alice, &cid).pending_join_adds.is_empty(),
        "all 5 burst joinAdds fulfilled in a single sync pass"
    );

    for (i, joiner) in joiners.iter().enumerate() {
        joiner.sync().unwrap();
        assert!(
            joiner
                .list_conversations(None, 20)
                .unwrap()
                .iter()
                .any(|c| c.conversation_id == cid),
            "burst joiner #{i} joined the group"
        );
    }
}

#[test]
fn pending_approval_device_refused_o13_and_join_request_realtime_event_dispatch() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    struct RecordingObserver(Mutex<Vec<PlatformChangeEvent>>);
    impl PlatformChangeObserver for RecordingObserver {
        fn on_change(&self, event: PlatformChangeEvent) {
            self.0.lock().unwrap().push(event);
        }
    }
    let observer = Arc::new(RecordingObserver(Mutex::new(Vec::new())));
    let alice = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("alice").to_string_lossy().into_owned(),
            account_did: ALICE_DID.to_string(),
            device_id: new_id(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new()),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(ALICE_DID)),
        Some(observer.clone()),
    )
    .expect("open alice with observer");
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    alice.enroll_device(&scopes).expect("enroll alice");

    // Second device on Bob enrolled in `pending_approval` state (`O13`).
    ds.inner.lock().unwrap().enroll_second_device_pending = true;
    let _bob_primary = enrolled(&tmp, &ds, "bob1", BOB_DID, &new_id());
    let bob_pending = enrolled(&tmp, &ds, "bob2", BOB_DID, &new_id());
    assert!(bob_pending.is_device_pending_approval().unwrap());

    let group = alice
        .create_group(&new_id(), DS_DID, vec![], Some("O13 Test".into()), None)
        .unwrap();
    let cid = group.conversation_id.clone();
    let link = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: None,
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("O13 Test".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();
    let link_id = link.invite_link_id.clone();
    let url = link.invite_url.unwrap();

    // Pending-approval device MUST fail closed with `DevicePendingApproval` on invite-link ops.
    let err = bob_pending
        .redeem_invite_link(&url)
        .expect_err("pending_approval device cannot redeem invite links");
    assert!(err.to_string().contains("DevicePendingApproval"), "{err}");

    let err_wd = bob_pending
        .withdraw_join_request(&cid, DS_DID, &new_id())
        .expect_err("pending_approval device cannot withdraw join requests");
    assert!(
        err_wd.to_string().contains("DevicePendingApproval"),
        "{err_wd}"
    );

    // Realtime `#joinRequestEvent` dispatch: records observer event and only syncs on `approved`
    // for self (does NOT sync on `requested` or `rejected`).
    observer.0.lock().unwrap().clear();
    let http_before = ds.inner.lock().unwrap().http_log.len();
    let jr_id = new_id();
    let req_event = json!({
        "$type": "blue.catbird.chat.defs#joinRequestEvent",
        "conversationId": cid,
        "inviteLinkId": link_id,
        "joinRequestId": jr_id,
        "sequencerDid": DS_DID,
        "kind": "requested",
        "requesterDid": BOB_DID,
    })
    .to_string();
    alice.apply_realtime_event_json(&req_event).unwrap();
    assert_eq!(
        ds.inner.lock().unwrap().http_log.len(),
        http_before,
        "requested joinRequestEvent must not trigger an HTTP sync"
    );
    let recorded = observer.0.lock().unwrap().clone();
    assert!(recorded.iter().any(|ev| matches!(
        ev,
        PlatformChangeEvent::JoinRequestsUpdated {
            conversation_id,
            join_request_id,
            kind,
        } if conversation_id == &cid && join_request_id == &jr_id && kind == "requested"
    )));
}

fn join_invited_group(creator: &CatbirdMlsClient, invitees: &[&CatbirdMlsClient]) {
    for _ in 0..invitees.len().max(1) {
        for invitee in invitees {
            invitee.sync().expect("invitee accepts group invitation");
        }
        creator.sync().expect("creator fulfills invitee recovery");
        for invitee in invitees {
            invitee.sync().expect("invitee joins pending group Welcome");
        }
    }
    creator.sync().expect("creator reaches group head");
}

#[test]
fn own_invite_link_mutation_preserves_unseen_app_message_on_seq_gap() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let alice = enrolled(&tmp, &ds, "alice", ALICE_DID, &new_id());
    let bob = enrolled(&tmp, &ds, "bob", BOB_DID, &new_id());

    let group = alice
        .create_group(
            &new_id(),
            DS_DID,
            vec![BOB_DID.into()],
            Some("Gap Test".into()),
            None,
        )
        .unwrap();
    let cid = group.conversation_id.clone();
    join_invited_group(&alice, &[&bob]);

    // Bob sends msg 1; Alice has NOT synced yet so msg 1 sits at `alice.last_seq + 1`.
    let msg1_id = new_id();
    bob.send_message(&cid, &msg1_id, "message before create_invite_link")
        .unwrap();

    // Alice creates an invite link -> lands at `alice.last_seq + 2`.
    // Must NOT jump `last_seq` over Bob's message; must gap-sync and preserve msg 1.
    let created = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: Some(3),
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("Gap Test".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();
    let msgs_after_create = alice.list_messages(&cid, None, 20).unwrap();
    assert!(
        msgs_after_create.iter().any(|m| m.message_id == msg1_id),
        "unseen app message at seq-1 must be preserved across own create_invite_link"
    );

    // Bob sends msg 2; Alice revokes the invite link before syncing -> must preserve msg 2 too.
    let msg2_id = new_id();
    bob.send_message(&cid, &msg2_id, "message before revoke_invite_link")
        .unwrap();
    alice
        .revoke_invite_link(&cid, &created.invite_link_id)
        .unwrap();
    let msgs_after_revoke = alice.list_messages(&cid, None, 20).unwrap();
    assert!(
        msgs_after_revoke.iter().any(|m| m.message_id == msg2_id),
        "unseen app message at seq-1 must be preserved across own revoke_invite_link"
    );
}

#[test]
fn byzantine_join_request_view_spoof_rejected_by_list_and_resolve() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let alice = enrolled(&tmp, &ds, "alice", ALICE_DID, &new_id());
    let eve = enrolled(&tmp, &ds, "eve", EVE_DID, &new_id());

    let group = alice
        .create_group(&new_id(), DS_DID, vec![], Some("Spoof Test".into()), None)
        .unwrap();
    let cid = group.conversation_id.clone();

    let link = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::ApprovalRequired,
            allowed_dids: None,
            max_uses: Some(5),
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("Spoof Test".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();
    let url = link.invite_url.unwrap();

    let res = eve.redeem_invite_link(&url).unwrap();
    let jr_id = res.join_request.expect("joinRequest").join_request_id;

    // Byzantine DS spoofs outer `joinRequestView.requesterDid` to CAROL_DID while keeping
    // Eve's valid `signedRedemption` and `redemptionDigest`.
    {
        let mut g = ds.inner.lock().unwrap();
        let entry = g.join_requests.get_mut(&jr_id).unwrap();
        entry["view"]["requesterDid"] = json!(CAROL_DID);
    }

    let listed = alice.list_join_requests(&cid).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(
        !listed[0].verified_redemption,
        "spoofed outer requesterDid must fail O8 verification in list_join_requests"
    );

    let err = alice.resolve_join_request(&cid, &jr_id, true).expect_err(
        "approve must fail closed when outer joinRequestView disagrees with signedRedemption",
    );
    assert!(
        err.to_string()
            .contains("outer view fields do not match signedRedemption"),
        "unexpected error: {err}"
    );
}

#[test]
fn missing_verified_roster_fails_closed_on_invite_link_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let alice = enrolled(&tmp, &ds, "alice", ALICE_DID, &new_id());
    let bob = enrolled(&tmp, &ds, "bob", BOB_DID, &new_id());

    let group = alice
        .create_group(
            &new_id(),
            DS_DID,
            vec![BOB_DID.into()],
            Some("Roster Gate".into()),
            None,
        )
        .unwrap();
    let cid = group.conversation_id.clone();
    join_invited_group(&alice, &[&bob]);

    alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: Some(3),
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("Roster Gate".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();

    // Erase Bob's local verified roster baseline: syncing #inviteLinkCreatedEntry MUST fail closed.
    bob.db()
        .write_tx(|tx| tx.delete_account_meta(&chat_wire::conversation_roster_key(&cid)))
        .unwrap();
    let err = bob
        .sync()
        .expect_err("missing verified roster must fail closed on #inviteLinkCreatedEntry");
    assert!(
        err.to_string().contains("RosterUnverified") || err.to_string().contains("verified roster"),
        "expected fail-closed roster error, got: {err}"
    );
}

#[test]
fn redeem_invite_link_surfaces_conversation_closed_and_accepts_wrapped_urls() {
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let alice = enrolled(&tmp, &ds, "alice", ALICE_DID, &new_id());
    let bob = enrolled(&tmp, &ds, "bob", BOB_DID, &new_id());

    let group = alice
        .create_group(&new_id(), DS_DID, vec![], Some("Closing Soon".into()), None)
        .unwrap();
    let cid = group.conversation_id.clone();

    let created = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: Some(3),
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("Closing Soon".into()),
            preview_description: None,
            inviter_handle: None,
        })
        .unwrap();
    let canonical_url = created.invite_url.clone().expect("canonical invite url");
    let frag = canonical_url
        .strip_prefix(invite_link::CANONICAL_INVITE_URL_PREFIX)
        .unwrap();
    let wrapped_url = format!(" <HTTPS://CATBIRD.BLUE/join/#{frag}> ");

    // Wrapped URL previews cleanly while the link is active.
    let active_preview = bob.preview_invite_link(&wrapped_url).unwrap();
    assert!(active_preview.active);
    assert_eq!(
        active_preview.conversation_id.as_deref(),
        Some(cid.as_str())
    );

    // When the server reports inactiveReason = "closed", redeem_invite_link surfaces
    // MLSError::InvalidState("ConversationClosed").
    {
        let mut g = ds.inner.lock().unwrap();
        let entry = g.invite_links.get_mut(&created.invite_link_id).unwrap();
        entry["view"]["status"] = json!("closed");
    }
    let closed_preview = bob.preview_invite_link(&wrapped_url).unwrap();
    assert!(!closed_preview.active);
    assert_eq!(closed_preview.inactive_reason.as_deref(), Some("closed"));

    let closed_err = bob
        .redeem_invite_link(&wrapped_url)
        .expect_err("closed preview must fail redemption with ConversationClosed");
    assert!(
        matches!(closed_err, MLSError::InvalidState(ref msg) if msg == "ConversationClosed"),
        "expected MLSError::InvalidState(\"ConversationClosed\"), got {closed_err:?}"
    );

    // Backward compatibility: older servers returning "unavailable" still map to InviteLinkNotFound.
    {
        let mut g = ds.inner.lock().unwrap();
        let entry = g.invite_links.get_mut(&created.invite_link_id).unwrap();
        entry["view"]["status"] = json!("unavailable");
    }
    let unavailable_err = bob
        .redeem_invite_link(&wrapped_url)
        .expect_err("unavailable preview must fail redemption with InviteLinkNotFound");
    assert!(
        matches!(unavailable_err, MLSError::InvalidState(ref msg) if msg == "InviteLinkNotFound"),
        "expected MLSError::InvalidState(\"InviteLinkNotFound\"), got {unavailable_err:?}"
    );
}
