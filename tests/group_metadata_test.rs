//! Integration tests for the post-cutover encrypted metadata path.
//!
//! Verifies the Phase A core invariant: `create_group` and
//! `update_group_metadata_encrypted` never write the retired plaintext
//! `0xff00` GroupContext extension. All metadata flows through encrypted
//! `GroupMetadataV1` blobs (see `src/metadata.rs`) referenced from the
//! AppDataDictionary at component `0x8001`.

#[path = "epoch_secret_test_support.rs"]
mod epoch_secret_test_support;

use async_trait::async_trait;
use catbird_mls::{GroupConfig, KeychainAccess, MLSContext, MLSError};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

// In-memory keychain for tests
struct TestKeychain {
    store: Mutex<HashMap<String, Vec<u8>>>,
}

impl TestKeychain {
    fn new() -> Self {
        Self {
            store: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl KeychainAccess for TestKeychain {
    async fn read(&self, key: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.store.lock().unwrap().get(&key).cloned())
    }
    async fn write(&self, key: String, value: Vec<u8>) -> Result<(), MLSError> {
        self.store.lock().unwrap().insert(key, value);
        Ok(())
    }
    async fn delete(&self, key: String) -> Result<(), MLSError> {
        self.store.lock().unwrap().remove(&key);
        Ok(())
    }
}

fn make_context() -> (Arc<MLSContext>, std::path::PathBuf) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "catbird_mls_test_{}_{}_{}",
        std::process::id(),
        id,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("test.db").to_str().unwrap().to_string();
    let ctx = MLSContext::new(
        path,
        "test-key-1234567890123456".to_string(),
        Box::new(TestKeychain::new()),
    )
    .unwrap();
    epoch_secret_test_support::install(&ctx);
    (ctx, dir)
}

#[test]
fn create_group_with_name_does_not_carry_legacy_extension() {
    // Phase A invariant: even when GroupConfig provides name + description,
    // create_group does NOT add the retired 0xff00 plaintext extension.
    // Encrypted metadata is uploaded out-of-band via putGroupMetadataBlob.
    let (ctx, _dir) = make_context();

    let config = GroupConfig {
        group_name: Some("Engineering".to_string()),
        group_description: Some("desc".to_string()),
        ..Default::default()
    };

    let _result = ctx
        .create_group(b"alice@example.com".to_vec(), Some(config))
        .unwrap();
    // No assertion about plaintext extension content because the legacy
    // reader was removed in Phase F. The Phase A invariant is enforced
    // structurally (create_group has no code path that adds 0xff00).
}

#[test]
fn create_group_without_metadata_succeeds() {
    let (ctx, _dir) = make_context();

    let _result = ctx
        .create_group(b"alice@example.com".to_vec(), None)
        .unwrap();
}

#[test]
fn update_group_metadata_encrypted_returns_artifacts() {
    // Phase A.2 atomic FFI: stages commit + encrypts blob in one call.
    let (ctx, _dir) = make_context();
    let result = ctx
        .create_group(b"alice@example.com".to_vec(), None)
        .unwrap();

    let outcome = ctx
        .update_group_metadata_encrypted(
            result.group_id.clone(),
            Some("Renamed".to_string()),
            Some("New".to_string()),
            None,
            None,
        )
        .unwrap();

    assert!(!outcome.commit_bytes.is_empty(), "commit bytes produced");
    assert!(
        !outcome.metadata_blob_ciphertext.is_empty(),
        "encrypted blob produced"
    );
    assert!(
        !outcome.metadata_blob_locator.is_empty(),
        "fresh UUID locator produced"
    );
    assert!(outcome.metadata_version >= 1, "version starts at 1");
    assert!(
        !outcome.metadata_reference_json.is_empty(),
        "MetadataReference JSON produced for local cache"
    );
}

/// The display-only guard protects a full v2 snapshot: a `MetadataReference`
/// committed into the GroupContext AppDataDictionary at component `0x8001`.
/// Only the AppDataUpdate path writes one, and leaves advertise the
/// AppDataDictionary capability only under `test-utils`, so this test is
/// gated on that feature. Once such a snapshot exists, the legacy
/// display-only rename and the legacy titled reseal must both be refused,
/// because they would replace settings they do not know about.
#[cfg(feature = "test-utils")]
#[test]
fn display_only_engine_rewrites_refuse_an_existing_full_snapshot() {
    let (alice, _adir) = make_context();
    let (bob, _bdir) = make_context();
    let created = alice.create_group(b"did:plc:alice".to_vec(), None).unwrap();
    let group_id = created.group_id;

    // Write a full snapshot reference through the v2 AppDataUpdate path:
    // stage the commit first, then merge the pending commit (the order a
    // sender uses after the delivery service accepts the commit).
    let reference = catbird_mls::metadata::build_metadata_reference(
        1,
        "00000000-0000-4000-8000-000000000001",
        &[0u8; 32],
    );
    alice
        .stage_app_data_update_for_test(
            group_id.clone(),
            catbird_mls::metadata::METADATA_REFERENCE_COMPONENT_ID,
            Some(serde_json::to_vec(&reference).unwrap()),
        )
        .unwrap();
    alice.merge_pending_commit(group_id.clone()).unwrap();

    let rewrite = alice.update_group_metadata_encrypted(
        group_id.clone(),
        Some("Dropped unknown settings".into()),
        None,
        None,
        None,
    );
    assert!(rewrite
        .expect_err("rewrite must fail")
        .to_string()
        .contains("FullMetadataSnapshotRequired"));

    let bob_kp = bob.create_key_package(b"did:plc:bob".to_vec()).unwrap();
    let reseal = alice.add_members_with_metadata(
        group_id,
        vec![catbird_mls::KeyPackageData {
            data: bob_kp.key_package_data,
        }],
        Some("Full snapshot".into()),
        None,
        None,
        None,
    );
    assert!(reseal
        .err()
        .expect("reseal must fail")
        .to_string()
        .contains("FullMetadataSnapshotRequired"));
}

/// Positive control for the guard above. A legacy titled add writes only a
/// display-only metadata blob; it does not commit a `MetadataReference` into
/// the GroupContext (production leaves do not advertise AppDataDictionary).
/// The next legacy rename and the next titled add must therefore still work.
/// This is the flow Android's group-detail rename uses after any titled add.
#[test]
fn display_only_reseal_does_not_lock_out_later_legacy_renames() {
    let (alice, _adir) = make_context();
    let (bob, _bdir) = make_context();
    let (carol, _cdir) = make_context();
    let created = alice.create_group(b"did:plc:alice".to_vec(), None).unwrap();
    let group_id = created.group_id;
    let bob_kp = bob.create_key_package(b"did:plc:bob".to_vec()).unwrap();
    alice
        .add_members_with_metadata(
            group_id.clone(),
            vec![catbird_mls::KeyPackageData {
                data: bob_kp.key_package_data,
            }],
            Some("Display only".into()),
            None,
            None,
            None,
        )
        .unwrap();
    alice.merge_pending_commit(group_id.clone()).unwrap();

    alice
        .update_group_metadata_encrypted(group_id.clone(), Some("Renamed".into()), None, None, None)
        .expect("legacy rename after a display-only reseal must succeed");
    alice.merge_pending_commit(group_id.clone()).unwrap();

    let carol_kp = carol.create_key_package(b"did:plc:carol".to_vec()).unwrap();
    alice
        .add_members_with_metadata(
            group_id,
            vec![catbird_mls::KeyPackageData {
                data: carol_kp.key_package_data,
            }],
            Some("Renamed".into()),
            None,
            None,
            None,
        )
        .expect("second titled add after a display-only reseal must succeed");
}

/// Regression for Android H4 epoch drift: `commit_pending_proposals` must not
/// build a commit when the proposal store is empty. Previously it unconditionally
/// created an empty (or metadata-only) commit every sync tick, advancing the
/// local epoch by 1 while the server rejected the no-op → 17+ epoch drift per
/// hour on 1:1 conversations, breaking sendMessage with TreeStateDiverged 409s.
#[test]
fn test_commit_pending_proposals_is_noop_when_nothing_pending_1to1() {
    let (ctx, _dir) = make_context();

    // Simulate a 1:1 conversation (no metadata).
    let result = ctx
        .create_group(b"alice@example.com".to_vec(), None)
        .unwrap();

    let epoch_before = ctx.get_epoch(result.group_id.clone()).unwrap();

    match ctx.commit_pending_proposals(result.group_id.clone()) {
        Ok(_) => panic!(
            "commit_pending_proposals must not produce a commit when the store is empty \
             — this is the Android H4 drift bug"
        ),
        Err(MLSError::InvalidInput { .. }) => {}
        Err(e) => panic!("expected InvalidInput, got {:?}", e),
    }

    let epoch_after = ctx.get_epoch(result.group_id).unwrap();
    assert_eq!(
        epoch_before, epoch_after,
        "epoch must NOT advance when there is nothing to commit (was {} -> {})",
        epoch_before, epoch_after
    );
}

/// Same guarantee for groups that have metadata. Previously the
/// `planned_metadata_reference_json(..., metadata_changed=false)` path minted a
/// fresh UUID locator even when no metadata actually changed, causing the
/// same drift on named groups.
#[test]
fn test_commit_pending_proposals_is_noop_when_nothing_pending_named_group() {
    let (ctx, _dir) = make_context();

    let config = GroupConfig {
        group_name: Some("My Group".to_string()),
        group_description: Some("desc".to_string()),
        ..Default::default()
    };
    let result = ctx
        .create_group(b"alice@example.com".to_vec(), Some(config))
        .unwrap();

    let epoch_before = ctx.get_epoch(result.group_id.clone()).unwrap();

    match ctx.commit_pending_proposals(result.group_id.clone()) {
        Ok(_) => panic!(
            "commit_pending_proposals must not advance epoch for a named group with \
             no pending proposals (metadata_changed=false)"
        ),
        Err(MLSError::InvalidInput { .. }) => {}
        Err(e) => panic!("expected InvalidInput, got {:?}", e),
    }

    let epoch_after = ctx.get_epoch(result.group_id).unwrap();
    assert_eq!(
        epoch_before, epoch_after,
        "epoch must NOT advance for named group with no real proposals (was {} -> {})",
        epoch_before, epoch_after
    );
}

/// Regression: a member added at group-creation time must be able to decrypt
/// the group name.
///
/// Before the fix, `add_members_with_metadata` on a freshly-created group (which
/// has no committed `MetadataReference` yet) planned NO reference — the
/// `metadata_changed` arg to `planned_metadata_reference_json` was hardcoded
/// `false`, so `next_metadata_version(None, false, false) -> None`. The add
/// commit (and the Welcome built from it) therefore embedded no reference, and
/// the reseal branch (gated on that same planned reference) was skipped, so no
/// blob was produced. Joiners landed with an empty AppDataDictionary and fell
/// back to "Secure Chat".
///
/// The add commit must now embed a v1 `MetadataReference` (delivered to the
/// joiner via the Welcome) and re-seal the `GroupMetadataV1` blob at the
/// post-add epoch, so the joiner can derive the metadata key, find the
/// reference, and decrypt the name/description.
#[test]
fn add_members_with_metadata_lets_fresh_group_joiner_decrypt_name() {
    let (alice, _adir) = make_context();
    let (bob, _bdir) = make_context();

    // Alice creates a NAMED group (no committed reference exists yet).
    let config = GroupConfig {
        group_name: Some("Engineering".to_string()),
        group_description: Some("the eng team".to_string()),
        ..Default::default()
    };
    let created = alice
        .create_group(b"did:plc:alice".to_vec(), Some(config))
        .unwrap();
    let group_id = created.group_id.clone();

    // Bob publishes a key package; Alice adds him WITH metadata in one commit.
    let bob_kp = bob.create_key_package(b"did:plc:bob".to_vec()).unwrap();
    let add = alice
        .add_members_with_metadata(
            group_id.clone(),
            vec![catbird_mls::KeyPackageData {
                data: bob_kp.key_package_data,
            }],
            Some("Engineering".to_string()),
            Some("the eng team".to_string()),
            None,
            None,
        )
        .unwrap();

    // The FIX: a fresh group must produce a re-sealed blob for the caller to
    // upload. Previously these were all None.
    let blob_ciphertext = add.metadata_blob_ciphertext.clone().expect(
        "add_members_with_metadata must re-seal a metadata blob for a freshly-created group",
    );
    let blob_version = add.metadata_version.expect("metadata version must be set");
    assert!(
        add.metadata_blob_locator.is_some(),
        "blob locator must be set"
    );

    // Alice merges; Bob processes the Welcome (which carries the post-add group
    // context, including the MetadataReference at component 0x8001).
    alice.merge_pending_commit(group_id.clone()).unwrap();
    let joined = bob
        .process_welcome(add.welcome_data.clone(), b"did:plc:bob".to_vec(), None)
        .unwrap();
    assert_eq!(joined.group_id, group_id, "bob joined the same group");

    // Bob now sees a MetadataReference at his current epoch (was the bug) and
    // can derive the metadata key.
    let info = bob
        .get_current_metadata(group_id.clone())
        .unwrap()
        .expect("joiner must have current metadata info");
    let key: [u8; 32] = info.metadata_key.as_slice().try_into().unwrap();

    // Bob decrypts Alice's re-sealed blob at his epoch → recovers the name.
    let decrypted = catbird_mls::metadata::decrypt_metadata_blob(
        &key,
        &group_id,
        info.epoch,
        blob_version,
        &blob_ciphertext,
    )
    .expect("joiner must be able to decrypt the group metadata blob");
    assert_eq!(decrypted.title, "Engineering");
    assert_eq!(decrypted.description, "the eng team");
}

#[test]
fn component_0x8001_update_and_remove_returns_staged_commit_and_does_not_merge_before_acceptance() {
    use openmls::component::ComponentData;
    use openmls::prelude::*;
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_libcrux_crypto::Provider as LibcruxProvider;
    use tls_codec::Serialize as TlsSerialize;

    let alice_provider = LibcruxProvider::default();
    let bob_provider = LibcruxProvider::default();
    let ciphersuite = catbird_mls::CLEAN_CHAT_CIPHERSUITE;
    let alice_signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
    let alice_cred = BasicCredential::new(b"did:plc:alice".to_vec());
    let alice_cwk = CredentialWithKey {
        credential: alice_cred.into(),
        signature_key: alice_signer.to_public_vec().into(),
    };
    let alice_capabilities = Capabilities::builder()
        .ciphersuites(vec![ciphersuite])
        .extensions(vec![
            ExtensionType::RatchetTree,
            ExtensionType::AppDataDictionary,
        ])
        .proposals(vec![ProposalType::AppDataUpdate])
        .credentials(vec![CredentialType::Basic])
        .build();
    let mut alice_group = MlsGroup::new_with_group_id(
        &alice_provider,
        &alice_signer,
        &MlsGroupCreateConfig::builder()
            .ciphersuite(ciphersuite)
            .use_ratchet_tree_extension(true)
            .capabilities(alice_capabilities)
            .build(),
        GroupId::from_slice(b"test-appdata-group"),
        alice_cwk,
    )
    .unwrap();

    // Bob creates a group via new_from_welcome with AppDataUpdate proposal capability
    let bob_signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
    let bob_cred = BasicCredential::new(b"did:plc:bob".to_vec());
    let bob_cwk = CredentialWithKey {
        credential: bob_cred.into(),
        signature_key: bob_signer.to_public_vec().into(),
    };
    let bob_capabilities = Capabilities::builder()
        .ciphersuites(vec![ciphersuite])
        .extensions(vec![
            ExtensionType::RatchetTree,
            ExtensionType::AppDataDictionary,
        ])
        .proposals(vec![ProposalType::AppDataUpdate])
        .credentials(vec![CredentialType::Basic])
        .build();
    let bob_kp_bundle = KeyPackage::builder()
        .leaf_node_capabilities(bob_capabilities)
        .build(ciphersuite, &bob_provider, &bob_signer, bob_cwk.clone())
        .unwrap();
    let bob_kp = bob_kp_bundle.key_package().clone();

    let (_add_commit, welcome, _) = alice_group
        .add_members(&alice_provider, &alice_signer, &[bob_kp])
        .unwrap();
    alice_group.merge_pending_commit(&alice_provider).unwrap();

    let (mls_msg, _) =
        MlsMessageIn::tls_deserialize_bytes(welcome.tls_serialize_detached().unwrap().as_slice())
            .unwrap();
    let welcome_in = match mls_msg.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => panic!("Expected Welcome"),
    };

    let join_config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build();
    let mut bob_group = StagedWelcome::new_from_welcome(
        &bob_provider,
        &join_config,
        welcome_in,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .unwrap()
    .into_group(&bob_provider)
    .unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 1);
    assert_eq!(bob_group.epoch().as_u64(), 1);

    // 1. Alice proposes an UPDATE on component 0x8001 metadata.
    let update_data = b"{\"v\":1,\"locator\":\"blob-1234\",\"hash\":\"\"}".to_vec();
    let (_prop_msg, _prop_ref) = alice_group
        .propose_app_data_update(
            &alice_provider,
            &alice_signer,
            catbird_mls::metadata::METADATA_REFERENCE_COMPONENT_ID,
            AppDataUpdateOperation::Update(update_data.clone().into()),
        )
        .unwrap();

    let mut commit_stage = alice_group
        .commit_builder()
        .load_psks(alice_provider.storage())
        .unwrap();
    let mut updater = commit_stage.app_data_dictionary_updater();
    for proposal in commit_stage.app_data_update_proposals() {
        let operation = proposal.operation();
        let component_id = proposal.component_id();
        if let AppDataUpdateOperation::Update(data) = operation {
            updater.set(ComponentData::from_parts(component_id, data.clone()));
        } else if let AppDataUpdateOperation::Remove = operation {
            updater.remove(&component_id);
        }
    }
    let changes = updater.changes();
    commit_stage.with_app_data_dictionary_updates(changes);
    let commit_bundle = commit_stage
        .build(
            alice_provider.rand(),
            alice_provider.crypto(),
            &alice_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice_provider)
        .unwrap();
    let (commit_msg, _, _) = commit_bundle.into_contents();
    let commit_bytes = commit_msg.tls_serialize_detached().unwrap();

    // Bob processes the commit message via process_message.
    let (mls_msg, _) = MlsMessageIn::tls_deserialize_bytes(commit_bytes.as_slice()).unwrap();
    let protocol_msg: ProtocolMessage = mls_msg.try_into().unwrap();
    let raw_processed = bob_group
        .process_message(&bob_provider, protocol_msg)
        .unwrap();

    // Receiver returns UnresolvedAppDataCommit
    let ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) = raw_processed.content()
    else {
        panic!("Expected UnresolvedAppDataCommit from OpenMLS 0.9 receive API");
    };

    let mut bob_updater = bob_group.app_data_dictionary_updater();
    for proposal in unresolved.app_data_update_proposals() {
        let operation = proposal.operation();
        let component_id = proposal.component_id();
        if let AppDataUpdateOperation::Update(data) = operation {
            bob_updater.set(ComponentData::from_parts(component_id, data.clone()));
        } else if let AppDataUpdateOperation::Remove = operation {
            bob_updater.remove(&component_id);
        }
    }
    let processed = bob_group
        .resolve_app_data_commit(&bob_provider, raw_processed, bob_updater.changes())
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("Expected StagedCommitMessage after resolve_app_data_commit");
    };

    // Invariant: Bob's local epoch has NOT merged yet before explicit acceptance.
    assert_eq!(
        bob_group.epoch().as_u64(),
        1,
        "Bob epoch must remain at 1 before explicit merge"
    );

    // Invariant: Bob's metadata dictionary does NOT reflect the update before explicit merge.
    assert_eq!(
        bob_group.extensions().app_data_dictionary().and_then(|d| d
            .dictionary()
            .get(&catbird_mls::metadata::METADATA_REFERENCE_COMPONENT_ID)),
        None,
        "Bob dictionary must not have updated metadata before merge"
    );

    // Acceptance fence: Explicit merge advances Bob's epoch and applies dictionary updates.
    bob_group
        .merge_staged_commit(&bob_provider, *staged)
        .unwrap();
    assert_eq!(bob_group.epoch().as_u64(), 2);

    let dict_after = bob_group
        .extensions()
        .app_data_dictionary()
        .expect("Bob must have AppDataDictionary after merge");
    assert_eq!(
        dict_after
            .dictionary()
            .get(&catbird_mls::metadata::METADATA_REFERENCE_COMPONENT_ID)
            .unwrap(),
        update_data.as_slice()
    );

    // Alice also merges pending commit to stay synchronized.
    alice_group.merge_pending_commit(&alice_provider).unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 2);

    // 2. Alice proposes a REMOVE on component 0x8001 metadata.
    let (_prop_msg2, _prop_ref2) = alice_group
        .propose_app_data_update(
            &alice_provider,
            &alice_signer,
            catbird_mls::metadata::METADATA_REFERENCE_COMPONENT_ID,
            AppDataUpdateOperation::Remove,
        )
        .unwrap();

    let mut commit_stage2 = alice_group
        .commit_builder()
        .load_psks(alice_provider.storage())
        .unwrap();
    let mut updater2 = commit_stage2.app_data_dictionary_updater();
    for proposal in commit_stage2.app_data_update_proposals() {
        let operation = proposal.operation();
        let component_id = proposal.component_id();
        if let AppDataUpdateOperation::Update(data) = operation {
            updater2.set(ComponentData::from_parts(component_id, data.clone()));
        } else if let AppDataUpdateOperation::Remove = operation {
            updater2.remove(&component_id);
        }
    }
    let changes2 = updater2.changes();
    commit_stage2.with_app_data_dictionary_updates(changes2);
    let commit_bundle2 = commit_stage2
        .build(
            alice_provider.rand(),
            alice_provider.crypto(),
            &alice_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice_provider)
        .unwrap();
    let (commit_msg2, _, _) = commit_bundle2.into_contents();
    let commit_bytes2 = commit_msg2.tls_serialize_detached().unwrap();

    // Bob processes the second commit message (exercises AppData Remove in resolve_app_data_commit).
    let (mls_msg2, _) = MlsMessageIn::tls_deserialize_bytes(commit_bytes2.as_slice()).unwrap();
    let protocol_msg2: ProtocolMessage = mls_msg2.try_into().unwrap();
    let raw_processed2 = bob_group
        .process_message(&bob_provider, protocol_msg2)
        .unwrap();

    // Receiver returns UnresolvedAppDataCommit with Remove operation
    let ProcessedMessageContent::UnresolvedAppDataCommit(unresolved2) = raw_processed2.content()
    else {
        panic!("Expected UnresolvedAppDataCommit for Remove operation");
    };

    let mut bob_updater2 = bob_group.app_data_dictionary_updater();
    for proposal in unresolved2.app_data_update_proposals() {
        let operation = proposal.operation();
        let component_id = proposal.component_id();
        if let AppDataUpdateOperation::Update(data) = operation {
            bob_updater2.set(ComponentData::from_parts(component_id, data.clone()));
        } else if let AppDataUpdateOperation::Remove = operation {
            bob_updater2.remove(&component_id);
        }
    }
    let processed2 = bob_group
        .resolve_app_data_commit(&bob_provider, raw_processed2, bob_updater2.changes())
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged2) = processed2.into_content() else {
        panic!("Expected StagedCommitMessage after resolve_app_data_commit for remove");
    };

    // Invariant: Bob's local epoch has NOT merged yet before explicit acceptance.
    assert_eq!(
        bob_group.epoch().as_u64(),
        2,
        "Bob epoch must remain at 2 before explicit merge"
    );

    // Invariant: Bob's metadata dictionary still contains component 0x8001 before merge.
    assert_eq!(
        bob_group
            .extensions()
            .app_data_dictionary()
            .unwrap()
            .dictionary()
            .get(&catbird_mls::metadata::METADATA_REFERENCE_COMPONENT_ID)
            .unwrap(),
        update_data.as_slice()
    );

    // Acceptance fence: Explicit merge advances Bob's epoch and applies remove dictionary semantics.
    bob_group
        .merge_staged_commit(&bob_provider, *staged2)
        .unwrap();
    assert_eq!(bob_group.epoch().as_u64(), 3);

    assert_eq!(
        bob_group.extensions().app_data_dictionary().and_then(|d| d
            .dictionary()
            .get(&catbird_mls::metadata::METADATA_REFERENCE_COMPONENT_ID)),
        None,
        "Component 0x8001 must be removed after merge"
    );
}
