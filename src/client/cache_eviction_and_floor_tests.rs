// Unit and security tests for targeted group cache eviction and `CachedGroupRoster`-backed
// `0xFF02` Partridge epoch floor lookups.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use openmls::extensions::{Extension, Extensions, UnknownExtension};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use serde_json::json;
use tempfile::TempDir;

use super::super::config::{account_did_hash_hex, CatbirdMlsClientConfig};
use super::super::partridge_leaf_ext::{
    apply_partridge_leaf_ext_to_kp_builder, clean_chat_capabilities, PartridgeEpochFloorExt,
    PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
};
use super::super::traits::{
    PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore, PlatformTransport,
};
use super::{reset_test_roster_cold_loads, test_roster_cold_loads, CatbirdMlsClient};
use crate::error::MLSError;
use crate::storage::{
    ConversationRow, MlsAccountDb, OpenMlsKvStorage, OpenMode, RusqliteKvBackend,
};

const CS: Ciphersuite = crate::CLEAN_CHAT_CIPHERSUITE;

struct MemKeystore {
    keys: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemKeystore {
    fn new() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
        }
    }
}

impl PlatformKeyStore for MemKeystore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        let mut map = self.keys.lock().unwrap();
        Ok(map
            .entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x42u8; 32])
            .clone())
    }

    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.keys.lock().unwrap().get(&key_id).cloned())
    }

    fn store_signature_keypair(&self, key_id: String, bytes: Vec<u8>) -> Result<(), MLSError> {
        self.keys.lock().unwrap().insert(key_id, bytes);
        Ok(())
    }

    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
        self.keys
            .lock()
            .unwrap()
            .remove(&format!("db:{account_did_hash}"));
        Ok(())
    }

    fn load_cached_chat_dpop_token(
        &self,
        _account_did_hash: String,
    ) -> Result<Option<String>, MLSError> {
        Ok(None)
    }

    fn store_cached_chat_dpop_token(
        &self,
        _account_did_hash: String,
        _token: String,
        _expires_at_ms: i64,
    ) -> Result<(), MLSError> {
        Ok(())
    }
}

struct OfflineTransport;

impl PlatformTransport for OfflineTransport {
    fn execute_http(&self, _request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        Err(MLSError::Internal("offline test transport".into()))
    }

    fn connect_realtime_stream(
        &self,
        _home_ds_endpoint: String,
        _cursor_seq: Option<i64>,
    ) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

fn open_test_client(dir: &TempDir, did: &str) -> (Arc<CatbirdMlsClient>, Arc<MemKeystore>) {
    let cfg = CatbirdMlsClientConfig {
        account_did: did.to_string(),
        device_id: "11111111-1111-4111-8111-111111111111".to_string(),
        home_ds_did: "did:web:ds.example".to_string(),
        home_ds_endpoint: "https://ds.example".to_string(),
        pds_endpoint: "https://pds.example".to_string(),
        storage_root: dir.path().to_string_lossy().into_owned(),
    };
    let ks = Arc::new(MemKeystore::new());
    let client = CatbirdMlsClient::open_offline_archive_for_test(
        cfg,
        ks.clone(),
        Arc::new(OfflineTransport),
        None,
    )
    .expect("open offline test client");
    (client, ks)
}

fn warm_group_and_roster(client: &CatbirdMlsClient, convo: &ConversationRow) {
    client
        .db
        .read_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = client.hooks.openmls_provider(storage);
            let gid = GroupId::from_slice(&convo.group_id);
            client.with_cached_group(
                &convo.group_id,
                || {
                    MlsGroup::load(provider.storage(), &gid)
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))
                },
                |_group| Ok(()),
            )?;
            let roster = client.load_cached_group_roster(tx, &convo.group_id, convo.epoch)?;
            assert!(roster.is_some(), "expected roster to load and cache");
            Ok(())
        })
        .expect("warm group and roster");
}

fn has_cached_group(client: &CatbirdMlsClient, group_id: &[u8]) -> bool {
    client.cached_groups.lock().unwrap().contains_key(group_id)
}

fn has_cached_roster(client: &CatbirdMlsClient, group_id: &[u8]) -> bool {
    client
        .cached_group_rosters
        .lock()
        .unwrap()
        .keys()
        .any(|(gid, _)| gid.as_slice() == group_id)
}

#[test]
fn targeted_eviction_preserves_unrelated_cached_groups_and_rosters() {
    let dir = TempDir::new().unwrap();
    let (client, _ks) = open_test_client(&dir, "did:plc:alice");

    let conv_a = client
        .create_group(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "did:web:ds.example",
            vec![],
            Some("Group A".into()),
            None,
        )
        .unwrap();
    let conv_b = client
        .create_group(
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "did:web:ds.example",
            vec![],
            Some("Group B".into()),
            None,
        )
        .unwrap();

    warm_group_and_roster(&client, &conv_a);
    warm_group_and_roster(&client, &conv_b);
    assert!(has_cached_group(&client, &conv_a.group_id));
    assert!(has_cached_roster(&client, &conv_a.group_id));
    assert!(has_cached_group(&client, &conv_b.group_id));
    assert!(has_cached_roster(&client, &conv_b.group_id));

    // Creating a third conversation must not flush cached state for Group A or Group B.
    let _conv_c = client
        .create_group(
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "did:web:ds.example",
            vec![],
            Some("Group C".into()),
            None,
        )
        .unwrap();
    assert!(has_cached_group(&client, &conv_a.group_id));
    assert!(has_cached_roster(&client, &conv_a.group_id));
    assert!(has_cached_group(&client, &conv_b.group_id));
    assert!(has_cached_roster(&client, &conv_b.group_id));

    // Terminal close of Group A must evict only Group A, leaving Group B warm.
    client
        .apply_terminal_close(&conv_a.conversation_id, None, Some(1))
        .unwrap();
    assert!(!has_cached_group(&client, &conv_a.group_id));
    assert!(!has_cached_roster(&client, &conv_a.group_id));
    assert!(has_cached_group(&client, &conv_b.group_id));
    assert!(has_cached_roster(&client, &conv_b.group_id));
}

#[test]
fn reset_activation_evicts_both_previous_and_successor_group_ids() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let dir = TempDir::new().unwrap();
    let (client, _ks) = open_test_client(&dir, "did:plc:alice");

    let conv_a = client
        .create_group(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "did:web:ds.example",
            vec![],
            Some("Group A".into()),
            None,
        )
        .unwrap();
    let conv_b = client
        .create_group(
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "did:web:ds.example",
            vec![],
            Some("Group B".into()),
            None,
        )
        .unwrap();

    warm_group_and_roster(&client, &conv_a);
    warm_group_and_roster(&client, &conv_b);

    // Seed a cached roster entry under the upcoming successor group_id as well to verify both
    // the retired group_id and the successor group_id are evicted on reset.
    let successor_group_id = vec![0xEEu8; 32];
    {
        let existing_roster = client
            .cached_group_rosters
            .lock()
            .unwrap()
            .get(&(conv_a.group_id.clone(), conv_a.epoch))
            .cloned()
            .unwrap();
        client
            .cached_group_rosters
            .lock()
            .unwrap()
            .insert((successor_group_id.clone(), 0), existing_roster);
    }
    assert!(has_cached_roster(&client, &successor_group_id));

    let successor = json!({
        "conversationId": conv_a.conversation_id,
        "generation": conv_a.generation + 1,
        "stateVersion": 1,
        "groupId": { "$bytes": STANDARD.encode(&successor_group_id) },
        "epoch": 0,
        "groupContextHash": { "$bytes": STANDARD.encode([0x11u8; 32]) },
        "confirmationTag": { "$bytes": STANDARD.encode([0x22u8; 32]) },
        "lifecycle": "active",
    });
    let roster = json!({
        "participants": [{
            "userDid": "did:plc:alice",
            "role": "admin",
        }]
    });

    client
        .apply_reset_activation_with_options(
            &conv_a.conversation_id,
            &successor,
            &roster,
            Some(5),
            None,
            None,
            None,
        )
        .unwrap();

    assert!(!has_cached_group(&client, &conv_a.group_id));
    assert!(!has_cached_roster(&client, &conv_a.group_id));
    assert!(!has_cached_roster(&client, &successor_group_id));
    // Unrelated conversation must remain cached.
    assert!(has_cached_group(&client, &conv_b.group_id));
    assert!(has_cached_roster(&client, &conv_b.group_id));
}

#[test]
fn darwin_push_wakeup_and_cross_process_eviction_hook_clear_all_caches() {
    let dir = TempDir::new().unwrap();
    let (client, ks) = open_test_client(&dir, "did:plc:alice");

    let conv_a = client
        .create_group(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "did:web:ds.example",
            vec![],
            None,
            None,
        )
        .unwrap();
    let conv_b = client
        .create_group(
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "did:web:ds.example",
            vec![],
            None,
            None,
        )
        .unwrap();

    // 1. Darwin push wakeup clears all cached groups and rosters.
    warm_group_and_roster(&client, &conv_a);
    warm_group_and_roster(&client, &conv_b);
    assert_eq!(client.cached_groups.lock().unwrap().len(), 2);
    assert_eq!(client.cached_group_rosters.lock().unwrap().len(), 2);

    let _ = client.handle_darwin_push_wakeup();
    assert!(client.cached_groups.lock().unwrap().is_empty());
    assert!(client.cached_group_rosters.lock().unwrap().is_empty());

    // 2. Cross-process write (separate SQLite connection advancing PRAGMA data_version) triggers
    // the DB eviction hook and clears all cached groups and rosters.
    warm_group_and_roster(&client, &conv_a);
    warm_group_and_roster(&client, &conv_b);
    assert_eq!(client.cached_groups.lock().unwrap().len(), 2);
    assert_eq!(client.cached_group_rosters.lock().unwrap().len(), 2);

    let did_hash = account_did_hash_hex("did:plc:alice").unwrap();
    let db_key_vec = ks.load_or_create_db_key(did_hash).unwrap();
    let db_key: [u8; 32] = db_key_vec.try_into().unwrap();
    let other_proc_db = MlsAccountDb::open_native(client.db_path(), &db_key, OpenMode::PushExtension)
        .expect("open second connection");
    other_proc_db
        .write_tx(|tx| tx.put_account_meta("nse_cross_proc_marker", "1", 1_760_000_005_000))
        .expect("cross-process write");
    drop(other_proc_db);

    // Next write_tx on the main client detects data_version change and invokes cache_eviction_hook.
    client
        .db
        .write_tx(|tx| tx.put_account_meta("main_after_nse", "1", 1_760_000_006_000))
        .expect("main write_tx");
    assert!(client.cached_groups.lock().unwrap().is_empty());
    assert!(client.cached_group_rosters.lock().unwrap().is_empty());
}

fn build_peer_kp(
    peer_did: &str,
    device_id: &str,
    ext: Option<&PartridgeEpochFloorExt>,
) -> KeyPackage {
    let provider = openmls_libcrux_crypto::Provider::new().unwrap();
    let signer = SignatureKeyPair::new(CS.signature_algorithm()).unwrap();
    signer.store(provider.storage()).unwrap();
    let lifetime = Lifetime::new(86_400 * 30);
    apply_partridge_leaf_ext_to_kp_builder(KeyPackage::builder().key_package_lifetime(lifetime), ext)
        .unwrap()
        .build(
            CS,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(format!("{peer_did}#{device_id}").into_bytes())
                    .into(),
                signature_key: signer.public().into(),
            },
        )
        .unwrap()
        .key_package()
        .clone()
}

fn build_malformed_0xff02_peer_kp(peer_did: &str, device_id: &str) -> KeyPackage {
    let provider = openmls_libcrux_crypto::Provider::new().unwrap();
    let signer = SignatureKeyPair::new(CS.signature_algorithm()).unwrap();
    signer.store(provider.storage()).unwrap();
    let lifetime = Lifetime::new(86_400 * 30);
    let malformed_ext = Extensions::single(Extension::Unknown(
        PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
        UnknownExtension(vec![0xDE, 0xAD, 0xBE, 0xEF]),
    ))
    .unwrap();
    KeyPackage::builder()
        .key_package_lifetime(lifetime)
        .leaf_node_capabilities(clean_chat_capabilities(true))
        .leaf_node_extensions(malformed_ext)
        .build(
            CS,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(format!("{peer_did}#{device_id}").into_bytes())
                    .into(),
                signature_key: signer.public().into(),
            },
        )
        .unwrap()
        .key_package()
        .clone()
}

fn add_peers_to_local_group(
    client: &CatbirdMlsClient,
    convo: &ConversationRow,
    kps: &[KeyPackage],
) -> ConversationRow {
    client
        .db
        .write_tx(|tx| {
            let signer_json = tx
                .get_account_meta("enrolled_signer_json")?
                .expect("enrolled signer");
            let signer: SignatureKeyPair = serde_json::from_str(&signer_json).unwrap();
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = client.hooks.openmls_provider(storage);
            let mut group =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .unwrap()
                    .expect("group exists");
            group.add_members(&provider, &signer, kps).unwrap();
            group.merge_pending_commit(&provider).unwrap();
            let mut updated = convo.clone();
            updated.epoch = group.epoch().as_u64() as i64;
            tx.upsert_conversation(&updated)?;
            Ok(updated)
        })
        .unwrap()
}

#[cfg(feature = "labyrinth")]
fn make_test_epoch_public(did: &str, seq: u64, seed: [u8; 32]) -> labyrinth::mailbox::EpochPublic {
    use ed25519_dalek::Signer as _;
    struct DummySig(ed25519_dalek::SigningKey);
    impl ::labyrinth::sign::TransportSigner for DummySig {
        fn transport_public_key(&self) -> [u8; 32] {
            self.0.verifying_key().to_bytes()
        }
        fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
            self.0.sign(msg).to_bytes()
        }
    }
    let keys = labyrinth::mailbox::MailboxKeys::derive(&seed, seq);
    let signer = DummySig(ed25519_dalek::SigningKey::from_bytes(&seed));
    labyrinth::mailbox::EpochPublic::sign(did, seq, &keys, seed, None, None, &signer)
        .expect("sign test EpochPublic")
}

#[test]
fn cached_peer_floor_lookup_skips_cold_mls_group_load_and_invalidates_on_state_change() {
    let dir = TempDir::new().unwrap();
    let (client, _ks) = open_test_client(&dir, "did:plc:alice2222222222222222222");

    let bob_genesis_head = [0x31u8; 32];
    #[cfg(feature = "labyrinth")]
    let bob_epoch6 = make_test_epoch_public("did:plc:bob", 6, [0x46u8; 32]);
    #[cfg(feature = "labyrinth")]
    let bob_epoch7 = make_test_epoch_public("did:plc:bob", 7, [0x47u8; 32]);
    #[cfg(feature = "labyrinth")]
    let bob_pk7_bytes = bob_epoch7.keys.enc.to_bytes();
    #[cfg(not(feature = "labyrinth"))]
    let bob_pk7_bytes = vec![0x47u8; 1216];

    let bob_pk3 = [0x43u8; 1216];
    let bob_ext3 =
        PartridgeEpochFloorExt::from_epoch_material(&bob_genesis_head, 3, &bob_pk3).unwrap();
    let bob_ext7 =
        PartridgeEpochFloorExt::from_epoch_material(&bob_genesis_head, 7, &bob_pk7_bytes).unwrap();

    let conv1 = client
        .create_group(
            "11111111-1111-4111-8111-111111111111",
            "did:web:ds.example",
            vec![],
            None,
            None,
        )
        .unwrap();
    let conv2 = client
        .create_group(
            "22222222-2222-4222-8222-222222222222",
            "did:web:ds.example",
            vec![],
            None,
            None,
        )
        .unwrap();

    let conv1 = add_peers_to_local_group(
        &client,
        &conv1,
        &[build_peer_kp(
            "did:plc:bob",
            "b0b10000-0000-4000-8000-000000000001",
            Some(&bob_ext3),
        )],
    );
    let _conv2 = add_peers_to_local_group(
        &client,
        &conv2,
        &[build_peer_kp(
            "did:plc:bob",
            "b0b20000-0000-4000-8000-000000000002",
            Some(&bob_ext7),
        )],
    );

    // Cold call loads both groups once and caches their rosters.
    reset_test_roster_cold_loads();
    let floor = client
        .extract_peer_mls_tree_epoch_floor_across_groups("did:plc:bob")
        .unwrap();
    assert_eq!(floor, Some(bob_ext7));
    assert_eq!(test_roster_cold_loads(), 2);

    // Warm repeat call reuses CachedGroupRoster with zero cold MlsGroup::load calls.
    reset_test_roster_cold_loads();
    let floor_warm = client
        .extract_peer_mls_tree_epoch_floor_across_groups("did:plc:bob")
        .unwrap();
    assert_eq!(floor_warm, Some(bob_ext7));
    assert_eq!(test_roster_cold_loads(), 0);

    // NativeLocalAuthority::verify_peer_mailbox_key_floor shares cached_group_rosters and also
    // performs zero cold MlsGroup::load calls.
    #[cfg(feature = "labyrinth")]
    {
        let deps = client.native_archive_deps().unwrap();
        let authority = deps.local_authority.expect("local_authority");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        reset_test_roster_cold_loads();
        rt.block_on(authority.verify_peer_mailbox_key_floor(
            "did:plc:bob",
            &bob_epoch7,
            Some(bob_ext7.genesis_id),
        ))
        .expect("matching floor 7 must pass");
        assert_eq!(test_roster_cold_loads(), 0);

        reset_test_roster_cold_loads();
        let err = rt
            .block_on(authority.verify_peer_mailbox_key_floor(
                "did:plc:bob",
                &bob_epoch6,
                Some(bob_ext7.genesis_id),
            ))
            .expect_err("rolled back epoch 6 < floor 7 must fail closed");
        assert!(matches!(
            err,
            labyrinth::Error::EpochRollback {
                pinned: 7,
                offered: 6
            }
        ));
        assert_eq!(test_roster_cold_loads(), 0);
    }

    // Mutating group 1's MLS state advances SCOPE_GROUP_STATE bytes for group 1 only;
    // the next lookup reloads group 1 (1 cold load) and reuses group 2's cached roster.
    let bob_pk9 = [0x49u8; 1216];
    let bob_ext9 =
        PartridgeEpochFloorExt::from_epoch_material(&bob_genesis_head, 9, &bob_pk9).unwrap();
    let _conv1_updated = add_peers_to_local_group(
        &client,
        &conv1,
        &[build_peer_kp(
            "did:plc:bob",
            "b0b30000-0000-4000-8000-000000000003",
            Some(&bob_ext9),
        )],
    );

    reset_test_roster_cold_loads();
    let floor_after_mutation = client
        .extract_peer_mls_tree_epoch_floor_across_groups("did:plc:bob")
        .unwrap();
    assert_eq!(floor_after_mutation, Some(bob_ext9));
    assert_eq!(
        test_roster_cold_loads(),
        1,
        "only the mutated group should trigger a cold MlsGroup::load"
    );
}

#[test]
fn cached_peer_floor_fails_closed_on_malformed_and_conflicting_0xff02() {
    let dir = TempDir::new().unwrap();
    let (client, _ks) = open_test_client(&dir, "did:plc:alice2222222222222222222");

    let carol_ext =
        PartridgeEpochFloorExt::from_epoch_material(&[0x55u8; 32], 2, &[0x52u8; 1216]).unwrap();
    let dave_ext_a =
        PartridgeEpochFloorExt::from_epoch_material(&[0x61u8; 32], 4, &[0x64u8; 1216]).unwrap();
    let dave_ext_b =
        PartridgeEpochFloorExt::from_epoch_material(&[0x62u8; 32], 4, &[0x64u8; 1216]).unwrap();

    let conv1 = client
        .create_group(
            "33333333-3333-4333-8333-333333333333",
            "did:web:ds.example",
            vec![],
            None,
            None,
        )
        .unwrap();
    let conv2 = client
        .create_group(
            "44444444-4444-4444-8444-444444444444",
            "did:web:ds.example",
            vec![],
            None,
            None,
        )
        .unwrap();

    let _conv1 = add_peers_to_local_group(
        &client,
        &conv1,
        &[
            build_malformed_0xff02_peer_kp(
                "did:plc:malformed",
                "e1000000-0000-4000-8000-000000000001",
            ),
            build_peer_kp(
                "did:plc:carol",
                "c1000000-0000-4000-8000-000000000001",
                Some(&carol_ext),
            ),
            build_peer_kp(
                "did:plc:dave",
                "d1000000-0000-4000-8000-000000000001",
                Some(&dave_ext_a),
            ),
        ],
    );
    let _conv2 = add_peers_to_local_group(
        &client,
        &conv2,
        &[build_peer_kp(
            "did:plc:dave",
            "d2000000-0000-4000-8000-000000000002",
            Some(&dave_ext_b),
        )],
    );

    // 1. Cold malformed lookup fails closed with InvalidState.
    let err = client
        .extract_peer_mls_tree_epoch_floor_across_groups("did:plc:malformed")
        .expect_err("malformed 0xFF02 leaf must fail closed");
    assert!(matches!(err, MLSError::InvalidState(_)));

    // 2. Warm malformed lookup ALSO fails closed with InvalidState and zero cold loads.
    reset_test_roster_cold_loads();
    let err_warm = client
        .extract_peer_mls_tree_epoch_floor_across_groups("did:plc:malformed")
        .expect_err("warm malformed 0xFF02 leaf must fail closed");
    assert!(matches!(err_warm, MLSError::InvalidState(_)));
    assert_eq!(test_roster_cold_loads(), 0);

    // 3. Unaffected peer Carol in the same group still resolves cleanly from CachedGroupRoster.
    let carol_floor = client
        .extract_peer_mls_tree_epoch_floor_across_groups("did:plc:carol")
        .expect("unaffected peer must not fail due to another peer's malformed leaf");
    assert_eq!(carol_floor, Some(carol_ext));

    // 4. Conflicting genesis_id across groups fails closed on warm cached lookup.
    reset_test_roster_cold_loads();
    let conflict_err = client
        .extract_peer_mls_tree_epoch_floor_across_groups("did:plc:dave")
        .expect_err("conflicting genesis_id across groups must fail closed");
    assert!(matches!(conflict_err, MLSError::InvalidState(_)));
    assert_eq!(test_roster_cold_loads(), 0);

    // 5. NativeLocalAuthority::verify_peer_mailbox_key_floor maps both malformed and conflicting
    // 0xFF02 states to labyrinth::Error::BadPublicKey from CachedGroupRoster (zero cold loads).
    #[cfg(feature = "labyrinth")]
    {
        let deps = client.native_archive_deps().unwrap();
        let authority = deps.local_authority.expect("local_authority");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dummy_epoch = make_test_epoch_public("did:plc:dave", 10, [0x99u8; 32]);

        reset_test_roster_cold_loads();
        let malformed_lab_err = rt
            .block_on(authority.verify_peer_mailbox_key_floor(
                "did:plc:malformed",
                &dummy_epoch,
                None,
            ))
            .expect_err("malformed 0xFF02 must map to BadPublicKey");
        assert!(matches!(malformed_lab_err, labyrinth::Error::BadPublicKey));
        assert_eq!(test_roster_cold_loads(), 0);

        reset_test_roster_cold_loads();
        let conflict_lab_err = rt
            .block_on(authority.verify_peer_mailbox_key_floor(
                "did:plc:dave",
                &dummy_epoch,
                Some(dave_ext_a.genesis_id),
            ))
            .expect_err("conflicting genesis_id must map to BadPublicKey");
        assert!(matches!(conflict_lab_err, labyrinth::Error::BadPublicKey));
        assert_eq!(test_roster_cold_loads(), 0);
    }
}
