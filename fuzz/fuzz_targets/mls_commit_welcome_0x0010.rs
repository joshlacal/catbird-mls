#![no_main]

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use arbitrary::{Arbitrary, Unstructured};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catbird_mls::client::chat_wire::{
    attested_active_invite_links, attested_history_backup, attested_roster,
    recovery_attestation_extension_with_invite_links, ROSTER_ATTESTATION_EXTENSION_TYPE,
};
use catbird_mls::client::invite_link::{InviteLinkMode, VerifiedActiveInviteLink};
use catbird_mls::sim_hooks::{
    build_staged_welcome_at, build_staged_welcome_with_extension_at, sim_signature_keypair,
    ChaChaSimEntropy, SeededOpenMlsCryptoProvider, SimEntropy,
};
use libfuzzer_sys::fuzz_target;
use openmls::prelude::group_info::VerifiableGroupInfo;
use openmls::prelude::*;
use openmls_memory_storage::MemoryStorage;
use openmls_traits::types::{Ciphersuite, SignatureScheme};
use serde_json::{json, Value};
use tls_codec::{Deserialize as _, Serialize as _};

const SUITE_0X0010: Ciphersuite = catbird_mls::CLEAN_CHAT_CIPHERSUITE;
const NOW_SECS: u64 = 1_760_000_000;
const CONVO_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const GENERATION: i64 = 1;
const LINK_UUID_1: &str = "550e8400-e29b-41d4-a716-446655440001";
const LINK_UUID_2: &str = "550e8400-e29b-41d4-a716-446655440002";

struct Mls0x0010Seed {
    bob_epoch1_storage: HashMap<Vec<u8>, Vec<u8>>,
    bob_epoch2_storage: HashMap<Vec<u8>, Vec<u8>>,
    carol_kp_storage: HashMap<Vec<u8>, Vec<u8>>,
    carol_welcome_wire: Vec<u8>,
    ratchet_tree_epoch2_wire: Vec<u8>,
    commit_epoch1_wire: Vec<u8>,
    commit_epoch2_wire: Vec<u8>,
    proposal_epoch2_wire: Vec<u8>,
    valid_attestation_bytes: Vec<u8>,
    valid_roster: Value,
}

fn build_seed() -> &'static Mls0x0010Seed {
    static SEED: OnceLock<Mls0x0010Seed> = OnceLock::new();
    SEED.get_or_init(|| {
        let pinned_lifetime = Lifetime::init(1_700_000_000, 4_102_444_800);
        let caps = Capabilities::builder()
            .ciphersuites(vec![SUITE_0X0010])
            .extensions(vec![ExtensionType::Unknown(
                ROSTER_ATTESTATION_EXTENSION_TYPE,
            )])
            .credentials(vec![CredentialType::Basic])
            .build();

        let mk_actor = |seed_id: u64, identity: &[u8]| {
            let entropy: Arc<dyn SimEntropy> =
                Arc::new(ChaChaSimEntropy::from_seed(seed_id, identity));
            let provider = SeededOpenMlsCryptoProvider::with_storage(
                Arc::clone(&entropy),
                MemoryStorage::default(),
            );
            let sig =
                sim_signature_keypair(entropy.as_ref(), SignatureScheme::ED25519).expect("sig");
            sig.store(provider.storage()).expect("store sig");
            let cred = CredentialWithKey {
                credential: BasicCredential::new(identity.to_vec()).into(),
                signature_key: sig.public().into(),
            };
            let kp = KeyPackage::builder()
                .key_package_lifetime(pinned_lifetime)
                .leaf_node_capabilities(caps.clone())
                .build(SUITE_0X0010, &provider, &sig, cred.clone())
                .expect("kp");
            (provider, sig, cred, kp)
        };

        let (alice_p, alice_sig, alice_cred, _) = mk_actor(0x5300_0001, b"did:plc:alice#dev1");
        let (bob_p, bob_sig, _, bob_kp) = mk_actor(0x5300_0002, b"did:plc:bob#dev1");
        let (carol_p, _, _, carol_kp) = mk_actor(0x5300_0003, b"did:plc:carol#dev1");
        let (_, _, _, dave_kp) = mk_actor(0x5300_0004, b"did:plc:dave#dev1");

        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE_0X0010)
            .lifetime(pinned_lifetime)
            .capabilities(caps)
            .use_ratchet_tree_extension(true)
            .build();
        let mut alice_group = MlsGroup::new_with_group_id(
            &alice_p,
            &alice_sig,
            &cfg,
            GroupId::from_slice(&[0x10u8; 32]),
            alice_cred,
        )
        .expect("alice group");

        // Epoch 0 -> 1: Alice adds Bob.
        let (commit1, welcome1, _) = alice_group
            .add_members(&alice_p, &alice_sig, &[bob_kp.key_package().clone()])
            .expect("add bob");
        alice_group.merge_pending_commit(&alice_p).expect("merge 1");
        let commit_epoch1_wire = commit1.tls_serialize_detached().expect("commit1");

        let join_cfg = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let MlsMessageBodyIn::Welcome(w1) =
            MlsMessageIn::tls_deserialize_exact(&welcome1.tls_serialize_detached().expect("w1"))
                .expect("parse w1")
                .extract()
        else {
            unreachable!();
        };
        let mut bob_group = build_staged_welcome_at(&bob_p, &join_cfg, w1, None, NOW_SECS)
            .expect("stage w1")
            .into_group(&bob_p)
            .expect("bob join");
        let bob_epoch1_storage = bob_p.storage().values.read().expect("read bob1").clone();

        // Build valid 0xff01 GroupInfo attestation extension carrying activeInviteLinks.
        let valid_roster = json!({
            "did:plc:alice": { "role": "admin", "status": "active" },
            "did:plc:bob": { "role": "member", "status": "active" },
            "did:plc:carol": { "role": "member", "status": "active" },
        });
        let links = vec![VerifiedActiveInviteLink {
            invite_link_id: LINK_UUID_1.to_owned(),
            invite_public_key: [0x22u8; 32],
            mode: InviteLinkMode::Open,
            allowed_dids: None,
            max_uses: Some(10),
            use_count: 1,
            expires_at: Some("2027-01-01T00:00:00.000Z".to_owned()),
            created_seq: 1,
            denied_did_hashes_after_created_seq: vec![[0x33u8; 32]],
        }];
        let ext_0xff01 = recovery_attestation_extension_with_invite_links(
            CONVO_ID,
            GENERATION,
            Some(&valid_roster),
            true,
            Some(&links),
        )
        .expect("0xff01 ext");
        let valid_attestation_bytes = match &ext_0xff01 {
            Extension::Unknown(_, UnknownExtension(b)) => b.clone(),
            _ => unreachable!(),
        };

        // Epoch 1 -> 2: Alice adds Carol with 0xff01 GroupInfo extension.
        let (commit2, welcome2, _) = alice_group
            .commit_builder()
            .propose_adds([carol_kp.key_package().clone()])
            .force_self_update(true)
            .load_psks(alice_p.storage())
            .expect("load psks")
            .create_group_info_with_extensions([ext_0xff01])
            .expect("set 0xff01 group info extension")
            .build(alice_p.rand(), alice_p.crypto(), &alice_sig, |_| true)
            .expect("build commit2")
            .stage_commit(&alice_p)
            .expect("stage commit2")
            .into_contents();
        alice_group.merge_pending_commit(&alice_p).expect("merge 2");
        let commit_epoch2_wire = commit2.tls_serialize_detached().expect("commit2");
        let carol_welcome_wire = welcome2
            .expect("welcome2")
            .tls_serialize_detached()
            .expect("w2 wire");
        let ratchet_tree_epoch2_wire = alice_group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .expect("rt2");

        // Advance Bob to Epoch 2 via commit2.
        let pm2 = MlsMessageIn::tls_deserialize_exact(&commit_epoch2_wire)
            .expect("parse commit2")
            .try_into_protocol_message()
            .expect("proto2");
        let proc2 = bob_group
            .process_message(&bob_p, pm2)
            .expect("bob process2");
        if let ProcessedMessageContent::StagedCommitMessage(sc) = proc2.into_content() {
            bob_group
                .merge_staged_commit(&bob_p, *sc)
                .expect("bob merge2");
        }
        let bob_epoch2_storage = bob_p.storage().values.read().expect("read bob2").clone();

        // Build an Epoch 2 standalone proposal from Bob (without committing).
        let (prop2, _) = bob_group
            .propose_add_member(&bob_p, &bob_sig, dave_kp.key_package())
            .expect("bob propose");
        let proposal_epoch2_wire = prop2.tls_serialize_detached().expect("prop2");
        let _ = bob_group.clear_pending_proposals(bob_p.storage());

        let carol_kp_storage = carol_p.storage().values.read().expect("read carol").clone();

        Mls0x0010Seed {
            bob_epoch1_storage,
            bob_epoch2_storage,
            carol_kp_storage,
            carol_welcome_wire,
            ratchet_tree_epoch2_wire,
            commit_epoch1_wire,
            commit_epoch2_wire,
            proposal_epoch2_wire,
            valid_attestation_bytes,
            valid_roster,
        }
    })
}

#[derive(Debug)]
enum InviteMutation {
    Valid,
    OverTenLinks,
    DuplicateLinkId,
    ZeroCreatedSeq,
    UseExceedsMax,
    BadAllowedDidsOrder,
    BadDidSyntax,
    WrongConvoId,
    WrongGeneration,
    NonBoolHistoryBackup,
    TruncatedJson(u16),
    RawJson(Vec<u8>),
}

impl<'a> Arbitrary<'a> for InviteMutation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=11)? {
            0 => Ok(Self::Valid),
            1 => Ok(Self::OverTenLinks),
            2 => Ok(Self::DuplicateLinkId),
            3 => Ok(Self::ZeroCreatedSeq),
            4 => Ok(Self::UseExceedsMax),
            5 => Ok(Self::BadAllowedDidsOrder),
            6 => Ok(Self::BadDidSyntax),
            7 => Ok(Self::WrongConvoId),
            8 => Ok(Self::WrongGeneration),
            9 => Ok(Self::NonBoolHistoryBackup),
            10 => Ok(Self::TruncatedJson(u.arbitrary()?)),
            _ => Ok(Self::RawJson(u.arbitrary()?)),
        }
    }
}

#[derive(Debug)]
struct Mls0x0010FuzzInput {
    use_epoch1_receiver: bool,
    feed_stale_commit_to_epoch2: bool,
    xor_offset: u16,
    xor_mask: Vec<u8>,
    truncate_len: Option<u16>,
    invite_mutation: InviteMutation,
    raw_tls_bytes: Vec<u8>,
}

impl<'a> Arbitrary<'a> for Mls0x0010FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            use_epoch1_receiver: u.arbitrary()?,
            feed_stale_commit_to_epoch2: u.arbitrary()?,
            xor_offset: u.arbitrary()?,
            xor_mask: u.arbitrary()?,
            truncate_len: u.arbitrary()?,
            invite_mutation: u.arbitrary()?,
            raw_tls_bytes: u.arbitrary()?,
        })
    }
}

fn mutate_bytes(base: &[u8], offset: u16, mask: &[u8], truncate: Option<u16>) -> Vec<u8> {
    let mut out = base.to_vec();
    if !out.is_empty() && !mask.is_empty() {
        let start = usize::from(offset) % out.len();
        for (dst, &m) in out[start..].iter_mut().zip(mask.iter()) {
            *dst ^= m;
        }
    }
    if let Some(t) = truncate {
        out.truncate(usize::from(t));
    }
    out
}

fn provider_with_snapshot(
    seed_id: u64,
    snapshot: &HashMap<Vec<u8>, Vec<u8>>,
) -> SeededOpenMlsCryptoProvider {
    let entropy: Arc<dyn SimEntropy> =
        Arc::new(ChaChaSimEntropy::from_seed(seed_id, b"fuzz-0x0010"));
    let storage = MemoryStorage {
        values: RwLock::new(snapshot.clone()),
    };
    SeededOpenMlsCryptoProvider::with_storage(entropy, storage)
}

fn try_process_group_msg(snapshot: &HashMap<Vec<u8>, Vec<u8>>, group_id: &GroupId, wire: &[u8]) {
    let Ok(msg_in) = MlsMessageIn::tls_deserialize_exact(wire) else {
        return;
    };
    let Ok(proto) = msg_in.try_into_protocol_message() else {
        return;
    };
    let provider = provider_with_snapshot(0x5300_0099, snapshot);
    let Ok(Some(mut group)) = MlsGroup::load(provider.storage(), group_id) else {
        return;
    };
    if let Ok(processed) = group.process_message(&provider, proto) {
        if let ProcessedMessageContent::StagedCommitMessage(sc) = processed.into_content() {
            let _ = group.merge_staged_commit(&provider, *sc);
        }
    }
}

fn try_stage_welcome(
    snapshot: &HashMap<Vec<u8>, Vec<u8>>,
    welcome_wire: &[u8],
    rt_wire: Option<&[u8]>,
) {
    let Ok(msg_in) = MlsMessageIn::tls_deserialize_exact(welcome_wire) else {
        return;
    };
    let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
        return;
    };
    let rt = match rt_wire {
        Some(raw) => match RatchetTreeIn::tls_deserialize_exact(raw) {
            Ok(rt) => Some(rt),
            Err(_) => return,
        },
        None => None,
    };
    let provider = provider_with_snapshot(0x5300_0098, snapshot);
    let join_cfg = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build();
    if let Ok((staged, ext_opt)) = build_staged_welcome_with_extension_at(
        &provider,
        &join_cfg,
        welcome,
        rt,
        NOW_SECS,
        Some(ROSTER_ATTESTATION_EXTENSION_TYPE),
    ) {
        if let Some(bytes) = ext_opt {
            let _ = attested_active_invite_links(&bytes, CONVO_ID, GENERATION);
            let _ = attested_history_backup(&bytes, CONVO_ID, GENERATION);
        }
        let _ = staged.into_group(&provider);
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    let s = build_seed();
    let gid = GroupId::from_slice(&[0x10u8; 32]);

    // 1. Direct untrusted TLS deserialization into 0x0010 Welcome and MlsMessageIn.
    try_stage_welcome(&s.carol_kp_storage, data, None);
    try_process_group_msg(&s.bob_epoch1_storage, &gid, data);
    try_process_group_msg(&s.bob_epoch2_storage, &gid, data);

    // 2. Structure-aware semantic mutations over 0x0010 Welcome, commits, proposals, and 0xff01.
    let mut u = Unstructured::new(data);
    let Ok(input) = Mls0x0010FuzzInput::arbitrary(&mut u) else {
        return;
    };

    let bob_snap = if input.use_epoch1_receiver {
        &s.bob_epoch1_storage
    } else {
        &s.bob_epoch2_storage
    };

    // Stale-epoch / wrong-epoch commit & proposal replay.
    if input.feed_stale_commit_to_epoch2 {
        try_process_group_msg(&s.bob_epoch2_storage, &gid, &s.commit_epoch1_wire);
    }
    let mut_commit = mutate_bytes(
        &s.commit_epoch2_wire,
        input.xor_offset,
        &input.xor_mask,
        input.truncate_len,
    );
    try_process_group_msg(bob_snap, &gid, &mut_commit);

    let mut_prop = mutate_bytes(
        &s.proposal_epoch2_wire,
        input.xor_offset,
        &input.xor_mask,
        input.truncate_len,
    );
    try_process_group_msg(bob_snap, &gid, &mut_prop);

    let mut_welcome = mutate_bytes(
        &s.carol_welcome_wire,
        input.xor_offset,
        &input.xor_mask,
        input.truncate_len,
    );
    let mut_rt = mutate_bytes(
        &s.ratchet_tree_epoch2_wire,
        input.xor_offset,
        &input.xor_mask,
        input.truncate_len,
    );
    try_stage_welcome(
        &s.carol_kp_storage,
        &mut_welcome,
        Some(&s.ratchet_tree_epoch2_wire),
    );
    try_stage_welcome(&s.carol_kp_storage, &s.carol_welcome_wire, Some(&mut_rt));

    // Exercise raw TLS MlsMessageIn / GroupInfo / KeyPackageIn / Proposal deserialization.
    let _ = MlsMessageIn::tls_deserialize_exact(&input.raw_tls_bytes);
    let _ = RatchetTreeIn::tls_deserialize_exact(&input.raw_tls_bytes);
    let _ = VerifiableGroupInfo::tls_deserialize_exact(&input.raw_tls_bytes);

    // 3. Semantic mutations on 0xff01 GroupInfo invite-link attestation payloads.
    let mut att_val: Value =
        serde_json::from_slice(&s.valid_attestation_bytes).expect("seed attestation json");
    let att_bytes: Vec<u8> = match &input.invite_mutation {
        InviteMutation::Valid => s.valid_attestation_bytes.clone(),
        InviteMutation::OverTenLinks => {
            let mut links = Vec::new();
            for i in 0..11u8 {
                links.push(json!({
                    "inviteLinkId": format!("550e8400-e29b-41d4-a716-4466554400{i:02x}"),
                    "invitePublicKey": STANDARD.encode([i; 32]),
                    "mode": "open",
                    "useCountAtWelcomeSeq": 0,
                    "createdSeq": 1,
                    "deniedDidHashesAfterCreatedSeq": []
                }));
            }
            att_val["activeInviteLinks"] = Value::Array(links);
            serde_json::to_vec(&att_val).unwrap()
        }
        InviteMutation::DuplicateLinkId => {
            let first = att_val["activeInviteLinks"][0].clone();
            att_val["activeInviteLinks"] = Value::Array(vec![first.clone(), first]);
            serde_json::to_vec(&att_val).unwrap()
        }
        InviteMutation::ZeroCreatedSeq => {
            att_val["activeInviteLinks"][0]["createdSeq"] = json!(0);
            serde_json::to_vec(&att_val).unwrap()
        }
        InviteMutation::UseExceedsMax => {
            att_val["activeInviteLinks"][0]["maxUses"] = json!(2);
            att_val["activeInviteLinks"][0]["useCountAtWelcomeSeq"] = json!(3);
            serde_json::to_vec(&att_val).unwrap()
        }
        InviteMutation::BadAllowedDidsOrder => {
            att_val["activeInviteLinks"][0]["mode"] = json!("allowlist");
            att_val["activeInviteLinks"][0]["allowedDids"] = json!(["did:plc:z", "did:plc:a"]);
            serde_json::to_vec(&att_val).unwrap()
        }
        InviteMutation::BadDidSyntax => {
            att_val["activeInviteLinks"][0]["mode"] = json!("allowlist");
            att_val["activeInviteLinks"][0]["allowedDids"] = json!(["not-a-did"]);
            serde_json::to_vec(&att_val).unwrap()
        }
        InviteMutation::WrongConvoId => {
            att_val["conversationId"] = json!(LINK_UUID_2);
            serde_json::to_vec(&att_val).unwrap()
        }
        InviteMutation::WrongGeneration => {
            att_val["generation"] = json!(GENERATION + 1);
            serde_json::to_vec(&att_val).unwrap()
        }
        InviteMutation::NonBoolHistoryBackup => {
            att_val["historyBackup"] = json!("true");
            serde_json::to_vec(&att_val).unwrap()
        }
        InviteMutation::TruncatedJson(n) => {
            let mut b = s.valid_attestation_bytes.clone();
            b.truncate(usize::from(*n));
            b
        }
        InviteMutation::RawJson(b) => b.clone(),
    };

    let links_res = attested_active_invite_links(&att_bytes, CONVO_ID, GENERATION);
    match &input.invite_mutation {
        InviteMutation::Valid => assert!(links_res.is_ok()),
        InviteMutation::OverTenLinks
        | InviteMutation::DuplicateLinkId
        | InviteMutation::ZeroCreatedSeq
        | InviteMutation::UseExceedsMax
        | InviteMutation::BadAllowedDidsOrder
        | InviteMutation::BadDidSyntax
        | InviteMutation::WrongConvoId
        | InviteMutation::WrongGeneration => assert!(links_res.is_err()),
        InviteMutation::NonBoolHistoryBackup => {
            // Malformed historyBackup must fail closed to Some(false) opt-out.
            assert_eq!(
                attested_history_backup(&att_bytes, CONVO_ID, GENERATION)
                    .ok()
                    .flatten(),
                Some(false)
            );
        }
        InviteMutation::TruncatedJson(_) | InviteMutation::RawJson(_) => {}
    }

    let _ = attested_history_backup(&att_bytes, CONVO_ID, GENERATION);
    let _ = attested_roster(
        &att_bytes,
        CONVO_ID,
        GENERATION,
        "did:plc:carol",
        &[
            "did:plc:alice".to_owned(),
            "did:plc:bob".to_owned(),
            "did:plc:carol".to_owned(),
        ],
    );
    if let Ok(v) = serde_json::from_slice::<Value>(&att_bytes) {
        if let Some(arr) = v.get("activeInviteLinks").and_then(Value::as_array) {
            for item in arr {
                let _ = VerifiedActiveInviteLink::from_attestation_json(item);
            }
        }
    }
    let _ = s.valid_roster;
});
