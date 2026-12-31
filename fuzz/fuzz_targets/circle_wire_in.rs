#![no_main]

use std::sync::OnceLock;

use arbitrary::{Arbitrary, Unstructured};
use catbird_mls::circles::error::CircleError;
use catbird_mls::circles::keys::{
    open_circle_key, require_owner_is_space_authority, wrap_circle_key, CircleKeyParams,
    VerifiedRecipient, BUCKETS,
};
use catbird_mls::circles::post::{
    open_post, seal_post, CirclePostHeader, CirclePostPayload, MAX_CIPHERTEXT,
};
use catbird_mls::circles::records::{
    check_record_payload_consistency, header_from_record, CircleKeyRecord, CirclePostRecord,
};
use labyrinth::aead::Suite;
use labyrinth::mailbox::{EpochPublic, MailboxKeys};
use labyrinth::padding::pad;
use labyrinth::records::defs::{EpochPublicDef, TransportAttestationDef};
use labyrinth::records::thread::{MekSenderDef, TransportSenderDef};
use labyrinth::records::Bytes;
use labyrinth::sign::{Ed25519Transport, XVerifyingKey};
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

const OWNER_DID: &str = "did:plc:circleowner00000000000000";
const MEMBER_DID: &str = "did:plc:circlemember0000000000000";
const OTHER_DID: &str = "did:plc:otherauthority00000000000";
const CIRCLE_ID: &str = "3kcirclefuzz01";
const VALID_SPACE_AT_SPACE: &str =
    "at:space/did:plc:circleowner00000000000000/blue.catbird.circle.encrypted/3kcirclefuzz01";
const VALID_SPACE_AT_SLASH: &str =
    "at://did:plc:circleowner00000000000000/blue.catbird.circle.encrypted/3kcirclefuzz01";
const VALID_POST_URI: &str =
    "at://did:plc:circlemember0000000000000/blue.catbird.circle.post/3kpostfuzz01";
const BASE_CREATED_AT: &str = "2026-11-07T12:05:00.000Z";

struct CircleSeed {
    owner_keys: MailboxKeys,
    owner_epoch: EpochPublic,
    member_keys: MailboxKeys,
    member_epoch: EpochPublic,
    circle_key: [u8; 32],
    valid_key_record: CircleKeyRecord,
    valid_post_record: CirclePostRecord,
    valid_payload: CirclePostPayload,
}

fn seed() -> &'static CircleSeed {
    static SEED: OnceLock<CircleSeed> = OnceLock::new();
    SEED.get_or_init(|| {
        let owner_keys = MailboxKeys::derive(&[0x11u8; 32], 0);
        let owner_t = Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[0x21u8; 32]));
        let owner_epoch = EpochPublic::sign(
            OWNER_DID,
            0,
            &owner_keys,
            [0x31u8; 32],
            None,
            None,
            &owner_t,
        )
        .expect("owner epoch");

        let member_keys = MailboxKeys::derive(&[0x12u8; 32], 0);
        let member_t = Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[0x22u8; 32]));
        let member_epoch = EpochPublic::sign(
            MEMBER_DID,
            0,
            &member_keys,
            [0x32u8; 32],
            None,
            None,
            &member_t,
        )
        .expect("member epoch");

        let circle_key = [0x5au8; 32];
        let body = wrap_circle_key(
            &circle_key,
            &CircleKeyParams {
                circle_id: CIRCLE_ID.to_owned(),
                key_version: 1,
                space_uri: VALID_SPACE_AT_SPACE.to_owned(),
                reason: "create".to_owned(),
            },
            OWNER_DID,
            &owner_keys,
            &owner_epoch,
            &[
                VerifiedRecipient {
                    did: OWNER_DID.to_owned(),
                    epoch: owner_epoch.clone(),
                },
                VerifiedRecipient {
                    did: MEMBER_DID.to_owned(),
                    epoch: member_epoch.clone(),
                },
            ],
            BASE_CREATED_AT,
        )
        .expect("wrap circle key");
        let valid_key_record = CircleKeyRecord::from_body(&body);

        let valid_payload = CirclePostPayload {
            post: json!({
                "$type": "app.bsky.feed.post",
                "text": "hello circle",
                "createdAt": BASE_CREATED_AT,
                "reply": {
                    "parent": { "uri": "at://did:plc:parent/blue.catbird.circle.post/3kp1", "cid": "bafyrei_p1" },
                    "root": { "uri": "at://did:plc:root/blue.catbird.circle.post/3kr1", "cid": "bafyrei_r1" }
                }
            }),
            media: vec![],
            created_at: BASE_CREATED_AT.to_owned(),
        };
        let header = CirclePostHeader {
            circle_id: CIRCLE_ID.to_owned(),
            key_version: 1,
            post_uri: VALID_POST_URI.to_owned(),
            author_did: MEMBER_DID.to_owned(),
            created_at: BASE_CREATED_AT.to_owned(),
        };
        let sealed = seal_post(
            &valid_payload,
            &header,
            &circle_key,
            &member_keys,
            member_epoch.head,
        )
        .expect("seal post");
        let valid_post_record = CirclePostRecord::from_sealed(
            &sealed,
            &header,
            valid_payload.post.get("reply").cloned(),
            vec![],
        );

        CircleSeed {
            owner_keys,
            owner_epoch,
            member_keys,
            member_epoch,
            circle_key,
            valid_key_record,
            valid_post_record,
            valid_payload,
        }
    })
}

#[derive(Debug)]
enum SpaceMode {
    ValidAtSpace,
    ValidAtSlash,
    OtherAuthorityAtSpace,
    OtherAuthorityAtSlash,
    WrongCollectionAtSlash,
    Custom(String),
}

impl<'a> Arbitrary<'a> for SpaceMode {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=5)? {
            0 => Ok(Self::ValidAtSpace),
            1 => Ok(Self::ValidAtSlash),
            2 => Ok(Self::OtherAuthorityAtSpace),
            3 => Ok(Self::OtherAuthorityAtSlash),
            4 => Ok(Self::WrongCollectionAtSlash),
            _ => Ok(Self::Custom(u.arbitrary()?)),
        }
    }
}

#[derive(Debug)]
enum BucketMutation {
    KeepValid,
    Empty,
    Seven,
    Nine,
    Fifteen,
    Seventeen,
    FiveThirteen,
    TamperEntry { idx: u8, xor: Vec<u8> },
}

impl<'a> Arbitrary<'a> for BucketMutation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=7)? {
            0 => Ok(Self::KeepValid),
            1 => Ok(Self::Empty),
            2 => Ok(Self::Seven),
            3 => Ok(Self::Nine),
            4 => Ok(Self::Fifteen),
            5 => Ok(Self::Seventeen),
            6 => Ok(Self::FiveThirteen),
            _ => Ok(Self::TamperEntry {
                idx: u.arbitrary()?,
                xor: u.arbitrary()?,
            }),
        }
    }
}

#[derive(Debug)]
enum EpochMutation {
    Valid,
    WrongHeadInWrapper,
    CorruptSelfSig,
    WrongSenderDid,
    TransportSender,
    BadLengthAuth,
    BadLengthEnc,
    SeqBump(u64),
}

impl<'a> Arbitrary<'a> for EpochMutation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=7)? {
            0 => Ok(Self::Valid),
            1 => Ok(Self::WrongHeadInWrapper),
            2 => Ok(Self::CorruptSelfSig),
            3 => Ok(Self::WrongSenderDid),
            4 => Ok(Self::TransportSender),
            5 => Ok(Self::BadLengthAuth),
            6 => Ok(Self::BadLengthEnc),
            _ => Ok(Self::SeqBump(u.arbitrary()?)),
        }
    }
}

#[derive(Debug)]
enum CiphertextMutation {
    Valid,
    WrongSuiteByte(u8),
    Empty,
    TruncateTo(u16),
    Oversize,
    FlipByte { offset: u16, mask: u8 },
    BadPadmeReencrypt,
    MalformedJsonReencrypt(Vec<u8>),
    SkewedInnerCreatedAt(String),
    SkewedInnerReply,
}

impl<'a> Arbitrary<'a> for CiphertextMutation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=9)? {
            0 => Ok(Self::Valid),
            1 => Ok(Self::WrongSuiteByte(u.arbitrary()?)),
            2 => Ok(Self::Empty),
            3 => Ok(Self::TruncateTo(u.arbitrary()?)),
            4 => Ok(Self::Oversize),
            5 => Ok(Self::FlipByte {
                offset: u.arbitrary()?,
                mask: u.arbitrary()?,
            }),
            6 => Ok(Self::BadPadmeReencrypt),
            7 => Ok(Self::MalformedJsonReencrypt(u.arbitrary()?)),
            8 => Ok(Self::SkewedInnerCreatedAt(u.arbitrary()?)),
            _ => Ok(Self::SkewedInnerReply),
        }
    }
}

#[derive(Debug)]
struct CircleWireInput {
    space_mode: SpaceMode,
    owner_did_override: Option<String>,
    key_type_override: Option<String>,
    key_version_override: Option<u64>,
    key_circle_id_override: Option<String>,
    key_created_at_override: Option<String>,
    bucket_mutation: BucketMutation,
    epoch_mutation: EpochMutation,
    post_type_override: Option<String>,
    post_uri_override: Option<String>,
    post_created_at_override: Option<String>,
    post_reply_override: Option<String>,
    ct_mutation: CiphertextMutation,
    raw_json_bytes: Vec<u8>,
}

impl<'a> Arbitrary<'a> for CircleWireInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            space_mode: u.arbitrary()?,
            owner_did_override: u.arbitrary()?,
            key_type_override: u.arbitrary()?,
            key_version_override: u.arbitrary()?,
            key_circle_id_override: u.arbitrary()?,
            key_created_at_override: u.arbitrary()?,
            bucket_mutation: u.arbitrary()?,
            epoch_mutation: u.arbitrary()?,
            post_type_override: u.arbitrary()?,
            post_uri_override: u.arbitrary()?,
            post_created_at_override: u.arbitrary()?,
            post_reply_override: u.arbitrary()?,
            ct_mutation: u.arbitrary()?,
            raw_json_bytes: u.arbitrary()?,
        })
    }
}

fn resolve_space(mode: &SpaceMode) -> &str {
    match mode {
        SpaceMode::ValidAtSpace => VALID_SPACE_AT_SPACE,
        SpaceMode::ValidAtSlash => VALID_SPACE_AT_SLASH,
        SpaceMode::OtherAuthorityAtSpace => {
            "at:space/did:plc:otherauthority00000000000/blue.catbird.circle.encrypted/3kcirclefuzz01"
        }
        SpaceMode::OtherAuthorityAtSlash => {
            "at://did:plc:otherauthority00000000000/blue.catbird.circle.encrypted/3kcirclefuzz01"
        }
        SpaceMode::WrongCollectionAtSlash => {
            "at://did:plc:circleowner00000000000000/app.bsky.feed.post/3kcirclefuzz01"
        }
        SpaceMode::Custom(s) => s.as_str(),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    let s = seed();

    // 1. Raw untrusted JSON record decode paths.
    if let Ok(key_rec) = serde_json::from_slice::<CircleKeyRecord>(data) {
        if let Ok(body) = key_rec.to_body() {
            let _ = open_circle_key(
                &body,
                VALID_SPACE_AT_SPACE,
                OWNER_DID,
                &[s.owner_epoch.head],
                &[(0, s.member_keys.clone())],
                &[s.member_epoch.head],
            );
        }
    }
    if let Ok(post_rec) = serde_json::from_slice::<CirclePostRecord>(data) {
        if let (Ok(sealed), Ok(hdr)) = (
            post_rec.to_sealed(),
            header_from_record(&post_rec, VALID_POST_URI, MEMBER_DID),
        ) {
            if let Ok(opened) = open_post(&sealed, &hdr, &s.circle_key, &s.member_keys.sig_public) {
                let _ = check_record_payload_consistency(&post_rec, &opened);
            }
        }
    }

    // 2. Structure-aware Arbitrary adversarial mutations.
    let mut u = Unstructured::new(data);
    let Ok(input) = CircleWireInput::arbitrary(&mut u) else {
        return;
    };

    // Exercise require_owner_is_space_authority against at:space/ vs at:// authority mismatches.
    let space_uri = resolve_space(&input.space_mode);
    let owner_did = input.owner_did_override.as_deref().unwrap_or(OWNER_DID);
    let auth_res = require_owner_is_space_authority(space_uri, owner_did);
    if matches!(
        input.space_mode,
        SpaceMode::OtherAuthorityAtSpace
            | SpaceMode::OtherAuthorityAtSlash
            | SpaceMode::WrongCollectionAtSlash
    ) && owner_did == OWNER_DID
    {
        assert!(
            matches!(auth_res, Err(CircleError::UntrustedSender { .. })),
            "authority mismatch must fail closed with UntrustedSender"
        );
    }

    // Drive CircleKeyRecord -> to_body -> open_circle_key.
    let mut key_rec = s.valid_key_record.clone();
    if let Some(t) = &input.key_type_override {
        key_rec.type_ = t.clone();
    }
    if let Some(kv) = input.key_version_override {
        key_rec.key_version = kv;
    }
    if let Some(cid) = &input.key_circle_id_override {
        key_rec.circle_id = cid.clone();
    }
    if let Some(ca) = &input.key_created_at_override {
        key_rec.created_at = ca.clone();
    }

    match &input.bucket_mutation {
        BucketMutation::KeepValid => {}
        BucketMutation::Empty => key_rec.recipients.clear(),
        BucketMutation::Seven => key_rec.recipients.truncate(7),
        BucketMutation::Nine => {
            let extra = key_rec.recipients[0].clone();
            key_rec.recipients.push(extra);
        }
        BucketMutation::Fifteen => {
            let extra = key_rec.recipients[0].clone();
            key_rec.recipients.resize(15, extra);
        }
        BucketMutation::Seventeen => {
            let extra = key_rec.recipients[0].clone();
            key_rec.recipients.resize(17, extra);
        }
        BucketMutation::FiveThirteen => {
            let extra = key_rec.recipients[0].clone();
            key_rec.recipients.resize(513, extra);
        }
        BucketMutation::TamperEntry { idx, xor } => {
            if !key_rec.recipients.is_empty() {
                let slot = usize::from(*idx) % key_rec.recipients.len();
                for (dst, &m) in key_rec.recipients[slot].0.iter_mut().zip(xor.iter()) {
                    *dst ^= m;
                }
            }
        }
    }

    match &input.epoch_mutation {
        EpochMutation::Valid => {}
        EpochMutation::WrongHeadInWrapper => {
            if let MekSenderDef::Labyrinth(ref mut l) = key_rec.sender {
                if let Some(b) = l.sender_epoch_head.0.first_mut() {
                    *b ^= 0xff;
                }
            }
        }
        EpochMutation::CorruptSelfSig => {
            if let MekSenderDef::Labyrinth(ref mut l) = key_rec.sender {
                if let Some(b) = l.sender_epoch.self_sig.0.first_mut() {
                    *b ^= 0xaa;
                }
            }
        }
        EpochMutation::WrongSenderDid => {
            if let MekSenderDef::Labyrinth(ref mut l) = key_rec.sender {
                l.did = OTHER_DID.to_owned();
            }
        }
        EpochMutation::TransportSender => {
            key_rec.sender = MekSenderDef::Transport(TransportSenderDef {
                transport_pubkey: Bytes::from_slice(&[0x44u8; 32]),
                ephemeral_auth_pubkey: Bytes::from_slice(&[0x45u8; 32]),
                sig: Bytes::from_slice(&[0x46u8; 64]),
            });
        }
        EpochMutation::BadLengthAuth => {
            if let MekSenderDef::Labyrinth(ref mut l) = key_rec.sender {
                l.sender_epoch.auth_pubkey = Bytes(vec![1, 2, 3]);
            }
        }
        EpochMutation::BadLengthEnc => {
            if let MekSenderDef::Labyrinth(ref mut l) = key_rec.sender {
                l.sender_epoch.encryption_pubkey = Bytes(vec![1; 64]);
            }
        }
        EpochMutation::SeqBump(n) => {
            if let MekSenderDef::Labyrinth(ref mut l) = key_rec.sender {
                l.sender_epoch.epoch_number = *n;
            }
        }
    }

    // Exercise JSON round-trip and EpochPublicDef validation.
    if let Ok(encoded) = serde_json::to_vec(&key_rec) {
        if let Ok(decoded) = serde_json::from_slice::<CircleKeyRecord>(&encoded) {
            if let Ok(body) = decoded.to_body() {
                let open_res = open_circle_key(
                    &body,
                    space_uri,
                    owner_did,
                    &[s.owner_epoch.head],
                    &[(0, s.member_keys.clone()), (0, s.owner_keys.clone())],
                    &[s.member_epoch.head, s.owner_epoch.head],
                );
                if !BUCKETS.contains(&body.recipients.len()) && auth_res.is_ok() {
                    // Any bucket violation must be refused before trial decryption.
                    assert!(open_res.is_err());
                }
            }
        }
    }

    // Drive CirclePostRecord -> header_from_record -> open_post -> check_record_payload_consistency.
    let mut post_rec = s.valid_post_record.clone();
    if let Some(t) = &input.post_type_override {
        post_rec.type_ = t.clone();
    }
    if let Some(ca) = &input.post_created_at_override {
        post_rec.created_at = ca.clone();
    }
    if let Some(reply_str) = &input.post_reply_override {
        post_rec.reply = Some(json!({
            "parent": { "uri": reply_str, "cid": "bafyrei_p2" },
            "root": { "uri": reply_str, "cid": "bafyrei_r2" }
        }));
    }

    let post_uri = input.post_uri_override.as_deref().unwrap_or(VALID_POST_URI);
    let mut custom_hdr = CirclePostHeader {
        circle_id: post_rec.circle_id.clone(),
        key_version: post_rec.key_version,
        post_uri: post_uri.to_owned(),
        author_did: MEMBER_DID.to_owned(),
        created_at: post_rec.created_at.clone(),
    };

    match &input.ct_mutation {
        CiphertextMutation::Valid => {}
        CiphertextMutation::WrongSuiteByte(b) => {
            if let Some(first) = post_rec.ciphertext.0.first_mut() {
                *first = *b;
            }
        }
        CiphertextMutation::Empty => {
            post_rec.ciphertext.0.clear();
        }
        CiphertextMutation::TruncateTo(n) => {
            post_rec.ciphertext.0.truncate(usize::from(*n));
        }
        CiphertextMutation::Oversize => {
            post_rec.ciphertext.0.resize(MAX_CIPHERTEXT + 1, 0xaa);
        }
        CiphertextMutation::FlipByte { offset, mask } => {
            if !post_rec.ciphertext.0.is_empty() {
                let idx = usize::from(*offset) % post_rec.ciphertext.0.len();
                post_rec.ciphertext.0[idx] ^= *mask;
            }
        }
        CiphertextMutation::BadPadmeReencrypt => {
            // Re-seal invalid padding bytes under the real post key + signature so decryption
            // reaches PADMÉ unpad.
            let post_key = catbird_mls::circles::post::derive_post_key(
                &s.circle_key,
                &custom_hdr.circle_id,
                &custom_hdr.post_uri,
            );
            let aad = catbird_mls::circles::post::post_aad(&custom_hdr);
            let mut bad_padded =
                pad(b"{\"post\":{},\"media\":[],\"created_at\":\"2026-11-07T12:05:00.000Z\"}");
            if let Some(last) = bad_padded.last_mut() {
                *last ^= 0xff;
            }
            if let Ok(ct) = labyrinth::aead::encrypt(Suite::DndkGcm, &post_key, &aad, &bad_padded) {
                let mut sig_msg = b"catbird.circle.post.sig.v1:".to_vec();
                sig_msg.extend_from_slice(&ct);
                if let Ok(sig) = s.member_keys.sig_secret.sign(&sig_msg) {
                    post_rec.ciphertext = Bytes(ct);
                    post_rec.sig = Bytes::from_slice(&sig);
                }
            }
        }
        CiphertextMutation::MalformedJsonReencrypt(raw) => {
            let bounded = &raw[..raw.len().min(4096)];
            let post_key = catbird_mls::circles::post::derive_post_key(
                &s.circle_key,
                &custom_hdr.circle_id,
                &custom_hdr.post_uri,
            );
            let aad = catbird_mls::circles::post::post_aad(&custom_hdr);
            let padded = pad(bounded);
            if let Ok(ct) = labyrinth::aead::encrypt(Suite::DndkGcm, &post_key, &aad, &padded) {
                if ct.len() <= MAX_CIPHERTEXT {
                    let mut sig_msg = b"catbird.circle.post.sig.v1:".to_vec();
                    sig_msg.extend_from_slice(&ct);
                    if let Ok(sig) = s.member_keys.sig_secret.sign(&sig_msg) {
                        post_rec.ciphertext = Bytes(ct);
                        post_rec.sig = Bytes::from_slice(&sig);
                    }
                }
            }
        }
        CiphertextMutation::SkewedInnerCreatedAt(ts) => {
            let mut skewed = s.valid_payload.clone();
            skewed.created_at = ts.clone();
            if let Value::Object(ref mut map) = skewed.post {
                map.insert("createdAt".to_owned(), Value::String(ts.clone()));
            }
            custom_hdr.created_at = BASE_CREATED_AT.to_owned();
            if let Ok(sealed) = seal_post(
                &skewed,
                &custom_hdr,
                &s.circle_key,
                &s.member_keys,
                s.member_epoch.head,
            ) {
                post_rec.ciphertext = Bytes(sealed.ciphertext);
                post_rec.sig = Bytes::from_slice(&sealed.sig);
            }
        }
        CiphertextMutation::SkewedInnerReply => {
            let mut skewed = s.valid_payload.clone();
            if let Value::Object(ref mut map) = skewed.post {
                map.insert(
                    "reply".to_owned(),
                    json!({
                        "parent": { "uri": "at://did:plc:evil/blue.catbird.circle.post/3k999", "cid": "bafyrei_evil" },
                        "root": { "uri": "at://did:plc:evil/blue.catbird.circle.post/3k999", "cid": "bafyrei_evil" }
                    }),
                );
            }
            if let Ok(sealed) = seal_post(
                &skewed,
                &custom_hdr,
                &s.circle_key,
                &s.member_keys,
                s.member_epoch.head,
            ) {
                post_rec.ciphertext = Bytes(sealed.ciphertext);
                post_rec.sig = Bytes::from_slice(&sealed.sig);
            }
        }
    }

    let _ = check_record_payload_consistency(&post_rec, &s.valid_payload);

    if let (Ok(sealed), Ok(hdr)) = (
        post_rec.to_sealed(),
        header_from_record(&post_rec, post_uri, MEMBER_DID),
    ) {
        if let Ok(opened) = open_post(&sealed, &hdr, &s.circle_key, &s.member_keys.sig_public) {
            let _ = check_record_payload_consistency(&post_rec, &opened);
        }
    }

    // Exercise raw EpochPublicDef / XVerifyingKey parsing from untrusted bytes.
    let _ = serde_json::from_slice::<Value>(&input.raw_json_bytes);
    if input.raw_json_bytes.len() == 32 {
        let mut vk_bytes = [0u8; 32];
        vk_bytes.copy_from_slice(&input.raw_json_bytes);
        let vk = XVerifyingKey(vk_bytes);
        if let Ok(sealed) = post_rec.to_sealed() {
            let _ = open_post(&sealed, &custom_hdr, &s.circle_key, &vk);
        }
    }
    let _ = EpochPublicDef {
        epoch_number: 0,
        auth_pubkey: Bytes(input.raw_json_bytes.clone()),
        encryption_pubkey: Bytes(input.raw_json_bytes.clone()),
        signing_pubkey: Bytes(input.raw_json_bytes.clone()),
        members_hash: Bytes(input.raw_json_bytes.clone()),
        previous_epoch_head: None,
        epoch_head: Bytes(input.raw_json_bytes.clone()),
        self_sig: Bytes(input.raw_json_bytes.clone()),
        prev_sig: None,
        attestation: TransportAttestationDef {
            transport_pubkey: Bytes(input.raw_json_bytes.clone()),
            sig: Bytes(input.raw_json_bytes),
        },
    }
    .to_public();
});
