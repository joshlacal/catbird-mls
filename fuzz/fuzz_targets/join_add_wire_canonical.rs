#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
use base64::Engine as _;
use catbird_mls::client::chat_wire::{
    authorized_recovery_reservation, canonicalize_wire_coordinate, own_leaf_recovery_open,
    own_recovery_welcome_conflicts, recovery_coordinate_admissible, RecoveryCoordinate,
    RecoveryKind,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

const CID: &str = "convo-fuzz-canonical-01";
const OTHER_CID: &str = "convo-fuzz-other-99";
const DID: &str = "did:plc:requester00000000000000";
const DEVICE: &str = "device-fuzz-1";
const KEY_ID: &str = "key-id-fuzz-1";

#[derive(Debug)]
enum BytesEncoding {
    DollarBytesStd,
    DollarBytesNoPad,
    BareStd,
    BareWithWhitespace,
    UrlSafeBad,
    InvalidBase64,
    RawJsonArray,
    Null,
    Number,
    Missing,
}

impl<'a> Arbitrary<'a> for BytesEncoding {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=9)? {
            0 => Ok(Self::DollarBytesStd),
            1 => Ok(Self::DollarBytesNoPad),
            2 => Ok(Self::BareStd),
            3 => Ok(Self::BareWithWhitespace),
            4 => Ok(Self::UrlSafeBad),
            5 => Ok(Self::InvalidBase64),
            6 => Ok(Self::RawJsonArray),
            7 => Ok(Self::Null),
            8 => Ok(Self::Number),
            _ => Ok(Self::Missing),
        }
    }
}

impl BytesEncoding {
    fn encode(&self, bytes: &[u8]) -> Option<Value> {
        match self {
            Self::DollarBytesStd => Some(json!({ "$bytes": STANDARD.encode(bytes) })),
            Self::DollarBytesNoPad => Some(json!({ "$bytes": STANDARD_NO_PAD.encode(bytes) })),
            Self::BareStd => Some(Value::String(STANDARD.encode(bytes))),
            Self::BareWithWhitespace => {
                Some(Value::String(format!("  {} \n", STANDARD.encode(bytes))))
            }
            Self::UrlSafeBad => Some(json!({ "$bytes": URL_SAFE.encode(bytes) })),
            Self::InvalidBase64 => Some(json!({ "$bytes": "!!!not-base64!!!" })),
            Self::RawJsonArray => Some(Value::Array(
                bytes.iter().map(|b| Value::from(*b)).collect(),
            )),
            Self::Null => Some(Value::Null),
            Self::Number => Some(json!(42)),
            Self::Missing => None,
        }
    }
}

#[derive(Debug)]
enum EpochChoice {
    Normal(u16),
    Zero,
    Negative(i8),
    Max,
    Min,
    AsString,
    Missing,
}

impl<'a> Arbitrary<'a> for EpochChoice {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=6)? {
            0 => Ok(Self::Normal(u.int_in_range(0..=64)?)),
            1 => Ok(Self::Zero),
            2 => Ok(Self::Negative(u.int_in_range(-10..=-1)?)),
            3 => Ok(Self::Max),
            4 => Ok(Self::Min),
            5 => Ok(Self::AsString),
            _ => Ok(Self::Missing),
        }
    }
}

impl EpochChoice {
    fn to_json(&self) -> Option<Value> {
        match self {
            Self::Normal(n) => Some(json!(i64::from(*n))),
            Self::Zero => Some(json!(0)),
            Self::Negative(n) => Some(json!(i64::from(*n))),
            Self::Max => Some(json!(i64::MAX)),
            Self::Min => Some(json!(i64::MIN)),
            Self::AsString => Some(json!("1")),
            Self::Missing => None,
        }
    }
}

#[derive(Debug)]
struct ArbCoord {
    use_other_cid: bool,
    omit_cid: bool,
    generation: Option<i64>,
    state_version: Option<i64>,
    epoch: EpochChoice,
    lifecycle: Option<String>,
    gid_bytes: [u8; 4],
    gid_enc: BytesEncoding,
    gch_bytes: [u8; 4],
    gch_enc: BytesEncoding,
    tag_bytes: [u8; 4],
    tag_enc: BytesEncoding,
    extra_key: Option<(String, String)>,
}

impl<'a> Arbitrary<'a> for ArbCoord {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let gen = if u.arbitrary()? {
            Some(u.int_in_range(0..=4)?)
        } else {
            None
        };
        let sv = if u.arbitrary()? {
            Some(u.int_in_range(0..=16)?)
        } else {
            None
        };
        let lc = match u.int_in_range(0..=4)? {
            0 => Some("active".to_owned()),
            1 => Some("resetPending".to_owned()),
            2 => Some("superseded".to_owned()),
            3 => None,
            _ => Some(u.arbitrary()?),
        };
        Ok(Self {
            use_other_cid: u.arbitrary()?,
            omit_cid: u.arbitrary()?,
            generation: gen,
            state_version: sv,
            epoch: u.arbitrary()?,
            lifecycle: lc,
            gid_bytes: u.arbitrary()?,
            gid_enc: u.arbitrary()?,
            gch_bytes: u.arbitrary()?,
            gch_enc: u.arbitrary()?,
            tag_bytes: u.arbitrary()?,
            tag_enc: u.arbitrary()?,
            extra_key: if u.arbitrary()? {
                Some((u.arbitrary()?, u.arbitrary()?))
            } else {
                None
            },
        })
    }
}

impl ArbCoord {
    fn to_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        if !self.omit_cid {
            map.insert(
                "conversationId".to_owned(),
                Value::String(if self.use_other_cid { OTHER_CID } else { CID }.to_owned()),
            );
        }
        if let Some(g) = self.generation {
            map.insert("generation".to_owned(), json!(g));
        }
        if let Some(sv) = self.state_version {
            map.insert("stateVersion".to_owned(), json!(sv));
        }
        if let Some(ep) = self.epoch.to_json() {
            map.insert("epoch".to_owned(), ep);
        }
        if let Some(lc) = &self.lifecycle {
            map.insert("lifecycle".to_owned(), Value::String(lc.clone()));
        }
        if let Some(v) = self.gid_enc.encode(&self.gid_bytes) {
            map.insert("groupId".to_owned(), v);
        }
        if let Some(v) = self.gch_enc.encode(&self.gch_bytes) {
            map.insert("groupContextHash".to_owned(), v);
        }
        if let Some(v) = self.tag_enc.encode(&self.tag_bytes) {
            map.insert("confirmationTag".to_owned(), v);
        }
        if let Some((k, v)) = &self.extra_key {
            map.insert(k.clone(), Value::String(v.clone()));
        }
        Value::Object(map)
    }
}

#[derive(Debug)]
enum KindChoice {
    Add,
    Replace,
    JoinAdd,
    Invalid(String),
    Missing,
}

impl<'a> Arbitrary<'a> for KindChoice {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=4)? {
            0 => Ok(Self::Add),
            1 => Ok(Self::Replace),
            2 => Ok(Self::JoinAdd),
            // Random text can spell a valid kind; label it as that kind so the assertions match.
            3 => Ok(match u.arbitrary::<String>()?.as_str() {
                "add" => Self::Add,
                "replace" => Self::Replace,
                "joinAdd" => Self::JoinAdd,
                other => Self::Invalid(other.to_owned()),
            }),
            _ => Ok(Self::Missing),
        }
    }
}

impl KindChoice {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Add => Some("add"),
            Self::Replace => Some("replace"),
            Self::JoinAdd => Some("joinAdd"),
            Self::Invalid(s) => Some(s.as_str()),
            Self::Missing => None,
        }
    }
}

#[derive(Debug)]
struct JoinAddWireInput {
    kind: KindChoice,
    coord_a: ArbCoord,
    coord_b: ArbCoord,
    coord_c: ArbCoord,
    same_request_id: bool,
    omit_bound_coord_on_own: bool,
    clone_raw_a_to_b: bool,
    bound_gen_override: Option<i64>,
    kp_ref: Vec<u8>,
    kp_ref_match: bool,
    expires_at_ms: i64,
    now_ms: i64,
    status_open: bool,
}

impl<'a> Arbitrary<'a> for JoinAddWireInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            kind: u.arbitrary()?,
            coord_a: u.arbitrary()?,
            coord_b: u.arbitrary()?,
            coord_c: u.arbitrary()?,
            same_request_id: u.arbitrary()?,
            omit_bound_coord_on_own: u.arbitrary()?,
            clone_raw_a_to_b: u.arbitrary()?,
            bound_gen_override: u.arbitrary()?,
            kp_ref: u.arbitrary()?,
            kp_ref_match: u.arbitrary()?,
            expires_at_ms: u.arbitrary()?,
            now_ms: u.arbitrary()?,
            status_open: u.arbitrary()?,
        })
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }

    // 1. Raw untrusted JSON coordinate/record probing.
    if let Ok(val) = serde_json::from_slice::<Value>(data) {
        let _ = canonicalize_wire_coordinate(&val, Some(CID));
        let _ = canonicalize_wire_coordinate(&val, None);
        let _ = own_leaf_recovery_open(&val, &val, CID, 1_760_000_000_000);
        let _ = own_recovery_welcome_conflicts(&val, &val, &val, data);
        let _ = authorized_recovery_reservation(&val, &val, &val, &val, CID);
    }

    // 2. Structure-aware Arbitrary coordinate & wire AST fuzzing.
    let mut u = Unstructured::new(data);
    let Ok(input) = JoinAddWireInput::arbitrary(&mut u) else {
        return;
    };

    let bound_json = input.coord_a.to_json();
    let prior_json = if input.clone_raw_a_to_b {
        bound_json.clone()
    } else {
        input.coord_b.to_json()
    };
    let current_json = input.coord_c.to_json();

    let bound_canon = canonicalize_wire_coordinate(&bound_json, None);
    let bound_canon_cid = canonicalize_wire_coordinate(&bound_json, Some(CID));
    let prior_canon = canonicalize_wire_coordinate(&prior_json, None);
    let current_canon_cid = canonicalize_wire_coordinate(&current_json, Some(CID));

    // Direct RecoveryCoordinate admission checks.
    let rkind = match input.kind {
        KindChoice::JoinAdd => RecoveryKind::JoinAdd,
        KindChoice::Replace => RecoveryKind::Replace,
        _ => RecoveryKind::Add,
    };
    let rc_bound = RecoveryCoordinate {
        conversation_id: CID,
        generation: input.coord_a.generation.unwrap_or(0),
        state_version: input.coord_a.state_version.unwrap_or(0),
        epoch: match input.coord_a.epoch {
            EpochChoice::Normal(n) => i64::from(n),
            _ => 0,
        },
        group_id: &input.coord_a.gid_bytes,
        group_context_hash: &input.coord_a.gch_bytes,
        confirmation_tag: &input.coord_a.tag_bytes,
        lifecycle: input.coord_a.lifecycle.as_deref().unwrap_or("active"),
    };
    let rc_cand = RecoveryCoordinate {
        conversation_id: if input.coord_b.use_other_cid {
            OTHER_CID
        } else {
            CID
        },
        generation: input.coord_b.generation.unwrap_or(0),
        state_version: input.coord_b.state_version.unwrap_or(0),
        epoch: match input.coord_b.epoch {
            EpochChoice::Normal(n) => i64::from(n),
            _ => 0,
        },
        group_id: &input.coord_b.gid_bytes,
        group_context_hash: &input.coord_b.gch_bytes,
        confirmation_tag: &input.coord_b.tag_bytes,
        lifecycle: input.coord_b.lifecycle.as_deref().unwrap_or("active"),
    };
    let adm = recovery_coordinate_admissible(rkind, &rc_bound, &rc_cand);
    match rkind {
        RecoveryKind::Add | RecoveryKind::Replace => assert_eq!(adm, rc_bound == rc_cand),
        RecoveryKind::JoinAdd => {
            let expected = rc_bound.conversation_id == rc_cand.conversation_id
                && rc_bound.generation == rc_cand.generation
                && rc_bound.group_id == rc_cand.group_id
                && rc_bound.lifecycle == rc_cand.lifecycle
                && rc_bound.state_version <= rc_cand.state_version
                && rc_bound.epoch <= rc_cand.epoch;
            assert_eq!(adm, expected);
        }
    }

    // Build `own`, `body`, `auth`, `req`, `state` JSON structures.
    let kp_ref_bytes = if input.kp_ref.is_empty() {
        vec![0x42u8; 16]
    } else {
        input.kp_ref.clone()
    };
    let kp_b64 = STANDARD.encode(&kp_ref_bytes);
    let recipient_ref = if input.kp_ref_match {
        kp_ref_bytes.clone()
    } else {
        vec![0x99u8; 16]
    };

    let mut own = json!({
        "recoveryRequestId": "req-1",
        "expiresAtMs": input.expires_at_ms,
        "keyPackageRef": { "$bytes": kp_b64 },
    });
    if let Some(k) = input.kind.as_str() {
        own["recoveryKind"] = Value::String(k.to_owned());
    }
    if !input.omit_bound_coord_on_own {
        own["boundCoordinate"] = bound_json.clone();
    }
    if let Some(bg) = input.bound_gen_override {
        own["boundGeneration"] = json!(bg);
    }

    let body = json!({
        "recoveryRequestId": if input.same_request_id { "req-1" } else { "req-2" },
    });

    // Fail-closed assertions on `own_leaf_recovery_open` (zero raw-JSON fallback).
    let open = own_leaf_recovery_open(&own, &current_json, CID, input.now_ms);
    if current_canon_cid.is_err() || input.now_ms >= input.expires_at_ms {
        assert!(!open, "must fail closed on uncanonical current or expiry");
    }
    if !matches!(input.kind, KindChoice::JoinAdd)
        && (bound_canon_cid.is_err() || current_canon_cid.is_err())
    {
        assert!(
            !open,
            "Add/Replace must fail closed on uncanonical coordinate"
        );
    }

    // Fail-closed assertions on `own_recovery_welcome_conflicts` (even if raw JSON `bound_json == prior_json`!).
    let conflicts = own_recovery_welcome_conflicts(&own, &body, &prior_json, &recipient_ref);
    if !matches!(input.kind, KindChoice::JoinAdd) && (bound_canon.is_err() || prior_canon.is_err())
    {
        // Even when `clone_raw_a_to_b` makes raw `own["boundCoordinate"] == prior`, canonicalization failure
        // MUST NOT fall back to raw JSON equality: `claims_scope` and `admissible` must be `false`.
        assert_eq!(
            conflicts, input.same_request_id,
            "raw-JSON fallback detected on uncanonical Add/Replace coordinate"
        );
    }
    if matches!(input.kind, KindChoice::JoinAdd)
        && !input.omit_bound_coord_on_own
        && (bound_canon.is_err() || prior_canon.is_err())
        && input.same_request_id
    {
        assert!(
            conflicts,
            "JoinAdd with uncanonical boundCoordinate/prior must conflict on same request"
        );
    }

    // Drive `authorized_recovery_reservation` and assert fail-closed on canonicalization failure.
    let mut auth = json!({
        "recoveryRequestId": "req-1",
        "requesterDid": DID,
        "requesterDeviceId": DEVICE,
        "keyId": KEY_ID,
        "authGeneration": 1,
        "boundCoordinate": bound_json.clone(),
        "keyPackageRef": { "$bytes": kp_b64 },
    });
    if let Some(k) = input.kind.as_str() {
        auth["recoveryKind"] = Value::String(k.to_owned());
    }
    if let Some(bg) = input.bound_gen_override {
        auth["boundGeneration"] = json!(bg);
    }
    let mut req = json!({
        "recoveryRequestId": "req-1",
        "conversationId": CID,
        "requesterDid": DID,
        "requesterDeviceId": DEVICE,
        "status": if input.status_open { "open" } else { "fulfilled" },
        "boundCoordinate": prior_json.clone(),
        "reservation": {
            "recoveryRequestId": "req-1",
            "conversationId": CID,
            "requesterDid": DID,
            "requesterDeviceId": DEVICE,
            "requesterKeyId": KEY_ID,
            "requesterAuthGeneration": 1,
            "boundCoordinate": prior_json,
            "keyPackageRef": { "$bytes": kp_b64 },
            "keyPackage": { "bytes": { "$bytes": STANDARD.encode(b"kp-bytes") } }
        }
    });
    if let Some(k) = input.kind.as_str() {
        req["recoveryKind"] = Value::String(k.to_owned());
    }
    if let Some(bg) = input.bound_gen_override {
        req["boundGeneration"] = json!(bg);
    }

    let res = authorized_recovery_reservation(&auth, &req, &current_json, &current_json, CID);
    if current_canon_cid.is_err() {
        assert!(
            res.is_err(),
            "authorized_recovery_reservation must fail closed when coordinate fails canonicalization"
        );
    }
    if matches!(input.kind, KindChoice::Add | KindChoice::Replace)
        && (bound_canon.is_err() || prior_canon.is_err())
    {
        assert!(
            res.is_err(),
            "Add/Replace reservation must fail closed on uncanonical boundCoordinate"
        );
    }
    if matches!(input.kind, KindChoice::JoinAdd) && prior_canon.is_err() {
        assert!(
            res.is_err(),
            "JoinAdd reservation must fail closed on uncanonical request/reservation boundCoordinate"
        );
    }
});
