#![no_main]

use std::collections::BTreeMap;

use arbitrary::{Arbitrary, Unstructured};
use labyrinth::client::{
    CircleOwnerState, ACL_CLEARED_TOMBSTONE_PREFIX, ACL_REMOVE_PENDING, ACL_REMOVE_PENDING_ROTATED,
    ACL_TOMBSTONE_PREFIX, ACL_TOMBSTONE_VER_PREFIX,
};
use labyrinth::records::CircleOwnerStateRecord;
use libfuzzer_sys::fuzz_target;

const CIRCLE_ID: &str = "3kcircle-crdt-fuzz";
const SPACE_CANON: &str =
    "at:space/did:plc:alice0000000000000000000/blue.catbird.circles.circle/3kcircle-crdt-fuzz";
const SPACE_ALPHA: &str =
    "at://did:plc:alice0000000000000000000/space/blue.catbird.circles.circle/3kcircle-crdt-fuzz";
const DIDS: [&str; 4] = [
    "did:plc:bob000000000000000000000",
    "did:plc:carol0000000000000000000",
    "did:plc:dave00000000000000000000",
    "did:plc:eve000000000000000000000",
];
const TIMESTAMPS: [&str; 4] = [
    "1970-01-01T00:00:00.000Z",
    "2026-11-15T10:00:00.000Z",
    "2026-11-15T10:00:00Z",
    "2099-12-31T23:59:59.999Z",
];

#[derive(Debug)]
enum VersionChoice {
    Zero,
    One,
    Small(u8),
    NearMax(u8),
    Max,
}

impl<'a> Arbitrary<'a> for VersionChoice {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=4)? {
            0 => Ok(Self::Zero),
            1 => Ok(Self::One),
            2 => Ok(Self::Small(u.int_in_range(2..=12)?)),
            3 => Ok(Self::NearMax(u.int_in_range(0..=4)?)),
            _ => Ok(Self::Max),
        }
    }
}

impl VersionChoice {
    fn to_u64(&self) -> u64 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Small(n) => u64::from(*n),
            Self::NearMax(delta) => u64::MAX - u64::from(*delta),
            Self::Max => u64::MAX,
        }
    }
}

#[derive(Debug)]
enum DidMode {
    Known(u8),
    Empty,
    Custom(String),
}

impl<'a> Arbitrary<'a> for DidMode {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=5)? {
            0..=3 => Ok(Self::Known(u.int_in_range(0..=3)?)),
            4 => Ok(Self::Empty),
            _ => Ok(Self::Custom(u.arbitrary()?)),
        }
    }
}

impl DidMode {
    fn as_did(&self) -> String {
        match self {
            Self::Known(i) => DIDS[usize::from(*i) % DIDS.len()].to_owned(),
            Self::Empty => String::new(),
            Self::Custom(s) => s.clone(),
        }
    }
}

#[derive(Debug)]
enum PendingOpAction {
    ActiveTombstone {
        did: DidMode,
        rotated: bool,
        birth_ver: Option<VersionChoice>,
    },
    OrphanVerOnly {
        did: DidMode,
        ver_str: String,
    },
    ClearedTombstone {
        did: DidMode,
        ver: VersionChoice,
        prefixed_legacy: bool,
    },
    MalformedCleared {
        did: DidMode,
        raw: String,
    },
    NonAclOp {
        key: DidMode,
        val: String,
    },
}

impl<'a> Arbitrary<'a> for PendingOpAction {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=4)? {
            0 => Ok(Self::ActiveTombstone {
                did: u.arbitrary()?,
                rotated: u.arbitrary()?,
                birth_ver: u.arbitrary()?,
            }),
            1 => Ok(Self::OrphanVerOnly {
                did: u.arbitrary()?,
                ver_str: u.arbitrary()?,
            }),
            2 => Ok(Self::ClearedTombstone {
                did: u.arbitrary()?,
                ver: u.arbitrary()?,
                prefixed_legacy: u.arbitrary()?,
            }),
            3 => Ok(Self::MalformedCleared {
                did: u.arbitrary()?,
                raw: u.arbitrary()?,
            }),
            _ => Ok(Self::NonAclOp {
                key: u.arbitrary()?,
                val: u.arbitrary()?,
            }),
        }
    }
}

#[derive(Debug)]
struct ArbitraryOwnerState {
    use_alpha_uri: bool,
    bad_space_uri: bool,
    bad_circle_id: bool,
    current_key_version: VersionChoice,
    timestamp_idx: u8,
    bad_timestamp: Option<String>,
    joined: Vec<(DidMode, VersionChoice)>,
    ops: Vec<PendingOpAction>,
    mutate_with_methods: Vec<(u8, bool)>,
}

impl<'a> Arbitrary<'a> for ArbitraryOwnerState {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let j_len = u.int_in_range(0..=4)?;
        let mut joined = Vec::with_capacity(j_len);
        for _ in 0..j_len {
            joined.push((u.arbitrary()?, u.arbitrary()?));
        }
        let o_len = u.int_in_range(0..=6)?;
        let mut ops = Vec::with_capacity(o_len);
        for _ in 0..o_len {
            ops.push(u.arbitrary()?);
        }
        let m_len = u.int_in_range(0..=3)?;
        let mut mutate_with_methods = Vec::with_capacity(m_len);
        for _ in 0..m_len {
            mutate_with_methods.push((u.int_in_range(0..=3)?, u.arbitrary()?));
        }
        Ok(Self {
            use_alpha_uri: u.arbitrary()?,
            bad_space_uri: u.arbitrary()?,
            bad_circle_id: u.arbitrary()?,
            current_key_version: u.arbitrary()?,
            timestamp_idx: u.arbitrary()?,
            bad_timestamp: u.arbitrary()?,
            joined,
            ops,
            mutate_with_methods,
        })
    }
}

impl ArbitraryOwnerState {
    fn build(&self) -> CircleOwnerState {
        let space_uri = if self.bad_space_uri {
            "at:space/did:plc:other/blue.catbird.circles.circle/different".to_owned()
        } else if self.use_alpha_uri {
            SPACE_ALPHA.to_owned()
        } else {
            SPACE_CANON.to_owned()
        };
        let circle_id = if self.bad_circle_id {
            "other-circle-id".to_owned()
        } else {
            CIRCLE_ID.to_owned()
        };
        let updated_at = self
            .bad_timestamp
            .clone()
            .unwrap_or_else(|| TIMESTAMPS[usize::from(self.timestamp_idx) % TIMESTAMPS.len()].to_owned());

        let mut joined_at_version_by_did = BTreeMap::new();
        for (did, ver) in &self.joined {
            joined_at_version_by_did.insert(did.as_did(), ver.to_u64());
        }
        let mut pending_ops = BTreeMap::new();
        for op in &self.ops {
            match op {
                PendingOpAction::ActiveTombstone {
                    did,
                    rotated,
                    birth_ver,
                } => {
                    let d = did.as_did();
                    let val = if *rotated {
                        ACL_REMOVE_PENDING_ROTATED
                    } else {
                        ACL_REMOVE_PENDING
                    };
                    pending_ops.insert(format!("{ACL_TOMBSTONE_PREFIX}{d}"), val.to_owned());
                    if let Some(bv) = birth_ver {
                        pending_ops.insert(
                            format!("{ACL_TOMBSTONE_VER_PREFIX}{d}"),
                            bv.to_u64().to_string(),
                        );
                    }
                }
                PendingOpAction::OrphanVerOnly { did, ver_str } => {
                    pending_ops.insert(format!("{ACL_TOMBSTONE_VER_PREFIX}{}", did.as_did()), ver_str.clone());
                }
                PendingOpAction::ClearedTombstone {
                    did,
                    ver,
                    prefixed_legacy,
                } => {
                    let v = if *prefixed_legacy {
                        format!("aclRemovedCleared:{}", ver.to_u64())
                    } else {
                        ver.to_u64().to_string()
                    };
                    pending_ops.insert(format!("{ACL_CLEARED_TOMBSTONE_PREFIX}{}", did.as_did()), v);
                }
                PendingOpAction::MalformedCleared { did, raw } => {
                    pending_ops.insert(format!("{ACL_CLEARED_TOMBSTONE_PREFIX}{}", did.as_did()), raw.clone());
                }
                PendingOpAction::NonAclOp { key, val } => {
                    pending_ops.insert(key.as_did(), val.clone());
                }
            }
        }

        let mut state = CircleOwnerState {
            circle_id,
            space_uri,
            current_key_version: self.current_key_version.to_u64(),
            joined_at_version_by_did,
            pending_ops,
            updated_at,
        };
        for &(did_idx, flag) in &self.mutate_with_methods {
            let d = DIDS[usize::from(did_idx) % DIDS.len()];
            if flag {
                state.mark_acl_remove_pending(d, (did_idx & 1) == 0);
            } else {
                let _ = state.record_acl_tombstone_cleared(d);
            }
        }
        state
    }
}

fn check_tombstone_dominance(a: &CircleOwnerState, b: &CircleOwnerState, merged: &CircleOwnerState) {
    for did in DIDS {
        let m_a = a.member_acl_state(did);
        let m_b = b.member_acl_state(did);
        let max_cleared = match (m_a.cleared_ver, m_b.cleared_ver) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        };
        let mut winning_birth: Option<u64> = None;
        for (_, bv) in [m_a.active_tombstone, m_b.active_tombstone]
            .into_iter()
            .flatten()
        {
            if max_cleared.is_some_and(|c| bv <= c) {
                continue;
            }
            winning_birth = Some(winning_birth.map_or(bv, |cur| cur.max(bv)));
        }
        let mut winning_join: Option<u64> = None;
        for jv in [m_a.joined_at_ver, m_b.joined_at_ver].into_iter().flatten() {
            if max_cleared.is_some_and(|c| jv <= c) {
                continue;
            }
            if winning_birth.is_some_and(|bv| bv >= jv) {
                continue;
            }
            winning_join = Some(winning_join.map_or(jv, |cur| cur.max(jv)));
        }
        if let Some(jv) = winning_join {
            assert_eq!(merged.joined_at_version_by_did.get(did), Some(&jv));
            assert!(!merged.has_acl_tombstone(did));
        } else {
            assert!(!merged.joined_at_version_by_did.contains_key(did));
            if winning_birth.is_some() {
                assert!(merged.has_acl_tombstone(did));
            } else {
                assert!(!merged.has_acl_tombstone(did));
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }

    // 1. Untrusted JSON and DAG-CBOR decode of CircleOwnerState & CircleOwnerStateRecord.
    if let Ok(state) = serde_json::from_slice::<CircleOwnerState>(data) {
        if state.validate().is_ok() {
            let _ = state.merge(&state);
        }
    }
    if let Ok(state) = serde_ipld_dagcbor::from_slice::<CircleOwnerState>(data) {
        if state.validate().is_ok() {
            let _ = state.merge(&state);
        }
    }
    if let Ok(rec) = serde_json::from_slice::<CircleOwnerStateRecord>(data) {
        let _ = rec.check();
    }
    if let Ok(rec) = serde_ipld_dagcbor::from_slice::<CircleOwnerStateRecord>(data) {
        let _ = rec.check();
    }

    // 2. Structure-aware 3-way semilattice & serialization round-trip checks.
    let mut u = Unstructured::new(data);
    let Ok((sa, sb, sc)) = <(ArbitraryOwnerState, ArbitraryOwnerState, ArbitraryOwnerState)>::arbitrary(&mut u) else {
        return;
    };
    let a = sa.build();
    let b = sb.build();
    let c = sc.build();

    for s in [&a, &b, &c] {
        if s.validate().is_ok() {
            let json_bytes = serde_json::to_vec(s).expect("json serialize");
            let json_back: CircleOwnerState =
                serde_json::from_slice(&json_bytes).expect("json roundtrip");
            assert_eq!(&json_back, s);

            let cbor_bytes = serde_ipld_dagcbor::to_vec(s).expect("dag-cbor serialize");
            let cbor_back: CircleOwnerState =
                serde_ipld_dagcbor::from_slice(&cbor_bytes).expect("dag-cbor roundtrip");
            assert_eq!(&cbor_back, s);
        }
    }

    // Test pairwise commutativity, idempotence, tombstone dominance, and 3-way associativity
    // across all 6 permutations of (a, b, c).
    if let Ok(aa) = a.merge(&a) {
        assert!(!aa.space_uri.starts_with("at://"));
        assert_eq!(aa.merge(&aa).expect("idempotent norm"), aa);
    }

    let ab = a.merge(&b);
    let ba = b.merge(&a);
    assert_eq!(ab.is_ok(), ba.is_ok());
    if let (Ok(ref ab_ok), Ok(ref ba_ok)) = (&ab, &ba) {
        assert_eq!(ab_ok, ba_ok, "commutativity violated");
        assert!(!ab_ok.space_uri.starts_with("at://"));
        check_tombstone_dominance(&a, &b, ab_ok);
    }

    if let (Ok(ab_ok), Ok(bc_ok), Ok(ac_ok)) = (a.merge(&b), b.merge(&c), a.merge(&c)) {
        if let (Ok(ab_c), Ok(a_bc)) = (ab_ok.merge(&c), a.merge(&bc_ok)) {
            assert_eq!(ab_c, a_bc, "associativity (a⊔b)⊔c != a⊔(b⊔c)");
            let ba_c = b.merge(&a).unwrap().merge(&c).unwrap();
            let c_ab = c.merge(&ab_ok).unwrap();
            let b_ac = b.merge(&ac_ok).unwrap();
            let ca_b = c.merge(&a).unwrap().merge(&b).unwrap();
            assert_eq!(ab_c, ba_c);
            assert_eq!(ab_c, c_ab);
            assert_eq!(ab_c, b_ac);
            assert_eq!(ab_c, ca_b);
        }
    }
});
