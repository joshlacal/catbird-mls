//! Thin client wrapper over [`labyrinth_protocol::atproto_repo`] for bounded
//! ATProto CARv1, v3 signed commit, and MST Merkle inclusion/exclusion proof
//! verification for public repository records (`mailboxKeys`, `chat.device`).

use std::collections::{HashMap, HashSet};

use atproto_spaces::tokens::{SpaceSigningKey, SpaceVerifyingKey};
use cid::Cid;
use labyrinth_protocol::atproto_repo::{
    self, compute_dagcbor_cid, write_uvarint, CarHeader, CarLimits, MstEntry, MstNodeData,
    SignedAtprotoCommitV3Encode, UnsignedAtprotoCommitV3,
};
use labyrinth_protocol::DecodedMultikey;

pub const MAX_CAR_ARCHIVE_BYTES: usize = atproto_repo::CLIENT_CAR_MAX_ARCHIVE_BYTES;
pub const MAX_CAR_HEADER_BYTES: usize = atproto_repo::DEFAULT_CAR_HEADER_MAX_BYTES;
pub const MAX_CAR_SECTIONS: usize = atproto_repo::CLIENT_CAR_MAX_BLOCKS;
const MST_MAX_DEPTH: usize = atproto_repo::MST_MAX_DEPTH;

fn space_verifying_key_to_multikey(key: &SpaceVerifyingKey) -> Result<DecodedMultikey, String> {
    match key {
        SpaceVerifyingKey::P256(vk) => {
            let bytes: [u8; 33] = vk
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .map_err(|_| "invalid compressed P-256 public key length".to_owned())?;
            Ok(DecodedMultikey::P256(bytes))
        }
        SpaceVerifyingKey::K256(vk) => {
            let bytes: [u8; 33] = vk
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .map_err(|_| "invalid compressed secp256k1 public key length".to_owned())?;
            Ok(DecodedMultikey::Secp256k1(bytes))
        }
    }
}

fn sign_space_key_raw(signing_key: &SpaceSigningKey, signing_input: &[u8]) -> Vec<u8> {
    match signing_key {
        SpaceSigningKey::P256 { signing_key, .. } => {
            use p256_spaces::ecdsa::signature::Signer as _;
            let sig: p256_spaces::ecdsa::Signature = signing_key.sign(signing_input);
            sig.normalize_s().to_bytes().to_vec()
        }
        SpaceSigningKey::K256 { signing_key, .. } => {
            let (sig, _) = signing_key.sign_recoverable(signing_input);
            sig.normalize_s().to_bytes().to_vec()
        }
    }
}

pub fn verify_canonical_dagcbor(bytes: &[u8]) -> Result<(), String> {
    atproto_repo::verify_canonical_dagcbor(bytes).map_err(|e| e.to_string())
}

pub use labyrinth_protocol::atproto_repo::is_valid_tid;

pub fn parse_verified_car_v1(car_bytes: &[u8]) -> Result<(Cid, HashMap<Cid, Vec<u8>>), String> {
    atproto_repo::parse_verified_car_v1(car_bytes, CarLimits::CLIENT).map_err(|e| e.to_string())
}

pub fn verify_atproto_v3_commit_with_rev(
    commit_bytes: &[u8],
    expected_did: &str,
    atproto_key: &SpaceVerifyingKey,
) -> Result<(Cid, String), String> {
    let multikey = space_verifying_key_to_multikey(atproto_key)?;
    atproto_repo::verify_atproto_v3_commit_with_rev(commit_bytes, expected_did, &multikey)
        .map_err(|e| e.to_string())
}

pub fn verify_atproto_v3_commit(
    commit_bytes: &[u8],
    expected_did: &str,
    atproto_key: &SpaceVerifyingKey,
) -> Result<Cid, String> {
    verify_atproto_v3_commit_with_rev(commit_bytes, expected_did, atproto_key)
        .map(|(mst_root_cid, _)| mst_root_cid)
}

/// Enumerate every revocation key under the signed commit identified by the
/// authoritative PDS head. Each intersecting subtree must be present, even
/// when no records are found. Numeric rev equality without CID equality
/// cannot authenticate the same repository revision.
pub fn verify_revocation_inventory(
    car: &[u8],
    did: &str,
    head_cid: &str,
    head_rev: &str,
    key: &SpaceVerifyingKey,
) -> Result<Vec<(String, String)>, String> {
    let (root, blocks) = parse_verified_car_v1(car)?;
    let mut inventory = RevocationInventory::new(did, head_cid, head_rev, key)?;
    if root != inventory.head {
        return Err("snapshot does not match current head".into());
    }
    while let Some(cid) = inventory.expected() {
        inventory.consume(
            cid,
            blocks
                .get(&cid)
                .ok_or("missing revocation inventory subtree")?,
        )?;
    }
    inventory.finish()
}

type InventorySubtree = (Cid, Option<Vec<u8>>, Option<Vec<u8>>, usize);

/// Verify a collection range by fetching its signed head and only the MST blocks that overlap it.
/// Other collections and record payloads do not count against the proof budget.
pub struct RevocationInventory {
    did: String,
    head: Cid,
    rev: String,
    key: SpaceVerifyingKey,
    awaiting_commit: bool,
    failed: bool,
    pending: Vec<InventorySubtree>,
    visited: HashSet<Cid>,
    entries: Vec<(String, String)>,
    bytes: usize,
    /// Verified blocks offered before the walk reached them.
    held: HashMap<Cid, Vec<u8>>,
    held_bytes: usize,
}

impl RevocationInventory {
    pub fn new(
        did: &str,
        head_cid: &str,
        head_rev: &str,
        key: &SpaceVerifyingKey,
    ) -> Result<Self, String> {
        let head: Cid = head_cid
            .parse()
            .map_err(|_| "invalid repository head CID")?;
        if head.to_string() != head_cid || !is_valid_tid(head_rev) {
            return Err("invalid repository head".into());
        }
        Ok(Self {
            did: did.to_owned(),
            head,
            rev: head_rev.to_owned(),
            key: key.clone(),
            awaiting_commit: true,
            failed: false,
            pending: vec![],
            visited: HashSet::new(),
            entries: vec![],
            bytes: 0,
            held: HashMap::new(),
            held_bytes: 0,
        })
    }

    fn expected(&self) -> Option<Cid> {
        if self.awaiting_commit {
            Some(self.head)
        } else {
            self.pending.last().map(|item| item.0)
        }
    }

    pub fn next_block(&self) -> Option<String> {
        self.expected().map(|cid| cid.to_string())
    }

    /// Every block the walk is waiting for and does not hold yet: the signed commit first,
    /// then all subtrees found so far that overlap the revocation range. Asking for them
    /// together costs one request per tree level instead of one per block.
    pub fn wanted_blocks(&self) -> Vec<String> {
        let waiting: Vec<Cid> = if self.awaiting_commit {
            vec![self.head]
        } else {
            self.pending.iter().rev().map(|item| item.0).collect()
        };
        waiting
            .into_iter()
            .filter(|cid| !self.held.contains_key(cid))
            .map(|cid| cid.to_string())
            .collect()
    }

    /// Accept the rootless CAR returned by getBlocks for any of [`Self::wanted_blocks`],
    /// then walk as far as the held blocks allow. Returns how many blocks the walk used.
    pub fn ingest_blocks(&mut self, car: &[u8]) -> Result<usize, String> {
        let blocks = atproto_repo::parse_verified_car_v1_rootless(car, CarLimits::CLIENT)
            .map_err(|e| e.to_string())?;
        self.offer(blocks)
    }

    /// Offer blocks whose bytes already match their identifiers, such as those of a record
    /// proof under the same commit. Blocks the walk never reaches are ignored; every block
    /// it uses is checked exactly as one fetched on its own.
    pub fn offer(&mut self, blocks: HashMap<Cid, Vec<u8>>) -> Result<usize, String> {
        if self.failed {
            return Err("inventory verification has failed".into());
        }
        self.failed = true;
        for (cid, raw) in blocks {
            if self.visited.contains(&cid) || self.held.contains_key(&cid) {
                continue;
            }
            self.held_bytes = self
                .held_bytes
                .checked_add(raw.len())
                .ok_or("overflow in repository inventory")?;
            if self.held_bytes > MAX_CAR_ARCHIVE_BYTES || self.held.len() >= MAX_CAR_SECTIONS {
                return Err("repository inventory too large".into());
            }
            self.held.insert(cid, raw);
        }
        let mut used = 0;
        while let Some(cid) = self.expected() {
            let Some(raw) = self.held.remove(&cid) else {
                break;
            };
            self.consume(cid, &raw)?;
            used += 1;
        }
        self.failed = false;
        Ok(used)
    }

    /// Accept the rootless CAR returned by getBlocks for exactly the requested identifier.
    pub fn ingest(&mut self, car: &[u8]) -> Result<(), String> {
        if self.failed {
            return Err("inventory verification has failed".into());
        }
        self.failed = true;
        let expected = self
            .expected()
            .ok_or("unexpected block after complete inventory")?;
        let blocks = atproto_repo::parse_verified_car_v1_rootless(car, CarLimits::CLIENT)
            .map_err(|e| e.to_string())?;
        if blocks.len() != 1 {
            return Err("expected one requested repository block".into());
        }
        self.consume(
            expected,
            blocks
                .get(&expected)
                .ok_or("missing requested repository block")?,
        )?;
        self.failed = false;
        Ok(())
    }

    fn consume(&mut self, cid: Cid, raw: &[u8]) -> Result<(), String> {
        self.bytes = self
            .bytes
            .checked_add(raw.len())
            .ok_or("overflow in repository inventory")?;
        if self.bytes > MAX_CAR_ARCHIVE_BYTES
            || self.visited.len() >= MAX_CAR_SECTIONS
            || !self.visited.insert(cid)
        {
            return Err("repository inventory too large or contains a repeated subtree".into());
        }
        if self.awaiting_commit {
            let (tree_root, rev) = verify_atproto_v3_commit_with_rev(raw, &self.did, &self.key)?;
            if rev != self.rev {
                return Err("repository snapshot does not match current revision".into());
            }
            self.awaiting_commit = false;
            self.pending.push((tree_root, None, None, 0));
            return Ok(());
        }
        let (_, lo, hi, depth) = self.pending.pop().ok_or("unexpected inventory node")?;
        if depth > MST_MAX_DEPTH {
            return Err("inventory tree exceeds depth bound".into());
        }
        const PREFIX: &[u8] = b"blue.catbird.chat.deviceRevocation/";
        // '/' + 1 encloses exactly the keys with this collection prefix.
        const END: &[u8] = b"blue.catbird.chat.deviceRevocation0";
        let node = atproto_repo::decode_mst_node(raw).map_err(|e| e.to_string())?;
        let keys = atproto_repo::bounded_mst_keys(&node, lo.as_deref(), hi.as_deref())
            .map_err(|e| e.to_string())?;
        let children = std::iter::once(node.l).chain(node.e.iter().map(|entry| entry.t));
        for (idx, child) in children.enumerate() {
            let left = idx.checked_sub(1).and_then(|i| keys.get(i)).or(lo.as_ref());
            let right = keys.get(idx).or(hi.as_ref());
            if let Some(child) = child {
                if left.is_none_or(|k| k.as_slice() < END)
                    && right.is_none_or(|k| k.as_slice() > PREFIX)
                {
                    self.pending
                        .push((child, left.cloned(), right.cloned(), depth + 1));
                }
            }
        }
        for (path, entry) in keys.iter().zip(&node.e) {
            if let Some(raw_key) = path.strip_prefix(PREFIX) {
                let rkey = std::str::from_utf8(raw_key).map_err(|_| "invalid revocation key")?;
                if rkey.is_empty() || rkey.contains('/') {
                    return Err("invalid revocation key".into());
                }
                self.entries.push((rkey.to_owned(), entry.v.to_string()));
            }
        }

        Ok(())
    }

    pub fn finish(mut self) -> Result<Vec<(String, String)>, String> {
        if self.failed || self.expected().is_some() {
            return Err("incomplete repository inventory".into());
        }
        self.entries.sort_unstable();
        Ok(self.entries)
    }
}

/// Verify the same record under today's repository key after a signing-key rotation.
/// The historical CAR supplies only a content identifier. Authority comes from
/// a fresh, independently fetched and signature-verified proof of identical bytes.
pub fn verify_reanchored_record(
    historical_car: &[u8],
    current_car: &[u8],
    did: &str,
    collection: &str,
    rkey: &str,
    current_key: &SpaceVerifyingKey,
) -> Result<String, String> {
    let (current, rev) =
        verify_car_record_proof_with_rev(current_car, did, collection, rkey, current_key)?;
    let (cid, _) = current.ok_or("current repository excludes the historical record")?;
    let (root, blocks) = parse_verified_car_v1(historical_car)?;
    let (old_data, _) = atproto_repo::parse_unverified_atproto_v3_commit(&blocks[&root], did)
        .map_err(|e| e.to_string())?;
    let path = format!("{collection}/{rkey}");
    let old_cid = atproto_repo::walk_mst_proof(&blocks, old_data, path.as_bytes())
        .map_err(|e| e.to_string())?;
    if old_cid != Some(cid) || !blocks.contains_key(&cid) {
        return Err("current repository record differs from historical proof".into());
    }
    Ok(rev)
}

/// Verify a CARv1 repository proof (`com.atproto.sync.getRecord`) against `atproto_key`,
/// returning both the inclusion/exclusion result and the signed commit `rev` TID.
pub fn verify_car_record_proof_with_rev(
    car_bytes: &[u8],
    expected_did: &str,
    collection: &str,
    rkey: &str,
    atproto_key: &SpaceVerifyingKey,
) -> Result<(Option<(Cid, Vec<u8>)>, String), String> {
    let (root_cid, mut blocks) = parse_verified_car_v1(car_bytes)?;
    let commit_bytes = blocks
        .get(&root_cid)
        .ok_or_else(|| "missing root commit block".to_owned())?;
    let (mst_root_cid, commit_rev) =
        verify_atproto_v3_commit_with_rev(commit_bytes, expected_did, atproto_key)?;
    let mst_key = format!("{collection}/{rkey}");
    let Some(record_cid) = atproto_repo::walk_mst_proof(&blocks, mst_root_cid, mst_key.as_bytes())
        .map_err(|e| e.to_string())?
    else {
        return Ok((None, commit_rev));
    };
    let record_bytes = blocks
        .remove(&record_cid)
        .ok_or_else(|| "MST included record CID but CAR omitted record block".to_owned())?;
    Ok((Some((record_cid, record_bytes)), commit_rev))
}

/// Verify a CARv1 repository proof (`com.atproto.sync.getRecord`) against `atproto_key`.
///
/// Returns `Ok(Some((record_cid, canonical_record_dagcbor)))` on verified inclusion, or
/// `Ok(None)` on verified MST exclusion.
pub fn verify_car_record_proof(
    car_bytes: &[u8],
    expected_did: &str,
    collection: &str,
    rkey: &str,
    atproto_key: &SpaceVerifyingKey,
) -> Result<Option<(Cid, Vec<u8>)>, String> {
    verify_car_record_proof_with_rev(car_bytes, expected_did, collection, rkey, atproto_key)
        .map(|(proved, _)| proved)
}

/// Encode an ATProto JSON record value to canonical DAG-CBOR via
/// [`labyrinth_protocol::atproto_repo::atproto_json_to_canonical_dagcbor`]
/// and compute its CIDv1 (`0x71`, SHA-256).
pub fn encode_atproto_json_record_dagcbor(
    value: &serde_json::Value,
) -> Result<(Cid, Vec<u8>), String> {
    let dagcbor =
        atproto_repo::atproto_json_to_canonical_dagcbor(value).map_err(|e| e.to_string())?;
    verify_canonical_dagcbor(&dagcbor)?;
    Ok((compute_dagcbor_cid(&dagcbor), dagcbor))
}

/// Verify that `car_bytes` proves inclusion of `(collection, rkey)` in `expected_did`'s repository
/// under `atproto_key`, that the proved record matches `expected_value_json` (and optional `expected_cid`),
/// and return `(proved_cid, signed_commit_rev)`.
pub fn verify_car_record_json_match_with_rev(
    car_bytes: &[u8],
    expected_did: &str,
    collection: &str,
    rkey: &str,
    expected_cid: Option<&str>,
    expected_value_json: &serde_json::Value,
    atproto_key: &SpaceVerifyingKey,
) -> Result<(Cid, String), String> {
    let (proved_opt, commit_rev) =
        verify_car_record_proof_with_rev(car_bytes, expected_did, collection, rkey, atproto_key)?;
    let (proved_cid, proved_dagcbor) = proved_opt
        .ok_or_else(|| format!("CARv1 proof excluded {collection}/{rkey} for {expected_did}"))?;
    let (expected_calc_cid, expected_dagcbor) =
        encode_atproto_json_record_dagcbor(expected_value_json)?;
    if proved_cid != expected_calc_cid || proved_dagcbor != expected_dagcbor {
        return Err("CARv1 proved record bytes disagree with returned JSON value".to_owned());
    }
    if let Some(cid_str) = expected_cid {
        let parsed_expected =
            Cid::try_from(cid_str).map_err(|_| "invalid expected record CID".to_owned())?;
        if parsed_expected != proved_cid {
            return Err("returned record CID disagrees with CARv1 proved CID".to_owned());
        }
    }
    Ok((proved_cid, commit_rev))
}

/// Verify that `car_bytes` proves inclusion of `(collection, rkey)` in `expected_did`'s repository
/// under `atproto_key`, and that the proved record matches `expected_value_json` (and optional `expected_cid`).
pub fn verify_car_record_json_match(
    car_bytes: &[u8],
    expected_did: &str,
    collection: &str,
    rkey: &str,
    expected_cid: Option<&str>,
    expected_value_json: &serde_json::Value,
    atproto_key: &SpaceVerifyingKey,
) -> Result<Cid, String> {
    verify_car_record_json_match_with_rev(
        car_bytes,
        expected_did,
        collection,
        rkey,
        expected_cid,
        expected_value_json,
        atproto_key,
    )
    .map(|(cid, _)| cid)
}

/// Persist and enforce a monotonic signed commit `rev` floor per target DID so a stale
/// repository snapshot cannot replay retired records below the highest verified commit revision.
#[cfg(not(target_arch = "wasm32"))]
pub fn observe_pds_repo_rev_floor(
    db: &crate::storage::MlsAccountDb,
    did: &str,
    rev: &str,
    now_ms: i64,
) -> Result<(), String> {
    if !is_valid_tid(rev) {
        return Err(format!("invalid ATProto commit rev TID `{rev}`"));
    }
    let meta_key = format!("pds_repo_rev_floor:{did}");
    if let Some(existing) = db
        .read_tx(|tx| tx.get_account_meta(&meta_key))
        .map_err(|e| e.to_string())?
    {
        if !is_valid_tid(&existing) {
            return Err(crate::error::MLSError::Cryptography(format!(
                "corrupt pinned repository commit rev floor for `{did}`"
            ))
            .to_string());
        }
        if rev < existing.as_str() {
            return Err(crate::error::MLSError::Cryptography(format!(
                "ATProto commit rev rolled back for `{did}`: `{rev}` < `{existing}`"
            ))
            .to_string());
        }
        if rev == existing.as_str() {
            return Ok(());
        }
    }
    db.write_tx(|tx| {
        if let Some(existing) = tx.get_account_meta(&meta_key)? {
            if !is_valid_tid(&existing) {
                return Err(crate::error::MLSError::Cryptography(format!(
                    "corrupt pinned repository commit rev floor for `{did}`"
                )));
            }
            if rev < existing.as_str() {
                return Err(crate::error::MLSError::Cryptography(format!(
                    "ATProto commit rev rolled back for `{did}`: `{rev}` < `{existing}`"
                )));
            }
            if rev > existing.as_str() {
                tx.put_account_meta(&meta_key, rev, now_ms)?;
            }
        } else {
            tx.put_account_meta(&meta_key, rev, now_ms)?;
        }
        Ok(())
    })
    .map_err(|e| e.to_string())
}

/// Build a canonical single-branch CARv1 inclusion (or empty-MST exclusion) proof signed by `signing_key`.
pub fn build_repo_proof_car_v1(
    did: &str,
    rev: &str,
    records: &[(String, Vec<u8>)],
    signing_key: &SpaceSigningKey,
) -> Result<(Cid, Vec<u8>), String> {
    if !is_valid_tid(rev) {
        return Err("invalid TID for repo proof commit".to_owned());
    }
    let mut sorted: Vec<(String, Cid, Vec<u8>)> = Vec::with_capacity(records.len());
    for (path, dagcbor) in records {
        verify_canonical_dagcbor(dagcbor)?;
        sorted.push((path.clone(), compute_dagcbor_cid(dagcbor), dagcbor.clone()));
    }
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    if sorted.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err("duplicate MST path in repo proof builder".to_owned());
    }

    let mut mst_entries = Vec::with_capacity(sorted.len());
    let mut prev: Option<&[u8]> = None;
    for (path, cid, _) in &sorted {
        let bytes = path.as_bytes();
        let prefix = match prev {
            None => 0,
            Some(p) => p
                .iter()
                .zip(bytes.iter())
                .take_while(|(a, b)| a == b)
                .count(),
        };
        mst_entries.push(MstEntry {
            p: prefix,
            k: bytes[prefix..].to_vec(),
            v: *cid,
            t: None,
        });
        prev = Some(bytes);
    }
    let mst_node = MstNodeData {
        l: None,
        e: mst_entries,
    };
    let mst_bytes =
        serde_ipld_dagcbor::to_vec(&mst_node).map_err(|e| format!("encode MST node: {e}"))?;
    let mst_cid = compute_dagcbor_cid(&mst_bytes);

    let unsigned = UnsignedAtprotoCommitV3 {
        did,
        version: 3,
        data: mst_cid,
        rev,
        prev: None,
    };
    let unsigned_bytes = serde_ipld_dagcbor::to_vec(&unsigned)
        .map_err(|e| format!("encode unsigned commit: {e}"))?;
    let sig = sign_space_key_raw(signing_key, &unsigned_bytes);
    let signed = SignedAtprotoCommitV3Encode {
        did,
        version: 3,
        data: mst_cid,
        rev,
        prev: None,
        sig: &sig,
    };
    let commit_bytes =
        serde_ipld_dagcbor::to_vec(&signed).map_err(|e| format!("encode signed commit: {e}"))?;
    let commit_cid = compute_dagcbor_cid(&commit_bytes);

    let header = CarHeader {
        version: 1,
        roots: vec![commit_cid],
    };
    let header_bytes =
        serde_ipld_dagcbor::to_vec(&header).map_err(|e| format!("encode CAR header: {e}"))?;

    let mut out = Vec::new();
    write_uvarint(&mut out, header_bytes.len() as u64);
    out.extend_from_slice(&header_bytes);

    let mut written = HashSet::new();
    let mut write_block = |cid: &Cid, data: &[u8]| {
        if !written.insert(*cid) {
            return;
        }
        let cid_bytes = cid.to_bytes();
        write_uvarint(&mut out, (cid_bytes.len() + data.len()) as u64);
        out.extend_from_slice(&cid_bytes);
        out.extend_from_slice(data);
    };
    write_block(&commit_cid, &commit_bytes);
    write_block(&mst_cid, &mst_bytes);
    for (_, cid, data) in &sorted {
        write_block(cid, data);
    }
    Ok((commit_cid, out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn block_response(cid: Cid, block: &[u8]) -> Vec<u8> {
        let header = serde_ipld_dagcbor::to_vec(&CarHeader {
            version: 1,
            roots: vec![],
        })
        .unwrap();
        let mut response = vec![];
        write_uvarint(&mut response, header.len() as u64);
        response.extend(header);
        let cid_bytes = cid.to_bytes();
        write_uvarint(&mut response, (cid_bytes.len() + block.len()) as u64);
        response.extend(cid_bytes);
        response.extend(block);
        response
    }

    #[test]
    fn range_inventory_requests_every_intersecting_subtree_and_skips_its_neighbors() {
        let did = "did:plc:inventory";
        let rev = "3lb2zzzzzzzzz";
        let signer = SpaceSigningKey::random_p256();
        let omitted = compute_dagcbor_cid(&[0]);
        let record = compute_dagcbor_cid(&[1]);
        let entry = |path: &str, child| MstEntry {
            p: 0,
            k: path.as_bytes().to_vec(),
            v: record,
            t: child,
        };
        let leaf = serde_ipld_dagcbor::to_vec(&MstNodeData {
            l: None,
            e: vec![entry("blue.catbird.chat.deviceRevocation/first", None)],
        })
        .unwrap();
        let leaf_cid = compute_dagcbor_cid(&leaf);
        let tree = serde_ipld_dagcbor::to_vec(&MstNodeData {
            l: Some(omitted),
            e: vec![
                entry("app.bsky.feed.post/before", Some(leaf_cid)),
                entry("com.atproto.test/after", Some(omitted)),
            ],
        })
        .unwrap();
        let data = compute_dagcbor_cid(&tree);
        let unsigned = UnsignedAtprotoCommitV3 {
            did,
            version: 3,
            data,
            rev,
            prev: None,
        };
        let signature =
            sign_space_key_raw(&signer, &serde_ipld_dagcbor::to_vec(&unsigned).unwrap());
        let commit = serde_ipld_dagcbor::to_vec(&SignedAtprotoCommitV3Encode {
            did,
            version: 3,
            data,
            rev,
            prev: None,
            sig: &signature,
        })
        .unwrap();
        let head = compute_dagcbor_cid(&commit);
        let build = || {
            let mut inventory =
                RevocationInventory::new(did, &head.to_string(), rev, &signer.verifying_key())
                    .unwrap();
            inventory.ingest(&block_response(head, &commit)).unwrap();
            assert_eq!(inventory.next_block(), Some(data.to_string()));
            inventory.ingest(&block_response(data, &tree)).unwrap();
            assert_eq!(inventory.next_block(), Some(leaf_cid.to_string()));
            inventory
        };
        assert!(
            build().finish().is_err(),
            "the in-range child must be fetched"
        );
        let mut complete = build();
        complete.ingest(&block_response(leaf_cid, &leaf)).unwrap();
        assert_eq!(
            complete.finish().unwrap(),
            vec![("first".into(), record.to_string())]
        );
    }

    #[test]
    fn inventory_requires_current_signed_head_and_covers_empty_collections() {
        let did = "did:plc:inventory";
        let rev = "3lb2zzzzzzzzz";
        let key = SpaceSigningKey::random_p256();
        let (record, bytes) = encode_atproto_json_record_dagcbor(&json!({"value": "one"})).unwrap();
        let (root, car) = build_repo_proof_car_v1(did, rev, &[], &key).unwrap();
        let verify = |car: &[u8], head: &Cid| {
            verify_revocation_inventory(car, did, &head.to_string(), rev, &key.verifying_key())
        };
        assert!(verify(&car, &root).unwrap().is_empty());
        let (filled, snapshot) = build_repo_proof_car_v1(
            did,
            rev,
            &[(
                "blue.catbird.chat.deviceRevocation/device".into(),
                bytes.clone(),
            )],
            &key,
        )
        .unwrap();
        assert_eq!(
            verify(&snapshot, &filled).unwrap(),
            vec![("device".into(), record.to_string())]
        );
        assert!(verify(&car, &filled).is_err());
        let (root_block, mut blocks) = parse_verified_car_v1(&snapshot).unwrap();
        let mut partial =
            RevocationInventory::new(did, &filled.to_string(), rev, &key.verifying_key()).unwrap();
        let mut count = 0;
        while let Some(requested) = partial.next_block() {
            let cid: Cid = requested.parse().unwrap();
            let block = &blocks[&cid];
            partial.ingest(&block_response(cid, block)).unwrap();
            count += 1;
        }
        assert_eq!(
            count, 2,
            "only head and MST node fetched, never record payloads"
        );
        assert_eq!(
            partial.finish().unwrap(),
            verify(&snapshot, &filled).unwrap()
        );
        let mut seeded =
            RevocationInventory::new(did, &filled.to_string(), rev, &key.verifying_key()).unwrap();
        assert_eq!(seeded.wanted_blocks(), vec![filled.to_string()]);
        assert_eq!(seeded.offer(blocks.clone()).unwrap(), 2);
        assert!(seeded.wanted_blocks().is_empty());
        assert_eq!(
            seeded.finish().unwrap(),
            verify(&snapshot, &filled).unwrap()
        );
        let commit = blocks.remove(&root_block).unwrap();
        let mut header_only = Vec::new();
        let header = serde_ipld_dagcbor::to_vec(&CarHeader {
            version: 1,
            roots: vec![root_block],
        })
        .unwrap();
        write_uvarint(&mut header_only, header.len() as u64);
        header_only.extend(header);
        let cid_bytes = root_block.to_bytes();
        write_uvarint(&mut header_only, (cid_bytes.len() + commit.len()) as u64);
        header_only.extend(cid_bytes);
        header_only.extend(commit);
        assert!(verify(&header_only, &root_block).is_err());
        let next = SpaceSigningKey::random_p256();
        let (_, reanchored) = build_repo_proof_car_v1(
            did,
            rev,
            &[("blue.catbird.chat.deviceRevocation/device".into(), bytes)],
            &next,
        )
        .unwrap();
        assert_eq!(
            verify_reanchored_record(
                &snapshot,
                &reanchored,
                did,
                "blue.catbird.chat.deviceRevocation",
                "device",
                &next.verifying_key()
            )
            .unwrap(),
            rev
        );
        assert!(verify_reanchored_record(
            &snapshot,
            &car,
            did,
            "blue.catbird.chat.deviceRevocation",
            "device",
            &key.verifying_key()
        )
        .is_err());
    }

    #[test]
    fn car_v1_inclusion_and_exclusion_proofs_verify_and_reject_tampering() {
        let did = "did:plc:proofpeer000000000000000";
        let rev = "3lb2zzzzzzzzz";
        let signing_key = SpaceSigningKey::random_p256();
        let verifying_key = signing_key.verifying_key();
        let wrong_key = SpaceSigningKey::random_p256().verifying_key();

        let record_json = json!({
            "$type": "blue.catbird.chat.device",
            "deviceId": "11111111-1111-4111-8111-111111111111",
            "signingPublicKey": { "$bytes": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
            "createdAt": "2026-11-12T00:00:00.000Z",
        });
        let (record_cid, record_cbor) = encode_atproto_json_record_dagcbor(&record_json).unwrap();
        let (_, car) = build_repo_proof_car_v1(
            did,
            rev,
            &[(
                "blue.catbird.chat.device/11111111-1111-4111-8111-111111111111".into(),
                record_cbor,
            )],
            &signing_key,
        )
        .unwrap();

        let verified = verify_car_record_json_match(
            &car,
            did,
            "blue.catbird.chat.device",
            "11111111-1111-4111-8111-111111111111",
            Some(&record_cid.to_string()),
            &record_json,
            &verifying_key,
        )
        .unwrap();
        assert_eq!(verified, record_cid);

        // Verified MST exclusion for an absent rkey returns Ok(None).
        let excluded = verify_car_record_proof(
            &car,
            did,
            "blue.catbird.chat.device",
            "22222222-2222-4222-8222-222222222222",
            &verifying_key,
        )
        .unwrap();
        assert!(excluded.is_none());

        // Wrong #atproto key fails closed.
        assert!(verify_car_record_proof(
            &car,
            did,
            "blue.catbird.chat.device",
            "11111111-1111-4111-8111-111111111111",
            &wrong_key,
        )
        .is_err());

        // Substituted JSON value fails closed even if the CAR itself is valid.
        let tampered_json = json!({
            "$type": "blue.catbird.chat.device",
            "deviceId": "11111111-1111-4111-8111-111111111111",
            "signingPublicKey": { "$bytes": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" },
            "createdAt": "2026-11-12T00:00:00.000Z",
        });
        assert!(verify_car_record_json_match(
            &car,
            did,
            "blue.catbird.chat.device",
            "11111111-1111-4111-8111-111111111111",
            Some(&record_cid.to_string()),
            &tampered_json,
            &verifying_key,
        )
        .is_err());

        // Truncated / malformed varint CAR fails without panicking.
        assert!(parse_verified_car_v1(&[]).is_err());
        assert!(parse_verified_car_v1(&[0xff; 12]).is_err());
        assert!(parse_verified_car_v1(&car[..car.len() - 3]).is_err());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn car_v1_commit_rev_is_extracted_and_monotonic_floor_rejects_rollback() {
        let did = "did:plc:proofpeer222222222222222";
        let signing_key = SpaceSigningKey::random_p256();
        let verifying_key = signing_key.verifying_key();
        let record_json = json!({
            "$type": "blue.catbird.chat.device",
            "deviceId": "11111111-1111-4111-8111-111111111111",
            "signingPublicKey": { "$bytes": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
            "createdAt": "2026-11-12T00:00:00.000Z",
        });
        let (record_cid, record_cbor) = encode_atproto_json_record_dagcbor(&record_json).unwrap();
        let entries = [(
            "blue.catbird.chat.device/11111111-1111-4111-8111-111111111111".into(),
            record_cbor,
        )];
        let (_, car_v1) =
            build_repo_proof_car_v1(did, "3lb2zzzzzzzzd", &entries, &signing_key).unwrap();
        let (_, car_v2) =
            build_repo_proof_car_v1(did, "3lb2zzzzzzzzf", &entries, &signing_key).unwrap();
        let (_, car_old) =
            build_repo_proof_car_v1(did, "3lb2zzzzzzzzb", &entries, &signing_key).unwrap();

        let (cid1, rev1) = verify_car_record_json_match_with_rev(
            &car_v1,
            did,
            "blue.catbird.chat.device",
            "11111111-1111-4111-8111-111111111111",
            Some(&record_cid.to_string()),
            &record_json,
            &verifying_key,
        )
        .unwrap();
        assert_eq!(cid1, record_cid);
        assert_eq!(rev1, "3lb2zzzzzzzzd");

        let db = crate::storage::MlsAccountDb::open_in_memory_for_test().unwrap();
        observe_pds_repo_rev_floor(&db, did, &rev1, 1000).unwrap();
        // Equal revision from the same commit snapshot remains valid.
        observe_pds_repo_rev_floor(&db, did, &rev1, 1001).unwrap();

        // Higher revision advances the pinned floor.
        let (_, rev2) = verify_car_record_json_match_with_rev(
            &car_v2,
            did,
            "blue.catbird.chat.device",
            "11111111-1111-4111-8111-111111111111",
            Some(&record_cid.to_string()),
            &record_json,
            &verifying_key,
        )
        .unwrap();
        assert_eq!(rev2, "3lb2zzzzzzzzf");
        observe_pds_repo_rev_floor(&db, did, &rev2, 1002).unwrap();

        // Stale CARv1 proof signed at an older commit rev is rejected by the monotonic floor.
        let (_, rev_old) = verify_car_record_json_match_with_rev(
            &car_old,
            did,
            "blue.catbird.chat.device",
            "11111111-1111-4111-8111-111111111111",
            Some(&record_cid.to_string()),
            &record_json,
            &verifying_key,
        )
        .unwrap();
        assert_eq!(rev_old, "3lb2zzzzzzzzb");
        assert!(observe_pds_repo_rev_floor(&db, did, &rev_old, 1003).is_err());
        assert!(observe_pds_repo_rev_floor(&db, did, "~~~~", 1004).is_err());
    }
}
