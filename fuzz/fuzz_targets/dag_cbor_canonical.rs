#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use petrel_core::{Did, Tid, Value};
use petrel_spaces::set_hash::compute_dagcbor_cid;
use petrel_spaces::star::{
    read_star_metadata, read_star_repo_authenticated, verify_json_value_for_dag_cbor,
    write_star_repo,
};
use petrel_spaces::SpaceRef;

const EXPECTED_SPACE: &str = "at:space/did:plc:alice/blue.catbird.partridge.mailbox/self";
const EXPECTED_REPO: &str = "did:plc:alice";
const MAX_ARCHIVE_BYTES: usize = 131_072;

fn expected_space() -> SpaceRef {
    SpaceRef::parse(EXPECTED_SPACE).expect("canonical expected space")
}

fn expected_repo() -> Did {
    Did::parse(EXPECTED_REPO).expect("expected repo did")
}

fn star_seed() -> &'static Vec<u8> {
    static SEED: OnceLock<Vec<u8>> = OnceLock::new();
    SEED.get_or_init(|| {
        let value = verify_json_value_for_dag_cbor(&serde_json::json!({
            "$type": "blue.catbird.partridge.epoch",
            "epochNumber": 1,
            "createdAt": "2026-11-13T00:00:00.000Z"
        }))
        .expect("encode seed record");
        let rev = Tid::parse("3lc2zzzzzzzzz").expect("seed rev");
        write_star_repo(
            &expected_space(),
            &expected_repo(),
            &rev,
            &[("blue.catbird.partridge.epoch/1", &value)],
        )
        .expect("write_star_repo")
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_ARCHIVE_BYTES {
        return;
    }

    // 1. Canonical DAG-CBOR decoding: every accepted frame must hash cleanly to a CID
    //    and decode deterministically without panicking.
    if let Ok(val) = serde_ipld_dagcbor::from_slice::<Value>(data) {
        if let (Ok(cid_a), Ok(cid_b)) = (compute_dagcbor_cid(&val), compute_dagcbor_cid(&val)) {
            assert_eq!(cid_a, cid_b);
        }
    }

    // 2. Arbitrary STAR repository archive metadata + full archive parsing.
    let space = expected_space();
    let repo = expected_repo();
    let _ = read_star_metadata(data);
    if let Ok(parsed) =
        read_star_repo_authenticated(data, &space, Some(&repo), None, None, MAX_ARCHIVE_BYTES)
    {
        let entries: Vec<(&str, &Value)> = parsed
            .records
            .iter()
            .map(|r| (r.path.as_str(), &r.value))
            .collect();
        let reencoded = write_star_repo(
            &parsed.metadata.space,
            &parsed.metadata.repo,
            &parsed.metadata.rev,
            &entries,
        )
        .expect("parsed STAR repo must re-serialize canonically");
        assert_eq!(reencoded.as_slice(), data);
    }

    // 3. Differential mutation over a valid STAR archive.
    if data.len() >= 3 {
        let base = star_seed();
        if !base.is_empty() {
            let mut mutated = base.clone();
            let off = usize::from(u16::from_be_bytes([data[0], data[1]])) % mutated.len();
            for (dst, &mask) in mutated[off..].iter_mut().zip(data[2..].iter()) {
                *dst ^= mask;
            }
            let _ = read_star_repo_authenticated(
                &mutated,
                &space,
                Some(&repo),
                None,
                None,
                MAX_ARCHIVE_BYTES,
            );
        }
    }
});
