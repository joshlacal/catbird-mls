//! The six invite-link and join-request signing domains, pinned against server
//! bytes.
//!
//! Invite links added six signed-mutation kinds after the eleven-case fixture
//! was cut. mls-ds keeps their vectors in a sibling fixture rather than
//! extending the eleven, which clients vendor verbatim. This module runs those
//! six through the same byte-level checks as [`super::domain_vector_tests`]:
//! the domain constant, the canonical projection, the transcript and request
//! digest, the server's signature over the locally rebuilt transcript, and a
//! declared one-field mutation that must break it.
//!
//! What a case pins is the signing preimage of the signed body. It does not pin
//! a control-entry fingerprint, and `linkProofSignature` is fixed filler: the
//! link proof has its own domain and is not covered here. A vector that fails
//! against this encoder is a finding to report, never a vector to adjust.

use super::domain_vector_tests::*;
use super::*;
use serde_json::Value;
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("vectors/mls_ds_invite_link_signing_vectors.json");
const LEXICON: &str = include_str!("vectors/blue.catbird.chat.defs.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vendored invite-link signing vectors must parse")
}

fn invite_cases() -> Vec<Value> {
    vectors()["cases"]
        .as_array()
        .expect("the fixture carries a case array")
        .clone()
}

const fn is_invite_link_kind(kind: SignedMutationKind) -> bool {
    matches!(
        kind,
        SignedMutationKind::InviteLinkCreate
            | SignedMutationKind::InviteLinkRevoke
            | SignedMutationKind::InviteLinkRedemption
            | SignedMutationKind::JoinRequestApprove
            | SignedMutationKind::JoinRequestReject
            | SignedMutationKind::JoinRequestWithdraw
    )
}

fn domains_of(cases: &[Value]) -> Vec<String> {
    cases
        .iter()
        .map(|case| case["signingDomain"].as_str().unwrap().to_owned())
        .collect()
}

// ---- the byte-level checks ---------------------------------------------------

#[test]
fn each_invite_link_case_declares_the_domain_this_crate_holds_for_its_kind() {
    assert_each_case_declares_its_kinds_domain(&invite_cases());
}

#[test]
fn the_projection_reproduces_every_invite_link_transcript_and_digest() {
    assert_projection_reproduces_transcript_and_digest(&invite_cases());
}

#[test]
fn the_servers_signature_verifies_over_every_rebuilt_invite_link_transcript() {
    assert_signature_verifies_over_rebuilt_transcript(&invite_cases());
}

#[test]
fn each_invite_link_mutation_moves_the_transcript_and_breaks_the_signature() {
    assert_mutation_moves_transcript_and_breaks_signature(&invite_cases());
}

#[test]
fn the_lexicon_projection_agrees_with_every_invite_link_uuid_byte_path() {
    assert_uuid_byte_paths_agree(&invite_cases());
}

// ---- accounting for this fixture ---------------------------------------------

#[test]
fn the_six_cases_are_exactly_the_invite_link_and_join_request_kinds() {
    let expected: Vec<&str> = SignedMutationKind::ALL
        .iter()
        .copied()
        .filter(|kind| is_invite_link_kind(*kind))
        .map(|kind| kind.body_name())
        .collect();
    let actual: Vec<String> = invite_cases()
        .iter()
        .map(|case| case["bodyName"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(actual, expected, "one case per kind, in enum order");
    assert_eq!(
        actual,
        [
            "inviteLinkCreateBody",
            "inviteLinkRevokeBody",
            "inviteLinkRedemptionBody",
            "joinRequestApproveBody",
            "joinRequestRejectBody",
            "joinRequestWithdrawBody",
        ]
    );
}

#[test]
fn invite_link_domains_are_disjoint_from_every_other_vendored_fixture() {
    let invite = domains_of(&invite_cases());
    let mut others = previously_pinned_domains();
    others.extend(domains_of(&cases()));
    for domain in &invite {
        assert!(
            !others.contains(domain),
            "{domain:?} is already pinned by another fixture"
        );
    }

    // Together the three fixtures pin every pre-Wave-2 signing domain the crate has;
    // BatchMembershipFulfillment (Phase 2) and SetWorkspaceBinding (Phase 4) are covered by
    // dedicated contract & roundtrip tests.
    let mut all = others;
    all.extend(invite);
    all.sort();
    all.dedup();
    assert_eq!(all.len() + 2, SignedMutationKind::ALL.len());
    for kind in SignedMutationKind::ALL {
        if matches!(
            kind,
            SignedMutationKind::BatchMembershipFulfillment
                | SignedMutationKind::SetWorkspaceBinding
        ) {
            continue;
        }
        assert!(
            all.iter().any(|domain| domain.as_bytes() == kind.domain()),
            "{} has no server vector",
            kind.body_name()
        );
    }
}

#[test]
fn invite_link_cases_sign_under_the_same_test_key_as_the_eleven() {
    let eleven = cases();
    let key = eleven[0]["publicKeyHex"].as_str().unwrap();
    assert!(eleven.iter().all(|case| case["publicKeyHex"] == key));
    let fixture = vectors();
    assert_eq!(fixture["publicKeyHex"], key);
    for case in invite_cases() {
        assert_eq!(case["publicKeyHex"], key, "{}", case["bodyName"]);
        assert_eq!(public_key(&case).len(), 32);
    }
}

#[test]
fn the_fixtures_lexicon_pin_is_the_vendored_lexicon() {
    // The server built these vectors against one lexicon; this crate projects
    // through the copy vendored beside them. A different copy would make an
    // agreement here meaningless.
    assert_eq!(
        vectors()["provenance"]["sourceLexiconSha256"],
        hex::encode(Sha256::digest(LEXICON.as_bytes()))
    );
}

#[test]
fn the_vendored_invite_link_vectors_are_actually_loaded() {
    // A positive control on the include: an empty or renamed fixture would make
    // every loop above pass vacuously.
    let vectors = vectors();
    assert_eq!(vectors["schemaVersion"], 1);
    assert_eq!(vectors["signatureAlgorithm"], "Ed25519");
    assert_eq!(invite_cases().len(), 6);
    assert!(VECTORS.len() > 10_000, "the fixture is not a stub");
}
