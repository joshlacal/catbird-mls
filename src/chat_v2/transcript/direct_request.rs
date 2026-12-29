//! Strict protocol-two direct-request transcripts.
//!
//! Re-exported from [`catbird_chat_protocol::direct_request`] so client and
//! server share one canonical codec and version-2 `IntroductionEnvelope`.

pub use catbird_chat_protocol::direct_request::*;

#[cfg(test)]
mod client_vector_parity_tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    #[test]
    fn vendored_vectors_and_labyrinth_archive_commitment_match_shared_codec() {
        let v: Value =
            serde_json::from_str(include_str!("vectors/direct_request_vectors.json")).unwrap();
        for row in v["signed"].as_array().unwrap() {
            let kind = *DirectRequestKind::ALL
                .iter()
                .find(|k| format!("{k:?}") == row["kind"].as_str().unwrap())
                .unwrap();
            let bytes =
                direct_request_signing_bytes(kind, &serde_json::to_vec(&row["body"]).unwrap())
                    .unwrap();
            assert_eq!(hex::encode(&bytes), row["transcriptHex"].as_str().unwrap());
            assert_eq!(
                hex::encode(Sha256::digest(&bytes)),
                row["digestHex"].as_str().unwrap()
            );
        }
        let oracle = &v["openingArchiveFixture"];
        let nonce: [u8; 32] = STANDARD
            .decode(oracle["frameNonceBase64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let expected_frame = oracle["canonicalPayloadUtf8"].as_str().unwrap().as_bytes();
        let payload: Value = serde_json::from_slice(expected_frame).unwrap();
        let (plaintext, opening) = encode_direct_request_introduction(
            &serde_json::to_vec(&json!({"text": payload["text"]})).unwrap(),
            &nonce,
        )
        .unwrap();
        assert_eq!(opening.canonical_payload_bytes, expected_frame);
        assert_eq!(
            opening.archive_commitment,
            labyrinth_protocol::receipt::compute_archive_commitment(&nonce, expected_frame)
        );
        assert_eq!(decode_direct_request_opening(&plaintext).unwrap(), opening);
    }
}
