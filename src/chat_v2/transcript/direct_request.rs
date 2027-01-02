//! Strict protocol-two direct-request transcripts.
//!
//! Re-exported from [`catbird_chat_protocol::direct_request`] so client and
//! server share one canonical codec and version-2 `IntroductionEnvelope`.

pub use catbird_chat_protocol::direct_request::*;

#[cfg(test)]
mod client_regression_tests {
    use super::*;
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    fn vectors() -> Value {
        serde_json::from_str(include_str!("vectors/direct_request_vectors.json")).unwrap()
    }

    fn sample_body(kind: DirectRequestKind) -> Value {
        vectors()["signed"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == format!("{kind:?}"))
            .unwrap()["body"]
            .clone()
    }

    fn present_read_bytes(schema: &Value, value: &mut Value) {
        match schema["type"].as_str().unwrap() {
            "bytes" => *value = json!({"$bytes": value.clone()}),
            "ref" => present_read_bytes(
                super::super::contract::definition(
                    schema["ref"].as_str().unwrap().strip_prefix('#').unwrap(),
                )
                .unwrap(),
                value,
            ),
            "union" => {
                let name = value["$type"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("blue.catbird.chat.defs#")
                    .unwrap();
                present_read_bytes(super::super::contract::definition(name).unwrap(), value);
            }
            "array" => {
                for item in value.as_array_mut().unwrap() {
                    present_read_bytes(&schema["items"], item);
                }
            }
            "object" => {
                for (key, item) in value.as_object_mut().unwrap() {
                    if let Some(schema) = schema["properties"].get(key) {
                        present_read_bytes(schema, item);
                    }
                }
            }
            _ => {}
        }
    }

    fn sign_for_authority(
        authority_did: &str,
        kind: DirectRequestKind,
        mut body: Value,
    ) -> (Value, Vec<u8>) {
        let device = SigningKey::from_bytes(&[7; 32]);
        let authority = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        let is_receipt = matches!(
            kind,
            DirectRequestKind::Outcome | DirectRequestKind::AcceptanceCommit
        );
        let public = if is_receipt {
            authority
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec()
        } else {
            device.verifying_key().as_bytes().to_vec()
        };
        if is_receipt && body.get("authorityDid").is_some() {
            body["authorityDid"] = json!(authority_did);
        }
        body["keyId"] = json!(if is_receipt {
            direct_request_receipt_key_id_for_authority(authority_did, &public).unwrap()
        } else {
            URL_SAFE_NO_PAD.encode(Sha256::digest(&public))
        });
        let bytes =
            direct_request_signing_bytes(kind, &serde_json::to_vec(&body).unwrap()).unwrap();
        let signature = if is_receipt {
            let signature: p256::ecdsa::Signature =
                p256::ecdsa::signature::Signer::sign(&authority, &bytes);
            STANDARD.encode(signature.normalize_s().unwrap_or(signature).to_bytes())
        } else {
            STANDARD.encode(device.sign(&bytes).to_bytes())
        };
        (json!({"body": body, "signature": signature}), public)
    }

    #[test]
    fn vendored_vectors_and_labyrinth_archive_commitment_match_shared_codec() {
        let v = vectors();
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

    #[test]
    fn default_authority_wrappers_pin_canonical_and_for_authority_accepts_custom() {
        let custom = "did:web:node-a.chat.catbird.blue";
        let other = "did:web:node-b.chat.catbird.blue";

        // 1 & 5: verify_signed_request & verify_received_signed_request
        let (outcome_canonical, auth_pub) = sign_for_authority(
            CANONICAL_DIRECT_REQUEST_AUTHORITY,
            DirectRequestKind::Outcome,
            sample_body(DirectRequestKind::Outcome),
        );
        verify_signed_request(
            DirectRequestKind::Outcome,
            &serde_json::to_vec(&outcome_canonical).unwrap(),
            &auth_pub,
        )
        .unwrap();
        let (outcome_custom, _) = sign_for_authority(
            custom,
            DirectRequestKind::Outcome,
            sample_body(DirectRequestKind::Outcome),
        );
        let outcome_custom_raw = serde_json::to_vec(&outcome_custom).unwrap();
        assert!(
            verify_signed_request(DirectRequestKind::Outcome, &outcome_custom_raw, &auth_pub)
                .is_err()
        );
        verify_signed_request_for_authority(
            custom,
            DirectRequestKind::Outcome,
            &outcome_custom_raw,
            &auth_pub,
        )
        .unwrap();
        assert!(verify_signed_request_for_authority(
            other,
            DirectRequestKind::Outcome,
            &outcome_custom_raw,
            &auth_pub
        )
        .is_err());

        let mut outcome_custom_read = outcome_custom;
        present_read_bytes(
            super::super::contract::definition(DirectRequestKind::Outcome.wrapper_name()).unwrap(),
            &mut outcome_custom_read,
        );
        let outcome_custom_read_raw = serde_json::to_vec(&outcome_custom_read).unwrap();
        assert!(verify_received_signed_request(
            DirectRequestKind::Outcome,
            &outcome_custom_read_raw,
            &auth_pub
        )
        .is_err());
        verify_received_signed_request_for_authority(
            custom,
            DirectRequestKind::Outcome,
            &outcome_custom_read_raw,
            &auth_pub,
        )
        .unwrap();
        assert!(verify_received_signed_request_for_authority(
            other,
            DirectRequestKind::Outcome,
            &outcome_custom_read_raw,
            &auth_pub
        )
        .is_err());

        // 2: verify_direct_request_preparation
        let actor = SigningKey::from_bytes(&[7; 32]);
        let recipient = SigningKey::from_bytes(&[8; 32]);
        let actor_id = URL_SAFE_NO_PAD.encode(Sha256::digest(actor.verifying_key().as_bytes()));
        let recipient_id =
            URL_SAFE_NO_PAD.encode(Sha256::digest(recipient.verifying_key().as_bytes()));
        let mut publication = sample_body(DirectRequestKind::Publish);
        publication["keyId"] = json!(actor_id);
        publication["recipientDid"] = json!("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb");
        let mut grant = sample_body(DirectRequestKind::Grant);
        grant["actorDid"] = publication["recipientDid"].clone();
        grant["keyId"] = json!(recipient_id);
        let grant_bytes = direct_request_signing_bytes(
            DirectRequestKind::Grant,
            &serde_json::to_vec(&grant).unwrap(),
        )
        .unwrap();
        let signed_grant = json!({
            "body": grant,
            "signature": STANDARD.encode(recipient.sign(&grant_bytes).to_bytes())
        });
        let authority_sk = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        let authority_pub = authority_sk.verifying_key().to_encoded_point(true);
        let mut prep = json!({
            "protocolVersion": "2",
            "requestId": publication["requestId"],
            "firstMessageId": publication["firstMessageId"],
            "conversationId": publication["conversationId"],
            "recipientDid": publication["recipientDid"],
            "origin": publication["origin"],
            "profile": publication["profile"],
            "creator": {
                "actorDid": publication["actorDid"],
                "actorDeviceId": publication["actorDeviceId"],
                "keyId": publication["keyId"],
                "authGeneration": publication["authGeneration"]
            },
            "selectedDevices": [{
                "actorDid": grant["actorDid"],
                "actorDeviceId": grant["actorDeviceId"],
                "keyId": grant["keyId"],
                "authGeneration": grant["authGeneration"],
                "keyPackage": {
                    "framing": "mlsMessage",
                    "contentType": "keyPackage",
                    "bytes": STANDARD.encode([1; 8]),
                    "sha256": STANDARD.encode(Sha256::digest([1; 8])),
                    "keyPackageRef": grant["keyPackageRef"]
                },
                "grant": signed_grant
            }],
            "preparedAt": "2026-09-19T12:00:00.000Z",
            "leaseExpiresAt": "2026-09-19T12:05:00.000Z",
            "minimumImportUntil": "2026-09-26T12:05:00.000Z",
            "preparationRequestDigest": publication["preparationRequestDigest"],
            "authorityDid": custom,
            "receiptKeyId": direct_request_receipt_key_id_for_authority(custom, authority_pub.as_bytes()).unwrap()
        });
        let prep_bytes =
            direct_request_preparation_signing_bytes(&serde_json::to_vec(&prep).unwrap()).unwrap();
        let prep_sig: p256::ecdsa::Signature =
            p256::ecdsa::signature::Signer::sign(&authority_sk, &prep_bytes);
        let prep_sig = prep_sig.normalize_s().unwrap_or(prep_sig);
        prep["preparationDigest"] = json!(STANDARD.encode(Sha256::digest(&prep_bytes)));
        prep["preparationSignature"] = json!(STANDARD.encode(prep_sig.to_bytes()));
        let prep_raw = serde_json::to_vec(&prep).unwrap();
        assert!(verify_direct_request_preparation(&prep_raw, authority_pub.as_bytes()).is_err());
        verify_direct_request_preparation_for_authority(
            custom,
            &prep_raw,
            authority_pub.as_bytes(),
        )
        .unwrap();
        assert!(verify_direct_request_preparation_for_authority(
            other,
            &prep_raw,
            authority_pub.as_bytes()
        )
        .is_err());

        // 3: resolve_direct_request_receipt_key
        let mut multikey = vec![0x80, 0x24];
        multikey.extend_from_slice(authority_pub.as_bytes());
        let custom_method_id =
            direct_request_receipt_key_id_for_authority(custom, authority_pub.as_bytes()).unwrap();
        let custom_doc = json!({
            "id": custom,
            "verificationMethod": [{
                "id": custom_method_id,
                "controller": custom,
                "type": "Multikey",
                "publicKeyMultibase": multibase::encode(multibase::Base::Base58Btc, multikey)
            }]
        });
        let custom_doc_raw = serde_json::to_vec(&custom_doc).unwrap();
        assert!(resolve_direct_request_receipt_key(&custom_doc_raw, &custom_method_id).is_err());
        assert_eq!(
            resolve_direct_request_receipt_key_for_authority(
                custom,
                &custom_doc_raw,
                &custom_method_id
            )
            .unwrap(),
            authority_pub.as_bytes()
        );
        assert!(resolve_direct_request_receipt_key_for_authority(
            other,
            &custom_doc_raw,
            &custom_method_id
        )
        .is_err());

        // 4 & 6: verify_direct_request_acceptance_proof & verify_received_direct_request_acceptance_proof
        let mut consent = sample_body(DirectRequestKind::Accept);
        consent["next"]["stateVersion"] =
            json!(consent["prior"]["stateVersion"].as_u64().unwrap() + 1);
        let (acceptance, recipient_pub) =
            sign_for_authority(custom, DirectRequestKind::Accept, consent);
        let checked = verify_signed_request(
            DirectRequestKind::Accept,
            &serde_json::to_vec(&acceptance).unwrap(),
            &recipient_pub,
        )
        .unwrap();
        let entry = json!({
            "entryId": "12345678-1234-4234-8234-123456789abc",
            "conversationId": checked.body()["prior"]["conversationId"],
            "seq": 1,
            "signedRequest": acceptance,
            "receivedAt": "2026-09-19T12:00:00.000Z"
        });
        let mut commit_body = sample_body(DirectRequestKind::AcceptanceCommit);
        for field in ["requestId", "prior", "next"] {
            commit_body[field] = checked.body()[field].clone();
        }
        commit_body["acceptanceDigest"] = json!(STANDARD.encode(checked.request_digest()));
        commit_body["entryHash"] = json!(STANDARD.encode(
            direct_request_acceptance_entry_hash(&serde_json::to_vec(&entry).unwrap()).unwrap()
        ));
        let (commit_receipt, authority_key_bytes) =
            sign_for_authority(custom, DirectRequestKind::AcceptanceCommit, commit_body);
        let bare_proof = json!({"entry": entry, "receipt": commit_receipt});
        let bare_proof_raw = serde_json::to_vec(&bare_proof).unwrap();
        assert!(verify_direct_request_acceptance_proof(
            &bare_proof_raw,
            &authority_key_bytes,
            &recipient_pub
        )
        .is_err());
        verify_direct_request_acceptance_proof_for_authority(
            custom,
            &bare_proof_raw,
            &authority_key_bytes,
            &recipient_pub,
        )
        .unwrap();
        assert!(verify_direct_request_acceptance_proof_for_authority(
            other,
            &bare_proof_raw,
            &authority_key_bytes,
            &recipient_pub
        )
        .is_err());

        let mut read_proof = bare_proof;
        present_read_bytes(
            super::super::contract::definition("directRequestAcceptanceProof").unwrap(),
            &mut read_proof,
        );
        let read_proof_raw = serde_json::to_vec(&read_proof).unwrap();
        assert!(verify_received_direct_request_acceptance_proof(
            &read_proof_raw,
            &authority_key_bytes,
            &recipient_pub
        )
        .is_err());
        verify_received_direct_request_acceptance_proof_for_authority(
            custom,
            &read_proof_raw,
            &authority_key_bytes,
            &recipient_pub,
        )
        .unwrap();
        assert!(
            verify_received_direct_request_acceptance_proof_for_authority(
                other,
                &read_proof_raw,
                &authority_key_bytes,
                &recipient_pub
            )
            .is_err()
        );
    }

    #[test]
    fn unicode_text_and_application_ciphertext_exact_bounds() {
        let text = "é".repeat(MAX_REQUEST_TEXT_UTF8_BYTES / 2);
        assert!(validate_direct_request_introduction(
            &serde_json::to_vec(&json!({"text": text})).unwrap()
        )
        .is_ok());
        assert!(validate_direct_request_introduction(
            &serde_json::to_vec(&json!({"text": format!("{text}a")})).unwrap()
        )
        .is_err());
        let mut publish = sample_body(DirectRequestKind::Publish);
        publish["artifacts"]["initialCiphertext"] =
            json!(STANDARD.encode(vec![0; MAX_INITIAL_APPLICATION_CIPHERTEXT_BYTES]));
        assert!(direct_request_signing_bytes(
            DirectRequestKind::Publish,
            &serde_json::to_vec(&publish).unwrap()
        )
        .is_ok());
        publish["artifacts"]["initialCiphertext"] =
            json!(STANDARD.encode(vec![0; MAX_INITIAL_APPLICATION_CIPHERTEXT_BYTES + 1]));
        assert!(direct_request_signing_bytes(
            DirectRequestKind::Publish,
            &serde_json::to_vec(&publish).unwrap()
        )
        .is_err());
    }

    #[test]
    fn exact_legacy_or_direct_form_is_required() {
        let fixture = vectors();
        let old = json!({
            "body": fixture["legacyAcceptanceBody"],
            "signature": STANDARD.encode([0; 64])
        });
        let new = json!({
            "body": sample_body(DirectRequestKind::Accept),
            "signature": STANDARD.encode([0; 64])
        });
        let legacy = json!({"signedRequest": old});
        let direct = json!({"directRequest": new});
        let mut untagged_legacy = legacy.clone();
        untagged_legacy["signedRequest"]["body"]
            .as_object_mut()
            .unwrap()
            .remove("$type");
        assert!(!direct_request_acceptance_endpoint_is_v2(
            &serde_json::to_vec(&untagged_legacy).unwrap()
        )
        .unwrap());
        assert!(
            !direct_request_acceptance_endpoint_is_v2(&serde_json::to_vec(&legacy).unwrap())
                .unwrap()
        );
        assert!(
            direct_request_acceptance_endpoint_is_v2(&serde_json::to_vec(&direct).unwrap())
                .unwrap()
        );
        assert!(direct_request_acceptance_endpoint_is_v2(b"{}").is_err());
        assert!(direct_request_acceptance_endpoint_is_v2(
            &serde_json::to_vec(&json!({"signedRequest": old, "directRequest": new})).unwrap()
        )
        .is_err());
    }

    #[test]
    fn signed_preparation_and_publication_require_exact_nested_delivery_provenance() {
        let actor = SigningKey::from_bytes(&[7; 32]);
        let recipient = SigningKey::from_bytes(&[8; 32]);
        let actor_id = URL_SAFE_NO_PAD.encode(Sha256::digest(actor.verifying_key().as_bytes()));
        let recipient_id =
            URL_SAFE_NO_PAD.encode(Sha256::digest(recipient.verifying_key().as_bytes()));
        let sign = |kind, body: &Value, key: &SigningKey| {
            let bytes =
                direct_request_signing_bytes(kind, &serde_json::to_vec(body).unwrap()).unwrap();
            json!({"body": body, "signature": STANDARD.encode(key.sign(&bytes).to_bytes())})
        };
        let mut publication = sample_body(DirectRequestKind::Publish);
        publication["keyId"] = json!(actor_id);
        publication["recipientDid"] = json!("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb");
        let mut grant = sample_body(DirectRequestKind::Grant);
        grant["actorDid"] = publication["recipientDid"].clone();
        grant["keyId"] = json!(recipient_id);
        let signed_grant = sign(DirectRequestKind::Grant, &grant, &recipient);
        verify_signed_request(
            DirectRequestKind::Grant,
            &serde_json::to_vec(&signed_grant).unwrap(),
            recipient.verifying_key().as_bytes(),
        )
        .unwrap();
        let authority = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        let public = authority.verifying_key().to_encoded_point(true);
        let mut preparation = json!({
            "protocolVersion": "2",
            "requestId": publication["requestId"],
            "firstMessageId": publication["firstMessageId"],
            "conversationId": publication["conversationId"],
            "recipientDid": publication["recipientDid"],
            "origin": publication["origin"],
            "profile": publication["profile"],
            "creator": {
                "actorDid": publication["actorDid"],
                "actorDeviceId": publication["actorDeviceId"],
                "keyId": publication["keyId"],
                "authGeneration": publication["authGeneration"]
            },
            "selectedDevices": [{
                "actorDid": grant["actorDid"],
                "actorDeviceId": grant["actorDeviceId"],
                "keyId": grant["keyId"],
                "authGeneration": grant["authGeneration"],
                "keyPackage": {
                    "framing": "mlsMessage",
                    "contentType": "keyPackage",
                    "bytes": STANDARD.encode([1; 8]),
                    "sha256": STANDARD.encode(Sha256::digest([1; 8])),
                    "keyPackageRef": grant["keyPackageRef"]
                },
                "grant": signed_grant
            }],
            "preparedAt": "2026-09-19T12:00:00.000Z",
            "leaseExpiresAt": "2026-09-19T12:05:00.000Z",
            "minimumImportUntil": "2026-09-26T12:05:00.000Z",
            "preparationRequestDigest": publication["preparationRequestDigest"],
            "authorityDid": CANONICAL_DIRECT_REQUEST_AUTHORITY,
            "receiptKeyId": direct_request_receipt_key_id(public.as_bytes()).unwrap()
        });
        let bytes =
            direct_request_preparation_signing_bytes(&serde_json::to_vec(&preparation).unwrap())
                .unwrap();
        let signature: p256::ecdsa::Signature =
            p256::ecdsa::signature::Signer::sign(&authority, &bytes);
        let signature = signature.normalize_s().unwrap_or(signature);
        preparation["preparationDigest"] = json!(STANDARD.encode(Sha256::digest(bytes)));
        preparation["preparationSignature"] = json!(STANDARD.encode(signature.to_bytes()));
        let preparation = verify_direct_request_preparation(
            &serde_json::to_vec(&preparation).unwrap(),
            public.as_bytes(),
        )
        .unwrap();
        publication["preparationDigest"] = preparation["preparationDigest"].clone();
        publication["artifacts"]["welcome"]["deliveries"] = json!([{
            "recipientDid": grant["actorDid"],
            "recipientDeviceId": grant["actorDeviceId"],
            "provenance": {
                "requestId": publication["requestId"],
                "preparationDigest": publication["preparationDigest"],
                "contextHash": publication["contextHash"],
                "grantId": grant["grantId"],
                "grantRevision": grant["grantRevision"],
                "keyPackageRef": grant["keyPackageRef"],
                "importUntil": publication["importUntil"]
            }
        }]);
        let signed = sign(DirectRequestKind::Publish, &publication, &actor);
        let verified = verify_signed_request(
            DirectRequestKind::Publish,
            &serde_json::to_vec(&signed).unwrap(),
            actor.verifying_key().as_bytes(),
        )
        .unwrap();
        assert!(direct_request_preparation_matches_publication(
            &preparation,
            verified.body()
        ));
        let mut flat = publication.clone();
        flat["artifacts"]["welcome"]["deliveries"][0]["keyPackageRef"] =
            grant["keyPackageRef"].clone();
        flat["artifacts"]["welcome"]["deliveries"][0]["provenance"]
            .as_object_mut()
            .unwrap()
            .remove("keyPackageRef");
        assert!(!direct_request_preparation_matches_publication(
            &preparation,
            &flat
        ));
        let mut wrong = publication.clone();
        wrong["artifacts"]["welcome"]["deliveries"][0]["provenance"]["grantRevision"] = json!(2);
        assert!(!direct_request_preparation_matches_publication(
            &preparation,
            &wrong
        ));
        let mut wrong = preparation.clone();
        wrong["creator"]["authGeneration"] = json!(2);
        assert!(!direct_request_preparation_matches_publication(
            &wrong,
            &publication
        ));
    }

    #[test]
    fn all_operations_read_bytes_keep_golden_transcripts_signatures_and_provenance() {
        for row in vectors()["signed"].as_array().unwrap() {
            let kind = *DirectRequestKind::ALL
                .iter()
                .find(|k| row["kind"] == format!("{k:?}"))
                .unwrap();
            let mut read_body = row["body"].clone();
            present_read_bytes(
                super::super::contract::definition(kind.body_name()).unwrap(),
                &mut read_body,
            );
            let normalized = normalize_read_presentation(
                &serde_json::to_vec(&read_body).unwrap(),
                kind.body_name(),
                true,
            )
            .unwrap();
            assert_eq!(normalized, row["body"]);
            let transcript =
                direct_request_signing_bytes(kind, &serde_json::to_vec(&normalized).unwrap())
                    .unwrap();
            assert_eq!(hex::encode(&transcript), row["transcriptHex"]);
            assert_eq!(hex::encode(Sha256::digest(&transcript)), row["digestHex"]);
            let (bare, key) = sign_for_authority(
                CANONICAL_DIRECT_REQUEST_AUTHORITY,
                kind,
                row["body"].clone(),
            );
            let strict =
                verify_signed_request(kind, &serde_json::to_vec(&bare).unwrap(), &key).unwrap();
            let mut received = bare.clone();
            present_read_bytes(
                super::super::contract::definition(kind.wrapper_name()).unwrap(),
                &mut received,
            );
            let raw = serde_json::to_vec(&received).unwrap();
            assert!(
                verify_signed_request(kind, &raw, &key).is_err(),
                "mutation boundary must remain bare"
            );
            let verified = verify_received_signed_request(kind, &raw, &key).unwrap();
            assert_eq!(verified.body(), strict.body());
            assert_eq!(verified.transcript_bytes(), strict.transcript_bytes());
            assert_eq!(verified.signature(), strict.signature());
            assert_eq!(verified.request_digest(), strict.request_digest());
            assert_eq!(verified.accepted_wrapper_bytes(), raw);
            if kind == DirectRequestKind::Outcome {
                received["$type"] = json!("blue.catbird.chat.defs#signedDirectRequestReceipt");
                verify_received_signed_request(kind, &serde_json::to_vec(&received).unwrap(), &key)
                    .unwrap();
            }
        }
    }

    #[test]
    fn read_bytes_reject_ambiguity_tags_unknowns_arrays_and_malformed_objects() {
        let kind = DirectRequestKind::Publish;
        let (mut value, key) =
            sign_for_authority(CANONICAL_DIRECT_REQUEST_AUTHORITY, kind, sample_body(kind));
        present_read_bytes(
            super::super::contract::definition(kind.wrapper_name()).unwrap(),
            &mut value,
        );
        for malformed in [
            json!({"$bytes": 1}),
            json!({"$bytes": "AA==", "extra": true}),
            json!({"$bytes": "AB=="}),
            json!({"$bytes": "AA"}),
            json!({"$bytes": null}),
            json!([0, 1]),
            json!({"bytes": "AA=="}),
        ] {
            let mut altered = value.clone();
            altered["signature"] = malformed;
            assert!(verify_received_signed_request(
                kind,
                &serde_json::to_vec(&altered).unwrap(),
                &key
            )
            .is_err());
        }
        let raw = serde_json::to_string(&value).unwrap();
        let duplicate = raw.replacen("\"$bytes\":", "\"$bytes\":\"AA==\",\"$bytes\":", 1);
        assert!(verify_received_signed_request(kind, duplicate.as_bytes(), &key).is_err());
        for field in ["unknown", "$type"] {
            let mut altered = value.clone();
            altered["body"]["artifacts"][field] = json!({"$bytes": "AA=="});
            assert!(verify_received_signed_request(
                kind,
                &serde_json::to_vec(&altered).unwrap(),
                &key
            )
            .is_err());
        }
        let mut altered = value.clone();
        altered["body"]["origin"]["$type"] =
            json!("blue.catbird.chat.defs#signedDirectRequestReceipt");
        assert!(
            verify_received_signed_request(kind, &serde_json::to_vec(&altered).unwrap(), &key)
                .is_err()
        );
        let text = json!({"text": "YWJjZA=="});
        assert_eq!(
            normalize_read_presentation(
                &serde_json::to_vec(&text).unwrap(),
                "directRequestIntroduction",
                false
            )
            .unwrap(),
            text
        );
        assert!(normalize_read_presentation(
            br#"{"text":{"$bytes":"YWJjZA=="}}"#,
            "directRequestIntroduction",
            false
        )
        .is_err());
    }

    #[test]
    fn nested_mixed_acceptance_proof_normalizes_before_digest_and_coordinate_comparison() {
        let mut consent = sample_body(DirectRequestKind::Accept);
        consent["next"]["stateVersion"] =
            json!(consent["prior"]["stateVersion"].as_u64().unwrap() + 1);
        let (acceptance, recipient) = sign_for_authority(
            CANONICAL_DIRECT_REQUEST_AUTHORITY,
            DirectRequestKind::Accept,
            consent,
        );
        let checked = verify_signed_request(
            DirectRequestKind::Accept,
            &serde_json::to_vec(&acceptance).unwrap(),
            &recipient,
        )
        .unwrap();
        let entry = json!({
            "entryId": "12345678-1234-4234-8234-123456789abc",
            "conversationId": checked.body()["prior"]["conversationId"],
            "seq": 1,
            "signedRequest": acceptance,
            "receivedAt": "2026-09-19T12:00:00.000Z"
        });
        let mut receipt = sample_body(DirectRequestKind::AcceptanceCommit);
        for field in ["requestId", "prior", "next"] {
            receipt[field] = checked.body()[field].clone();
        }
        receipt["acceptanceDigest"] = json!(STANDARD.encode(checked.request_digest()));
        receipt["entryHash"] = json!(STANDARD.encode(
            direct_request_acceptance_entry_hash(&serde_json::to_vec(&entry).unwrap()).unwrap()
        ));
        let (receipt, authority) = sign_for_authority(
            CANONICAL_DIRECT_REQUEST_AUTHORITY,
            DirectRequestKind::AcceptanceCommit,
            receipt,
        );
        let bare = json!({"entry": entry, "receipt": receipt});
        let expected = verify_direct_request_acceptance_proof(
            &serde_json::to_vec(&bare).unwrap(),
            &authority,
            &recipient,
        )
        .unwrap();
        let mut read = bare.clone();
        present_read_bytes(
            super::super::contract::definition("directRequestAcceptanceProof").unwrap(),
            &mut read,
        );
        read["entry"]["signedRequest"]["signature"] =
            bare["entry"]["signedRequest"]["signature"].clone();
        read["receipt"]["body"]["next"]["groupId"] =
            bare["receipt"]["body"]["next"]["groupId"].clone();
        assert!(verify_direct_request_acceptance_proof(
            &serde_json::to_vec(&read).unwrap(),
            &authority,
            &recipient
        )
        .is_err());
        assert_eq!(
            verify_received_direct_request_acceptance_proof(
                &serde_json::to_vec(&read).unwrap(),
                &authority,
                &recipient
            )
            .unwrap(),
            expected
        );
    }
}
