//! Best-effort, strictly read-only HTTP client for the `catbird-firehose` monotonic
//! witness query endpoint (`GET /witness/v1/actor?did=<did>`, `P0 S4` / `Y-6`).
//!
//! The witness is strictly defense-in-depth: network/HTTP/parse errors degrade cleanly to
//! `None` so live messaging and `mls-ds` availability never depend on witness reachability.
//! When reachable, clients cross-check PDS `blue.catbird.chat.device` records against the
//! witness's observed device log and recorded split-view/rollback anomalies.

use std::collections::BTreeMap;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::MLSError;

/// Maximum JSON response bytes accepted from `GET /witness/v1/actor` (512 KiB).
pub const MAX_WITNESS_RESPONSE_BYTES: usize = 512 * 1024;

/// `account_meta` key storing the optional user/client-configured witness base URL.
pub const WITNESS_ENDPOINT_META_KEY: &str = "witness_endpoint";

/// `account_meta` prefix storing the latest detected witness anomaly summary for a DID.
pub fn witness_anomaly_meta_key(did: &str) -> String {
    format!("witness_anomaly:{did}")
}

/// Latest observed repository head for an actor from `witness_actor_heads`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessActorHead {
    #[serde(default, alias = "rev")]
    pub max_rev: String,
    #[serde(default, alias = "commitCid")]
    pub last_commit_cid: Option<String>,
    #[serde(default)]
    pub last_seq: i64,
    #[serde(default, alias = "observedAt")]
    pub updated_at: Option<String>,
}

/// Observed `blue.catbird.chat.device` record from `witness_chat_devices`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessChatDevice {
    #[serde(default, alias = "deviceId")]
    pub rkey: String,
    #[serde(default)]
    pub record_cid: Option<String>,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default, alias = "signaturePublicKey")]
    pub mls_signature_public_key: Option<Value>,
    #[serde(default)]
    pub signature_public_key_hex: Option<String>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revocation: Option<Value>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    #[serde(default)]
    pub first_seen_rev: Option<String>,
    #[serde(default)]
    pub first_seen_seq: i64,
}

impl WitnessChatDevice {
    /// Decode the witness-observed 32-byte Ed25519 signature public key, accepting
    /// standard RFC 4648 base64 (`mlsSignaturePublicKey`), ATProto `$bytes`, or hex.
    pub fn decoded_public_key(&self) -> Option<Vec<u8>> {
        if let Some(ref hex_str) = self.signature_public_key_hex {
            if let Ok(bytes) = hex::decode(hex_str.trim()) {
                if bytes.len() == 32 {
                    return Some(bytes);
                }
            }
        }
        let val = self.mls_signature_public_key.as_ref()?;
        if let Ok(bytes) = super::chat_wire::json_bytes(val) {
            if bytes.len() == 32 {
                return Some(bytes);
            }
        }
        let s = val
            .get("$bytes")
            .and_then(Value::as_str)
            .or_else(|| val.as_str())?
            .trim();
        if let Ok(bytes) = hex::decode(s) {
            if bytes.len() == 32 {
                return Some(bytes);
            }
        }
        STANDARD
            .decode(s)
            .or_else(|_| STANDARD_NO_PAD.decode(s))
            .ok()
            .filter(|b| b.len() == 32)
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
            || self.revocation.is_some()
            || self.revoked_at.as_deref().is_some_and(|s| !s.is_empty())
    }
}

/// Observed Partridge `mailboxKeys` head from `witness_mailbox_heads`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessMailboxHead {
    #[serde(default, alias = "epochSeq")]
    pub current_epoch_number: i64,
    #[serde(default, alias = "headHex")]
    pub current_epoch_head: Option<String>,
    #[serde(default)]
    pub current_record_cid: Option<String>,
    #[serde(default)]
    pub last_seen_seq: i64,
    #[serde(default)]
    pub last_seen_rev: Option<String>,
    #[serde(default)]
    pub chain_verified: bool,
    #[serde(default, alias = "observedAt")]
    pub updated_at: Option<String>,
}

/// Recorded anomaly from `witness_anomalies` (e.g. `ChatDeviceMutatedOrDeleted`,
/// `ChatDeviceSplitViewEquivocation`, `RepoRevRollback`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessAnomaly {
    #[serde(default, alias = "anomalyKind")]
    pub kind: String,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default, alias = "observedAt")]
    pub detected_at: Option<String>,
}

/// Response JSON returned by `GET /witness/v1/actor?did=<did>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessActorSnapshot {
    #[serde(default)]
    pub did: String,
    #[serde(default)]
    pub actor_head: Option<WitnessActorHead>,
    #[serde(default)]
    pub devices: Vec<WitnessChatDevice>,
    #[serde(default)]
    pub device_revocations: Vec<Value>,
    #[serde(default)]
    pub mailbox_heads: Vec<WitnessMailboxHead>,
    #[serde(default)]
    pub anomalies: Vec<WitnessAnomaly>,
}

/// Result of cross-checking a PDS `blue.catbird.chat.device` map against a witness snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct WitnessCrossCheckReport {
    pub witness_available: bool,
    pub anomalies_detected: bool,
    /// Active witness-observed device IDs omitted by the PDS (possible split-view hiding).
    pub missing_from_pds_devices: Vec<String>,
    /// Device IDs whose witness-observed public key contradicts the PDS record.
    pub divergent_device_keys: Vec<String>,
    /// Anomaly kind strings recorded by the firehose witness for this actor.
    pub recorded_anomalies: Vec<String>,
}

/// Validate a witness HTTP base URL (public HTTPS required; plaintext loopback is only
/// permitted under `cfg(any(test, feature = "fixture-public-reads"))`).
pub fn validate_witness_endpoint(endpoint: &str) -> Result<String, MLSError> {
    super::did_url::validated_public_endpoint(endpoint)
        .ok_or_else(|| MLSError::invalid_input("invalid witness endpoint URL"))
}

/// Build the exact read-only query URL `GET <endpoint>/witness/v1/actor?did=<encoded_did>`.
pub fn build_witness_actor_url(endpoint: &str, did: &str) -> Result<String, MLSError> {
    let base = validate_witness_endpoint(endpoint)?;
    let normalized = super::config::normalize_account_did(did)?;
    Ok(format!(
        "{base}/witness/v1/actor?did={}",
        super::chat_wire::urlencode_form_component(&normalized)
    ))
}

/// Cross-check verified PDS `blue.catbird.chat.device` keys against a firehose witness snapshot.
pub fn cross_check_devices_against_witness(
    expected_did: &str,
    pds_devices: &BTreeMap<String, Vec<u8>>,
    snapshot: &WitnessActorSnapshot,
) -> WitnessCrossCheckReport {
    let mut report = WitnessCrossCheckReport {
        witness_available: true,
        ..Default::default()
    };
    if !snapshot.did.is_empty() && snapshot.did != expected_did {
        // Ignore a mismatched witness response rather than asserting a false anomaly on the wrong DID.
        return WitnessCrossCheckReport::default();
    }
    for anomaly in &snapshot.anomalies {
        if !anomaly.kind.is_empty() {
            report.recorded_anomalies.push(anomaly.kind.clone());
        }
    }
    for dev in &snapshot.devices {
        if dev.rkey.is_empty() || dev.is_revoked() {
            continue;
        }
        match pds_devices.get(&dev.rkey) {
            None => {
                report.missing_from_pds_devices.push(dev.rkey.clone());
            }
            Some(pds_key) => {
                if let Some(witness_key) = dev.decoded_public_key() {
                    if witness_key.as_slice() != pds_key.as_slice() {
                        report.divergent_device_keys.push(dev.rkey.clone());
                    }
                }
            }
        }
    }
    report.anomalies_detected = !report.recorded_anomalies.is_empty()
        || !report.missing_from_pds_devices.is_empty()
        || !report.divergent_device_keys.is_empty();
    report
}

/// Execute a best-effort, bounded, unauthenticated read-only `GET /witness/v1/actor?did=...`
/// query over the anonymous SSRF-checked public HTTP client. Returns `None` on any
/// network/HTTP/parse error.
#[cfg(not(target_arch = "wasm32"))]
pub fn query_witness_actor_best_effort(
    endpoint: &str,
    did: &str,
    transport: &dyn super::traits::PlatformTransport,
) -> Option<WitnessActorSnapshot> {
    const WITNESS_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    let url = build_witness_actor_url(endpoint, did).ok()?;
    let resp = transport
        .request_public(
            super::traits::PlatformHttpRequest {
                method: "GET".to_string(),
                url,
                headers: vec![super::traits::PlatformHttpHeader {
                    name: "Accept".to_string(),
                    value: "application/json".to_string(),
                }],
                body: None,
            },
            MAX_WITNESS_RESPONSE_BYTES,
            WITNESS_HTTP_TIMEOUT,
        )
        .ok()?;
    if resp.status != 200 || resp.body.len() > MAX_WITNESS_RESPONSE_BYTES {
        return None;
    }
    serde_json::from_slice::<WitnessActorSnapshot>(&resp.body).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_cross_check_detects_split_view_omission_key_divergence_and_anomalies() {
        let mut pds = BTreeMap::new();
        pds.insert("dev-1".to_string(), vec![0x11; 32]);

        // Exact wire JSON emitted by `catbird-firehose/crates/consumer-witness/src/api.rs`.
        let snapshot: WitnessActorSnapshot = serde_json::from_value(serde_json::json!({
            "did": "did:plc:alice",
            "actorHead": {
                "maxRev": "3kabc",
                "lastCommitCid": "bafy123",
                "lastSeq": 42
            },
            "devices": [
                {
                    "rkey": "dev-1",
                    "recordCid": "bafydev1",
                    "algorithm": "ed25519",
                    "mlsSignaturePublicKey": STANDARD.encode([0x22u8; 32]),
                    "recordCreatedAt": "2026-12-14T00:00:00.000Z",
                    "firstSeenSeq": 10,
                    "firstSeenRev": "3k001",
                    "revoked": false
                },
                {
                    "rkey": "dev-ghost",
                    "recordCid": "bafyghost",
                    "algorithm": "ed25519",
                    "mlsSignaturePublicKey": STANDARD.encode([0x33u8; 32]),
                    "recordCreatedAt": "2026-12-14T00:00:01.000Z",
                    "firstSeenSeq": 11,
                    "firstSeenRev": "3k002",
                    "revoked": false
                },
                {
                    "rkey": "dev-revoked",
                    "recordCid": "bafyrev",
                    "algorithm": "ed25519",
                    "mlsSignaturePublicKey": STANDARD.encode([0x44u8; 32]),
                    "recordCreatedAt": "2026-12-14T00:00:02.000Z",
                    "firstSeenSeq": 12,
                    "firstSeenRev": "3k003",
                    "revoked": true
                }
            ],
            "deviceRevocations": [],
            "mailboxHeads": [{
                "currentEpochNumber": 3,
                "currentEpochHead": STANDARD.encode([0xAAu8; 32]),
                "currentRecordCid": "bafymb3",
                "lastSeenSeq": 40,
                "lastSeenRev": "3k040",
                "chainVerified": true
            }],
            "anomalies": [{
                "seq": 41,
                "commitRev": "3k041",
                "commitCid": "bafy41",
                "opAction": "update",
                "opPath": "blue.catbird.chat.device/dev-1",
                "kind": "ChatDeviceSplitViewEquivocation",
                "detail": "mismatch"
            }]
        }))
        .unwrap();

        let report = cross_check_devices_against_witness("did:plc:alice", &pds, &snapshot);
        assert!(report.witness_available);
        assert!(report.anomalies_detected);
        assert_eq!(report.divergent_device_keys, vec!["dev-1"]);
        assert_eq!(report.missing_from_pds_devices, vec!["dev-ghost"]);
        assert_eq!(
            report.recorded_anomalies,
            vec!["ChatDeviceSplitViewEquivocation"]
        );
    }

    #[test]
    fn witness_url_rejects_insecure_non_local_http() {
        for bad in [
            "http://evil.example",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://[::1]",
            "https://witness.local",
            "https://witness.internal",
            "https://singlelabel",
            "https://user@witness.catbird.blue",
            "https://witness.catbird.blue/?q=1",
            "https://witness.catbird.blue/#frag",
            "https://witness.catbird.blue/\r\n",
        ] {
            assert!(
                build_witness_actor_url(bad, "did:plc:alice").is_err(),
                "{bad} must be rejected"
            );
        }
        let url =
            build_witness_actor_url("https://witness.catbird.blue/", "did:plc:alice").unwrap();
        assert_eq!(
            url,
            "https://witness.catbird.blue/witness/v1/actor?did=did%3Aplc%3Aalice"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn query_witness_actor_best_effort_enforces_size_limit_and_parses_snapshot() {
        use super::super::traits::{PlatformHttpRequest, PlatformHttpResponse, PlatformTransport};

        struct MockWitness {
            body: Vec<u8>,
        }
        impl PlatformTransport for MockWitness {
            fn execute_http(
                &self,
                _request: PlatformHttpRequest,
            ) -> Result<PlatformHttpResponse, MLSError> {
                Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: self.body.clone(),
                })
            }
            fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
                Ok(())
            }
        }

        let valid = MockWitness {
            body: br#"{"did":"did:plc:alice","devices":[],"anomalies":[]}"#.to_vec(),
        };
        let snapshot = query_witness_actor_best_effort(
            "https://witness.catbird.blue",
            "did:plc:alice",
            &valid,
        )
        .unwrap();
        assert_eq!(snapshot.did, "did:plc:alice");

        let oversized = MockWitness {
            body: vec![b' '; MAX_WITNESS_RESPONSE_BYTES + 1],
        };
        assert!(query_witness_actor_best_effort(
            "https://witness.catbird.blue",
            "did:plc:alice",
            &oversized,
        )
        .is_none());
    }
}
