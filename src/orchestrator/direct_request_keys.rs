//! Durable request-purpose KeyPackage publication; ordinary key counts are not authority.
use crate::{
    chat_v2::transcript::direct_request::{self as transcript, DirectRequestKind},
    MLSError,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub struct DirectRequestKeyPublicationInput {
    pub actor_did: String,
    pub actor_device_id: String,
    pub auth_generation: i64,
    pub revision: i64,
    pub count: u32,
    pub enabled: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectRequestKeyPublication {
    pub actor_did: String,
    pub actor_device_id: String,
    pub public_key: Vec<u8>,
    /// The complete HTTP body, persisted together with all private bundles.
    pub exact_request: Vec<u8>,
    pub acknowledged: bool,
}
fn invalid() -> MLSError {
    MLSError::invalid_input("Invalid protected request key publication")
}
fn bytes(value: &Value) -> Result<Vec<u8>, MLSError> {
    STANDARD
        .decode(
            value
                .as_str()
                .or_else(|| value["$bytes"].as_str())
                .ok_or_else(invalid)?,
        )
        .map_err(|_| invalid())
}
impl DirectRequestKeyPublication {
    pub fn decode(raw: &[u8], owner: &str, device: &str) -> Result<Self, MLSError> {
        let record: Self = serde_json::from_slice(raw).map_err(|_| invalid())?;
        if record.actor_did != owner || record.actor_device_id != device {
            return Err(invalid());
        }
        record.body()?;
        Ok(record)
    }
    pub fn body(&self) -> Result<Value, MLSError> {
        crate::chat_v2::transcript::decode_strict_json(&self.exact_request)
            .map_err(|_| invalid())?;
        let request: Value = serde_json::from_slice(&self.exact_request).map_err(|_| invalid())?;
        if request
            .as_object()
            .is_none_or(|o| o.len() != 1 || !o.contains_key("signedRequest"))
        {
            return Err(invalid());
        }
        let signed = transcript::verify_signed_request(
            DirectRequestKind::Keys,
            &serde_json::to_vec(&request["signedRequest"]).map_err(|_| invalid())?,
            &self.public_key,
        )
        .map_err(|_| invalid())?;
        let body = signed.body();
        if body["actorDid"] != self.actor_did || body["actorDeviceId"] != self.actor_device_id {
            return Err(invalid());
        }
        let keys = body["keys"].as_array().ok_or_else(invalid)?;
        if keys.len() > 64 || (body["enabled"] == false && !keys.is_empty()) {
            return Err(invalid());
        }
        let mut refs = std::collections::HashSet::new();
        for entry in keys {
            let package = bytes(&entry["keyPackage"]["bytes"])?;
            let binding = super::credential_binding::extract_key_package_binding(&package)
                .map_err(|_| invalid())?;
            if binding.identity != format!("{}#{}", self.actor_did, self.actor_device_id)
                || binding.signature_key != self.public_key
            {
                return Err(invalid());
            }
            let grant = transcript::verify_signed_request(
                DirectRequestKind::Grant,
                &serde_json::to_vec(&entry["grant"]).map_err(|_| invalid())?,
                &self.public_key,
            )
            .map_err(|_| invalid())?;
            for field in ["actorDid", "actorDeviceId", "keyId", "authGeneration"] {
                if grant.body()[field] != body[field] {
                    return Err(invalid());
                }
            }
            if grant.body()["grantRevision"] != body["revision"]
                || grant.body()["keyPackageRef"] != entry["keyPackage"]["keyPackageRef"]
                || bytes(&grant.body()["keyPackageSha256"])? != Sha256::digest(&package)[..]
                || bytes(&entry["keyPackage"]["sha256"])? != Sha256::digest(&package)[..]
                || !refs.insert(bytes(&grant.body()["keyPackageRef"])?)
            {
                return Err(invalid());
            }
        }
        Ok(body.clone())
    }
}
