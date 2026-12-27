//! Credential binding enforcement (ADR-009).
//!
//! Binds MLS leaf credentials to ATProto DIDs at the two trust boundaries
//! that previously had none:
//!
//! 1. **Key-package fetch** (ADR-009 D3): DS-returned key packages are
//!    structurally decoded and their leaf credential identity is compared
//!    against the DID the package was fetched for.
//! 2. **Inbound processing** (ADR-009 D4): the MLS sender credential of every
//!    decrypted message/commit is compared against the envelope's claimed
//!    sender DID (the envelope is a routing hint, the credential is the
//!    proof-bearing side).
//!
//! It also wires the previously-unwired `SequencerReceipt::detect_equivocation`
//! (ADR-009 D8 / backlog invariant E3) into the receipt-storage chokepoint
//! used by the External-Commit recovery path and member-change commits.
//!
//! ## Enforcement mode (ADR-009 D5)
//!
//! Every failed check is logged through the platform logging facility and
//! escalated through `OrchestratorEventObserver`, then returned as an error.
//! A candidate MLS key must match a repository-authorized key resolved by
//! the platform for the credential DID. The delivery service is never a key
//! authority. Missing or malformed repository authority is a hard failure.
//!
//! ## Verification depth (stage 1 vs stage 2)
//!
//! Stage 1 implements the **structural** half of ADR-009's proof: credential
//! decodes, identity is UTF-8, and the DID root of the claimed identity
//! (substring before `#`, fragment/device-id aware) equals the expected DID.
//!
//! Stage 2 adds the **device-key** half on the fetch path: the leaf signature
//! public key must be an authorized MLS device key for the credential's root
//! DID (ADR-009 D1 part 2). The platform `CredentialStore` must resolve the
//! repository-published device records and return their authorized raw keys.
//! A missing callback or an empty repository set cannot fall back to the DS.
//! Positive and negative results share `constants::DEVICE_KEY_CACHE_TTL`;
//! repository failures are never cached. A cached key miss refreshes once so
//! a newly published sibling does not wait for the positive-cache TTL.
//!
//! The device-key half does NOT yet run on the inbound path:
//! `DecryptResult.sender_credential` (`CredentialData`) carries only the
//! identity, not the leaf signature key, and extending that UniFFI record is
//! out of scope for this stage (backlog N44d). Inbound DID-root binding is
//! enforced, while OpenMLS remains responsible for authenticating the sender
//! credential and frame signature.

use web_time::Instant;

use super::types::KeyPackageRef;
#[cfg(feature = "legacy-orchestrator")]
use super::{
    api_client::MLSAPIClient,
    constants,
    credentials::CredentialStore,
    error::{OrchestratorError, Result as OrchestratorResult},
    mls_provider::MlsCryptoContext,
    orchestrator::MLSOrchestrator,
    storage::MLSStorageBackend,
    types::SequencerReceipt,
};

/// Maximum number of KeyPackages accepted from one DS fetch. This matches the
/// delivery-service batch ceiling and bounds per-item validation work even if
/// an untrusted caller supplies an oversized DID list.
pub(crate) const MAX_FETCHED_KEY_PACKAGE_COUNT: usize = 100;

/// A serialized hybrid/PQ KeyPackage is normally only a few KiB. One MiB is a
/// deliberately generous compatibility ceiling that still prevents a single
/// DS-controlled element from reaching TLS decoding with attacker-selected
/// multi-megabyte input.
pub(crate) const MAX_FETCHED_KEY_PACKAGE_BYTES: usize = 1024 * 1024;

/// Aggregate bound aligned with the existing C FFI Add-members input ceiling.
/// This is checked before cloning KeyPackage bytes into `KeyPackageData`.
pub(crate) const MAX_FETCHED_KEY_PACKAGE_BATCH_BYTES: usize = 10 * 1024 * 1024;

/// Outcome of verifying a member's MLS credential against an expected
/// ATProto DID (ADR-009).
///
/// Returned by `CredentialStore::verify_member_credential`. Stage 1 only
/// produces these structurally; platform overrides that add DID-doc
/// device-key binding return the same vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialVerification {
    /// The credential's identity claim is consistent with the expected DID.
    /// For the stage-1 default this means the DID roots match; overriding
    /// platforms additionally verified the device signing key.
    Verified,
    /// The credential's root DID differs from the expected DID — the
    /// signature-bearing identity does not belong to the member it was
    /// presented for.
    DidMismatch {
        expected_did: String,
        claimed_identity: String,
        claimed_root_did: String,
    },
    /// The credential could not be interpreted (e.g. identity is not UTF-8).
    Unverifiable { reason: String },
}

/// Extract the DID root from a credential identity (ADR-009 D1 part 1).
///
/// The MLS BasicCredential identity is either the bare ATProto DID or a
/// DID-rooted device identity of the form `did:...#device-id`. The root is
/// the substring before `#`, or the full value when no fragment is present.
pub fn credential_root_did(identity: &str) -> &str {
    identity.split('#').next().unwrap_or(identity)
}

/// Structural identity-claim consistency check (stage-1 default verifier).
///
/// Compares the DID root of `claimed_identity` against the DID root of
/// `expected_did` (fragment-aware on both sides). DID method-specific
/// identifiers may be case-sensitive, so authorization uses exact equality;
/// display/routing normalization must not collapse distinct DID authorities.
pub fn check_identity_claim(expected_did: &str, claimed_identity: &str) -> CredentialVerification {
    let claimed_root = credential_root_did(claimed_identity);
    let expected_root = credential_root_did(expected_did);
    if !claimed_root.is_empty() && claimed_root == expected_root {
        CredentialVerification::Verified
    } else {
        CredentialVerification::DidMismatch {
            expected_did: expected_did.to_string(),
            claimed_identity: claimed_identity.to_string(),
            claimed_root_did: claimed_root.to_string(),
        }
    }
}

/// Credential-binding material structurally extracted from a serialized MLS
/// KeyPackage: the two fields ADR-009's proof binds together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPackageBindingInfo {
    /// UTF-8 leaf credential identity (bare DID or `did:...#device-id`).
    pub identity: String,
    /// Raw leaf signature public key bytes.
    pub signature_key: Vec<u8>,
}

/// Structurally decode a serialized MLS KeyPackage and extract its leaf
/// credential identity plus leaf signature public key.
///
/// This performs TLS decoding only — no signature verification (that still
/// happens in `MLSContext::add_members` via `KeyPackageIn::validate`). It is
/// deliberately a pure function so both fetch-time verification and tests can
/// use it without an MLS group in scope.
pub fn extract_key_package_binding(
    key_package_data: &[u8],
) -> Result<KeyPackageBindingInfo, String> {
    use openmls::prelude::tls_codec::DeserializeBytes;
    use openmls::prelude::{KeyPackageIn, MlsMessageBodyIn, MlsMessageIn};

    let wrapped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MlsMessageIn::tls_deserialize_bytes(key_package_data)
    }));
    let kp_in = match wrapped {
        Ok(Ok((message, remaining))) => {
            if !remaining.is_empty() {
                return Err(format!(
                    "wrapped key package has {} trailing bytes",
                    remaining.len()
                ));
            }
            match message.extract() {
                MlsMessageBodyIn::KeyPackage(key_package) => key_package,
                _ => return Err("MLS message body is not a key package".to_string()),
            }
        }
        Ok(Err(_)) | Err(_) => {
            let raw = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                KeyPackageIn::tls_deserialize_bytes(key_package_data)
            }))
            .map_err(|_| "raw key package TLS decoder panicked on malformed input".to_string())?;
            let (key_package, remaining) =
                raw.map_err(|e| format!("key package TLS decode failed: {e:?}"))?;
            if !remaining.is_empty() {
                return Err(format!(
                    "raw key package has {} trailing bytes",
                    remaining.len()
                ));
            }
            key_package
        }
    };
    let credential_with_key = kp_in.unverified_credential();
    let identity = String::from_utf8(credential_with_key.credential.serialized_content().to_vec())
        .map_err(|_| "credential identity is not UTF-8".to_string())?;
    Ok(KeyPackageBindingInfo {
        identity,
        signature_key: credential_with_key.signature_key.as_slice().to_vec(),
    })
}

/// Structurally decode a serialized MLS KeyPackage and extract its leaf
/// credential identity as a UTF-8 string. See [`extract_key_package_binding`]
/// for the variant that also returns the leaf signature key.
pub fn extract_key_package_identity(key_package_data: &[u8]) -> Result<String, String> {
    extract_key_package_binding(key_package_data).map(|info| info.identity)
}

/// Validate the untrusted DS response shape before parsing or cloning any
/// serialized KeyPackage bytes.
///
/// The response labels are routing metadata rather than credential authority,
/// but requiring their exact multiset to match the request prevents appended,
/// missing, duplicate, or unrelated response elements from reaching more
/// expensive credential decoding. Embedded credential roots are checked
/// separately by [`MLSOrchestrator::verify_fetched_key_packages`].
pub(crate) fn validate_fetched_key_package_batch(
    requested_dids: &[String],
    key_packages: &[KeyPackageRef],
) -> super::error::Result<()> {
    use std::collections::BTreeMap;

    if requested_dids.len() > MAX_FETCHED_KEY_PACKAGE_COUNT {
        return Err(super::error::OrchestratorError::InvalidInput(format!(
            "key-package request count {} exceeds maximum {}",
            requested_dids.len(),
            MAX_FETCHED_KEY_PACKAGE_COUNT
        )));
    }
    if key_packages.len() != requested_dids.len() {
        return Err(super::error::OrchestratorError::InvalidInput(format!(
            "delivery service returned {} key packages for {} requested DIDs",
            key_packages.len(),
            requested_dids.len()
        )));
    }

    let mut expected_labels = BTreeMap::<String, usize>::new();
    for did in requested_dids {
        if !did.starts_with("did:")
            || credential_root_did(did) != did
            || petrel_core::Did::parse(did.as_str()).is_err()
        {
            return Err(super::error::OrchestratorError::InvalidInput(
                "key-package request authority must contain syntactically valid bare DIDs"
                    .to_string(),
            ));
        }
        *expected_labels.entry(did.clone()).or_default() += 1;
    }

    let mut returned_labels = BTreeMap::<String, usize>::new();
    let mut aggregate_bytes = 0usize;
    for (index, key_package) in key_packages.iter().enumerate() {
        let package_bytes = key_package.key_package_data.len();
        if package_bytes > MAX_FETCHED_KEY_PACKAGE_BYTES {
            return Err(super::error::OrchestratorError::InvalidInput(format!(
                "delivery-service key package {index} is {package_bytes} bytes, exceeding the {MAX_FETCHED_KEY_PACKAGE_BYTES}-byte maximum"
            )));
        }
        aggregate_bytes = aggregate_bytes.checked_add(package_bytes).ok_or_else(|| {
            super::error::OrchestratorError::InvalidInput(
                "delivery-service key-package byte count overflowed".to_string(),
            )
        })?;
        if aggregate_bytes > MAX_FETCHED_KEY_PACKAGE_BATCH_BYTES {
            return Err(super::error::OrchestratorError::InvalidInput(format!(
                "delivery-service key-package batch is {aggregate_bytes} bytes, exceeding the {MAX_FETCHED_KEY_PACKAGE_BATCH_BYTES}-byte maximum"
            )));
        }
        *returned_labels.entry(key_package.did.clone()).or_default() += 1;
    }

    if returned_labels != expected_labels {
        return Err(super::error::OrchestratorError::InvalidInput(format!(
            "delivery-service key-package labels do not exactly match requested DIDs (expected {expected_labels:?}, returned {returned_labels:?})"
        )));
    }

    Ok(())
}

/// KeyPackage request authority for one exact MLS leaf.
///
/// A leaf credential is `did#deviceId`, but delivery-service KeyPackage
/// authority is the bare account DID. The DID half must pass the bare-DID gate
/// of [`validate_fetched_key_package_batch`] and the device half must be a
/// canonical device UUID, so a malformed leaf fails closed before any request.
/// The exact leaf is not dropped: [`MLSOrchestrator::verify_fetched_leaf_key_packages`]
/// binds each response back to it.
pub(crate) fn leaf_key_package_request_did(leaf_identity: &[u8]) -> super::error::Result<String> {
    let malformed = || {
        super::error::OrchestratorError::InvalidInput(
            "leaf credential is not an exact `did#deviceId` identity".to_string(),
        )
    };
    let (did, device) = std::str::from_utf8(leaf_identity)
        .ok()
        .and_then(|identity| identity.split_once('#'))
        .ok_or_else(malformed)?;
    if !did.starts_with("did:")
        || petrel_core::Did::parse(did).is_err()
        || crate::chat_v2::ids::CanonicalUuid::parse(device).is_err()
    {
        return Err(malformed());
    }
    Ok(did.to_string())
}

/// Fail-closed structural gate for outbound Add/Swap key-package batches.
///
/// Unlike [`MLSOrchestrator::verify_fetched_key_packages`], this helper is an
/// enforcing precondition. It derives authority from the credential embedded
/// in each raw KeyPackage, not from a delivery-service label, and requires the
/// resulting DID-root multiset to exactly equal the requested DID multiset.
/// Callers must invoke it before any MLS add/swap operation so a substituted,
/// appended, missing, malformed, or mismatched package cannot create a pending
/// commit or partially mutate a swap.
pub(crate) fn enforce_outbound_key_package_did_bindings(
    expected_dids: &[String],
    key_packages: &[crate::KeyPackageData],
) -> super::error::Result<()> {
    use std::collections::BTreeMap;

    let mut expected = BTreeMap::<String, usize>::new();
    for did in expected_dids {
        if !did.starts_with("did:")
            || credential_root_did(did) != did
            || petrel_core::Did::parse(did.as_str()).is_err()
        {
            return Err(super::error::OrchestratorError::InvalidInput(
                "outbound key-package authority must contain syntactically valid bare DIDs"
                    .to_string(),
            ));
        }
        *expected.entry(did.clone()).or_default() += 1;
    }

    let mut claimed = BTreeMap::<String, usize>::new();
    for (index, key_package) in key_packages.iter().enumerate() {
        let identity = extract_key_package_identity(&key_package.data).map_err(|reason| {
            super::error::OrchestratorError::InvalidInput(format!(
                "outbound key package {index} has an unverifiable credential: {reason}"
            ))
        })?;
        let root = credential_root_did(&identity);
        if !root.starts_with("did:") || petrel_core::Did::parse(root).is_err() {
            return Err(super::error::OrchestratorError::InvalidInput(format!(
                "outbound key package {index} does not claim a syntactically valid credential DID root"
            )));
        }
        *claimed.entry(root.to_string()).or_default() += 1;
    }

    if claimed != expected {
        return Err(super::error::OrchestratorError::InvalidInput(format!(
            "outbound key-package credential DID roots do not exactly match requested DIDs (expected {expected:?}, claimed {claimed:?})"
        )));
    }

    Ok(())
}

/// Cached outcome of repository-authorized device-key resolution (ADR-009 D6).
/// Positive and negative results share a bounded TTL; errors are uncached.
#[derive(Debug, Clone)]
pub enum DeviceKeyLookup {
    /// The platform cannot resolve repository-published device keys.
    Unsupported,
    /// The repository-authorized signing keys for this exact root DID.
    /// An empty set is an explicit denial, not an unavailable capability.
    Keys(std::sync::Arc<Vec<Vec<u8>>>),
}

/// A device-key cache row: when it was resolved plus what was resolved.
#[derive(Debug, Clone)]
pub struct DeviceKeyCacheEntry {
    pub resolved_at: Instant,
    pub lookup: DeviceKeyLookup,
}

/// Short SHA-256 prefix of a byte blob (key package or signature key) for
/// log correlation (ADR-009 D5 structured-warning field).
#[cfg(feature = "legacy-orchestrator")]
fn sha256_prefix(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(data)[..8])
}

#[cfg(feature = "legacy-orchestrator")]
impl<S, A, C, M> MLSOrchestrator<S, A, C, M>
where
    S: MLSStorageBackend + 'static,
    A: MLSAPIClient + 'static,
    C: CredentialStore + 'static,
    M: MlsCryptoContext + 'static,
{
    /// ADR-009 D3 (verify-on-fetch), enforced before MLS state changes.
    ///
    /// Runs the credential-binding check against every key package returned
    /// by `getKeyPackages` before the packages are used in an Add/Welcome
    /// path. Checks, per package:
    ///
    /// 1. `keyPackageRef.did` is one of the DIDs the caller requested,
    /// 2. the package's leaf credential decodes structurally,
    /// 3. the credential's DID root equals `keyPackageRef.did`
    ///    (via `CredentialStore::verify_member_credential`, so platforms
    ///    that override it also get device-key binding here).
    ///
    /// The untrusted response count and byte bounds are checked before any
    /// KeyPackage is parsed. Every credential or resolver failure is then
    /// logged/escalated and returned to the caller before bytes are cloned
    /// into `KeyPackageData` or handed to OpenMLS.
    pub(crate) async fn verify_fetched_key_packages(
        &self,
        requested_dids: &[String],
        key_packages: &[KeyPackageRef],
        context: &str,
        conversation_id: Option<&str>,
    ) -> super::error::Result<()> {
        validate_fetched_key_package_batch(requested_dids, key_packages)?;

        for kp in key_packages {
            let hash_prefix = sha256_prefix(&kp.key_package_data);

            // Structural decode of the leaf credential + signature key. This
            // is not OpenMLS authentication; it extracts application-binding
            // material before OpenMLS is allowed to validate/stage the package.
            let binding = match extract_key_package_binding(&kp.key_package_data) {
                Ok(info) => info,
                Err(reason) => {
                    return Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            "fetch",
                            context,
                            &kp.did,
                            "<unparsable>",
                            &hash_prefix,
                            &reason,
                        )
                        .await);
                }
            };
            let claimed_identity = binding.identity.clone();

            // Identity-claim consistency via the CredentialStore seam.
            match self
                .credentials()
                .verify_member_credential(&kp.did, &claimed_identity)
                .await
            {
                Ok(CredentialVerification::Verified) => {
                    tracing::debug!(
                        did = %kp.did,
                        context,
                        "key package credential binding verified"
                    );
                    // Device-key half of the ADR-009 proof —
                    // the leaf signing key must be an authorized device key
                    // for the credential's root DID. Unsupported resolution,
                    // an empty/mismatched key set, and resolver errors all fail
                    // closed before OpenMLS sees the package.
                    self.verify_leaf_device_key_binding(
                        conversation_id,
                        "fetch",
                        context,
                        credential_root_did(&claimed_identity),
                        &claimed_identity,
                        &binding.signature_key,
                        &hash_prefix,
                    )
                    .await?;
                }
                Ok(CredentialVerification::DidMismatch {
                    expected_did,
                    claimed_identity,
                    claimed_root_did,
                }) => {
                    let reason = format!(
                        "credential root DID `{claimed_root_did}` does not match expected DID `{expected_did}`"
                    );
                    return Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            "fetch",
                            context,
                            &expected_did,
                            &claimed_identity,
                            &hash_prefix,
                            &reason,
                        )
                        .await);
                }
                Ok(CredentialVerification::Unverifiable { reason }) => {
                    return Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            "fetch",
                            context,
                            &kp.did,
                            &claimed_identity,
                            &hash_prefix,
                            &reason,
                        )
                        .await);
                }
                Err(e) => {
                    let reason = format!("credential verifier error: {e}");
                    return Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            "fetch",
                            context,
                            &kp.did,
                            &claimed_identity,
                            &hash_prefix,
                            &reason,
                        )
                        .await);
                }
            }
        }

        Ok(())
    }

    /// [`Self::verify_fetched_key_packages`] for packages requested by the bare
    /// account DID of each leaf being re-added (see
    /// [`leaf_key_package_request_did`]).
    ///
    /// A bare-DID request cannot name a device, so after the shared fetch
    /// checks the returned `(credential identity, signature key)` multiset must
    /// equal `leaves` exactly: neither a same-DID sibling device nor another key
    /// the DID authorizes may stand in for the device and key being re-added.
    pub(crate) async fn verify_fetched_leaf_key_packages(
        &self,
        leaves: &[(Vec<u8>, Vec<u8>)],
        requested_dids: &[String],
        key_packages: &[KeyPackageRef],
        context: &str,
        conversation_id: Option<&str>,
    ) -> super::error::Result<()> {
        self.verify_fetched_key_packages(requested_dids, key_packages, context, conversation_id)
            .await?;
        if key_packages.len() != leaves.len() {
            return Err(super::error::OrchestratorError::InvalidInput(format!(
                "{} key packages for {} re-added leaves",
                key_packages.len(),
                leaves.len()
            )));
        }
        let mut unmatched = leaves.iter().collect::<Vec<_>>();
        for kp in key_packages {
            // Already decoded once by the shared checks above.
            let binding = extract_key_package_binding(&kp.key_package_data)
                .map_err(super::error::OrchestratorError::InvalidInput)?;
            match unmatched.iter().position(|(identity, signature_key)| {
                identity.as_slice() == binding.identity.as_bytes()
                    && *signature_key == binding.signature_key
            }) {
                Some(index) => {
                    unmatched.swap_remove(index);
                }
                None => {
                    return Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            "fetch",
                            context,
                            &kp.did,
                            &binding.identity,
                            &sha256_prefix(&kp.key_package_data),
                            "credential identity and signature key are not exactly a leaf being re-added",
                        )
                        .await)
                }
            }
        }
        Ok(())
    }

    /// Resolve (with ADR-009 D6 caching) the authorized device signing keys
    /// for a root DID via the optional `CredentialStore` capability.
    ///
    /// Cache semantics: positive, negative, and `Unsupported` outcomes are
    /// all cached for `constants::DEVICE_KEY_CACHE_TTL`; seam **errors are
    /// not cached** (the next check retries). Cache keys preserve exact root
    /// DID bytes, including case-sensitive method-specific identifiers.
    pub(crate) async fn lookup_authorized_device_keys(
        &self,
        root_did: &str,
    ) -> super::error::Result<DeviceKeyLookup> {
        self.lookup_authorized_device_keys_with_origin(root_did, false)
            .await
            .map(|(lookup, _)| lookup)
    }

    pub(crate) async fn refresh_authorized_device_keys(
        &self,
        root_did: &str,
    ) -> super::error::Result<DeviceKeyLookup> {
        self.lookup_authorized_device_keys_with_origin(root_did, true)
            .await
            .map(|(lookup, _)| lookup)
    }

    pub(crate) async fn lookup_authorized_device_keys_with_origin(
        &self,
        root_did: &str,
        force_refresh: bool,
    ) -> super::error::Result<(DeviceKeyLookup, bool)> {
        let cache_key = root_did.to_string();
        if !force_refresh {
            let cache = self.device_key_cache().lock().await;
            if let Some(entry) = cache.get(&cache_key) {
                if entry.resolved_at.elapsed() < constants::DEVICE_KEY_CACHE_TTL {
                    return Ok((entry.lookup.clone(), true));
                }
            }
        }

        let lookup = match self
            .credentials()
            .get_authorized_device_keys(root_did)
            .await
        {
            Ok(Some(keys)) => DeviceKeyLookup::Keys(std::sync::Arc::new(keys)),
            Ok(None) => DeviceKeyLookup::Unsupported,
            Err(e) => return Err(e),
        };

        self.device_key_cache().lock().await.insert(
            cache_key,
            DeviceKeyCacheEntry {
                resolved_at: Instant::now(),
                lookup: lookup.clone(),
            },
        );
        Ok((lookup, false))
    }

    /// A newly enrolled sibling must not wait for the positive-cache TTL.
    /// Refresh a cached repository-key miss once; a fresh miss still rejects.
    /// Every returned key still comes solely from the repository callback.
    pub(crate) async fn lookup_candidate_device_key(
        &self,
        root_did: &str,
        candidate_key: &[u8],
    ) -> super::error::Result<DeviceKeyLookup> {
        let (lookup, cached) = self
            .lookup_authorized_device_keys_with_origin(root_did, false)
            .await?;
        if cached
            && matches!(&lookup, DeviceKeyLookup::Keys(keys)
            if !keys.iter().any(|key| key.as_slice() == candidate_key))
        {
            return self.refresh_authorized_device_keys(root_did).await;
        }
        Ok(lookup)
    }

    /// ADR-009 full check, device-key half (enforced):
    /// verify that a leaf's signature public key is currently published as
    /// an authorized MLS device key for the credential's root DID.
    ///
    /// Outcomes:
    /// - platform has no DID-resolution surface → reject;
    /// - key found in the authorized set → `debug!`;
    /// - key NOT in the authorized set (including "resolved, zero keys") →
    ///   structured rejection;
    /// - resolution infrastructure error → reject.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn verify_leaf_device_key_binding(
        &self,
        conversation_id: Option<&str>,
        operation: &str,
        context: &str,
        root_did: &str,
        claimed_identity: &str,
        leaf_signature_key: &[u8],
        kp_hash_prefix: &str,
    ) -> super::error::Result<()> {
        match self
            .lookup_candidate_device_key(root_did, leaf_signature_key)
            .await
        {
            Ok(DeviceKeyLookup::Unsupported) => {
                let reason = "authorized-device-key resolution is required but unsupported";
                Err(self
                    .emit_credential_binding_rejection(
                        conversation_id,
                        operation,
                        context,
                        root_did,
                        claimed_identity,
                        kp_hash_prefix,
                        reason,
                    )
                    .await)
            }
            Ok(DeviceKeyLookup::Keys(keys)) => {
                if keys.iter().any(|k| k.as_slice() == leaf_signature_key) {
                    tracing::debug!(
                        root_did,
                        context,
                        "leaf signature key verified against authorized device keys"
                    );
                    Ok(())
                } else {
                    let key_hash_prefix = sha256_prefix(leaf_signature_key);
                    let reason = format!(
                        "leaf signature key (sha256 prefix {key_hash_prefix}) is not an \
                         authorized device key for `{root_did}` ({} authorized key(s) resolved)",
                        keys.len()
                    );
                    Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            operation,
                            context,
                            root_did,
                            claimed_identity,
                            kp_hash_prefix,
                            &reason,
                        )
                        .await)
                }
            }
            Err(e) => {
                let reason = format!("authorized-device-key resolution failed: {e}");
                Err(self
                    .emit_credential_binding_rejection(
                        conversation_id,
                        operation,
                        context,
                        root_did,
                        claimed_identity,
                        kp_hash_prefix,
                        &reason,
                    )
                    .await)
            }
        }
    }

    /// ADR-009 D4 (verify inbound), enforced before commit merge/application
    /// delivery.
    ///
    /// Cross-checks the MLS sender credential extracted from a decrypted
    /// message/commit against the envelope's claimed sender DID. The envelope
    /// `senderDid` is a routing hint, not proof — a mismatch means either the
    /// DS mislabeled the envelope or the leaf credential does not belong to
    /// the claimed sender. A mismatch is returned to the caller so the frame
    /// is not applied under a false application identity.
    ///
    /// Scope note (documented limitation): at the orchestrator layer only the
    /// *sender* credential is visible per inbound frame
    /// (`DecryptResult.sender_credential`). Credentials of members *added* by
    /// an inbound commit are consumed inside `MlsCryptoContext`
    /// (`decrypt_message` → staged commit → `merge_incoming_commit`) and are
    /// not surfaced through the trait, so per-added-leaf verification at
    /// inbound-commit time needs an `MlsCryptoContext` extension (follow-up,
    /// see ADR-009 D4 "Add proposals and commits"). The sender check below
    /// still covers External-Commit joiners and commit senders, because their
    /// credential IS the sender credential of the commit frame.
    ///
    /// Stage-2 scope note: the device-key half of the ADR-009 proof
    /// (`verify_leaf_device_key_binding`) cannot run here either —
    /// `CredentialData` carries the identity but not the sender's leaf
    /// signature public key, and extending that UniFFI record is out of
    /// scope for this stage (backlog N44d). Inbound therefore enforces the
    /// available DID-root binding. OpenMLS separately authenticates the MLS
    /// frame; this check does not replace that cryptographic validation.
    pub(crate) async fn verify_inbound_sender_credential(
        &self,
        conversation_id: &str,
        envelope_sender_did: &str,
        credential_identity: &[u8],
    ) -> super::error::Result<()> {
        if envelope_sender_did.is_empty() {
            return Err(self
                .emit_credential_binding_rejection(
                    Some(conversation_id),
                    "message",
                    "process_incoming",
                    "<unknown>",
                    "<non-utf8>",
                    "",
                    "envelope carries no sender DID, so application credential binding is unavailable",
                )
                .await);
        }

        let claimed_identity = match String::from_utf8(credential_identity.to_vec()) {
            Ok(s) => s,
            Err(_) => {
                return Err(self
                    .emit_credential_binding_rejection(
                        Some(conversation_id),
                        "message",
                        "process_incoming",
                        envelope_sender_did,
                        "<non-utf8>",
                        "",
                        "sender credential identity is not UTF-8",
                    )
                    .await);
            }
        };

        match self
            .credentials()
            .verify_member_credential(envelope_sender_did, &claimed_identity)
            .await
        {
            Ok(CredentialVerification::Verified) => Ok(()),
            Ok(CredentialVerification::DidMismatch {
                expected_did,
                claimed_identity,
                claimed_root_did,
            }) => {
                let reason = format!(
                    "MLS sender credential root `{claimed_root_did}` does not match envelope sender DID `{expected_did}`"
                );
                Err(self
                    .emit_credential_binding_rejection(
                        Some(conversation_id),
                        "message",
                        "process_incoming",
                        &expected_did,
                        &claimed_identity,
                        "",
                        &reason,
                    )
                    .await)
            }
            Ok(CredentialVerification::Unverifiable { reason }) => Err(self
                .emit_credential_binding_rejection(
                    Some(conversation_id),
                    "message",
                    "process_incoming",
                    envelope_sender_did,
                    &claimed_identity,
                    "",
                    &reason,
                )
                .await),
            Err(e) => {
                let reason = format!("credential verifier error: {e}");
                Err(self
                    .emit_credential_binding_rejection(
                        Some(conversation_id),
                        "message",
                        "process_incoming",
                        envelope_sender_did,
                        &claimed_identity,
                        "",
                        &reason,
                    )
                    .await)
            }
        }
    }

    /// Stage-2 inbound leaf-binding verification (F-02 / ADR-009 D4):
    /// Verifies that every peer leaf `(credential_identity, signature_public_key)`
    /// in an inbound `Welcome`, `Commit`, or `Proposal` has a valid DID-rooted
    /// credential AND a signature key published in `CredentialStore::get_authorized_device_keys`.
    ///
    /// Skips only this exact local device's own authenticated leaf
    /// `(own_scoped_identity, own_local_public_key)`.
    pub(crate) async fn verify_inbound_peer_leaf_bindings(
        &self,
        conversation_id: Option<&str>,
        operation: &str,
        context: &str,
        own_scoped_identity: &[u8],
        leaf_bindings: &[(Vec<u8>, Vec<u8>)],
    ) -> super::error::Result<()> {
        let own_pub_key = if own_scoped_identity.is_empty() {
            None
        } else {
            self.mls_context()
                .identity_public_key(own_scoped_identity.to_vec())
                .ok()
        };

        for (identity_bytes, signature_key) in leaf_bindings {
            if let Some(ref own_pk) = own_pub_key {
                if identity_bytes.as_slice() == own_scoped_identity
                    && signature_key.as_slice() == own_pk.as_slice()
                {
                    continue;
                }
            }

            let claimed_identity = match String::from_utf8(identity_bytes.clone()) {
                Ok(s) => s,
                Err(_) => {
                    return Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            operation,
                            context,
                            "<unknown>",
                            "<non-utf8>",
                            "",
                            "inbound leaf credential identity is not UTF-8",
                        )
                        .await);
                }
            };
            let root_did = credential_root_did(&claimed_identity).to_string();
            if root_did.is_empty() {
                return Err(self
                    .emit_credential_binding_rejection(
                        conversation_id,
                        operation,
                        context,
                        "<unknown>",
                        &claimed_identity,
                        "",
                        "inbound leaf credential identity has an empty root DID",
                    )
                    .await);
            }

            match self
                .credentials()
                .verify_member_credential(&root_did, &claimed_identity)
                .await
            {
                Ok(CredentialVerification::Verified) => {}
                Ok(CredentialVerification::DidMismatch {
                    expected_did,
                    claimed_identity,
                    claimed_root_did,
                }) => {
                    let reason = format!(
                        "inbound MLS leaf credential root `{claimed_root_did}` does not match `{expected_did}`"
                    );
                    return Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            operation,
                            context,
                            &expected_did,
                            &claimed_identity,
                            "",
                            &reason,
                        )
                        .await);
                }
                Ok(CredentialVerification::Unverifiable { reason }) => {
                    return Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            operation,
                            context,
                            &root_did,
                            &claimed_identity,
                            "",
                            &reason,
                        )
                        .await);
                }
                Err(e) => {
                    let reason = format!("credential verifier error: {e}");
                    return Err(self
                        .emit_credential_binding_rejection(
                            conversation_id,
                            operation,
                            context,
                            &root_did,
                            &claimed_identity,
                            "",
                            &reason,
                        )
                        .await);
                }
            }

            self.verify_leaf_device_key_binding(
                conversation_id,
                operation,
                context,
                &root_did,
                &claimed_identity,
                signature_key,
                "",
            )
            .await?;
        }

        Ok(())
    }

    /// Single enforcing chokepoint for credential-binding failures (ADR-009
    /// D5). It emits platform-visible telemetry, then constructs the error the
    /// caller must propagate before any state-changing MLS operation.
    #[allow(clippy::too_many_arguments)]
    async fn emit_credential_binding_rejection(
        &self,
        conversation_id: Option<&str>,
        operation: &str,
        context: &str,
        expected_did: &str,
        claimed_identity: &str,
        kp_hash_prefix: &str,
        reason: &str,
    ) -> super::error::OrchestratorError {
        let convo = conversation_id.unwrap_or("<none>");
        let claimed_root = credential_root_did(claimed_identity);
        crate::error_log!(
            "[CREDENTIAL-BINDING] mode=enforce operation={} context={} conversation={} expected_did={} claimed_identity={} claimed_root_did={} kp_hash_prefix={} path=rust-orchestrator reason={}",
            operation,
            context,
            convo,
            expected_did,
            claimed_identity,
            claimed_root,
            kp_hash_prefix,
            reason
        );
        tracing::error!(
            operation,
            context,
            conversation = convo,
            expected_did,
            claimed_identity,
            claimed_root_did = claimed_root,
            kp_hash_prefix,
            reason,
            "credential binding check rejected the operation"
        );
        if let Some(observer) = self.current_event_observer().await {
            observer.on_credential_binding_warning(
                convo,
                operation,
                expected_did,
                claimed_identity,
                reason,
            );
        }
        super::error::OrchestratorError::InvalidInput(format!(
            "application DID/device credential binding rejected during {context}: {reason}"
        ))
    }

    /// ADR-009 D8 / backlog E3: store a sequencer receipt, first comparing it
    /// Record a sequencer receipt and check it against previously stored
    /// receipts for the same conversation to detect sequencer equivocation
    /// (two receipts for the same `(conversation, epoch)` with different
    /// commit hashes).
    ///
    /// Fail-closed enforcement:
    /// - On detected equivocation, persists the conflicting receipt if
    ///   possible, notifies `OrchestratorEventObserver::on_sequencer_equivocation`,
    ///   places the conversation into durable Layer 3 quarantine
    ///   (`QuarantineReason::SequencerEquivocation`), and returns
    ///   `Err(OrchestratorError::SequencerEquivocation { .. })`.
    /// - On receipt storage read/write failure, escalates via
    ///   `report_recovery_storage_failure` and returns
    ///   `Err(OrchestratorError::Storage(..))` so the caller discards the
    ///   staged commit instead of confirming unchecked.
    pub(crate) async fn record_and_check_sequencer_receipt(
        &self,
        receipt: &SequencerReceipt,
        operation: &str,
    ) -> OrchestratorResult<()> {
        let quarantine_convo_id = match self
            .resolve_legacy_group_identifier(&receipt.convo_id)
            .await
        {
            Ok(resolved) => resolved.conversation_id,
            Err(_) => receipt.convo_id.clone(),
        };

        let prior_receipts = match self
            .storage()
            .get_sequencer_receipts(&receipt.convo_id, Some(receipt.epoch))
            .await
        {
            Ok(receipts) => receipts,
            Err(e) => {
                crate::warn_log!(
                    "[SEQUENCER-EQUIVOCATION] receipt-load-failed mode=fail_closed operation={} convo_id={} epoch={} error={} — aborting commit verification",
                    operation,
                    receipt.convo_id,
                    receipt.epoch,
                    e
                );
                tracing::warn!(
                    error = %e,
                    operation,
                    convo_id = %receipt.convo_id,
                    "Failed to load stored sequencer receipts for equivocation check (failing closed)"
                );
                self.report_recovery_storage_failure(
                    &quarantine_convo_id,
                    "get_sequencer_receipts",
                    &e,
                )
                .await;
                return Err(match e {
                    OrchestratorError::Storage(msg) => OrchestratorError::Storage(msg),
                    other => OrchestratorError::Storage(other.to_string()),
                });
            }
        };

        if let Some(prior) = prior_receipts
            .iter()
            .find(|prior| prior.detect_equivocation(receipt))
        {
            let stored_hash = hex::encode(&prior.commit_hash);
            let new_hash = hex::encode(&receipt.commit_hash);
            crate::error_log!(
                "[SEQUENCER-EQUIVOCATION] mode=fail_closed operation={} convo_id={} epoch={} stored_commit_hash={} stored_sequencer_did={} stored_issued_at={} new_commit_hash={} new_sequencer_did={} new_issued_at={} — two receipts for the same (conversation, epoch) with different commit hashes prove sequencer equivocation (ADR-009 D8); rejecting commit and quarantining conversation",
                operation,
                receipt.convo_id,
                receipt.epoch,
                stored_hash,
                prior.sequencer_did,
                prior.issued_at,
                new_hash,
                receipt.sequencer_did,
                receipt.issued_at
            );
            tracing::error!(
                operation,
                convo_id = %receipt.convo_id,
                epoch = receipt.epoch,
                stored_commit_hash = %stored_hash,
                stored_sequencer_did = %prior.sequencer_did,
                new_commit_hash = %new_hash,
                new_sequencer_did = %receipt.sequencer_did,
                "sequencer equivocation detected (fail-closed — rejecting commit and quarantining conversation)"
            );
            if let Err(e) = self.storage().store_sequencer_receipt(receipt).await {
                tracing::warn!(
                    error = %e,
                    convo_id = %receipt.convo_id,
                    "Failed to persist conflicting sequencer receipt"
                );
                self.report_recovery_storage_failure(
                    &quarantine_convo_id,
                    "store_sequencer_receipt",
                    &e,
                )
                .await;
            }
            if let Some(observer) = self.current_event_observer().await {
                observer.on_sequencer_equivocation(
                    &receipt.convo_id,
                    receipt.epoch,
                    &stored_hash,
                    &new_hash,
                    &receipt.sequencer_did,
                );
            }
            self.enter_quarantine(
                &quarantine_convo_id,
                crate::orchestrator::types::QuarantineReason::SequencerEquivocation,
            )
            .await;
            return Err(OrchestratorError::SequencerEquivocation {
                convo_id: receipt.convo_id.clone(),
                epoch: receipt.epoch,
                stored_commit_hash: stored_hash,
                new_commit_hash: new_hash,
                sequencer_did: receipt.sequencer_did.clone(),
            });
        }

        if let Err(e) = self.storage().store_sequencer_receipt(receipt).await {
            crate::warn_log!(
                "[SEQUENCER-EQUIVOCATION] receipt-store-failed mode=fail_closed operation={} convo_id={} epoch={} error={} — aborting commit confirmation",
                operation,
                receipt.convo_id,
                receipt.epoch,
                e
            );
            tracing::warn!(
                error = %e,
                operation,
                convo_id = %receipt.convo_id,
                "Failed to store sequencer receipt (failing closed)"
            );
            self.report_recovery_storage_failure(
                &quarantine_convo_id,
                "store_sequencer_receipt",
                &e,
            )
            .await;
            return Err(match e {
                OrchestratorError::Storage(msg) => OrchestratorError::Storage(msg),
                other => OrchestratorError::Storage(other.to_string()),
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_package_ref(did: &str, byte_len: usize) -> KeyPackageRef {
        KeyPackageRef {
            did: did.to_string(),
            key_package_data: vec![0xA5; byte_len],
            hash: None,
            cipher_suite: "test".to_string(),
        }
    }

    fn key_package_bundle(identity: &str) -> openmls::prelude::KeyPackageBundle {
        use openmls::prelude::*;
        use openmls_basic_credential::SignatureKeyPair;
        use openmls_rust_crypto::OpenMlsRustCrypto;

        let provider = OpenMlsRustCrypto::default();
        let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let credential = BasicCredential::new(identity.as_bytes().to_vec());
        let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.to_public_vec().into(),
        };
        KeyPackage::builder()
            .build(ciphersuite, &provider, &signer, credential_with_key)
            .unwrap()
    }

    fn serialized_key_package(identity: &str) -> crate::KeyPackageData {
        use openmls::prelude::tls_codec::Serialize as _;

        let bundle = key_package_bundle(identity);
        crate::KeyPackageData {
            data: bundle
                .key_package()
                .tls_serialize_detached()
                .expect("serialize key package"),
        }
    }

    fn serialized_wrapped_key_package(identity: &str) -> crate::KeyPackageData {
        use openmls::prelude::{tls_codec::Serialize as _, MlsMessageOut};

        crate::KeyPackageData {
            data: MlsMessageOut::from(key_package_bundle(identity))
                .tls_serialize_detached()
                .expect("serialize wrapped key package"),
        }
    }

    #[test]
    fn root_did_bare() {
        assert_eq!(credential_root_did("did:plc:alice"), "did:plc:alice");
    }

    #[test]
    fn root_did_with_device_fragment() {
        assert_eq!(
            credential_root_did("did:plc:alice#device-1"),
            "did:plc:alice"
        );
    }

    #[test]
    fn claim_check_matches_bare_did() {
        assert_eq!(
            check_identity_claim("did:plc:alice", "did:plc:alice"),
            CredentialVerification::Verified
        );
    }

    #[test]
    fn claim_check_matches_device_rooted_identity() {
        assert_eq!(
            check_identity_claim("did:plc:alice", "did:plc:alice#device-1"),
            CredentialVerification::Verified
        );
    }

    #[test]
    fn claim_check_does_not_fold_method_specific_identifier_case() {
        assert!(matches!(
            check_identity_claim("did:method:Value", "did:method:value"),
            CredentialVerification::DidMismatch { .. }
        ));
    }

    #[test]
    fn claim_check_rejects_mismatched_root() {
        match check_identity_claim("did:plc:alice", "did:plc:mallory#device-1") {
            CredentialVerification::DidMismatch {
                expected_did,
                claimed_root_did,
                ..
            } => {
                assert_eq!(expected_did, "did:plc:alice");
                assert_eq!(claimed_root_did, "did:plc:mallory");
            }
            other => panic!("expected DidMismatch, got {other:?}"),
        }
    }

    #[test]
    fn claim_check_rejects_empty_identity() {
        assert!(matches!(
            check_identity_claim("did:plc:alice", ""),
            CredentialVerification::DidMismatch { .. }
        ));
    }

    #[test]
    fn extract_identity_rejects_garbage() {
        assert!(extract_key_package_identity(&[0xFF, 0x00, 0x13]).is_err());
        assert!(extract_key_package_identity(&[]).is_err());
    }

    #[test]
    fn fetched_batch_rejects_missing_or_appended_packages_before_parsing() {
        let requested = vec!["did:plc:alice".to_string()];
        let missing = Vec::new();
        let appended = vec![
            key_package_ref("did:plc:alice", 1),
            key_package_ref("did:plc:mallory", 1),
        ];

        let missing_error = validate_fetched_key_package_batch(&requested, &missing)
            .expect_err("missing package must fail exact cardinality");
        let appended_error = validate_fetched_key_package_batch(&requested, &appended)
            .expect_err("appended package must fail exact cardinality");
        assert!(missing_error.to_string().contains("returned 0"));
        assert!(appended_error.to_string().contains("returned 2"));
    }

    #[test]
    fn fetched_batch_rejects_duplicate_labels_with_exact_count() {
        let requested = vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()];
        let duplicated = vec![
            key_package_ref("did:plc:alice", 1),
            key_package_ref("did:plc:alice", 1),
        ];

        let error = validate_fetched_key_package_batch(&requested, &duplicated)
            .expect_err("duplicate label must not substitute for a missing DID");
        assert!(error.to_string().contains("do not exactly match"));
    }

    #[test]
    fn fetched_batch_rejects_oversized_element_before_tls_decode() {
        let requested = vec!["did:plc:alice".to_string()];
        let oversized = vec![key_package_ref(
            "did:plc:alice",
            MAX_FETCHED_KEY_PACKAGE_BYTES + 1,
        )];

        let error = validate_fetched_key_package_batch(&requested, &oversized)
            .expect_err("oversized invalid bytes must fail at the size gate");
        assert!(error.to_string().contains("exceeding"));
    }

    #[test]
    fn fetched_batch_rejects_oversized_aggregate() {
        let count = (MAX_FETCHED_KEY_PACKAGE_BATCH_BYTES / MAX_FETCHED_KEY_PACKAGE_BYTES) + 1;
        let requested: Vec<String> = (0..count)
            .map(|index| format!("did:plc:user{index}"))
            .collect();
        let packages: Vec<KeyPackageRef> = requested
            .iter()
            .map(|did| key_package_ref(did, MAX_FETCHED_KEY_PACKAGE_BYTES))
            .collect();

        let error = validate_fetched_key_package_batch(&requested, &packages)
            .expect_err("aggregate bytes must be bounded before parsing");
        assert!(error.to_string().contains("batch"));
        assert!(error.to_string().contains("exceeding"));
    }

    #[test]
    fn leaf_request_did_is_the_bare_did_of_an_exact_leaf_and_refuses_malformed_devices() {
        let device = "70707070-7070-4070-b070-707070707070";
        assert_eq!(
            leaf_key_package_request_did(format!("did:plc:alice#{device}").as_bytes()).unwrap(),
            "did:plc:alice"
        );
        for malformed in [
            "did:plc:alice".to_string(),
            "did:plc:alice#".to_string(),
            "did:plc:alice#device-1".to_string(),
            format!("did:plc:alice#{}", device.to_uppercase()),
            format!("did:plc:alice#{device}#{device}"),
            format!("did:plc:alice#{device}#"),
            format!("alice#{device}"),
            format!("did:plc:#{device}"),
        ] {
            assert!(
                leaf_key_package_request_did(malformed.as_bytes()).is_err(),
                "{malformed} must not become KeyPackage request authority"
            );
        }
        assert!(leaf_key_package_request_did(&[0xFF, b'#']).is_err());
    }

    #[test]
    fn outbound_binding_accepts_raw_and_mls_message_wrapped_key_packages() {
        for package in [
            serialized_key_package("did:plc:alice#device-1"),
            serialized_wrapped_key_package("did:plc:alice#device-1"),
        ] {
            enforce_outbound_key_package_did_bindings(&["did:plc:alice".to_string()], &[package])
                .expect("both supported KeyPackage encodings must bind identically");
        }
    }

    #[test]
    fn outbound_binding_rejects_trailing_bytes_for_both_encodings() {
        for mut package in [
            serialized_key_package("did:plc:alice#device-1"),
            serialized_wrapped_key_package("did:plc:alice#device-1"),
        ] {
            package.data.extend_from_slice(&[0xde, 0xad]);
            enforce_outbound_key_package_did_bindings(&["did:plc:alice".to_string()], &[package])
                .expect_err("trailing bytes must not be ignored");
        }
    }

    #[test]
    fn outbound_binding_rejects_matching_non_did_authority() {
        let error = enforce_outbound_key_package_did_bindings(
            &["alice".to_string()],
            &[serialized_key_package("alice")],
        )
        .expect_err("matching arbitrary strings are not DID authority");
        assert!(matches!(
            error,
            super::super::error::OrchestratorError::InvalidInput(_)
        ));
        assert!(error.to_string().contains("DID"));
    }

    #[test]
    fn outbound_binding_does_not_globally_fold_method_specific_id_case() {
        use petrel_core::Did;

        assert!(Did::parse("did:method:Value").is_ok());
        assert!(Did::parse("did:method:value").is_ok());
        assert!(Did::parse("did:METHOD:value").is_err());

        let error = enforce_outbound_key_package_did_bindings(
            &["did:method:Value".to_string()],
            &[serialized_key_package("did:method:value")],
        )
        .expect_err("method-specific identifier case cannot be globally normalized");
        assert!(matches!(
            error,
            super::super::error::OrchestratorError::InvalidInput(_)
        ));
    }

    /// Round-trip: build a real OpenMLS key package with a DID-rooted
    /// identity and confirm the structural extractor recovers it.
    #[test]
    fn extract_identity_round_trip() {
        let identity = "did:plc:alice#device-1";

        let kp_bytes = serialized_key_package(identity).data;

        let extracted = extract_key_package_identity(&kp_bytes).expect("extract identity");
        assert_eq!(extracted, identity);
        assert_eq!(
            check_identity_claim("did:plc:alice", &extracted),
            CredentialVerification::Verified
        );
    }

    #[cfg(feature = "legacy-orchestrator")]
    mod orchestrator_tests {
        fn rogue_group_key_package(identity: &str) -> crate::KeyPackageData {
            let dir = tempfile::tempdir().expect("rogue tempdir");
            let ctx = crate::MLSContext::new(
                dir.path().join("rogue.db").to_string_lossy().into_owned(),
                "rogue-db-key".to_string(),
                Box::new(crate::recovery_e2e_harness::InMemoryKeychain::new()),
            )
            .expect("rogue MLSContext");
            let kp = ctx
                .create_key_package(identity.as_bytes().to_vec())
                .expect("rogue create_key_package");
            crate::KeyPackageData {
                data: kp.key_package_data,
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn f02_inbound_add_commit_with_unauthorized_victim_device_key_is_rejected_and_discarded(
        ) {
            use crate::orchestrator::{
                IncomingEnvelope, MLSAPIClient, MlsCryptoContext, OrchestratorError,
            };
            use crate::recovery_e2e_harness::TestWorld;

            let mut world = TestWorld::new();
            world
                .add_client_with_did("Alice", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
                .await;
            world
                .add_client_with_did("Bob", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")
                .await;
            world
                .add_client_with_did("Victim", "did:plc:cccccccccccccccccccccccc")
                .await;
            let alice_did = world.register_device("Alice").await.unwrap();
            let bob_did = world.register_device("Bob").await.unwrap();
            let victim_did = world.register_device("Victim").await.unwrap();

            let convo = world
                .client("Alice")
                .orchestrator
                .create_group("f02-commit", None, None)
                .await
                .expect("create group");
            world
                .client("Alice")
                .orchestrator
                .swap_members(&convo.conversation_id, &[], std::slice::from_ref(&bob_did))
                .await
                .expect("add Bob");

            let welcome = world
                .client("Bob")
                .orchestrator
                .api_client()
                .get_welcome(&convo.conversation_id)
                .await
                .expect("get welcome");
            world
                .client("Bob")
                .orchestrator
                .join_group(&welcome)
                .await
                .expect("Bob join_group");

            let group_bytes = hex::decode(&convo.group_id).unwrap();
            let bob_epoch_before = world
                .client("Bob")
                .orchestrator
                .mls_context()
                .get_epoch(group_bytes.clone())
                .unwrap();
            assert_eq!(bob_epoch_before, 1);

            // Alice (or a compromised member) bypasses outbound checks and builds a valid
            // MLS Add commit introducing an unauthorized device key for Victim's DID.
            let rogue_kp = rogue_group_key_package(&format!("{victim_did}#rogue-device"));
            let add_res = world
                .client("Alice")
                .orchestrator
                .mls_context()
                .add_members(group_bytes.clone(), vec![rogue_kp])
                .expect("raw mls add_members");

            let bob = world.client("Bob");
            let err = bob
                .orchestrator
                .process_incoming(&IncomingEnvelope {
                    conversation_id: convo.conversation_id.clone(),
                    sender_did: alice_did,
                    ciphertext: add_res.commit_data,
                    timestamp: chrono::Utc::now(),
                    server_message_id: Some("f02-rogue-add-commit".to_string()),
                    canonical_entry_json: None,
                    server_epoch: None,
                    server_sequence: None,
                })
                .await
                .expect_err("inbound Add commit with unauthorized device key must be rejected");
            assert!(
                matches!(err, OrchestratorError::InvalidInput(_))
                    && err.to_string().contains("authorized device key"),
                "unexpected error: {err}"
            );
            assert_eq!(
                bob.orchestrator
                    .mls_context()
                    .get_epoch(group_bytes.clone())
                    .unwrap(),
                bob_epoch_before,
                "rejected inbound Add commit must not advance epoch"
            );
            assert!(
                bob.orchestrator
                    .mls_context()
                    .merge_incoming_commit(group_bytes.clone(), bob_epoch_before + 1)
                    .is_err(),
                "rejected inbound Add commit must discard staged commit"
            );
            let members = bob
                .orchestrator
                .mls_context()
                .group_member_identities(group_bytes)
                .unwrap();
            assert!(
                !members
                    .iter()
                    .any(|m| String::from_utf8_lossy(m).starts_with(&victim_did)),
                "rogue victim leaf must not be present in Bob's ratchet tree"
            );
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn f02_inbound_welcome_with_unauthorized_peer_device_key_is_rejected_and_rolled_back()
        {
            use crate::orchestrator::{MLSAPIClient, MLSStorageBackend, OrchestratorError};
            use crate::recovery_e2e_harness::TestWorld;

            let mut world = TestWorld::new();
            world
                .add_client_with_did("Alice", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
                .await;
            world
                .add_client_with_did("Bob", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")
                .await;
            world
                .add_client_with_did("Victim", "did:plc:cccccccccccccccccccccccc")
                .await;
            let _alice_did = world.register_device("Alice").await.unwrap();
            let bob_did = world.register_device("Bob").await.unwrap();
            let victim_did = world.register_device("Victim").await.unwrap();

            let convo = world
                .client("Alice")
                .orchestrator
                .create_group("f02-welcome", None, None)
                .await
                .expect("create group");
            let group_bytes = hex::decode(&convo.group_id).unwrap();

            // Inject an unauthorized Victim leaf into Alice's local group, then add Bob
            // so Bob receives a cryptographically valid Welcome containing the rogue leaf.
            let rogue_kp = rogue_group_key_package(&format!("{victim_did}#rogue-device"));
            let bob_kps = world
                .client("Alice")
                .orchestrator
                .api_client()
                .get_key_packages(
                    "00000000-0000-4000-8000-000000000001",
                    std::slice::from_ref(&bob_did),
                )
                .await
                .expect("fetch Bob key package");
            let bob_kp = crate::KeyPackageData {
                data: bob_kps[0].key_package_data.clone(),
            };
            let add_res = world
                .client("Alice")
                .orchestrator
                .mls_context()
                .add_members(group_bytes.clone(), vec![rogue_kp, bob_kp])
                .expect("raw mls add_members");
            world
                .client("Alice")
                .orchestrator
                .mls_context()
                .merge_pending_commit(group_bytes.clone())
                .expect("merge Alice commit");

            let bob = world.client("Bob");
            let err = bob
                .orchestrator
                .join_group(&add_res.welcome_data)
                .await
                .expect_err("inbound Welcome with unauthorized peer device key must be rejected");
            assert!(
                matches!(err, OrchestratorError::InvalidInput(_))
                    && err.to_string().contains("authorized device key"),
                "unexpected error: {err}"
            );
            assert!(
                !bob.orchestrator.mls_context().group_exists(group_bytes),
                "rejected Welcome must roll back and delete the OpenMLS group"
            );
            assert!(
                bob.storage
                    .get_group_state(&convo.group_id)
                    .await
                    .unwrap()
                    .is_none(),
                "rejected Welcome must not persist GroupState"
            );
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn f02_inbound_add_proposal_with_unauthorized_device_key_is_rejected_and_discarded() {
            use crate::orchestrator::{
                IncomingEnvelope, MLSAPIClient, MlsCryptoContext, OrchestratorError,
            };
            use crate::recovery_e2e_harness::TestWorld;

            let mut world = TestWorld::new();
            world
                .add_client_with_did("Alice", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
                .await;
            world
                .add_client_with_did("Bob", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")
                .await;
            world
                .add_client_with_did("Victim", "did:plc:cccccccccccccccccccccccc")
                .await;
            let alice_did = world.register_device("Alice").await.unwrap();
            let bob_did = world.register_device("Bob").await.unwrap();
            let victim_did = world.register_device("Victim").await.unwrap();

            let convo = world
                .client("Alice")
                .orchestrator
                .create_group("f02-proposal", None, None)
                .await
                .expect("create group");
            world
                .client("Alice")
                .orchestrator
                .swap_members(&convo.conversation_id, &[], std::slice::from_ref(&bob_did))
                .await
                .expect("add Bob");

            let welcome = world
                .client("Bob")
                .orchestrator
                .api_client()
                .get_welcome(&convo.conversation_id)
                .await
                .expect("get welcome");
            world
                .client("Bob")
                .orchestrator
                .join_group(&welcome)
                .await
                .expect("Bob join_group");

            let group_bytes = hex::decode(&convo.group_id).unwrap();
            let rogue_kp = rogue_group_key_package(&format!("{victim_did}#rogue-device"));
            let prop_res = world
                .client("Alice")
                .orchestrator
                .mls_context()
                .propose_add_member(group_bytes.clone(), rogue_kp.data)
                .expect("propose_add_member");

            let bob = world.client("Bob");
            let err = bob
                .orchestrator
                .process_incoming(&IncomingEnvelope {
                    conversation_id: convo.conversation_id.clone(),
                    sender_did: alice_did,
                    ciphertext: prop_res.proposal_message,
                    timestamp: chrono::Utc::now(),
                    server_message_id: Some("f02-rogue-add-proposal".to_string()),
                    canonical_entry_json: None,
                    server_epoch: None,
                    server_sequence: None,
                })
                .await
                .expect_err("inbound Add proposal with unauthorized device key must be rejected");
            assert!(
                matches!(err, OrchestratorError::InvalidInput(_))
                    && err.to_string().contains("authorized device key"),
                "unexpected error: {err}"
            );
            assert!(
                bob.orchestrator
                    .mls_context()
                    .accept_incoming_proposal(group_bytes, prop_res.proposal_ref)
                    .is_err(),
                "rejected inbound Add proposal must be discarded from pending_incoming_proposals"
            );
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn record_and_check_sequencer_receipt_rejects_equivocation_and_quarantines() {
            use std::sync::{Arc, Mutex};

            use crate::orchestrator::event_observer::OrchestratorEventObserver;
            use crate::orchestrator::types::{
                ConversationState, QuarantineReason, SequencerReceipt,
            };
            use crate::orchestrator::{MLSStorageBackend, OrchestratorError};
            use crate::recovery_e2e_harness::TestWorld;

            #[derive(Default)]
            struct EquivocationObserver {
                equivocations: Mutex<Vec<(String, i32, String, String, String)>>,
                quarantined: Mutex<Vec<(String, QuarantineReason)>>,
                storage_failures: Mutex<Vec<(String, String, String)>>,
            }

            impl OrchestratorEventObserver for EquivocationObserver {
                fn on_sequencer_equivocation(
                    &self,
                    convo_id: &str,
                    epoch: i32,
                    stored_commit_hash_hex: &str,
                    new_commit_hash_hex: &str,
                    sequencer_did: &str,
                ) {
                    self.equivocations.lock().unwrap().push((
                        convo_id.to_string(),
                        epoch,
                        stored_commit_hash_hex.to_string(),
                        new_commit_hash_hex.to_string(),
                        sequencer_did.to_string(),
                    ));
                }

                fn on_conversation_quarantined(
                    &self,
                    convo_id: &str,
                    reason: QuarantineReason,
                    _suspected_dids: Vec<String>,
                ) {
                    self.quarantined
                        .lock()
                        .unwrap()
                        .push((convo_id.to_string(), reason));
                }

                fn on_recovery_storage_write_failed(
                    &self,
                    convo_id: &str,
                    operation: &str,
                    error: &str,
                ) {
                    self.storage_failures.lock().unwrap().push((
                        convo_id.to_string(),
                        operation.to_string(),
                        error.to_string(),
                    ));
                }
            }

            let mut world = TestWorld::new();
            world
                .add_client_with_did("Alice", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
                .await;
            world.register_device("Alice").await.unwrap();
            let alice = world.client("Alice");
            let observer = Arc::new(EquivocationObserver::default());
            alice
                .orchestrator
                .set_event_observer(Some(observer.clone()))
                .await;

            let convo = alice
                .orchestrator
                .create_group("unit-equivocation", None, None)
                .await
                .expect("create_group");
            let convo_id = convo.conversation_id.clone();

            let first = SequencerReceipt {
                convo_id: convo_id.clone(),
                epoch: 3,
                sequencer_term: 1,
                commit_hash: vec![0x11; 32],
                sequencer_did: "did:web:sequencer.test".to_string(),
                issued_at: 1_730_000_001,
                signature: vec![0x01; 64],
            };
            alice
                .orchestrator
                .record_and_check_sequencer_receipt(&first, "unit_test")
                .await
                .expect("first receipt at epoch 3 must succeed");

            let conflicting = SequencerReceipt {
                convo_id: convo_id.clone(),
                epoch: 3,
                sequencer_term: 1,
                commit_hash: vec![0x22; 32],
                sequencer_did: "did:web:sequencer.test".to_string(),
                issued_at: 1_730_000_002,
                signature: vec![0x02; 64],
            };
            let err = alice
                .orchestrator
                .record_and_check_sequencer_receipt(&conflicting, "unit_test")
                .await
                .expect_err("conflicting receipt must fail closed");

            match err {
                OrchestratorError::SequencerEquivocation {
                    convo_id: err_convo,
                    epoch,
                    stored_commit_hash,
                    new_commit_hash,
                    sequencer_did,
                } => {
                    assert_eq!(err_convo, convo_id);
                    assert_eq!(epoch, 3);
                    assert_eq!(stored_commit_hash, hex::encode(vec![0x11; 32]));
                    assert_eq!(new_commit_hash, hex::encode(vec![0x22; 32]));
                    assert_eq!(sequencer_did, "did:web:sequencer.test");
                }
                other => panic!("expected OrchestratorError::SequencerEquivocation, got {other:?}"),
            }

            let equivocations = observer.equivocations.lock().unwrap().clone();
            assert_eq!(equivocations.len(), 1);
            assert_eq!(equivocations[0].0, convo_id);
            assert_eq!(equivocations[0].1, 3);
            assert_eq!(equivocations[0].2, hex::encode(vec![0x11; 32]));
            assert_eq!(equivocations[0].3, hex::encode(vec![0x22; 32]));
            assert_eq!(equivocations[0].4, "did:web:sequencer.test");

            let quarantined = observer.quarantined.lock().unwrap().clone();
            assert_eq!(
                quarantined,
                vec![(convo_id.clone(), QuarantineReason::SequencerEquivocation)]
            );

            let q_state = alice
                .orchestrator
                .get_conversation_quarantine_state(&convo_id)
                .await
                .expect("conversation must be quarantined");
            assert_eq!(q_state.reason, QuarantineReason::SequencerEquivocation);
            assert!(matches!(
                alice
                    .storage
                    .get_conversation_state(&convo_id)
                    .await
                    .unwrap(),
                Some(ConversationState::Quarantined {
                    reason: QuarantineReason::SequencerEquivocation,
                    ..
                })
            ));
            let persisted_q = alice
                .storage
                .get_persisted_quarantine(&convo_id)
                .expect("quarantine row must be persisted");
            assert_eq!(persisted_q.0, "sequencer_equivocation");

            let stored_receipts = alice
                .storage
                .get_sequencer_receipts(&convo_id, Some(3))
                .await
                .unwrap();
            assert_eq!(
                stored_receipts.len(),
                2,
                "both original and conflicting receipts should be persisted as evidence"
            );
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn record_and_check_sequencer_receipt_fails_closed_on_storage_errors() {
            use std::sync::{Arc, Mutex};

            use crate::orchestrator::event_observer::OrchestratorEventObserver;
            use crate::orchestrator::types::SequencerReceipt;
            use crate::orchestrator::OrchestratorError;
            use crate::recovery_e2e_harness::TestWorld;

            #[derive(Default)]
            struct StorageFailureObserver {
                storage_failures: Mutex<Vec<(String, String, String)>>,
            }

            impl OrchestratorEventObserver for StorageFailureObserver {
                fn on_recovery_storage_write_failed(
                    &self,
                    convo_id: &str,
                    operation: &str,
                    error: &str,
                ) {
                    self.storage_failures.lock().unwrap().push((
                        convo_id.to_string(),
                        operation.to_string(),
                        error.to_string(),
                    ));
                }
            }

            let mut world = TestWorld::new();
            world
                .add_client_with_did("Alice", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
                .await;
            world.register_device("Alice").await.unwrap();
            let alice = world.client("Alice");
            let observer = Arc::new(StorageFailureObserver::default());
            alice
                .orchestrator
                .set_event_observer(Some(observer.clone()))
                .await;

            let convo = alice
                .orchestrator
                .create_group("unit-receipt-storage-err", None, None)
                .await
                .expect("create_group");
            let receipt = SequencerReceipt {
                convo_id: convo.conversation_id.clone(),
                epoch: 1,
                sequencer_term: 1,
                commit_hash: vec![0x33; 32],
                sequencer_did: "did:web:sequencer.test".to_string(),
                issued_at: 1_730_000_003,
                signature: vec![0x03; 64],
            };

            alice.storage.fail_next_get_sequencer_receipts();
            let read_err = alice
                .orchestrator
                .record_and_check_sequencer_receipt(&receipt, "unit_test")
                .await
                .expect_err("get_sequencer_receipts failure must fail closed");
            assert!(
                matches!(read_err, OrchestratorError::Storage(_)),
                "expected Storage error, got {read_err:?}"
            );

            alice.storage.fail_next_store_sequencer_receipt();
            let write_err = alice
                .orchestrator
                .record_and_check_sequencer_receipt(&receipt, "unit_test")
                .await
                .expect_err("store_sequencer_receipt failure must fail closed");
            assert!(
                matches!(write_err, OrchestratorError::Storage(_)),
                "expected Storage error, got {write_err:?}"
            );

            let failures = observer.storage_failures.lock().unwrap().clone();
            assert!(
                failures
                    .iter()
                    .any(|(cid, op, _)| cid == &convo.conversation_id
                        && op == "get_sequencer_receipts"),
                "expected get_sequencer_receipts failure escalation, got {failures:?}"
            );
            assert!(
                failures
                    .iter()
                    .any(|(cid, op, _)| cid == &convo.conversation_id
                        && op == "store_sequencer_receipt"),
                "expected store_sequencer_receipt failure escalation, got {failures:?}"
            );
        }
    }
}
