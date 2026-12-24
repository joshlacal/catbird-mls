//! Device keys an entry pass verifies against when a member's device or account is gone (`I4`).
//!
//! A conversation's log keeps the entries of devices removed since they signed them, and an
//! account that is deleted or unreachable keeps its leaves until a Commit removes them. Neither
//! may stop the entries of the members who stay.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::native_client::CatbirdMlsClient;
use super::chat_wire;
use super::repair::StallCause;
use crate::error::MLSError;
use crate::push::AuthorizedPeerDeviceKey;
use crate::storage::SqlTx;

/// What a directory verification retains of a device it proved both enrolled and revoked.
#[derive(Serialize, Deserialize)]
struct RetainedRetiredKey {
    /// The device's enrolled signature key, hex.
    key: String,
    /// The earliest verified time from which the key signs nothing.
    cutoff_ms: u64,
}

const RETIRED_KEY_PREFIX: &str = "native.verified_retired_device_key:";

/// Retain a revoked device's enrolled key and its cutoff, from the directory verification that
/// proved both.
pub(in crate::client) fn retain_retired_device_key(
    tx: &SqlTx<'_>,
    did: &str,
    device_id: &str,
    key: &[u8],
    cutoff_ms: u64,
    now_ms: i64,
) -> Result<(), MLSError> {
    tx.put_account_meta(
        &format!("{RETIRED_KEY_PREFIX}{did}:{device_id}"),
        &serde_json::to_string(&RetainedRetiredKey {
            key: hex::encode(key),
            cutoff_ms,
        })?,
        now_ms,
    )
}

/// The keys of devices that were enrolled and are now revoked, each with its cutoff. A key
/// authorizes only an entry the sequencer's signed receipt times strictly before that cutoff.
#[derive(Default)]
pub(super) struct RetiredDeviceKeys(Vec<(AuthorizedPeerDeviceKey, u64)>);

impl RetiredDeviceKeys {
    /// The retired keys `entry` may still verify under.
    ///
    /// The time is `sequencerReceipt.issuedAtMs`, never the signer's own claim. Every use of an
    /// entry verifies that receipt (`I13`) before any effect, so a wrong time here can only
    /// fail the entry later, not authorize it.
    fn valid_at<'a>(
        &'a self,
        entry: &Value,
    ) -> impl Iterator<Item = &'a AuthorizedPeerDeviceKey> + 'a {
        let issued_at_ms = entry["sequencerReceipt"]["issuedAtMs"].as_u64();
        self.0
            .iter()
            .filter(move |(_, cutoff_ms)| issued_at_ms.is_some_and(|at| at < *cutoff_ms))
            .map(|(key, _)| key)
    }

    /// `keys` and the retired keys `entry` may still verify under.
    pub(super) fn with<'a>(
        &self,
        entry: &Value,
        keys: &'a [AuthorizedPeerDeviceKey],
    ) -> Cow<'a, [AuthorizedPeerDeviceKey]> {
        let mut keys = Cow::Borrowed(keys);
        for retired in self.valid_at(entry) {
            keys.to_mut().push(retired.clone());
        }
        keys
    }

    /// [`Self::with`] for keys grouped by account.
    pub(super) fn with_by_did<'a>(
        &self,
        entry: &Value,
        keys_by_did: &'a BTreeMap<String, Vec<AuthorizedPeerDeviceKey>>,
    ) -> Cow<'a, BTreeMap<String, Vec<AuthorizedPeerDeviceKey>>> {
        let mut keys_by_did = Cow::Borrowed(keys_by_did);
        for retired in self.valid_at(entry) {
            keys_by_did
                .to_mut()
                .entry(retired.did.clone())
                .or_default()
                .push(retired.clone());
        }
        keys_by_did
    }
}

impl RetiredDeviceKeys {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether this exact device was revoked.
    pub(super) fn holds(&self, did: &str, device_id: &str) -> bool {
        self.0
            .iter()
            .any(|(key, _)| key.did == did && key.device_id == device_id)
    }

    /// Whether this is the leaf of a device its account enrolled with exactly this key and has
    /// since revoked. Such a leaf stays in a group until a Commit removes it. It proves whose
    /// leaf it is and nothing else: the key authorizes no request, Welcome or Commit.
    pub(super) fn holds_leaf(&self, did: &str, device_id: &str, signature_key: &[u8]) -> bool {
        self.0.iter().any(|(key, _)| {
            key.did == did
                && key.device_id == device_id
                && key.signature_public_key == signature_key
        })
    }
}

/// Verify one member leaf of a group this device is joining: under its account's current keys,
/// or as the leaf of a device the account revoked. Returns whether the device is revoked.
pub(super) fn verify_joined_leaf(
    member: &openmls::prelude::Member,
    keys: &[AuthorizedPeerDeviceKey],
    retired: &RetiredDeviceKeys,
) -> Result<bool, MLSError> {
    let identity = member.credential.serialized_content();
    let is_retired = crate::push::root_did_from_credential_bytes(identity)
        .is_ok_and(|(did, device)| retired.holds_leaf(&did, &device, &member.signature_key));
    if !is_retired {
        chat_wire::verify_leaf_slice_i4(identity, &member.signature_key, keys)?;
    }
    Ok(is_retired)
}

impl CatbirdMlsClient {
    /// The retained keys of the revoked devices of `dids`.
    pub(super) fn retired_device_keys<'a>(
        &self,
        dids: impl IntoIterator<Item = &'a str>,
    ) -> Result<RetiredDeviceKeys, MLSError> {
        let dids: BTreeSet<&str> = dids.into_iter().collect();
        let mut retired = self.all_retired_device_keys()?;
        retired.0.retain(|(key, _)| dids.contains(key.did.as_str()));
        Ok(retired)
    }

    /// Every revoked device's key this device retains.
    pub(super) fn all_retired_device_keys(&self) -> Result<RetiredDeviceKeys, MLSError> {
        self.db
            .read_tx(|tx| tx.list_account_meta_prefix(RETIRED_KEY_PREFIX))?
            .into_iter()
            .filter_map(|(name, raw)| {
                // The listing treats `_` as a wildcard. A device ID holds no colon.
                let (did, device_id) = name.strip_prefix(RETIRED_KEY_PREFIX)?.rsplit_once(':')?;
                Some((did.to_owned(), device_id.to_owned(), raw))
            })
            .map(|(did, device_id, raw)| {
                let retained: RetainedRetiredKey = serde_json::from_str(&raw)?;
                let signature_public_key = hex::decode(&retained.key).map_err(|_| {
                    MLSError::Cryptography("corrupt retained retired device key".into())
                })?;
                Ok((
                    AuthorizedPeerDeviceKey {
                        did,
                        device_id,
                        signature_public_key,
                    },
                    retained.cutoff_ms,
                ))
            })
            .collect::<Result<_, _>>()
            .map(RetiredDeviceKeys)
    }
}

/// The device directories one entry pass read.
#[derive(Default)]
pub(super) struct PassDirectories {
    /// Accounts whose directory was reused from the last minute instead of proven afresh.
    pub(super) reused: BTreeSet<String>,
    /// Accounts whose directory could not be proven, with the failure. They have no current
    /// keys in this pass: an entry that needs one fails, and every other entry goes on.
    pub(super) unavailable: BTreeMap<String, MLSError>,
    /// The entry being applied, by its index in the pass.
    pub(super) current_entry: Option<usize>,
}

impl PassDirectories {
    /// The failure to report for a pass that stopped with `error`, and the entry it stopped at
    /// with the cause, if the entry is what stopped it. When that entry names an account whose
    /// directory could not be proven, that is the failure: the entry was not refused on its own
    /// evidence.
    pub(super) fn stopped(
        &mut self,
        entries: &[Value],
        error: MLSError,
    ) -> (MLSError, Option<(i64, StallCause)>) {
        let Some(entry) = self.current_entry.and_then(|index| entries.get(index)) else {
            return (error, None);
        };
        let mut named = BTreeMap::new();
        chat_wire::collect_dids_from_json(entry, &mut named);
        let unavailable = named.keys().find_map(|did| self.unavailable.remove(did));
        let directory_unavailable = unavailable.is_some();
        let error = unavailable.unwrap_or(error);
        let stalled = entry["seq"]
            .as_i64()
            .zip(StallCause::of(&error, directory_unavailable));
        (error, stalled)
    }
}

/// The failure of a directory read that the account's server refused with `status`, naming the
/// refusal's XRPC code when it says that the account is gone.
pub(in crate::client) fn directory_read_refused(what: &str, status: u16, body: &[u8]) -> MLSError {
    let code = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|answer| answer["error"].as_str().map(str::to_owned))
        .filter(|code| matches!(status, 400 | 404) && GONE_ACCOUNT_CODES.contains(&code.as_str()))
        .map(|code| format!(" ({code})"))
        .unwrap_or_default();
    MLSError::Internal(format!("I4 PDS {what} failed with HTTP {status}{code}"))
}

/// The XRPC codes by which a repository's own server says that the account is not there.
const GONE_ACCOUNT_CODES: [&str; 3] = ["RepoNotFound", "RepoTakendown", "RepoDeactivated"];

/// Whether [`directory_read_refused`] made `error` for an account that is gone.
pub(super) fn is_account_gone(error: &MLSError) -> bool {
    matches!(error, MLSError::Internal(message)
        if GONE_ACCOUNT_CODES.iter().any(|code| message.ends_with(&format!(" ({code})"))))
}
