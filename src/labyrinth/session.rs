//! One account's async Spaces-only Labyrinth session plus persisted state.

use std::sync::Arc;

use labyrinth::client::{
    delete_account_remote, Backends, CompositeDirectory, Labyrinth, LoadedMessage, PurgeReport,
    RecoveryMethod, RecoveryRekeyPlan, RedactedMessage, RepinProposal, ResolvedRoster,
    RosterExclusion, RotationReport, ShreddedMessage, ThreadCursor, ThreadList,
};
use labyrinth::mailbox::{EpochPublic, MailboxKeys};
use labyrinth::recovery_share::RecoveryShares;
use labyrinth::sign::XVerifyingKey;
use labyrinth::store::pds::{PdsDirectory, PdsPublisher, PublicRepoBackend};
use labyrinth::store::space::{
    SpaceMailboxStore, SpaceRef, SpaceRpc, MAILBOX_SKEY, MAILBOX_SPACE_TYPE,
};
use labyrinth::store::{
    keys_valid_for, ChatDeviceKey, KeyPublisher, MailboxDirectory, MailboxStore, MaybeSend,
    MaybeSync, MemberDeviceKey, SequencerReceiptKey, ThreadStore, TimeRange, VouchAt,
};
use labyrinth::virtual_device::Mechanism;
use zeroize::Zeroizing;

pub mod circle_roster;
pub mod member_outage;

use self::member_outage::{BackupWrite, MemberOutage};
use super::map_error;
use super::recovery_shares::GatewayRecoveryShareStore;
use super::signer::{ChatKeySigner, LatchedTransportSigner, SignerFault};
use super::space::{
    thread_placement_key, Placement, ResolvingSpaceThreadStore, SpaceMailbox, ThreadPlacement,
};
use super::state::StateVault;
use super::transport::{DsDirectoryStore, GatewayXrpcTransport, PreparedAccountDeletion};
pub use crate::orchestrator::error::{OrchestratorError, Result as AuthorityResult};
use AuthorityResult as Result;
/// One member dropped during a mailbox epoch rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationExclusion {
    pub device_key: Option<[u8; 32]>,
    pub reason: String,
    pub recovery_method: Option<Mechanism>,
}

/// A rotation result whose exclusions and re-keyed recovery methods remain visible to native clients.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionRotationReport {
    pub new_epoch: u64,
    pub exclusions: Vec<RotationExclusion>,
    pub rekeyed_recovery_code: Option<String>,
    pub rekeyed_passkeys: Vec<[u8; 16]>,
}

impl core::fmt::Debug for SessionRotationReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionRotationReport")
            .field("new_epoch", &self.new_epoch)
            .field("exclusions", &self.exclusions)
            .field(
                "rekeyed_recovery_code",
                &self.rekeyed_recovery_code.as_ref().map(|_| "<redacted>"),
            )
            .field("rekeyed_passkeys", &self.rekeyed_passkeys)
            .finish()
    }
}

/// Independent evidence that an account already has an archive. A fresh
/// device must restore from an existing method instead of creating epoch 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPresence {
    pub local_state: bool,
    pub mailbox_epoch: bool,
    pub pds_head: bool,
    pub ds_head: bool,
}

impl RecoveryPresence {
    pub fn requires_recovery(&self) -> bool {
        !self.local_state && (self.mailbox_epoch || self.pds_head || self.ds_head)
    }
}

fn rotation_report(
    report: RotationReport,
    recovery_methods: &[RecoveryMethod],
) -> SessionRotationReport {
    // Only a code replacement belongs in the user-visible code receipt.
    // Passkey and keychain setup material is never a printable recovery code.
    let rekeyed_recovery_code = report
        .rekeyed_recoveries
        .iter()
        .find(|method| method.mechanism == Mechanism::Code)
        .map(|method| method.setup.code.to_string());
    let rekeyed_passkeys = report
        .unreplaced_recovery_methods
        .iter()
        .filter(|m| m.mechanism == Mechanism::Passkey)
        .map(|m| m.vdevice_id)
        .collect();
    let exclusions = report
        .excluded
        .into_iter()
        .map(|excluded| {
            let recovery_method = excluded.device_key.and_then(|key| {
                recovery_methods
                    .iter()
                    .find(|method| method.device_key == key)
                    .map(|method| method.mechanism)
            });
            RotationExclusion {
                device_key: excluded.device_key.map(|key| key.0),
                reason: match excluded.reason {
                    labyrinth::client::ExclusionReason::MalformedMember => "malformed-member",
                    labyrinth::client::ExclusionReason::MissingDeviceRecord => {
                        "missing-device-record"
                    }
                    labyrinth::client::ExclusionReason::InvalidDeviceRecord => {
                        "invalid-device-record"
                    }
                    labyrinth::client::ExclusionReason::InvalidMac => "invalid-membership",
                    labyrinth::client::ExclusionReason::Unbound => "unbound-device",
                    labyrinth::client::ExclusionReason::ChatDeviceNotCurrent => {
                        "chat-device-not-current"
                    }
                    labyrinth::client::ExclusionReason::RecoveryExpired => "recovery-expired",
                    labyrinth::client::ExclusionReason::MissingRecoveryBundle => {
                        "missing-recovery-bundle"
                    }
                    labyrinth::client::ExclusionReason::InvalidRecoveryBundle => {
                        "invalid-recovery-bundle"
                    }
                    labyrinth::client::ExclusionReason::UnsignedRevocation => "unsigned-revocation",
                }
                .into(),
                recovery_method,
            }
        })
        .collect();
    SessionRotationReport {
        new_epoch: report.new_epoch,
        exclusions,
        rekeyed_recovery_code,
        rekeyed_passkeys,
    }
}

/// Authenticated local OpenMLS snapshot of a conversation's group state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalGroupSnapshot {
    pub group_id_hex: String,
    pub epoch: u64,
    pub member_dids: Vec<String>,
}

/// One DID's leaves in this device's MLS group for a conversation, as of the
/// last conversation entry the group applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalLeafKeys {
    pub applied_chat_seq: u64,
    pub keys: Vec<[u8; 32]>,
}

/// Local OpenMLS / storage authority consulted during archive flushes.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait LocalConversationAuthority: MaybeSend + MaybeSync {
    /// Returns `Ok(Some(snapshot))` when the conversation still exists in local
    /// OpenMLS or durable conversation storage, or `Ok(None)` when locally gone.
    async fn current_group_snapshot(
        &self,
        conversation_id: &str,
        queued_group_id_hex: Option<&str>,
    ) -> Result<Option<LocalGroupSnapshot>>;

    /// `did`'s leaf signing keys in this device's live MLS group for
    /// `conversation_id`. `None` when the authority holds no such group view
    /// anchored at an applied conversation entry.
    async fn leaf_keys(&self, conversation_id: &str, did: &str) -> Result<Option<LocalLeafKeys>> {
        let _ = (conversation_id, did);
        Ok(None)
    }

    /// `did`'s Ed25519 chat device signing keys verified against `did`'s PDS
    /// `blue.catbird.chat.device` repository records (`#atproto` commit proof),
    /// excluding any device retired by `blue.catbird.chat.deviceRevocation`.
    /// `None` when PDS device verification is not configured on this authority.
    async fn authorized_chat_device_keys(&self, did: &str) -> Result<Option<Vec<[u8; 32]>>> {
        let _ = did;
        Ok(None)
    }

    /// `did`'s Ed25519 chat device signing keys retired via verified append-only
    /// `blue.catbird.chat.deviceRevocation` records on `did`'s PDS.
    async fn revoked_chat_device_keys(&self, did: &str) -> Result<Vec<[u8; 32]>> {
        let _ = did;
        Ok(Vec::new())
    }

    /// `did`'s Ed25519 chat device signing keys paired with each key's earliest
    /// verified revocation instant (`createdAt` ms) from PDS `deviceRevocation`.
    /// Preserving the real revocation timestamp lets restored clients verify
    /// pre-deletion witness copies while rejecting any post-revocation use.
    async fn revoked_chat_device_keys_with_times(&self, did: &str) -> Result<Vec<([u8; 32], u64)>> {
        Ok(self
            .revoked_chat_device_keys(did)
            .await?
            .into_iter()
            .map(|k| (k, 1))
            .collect())
    }

    /// Active keys and historical cutoffs for one directory observation. Native clients
    /// derive both from the same signed repository commit and local revocation history.
    async fn chat_device_authorization(
        &self,
        did: &str,
    ) -> Result<(Option<Vec<[u8; 32]>>, Vec<([u8; 32], u64)>)> {
        let revoked = self.revoked_chat_device_keys_with_times(did).await?;
        Ok((self.authorized_chat_device_keys(did).await?, revoked))
    }

    /// `did`'s live leaf signing keys across active local MLS groups shared with
    /// this device. Every such leaf must be present and non-revoked in any
    /// device-key directory response for `did`.
    async fn shared_group_leaf_keys(&self, did: &str) -> Result<Option<Vec<[u8; 32]>>> {
        let _ = did;
        Ok(None)
    }

    /// Like [`Self::shared_group_leaf_keys`], retaining the local conversation ID
    /// holding each live leaf so diagnostics identify the offending conversation.
    async fn shared_group_leaf_entries(
        &self,
        did: &str,
    ) -> Result<Option<Vec<(Option<String>, [u8; 32])>>> {
        Ok(self
            .shared_group_leaf_keys(did)
            .await?
            .map(|keys| keys.into_iter().map(|key| (None, key)).collect()))
    }

    /// Earliest verified account deletion instant (`signed_at_ms`) recorded for `did`
    /// from an authenticated `accountDeletedEntry`, when known locally.
    async fn verified_deleted_account_ms(&self, did: &str) -> Result<Option<u64>> {
        let _ = did;
        Ok(None)
    }

    /// Whether `did`'s PDS repository returned a terminal tombstone (`RepoNotFound` / `RepoTakendown`).
    async fn is_pds_repo_tombstoned(&self, did: &str) -> Result<bool> {
        let _ = did;
        Ok(false)
    }

    /// Drop any reused verified PDS device directory for `did`, so the next
    /// [`Self::chat_device_authorization`] proves it again. Returns whether one was held.
    fn forget_cached_chat_device_directory(&self, did: &str) -> bool {
        let _ = did;
        false
    }

    /// Enforce Workstream D §1a `0xFF02` `partridge_epoch_floor` + witness + local-anchor
    /// rollback defense against a fetched `EpochPublic` before it can be used for Hawk-HPKE MEK
    /// wrapping. Default implementation is a no-op for legacy/non-native authorities.
    async fn verify_peer_mailbox_key_floor(
        &self,
        did: &str,
        fetched: &labyrinth::mailbox::EpochPublic,
        fetched_genesis_id: Option<[u8; 16]>,
    ) -> std::result::Result<(), labyrinth::Error> {
        let _ = (did, fetched, fetched_genesis_id);
        Ok(())
    }

    /// Where the member epochs that a backup write may still address during an outage are kept.
    /// `None` never addresses a member whose own server cannot be read.
    fn member_outage(&self) -> Option<&MemberOutage> {
        None
    }

    /// Whether this device itself finds that `did`'s own server does not serve the account: it
    /// cannot be reached, it fails, or it says that the account is inactive or absent. The
    /// answer of `mls-ds` about that server is never enough.
    async fn is_member_server_down(&self, did: &str) -> bool {
        let _ = did;
        false
    }

    /// `did`'s chat device keys that a revocation this device verified earlier retired, each with
    /// its cutoff in ms. Local: asks no server.
    async fn known_revoked_chat_device_keys(&self, did: &str) -> Result<Vec<([u8; 32], u64)>> {
        let _ = did;
        Ok(Vec::new())
    }

    /// What [`Self::set_confirmed_epoch`] last kept for `did`.
    async fn confirmed_epoch(&self, did: &str) -> Result<Option<Vec<u8>>> {
        let _ = did;
        Ok(None)
    }

    /// Keeps which mailbox epoch both sources last reported for `did`, the device that attested
    /// it, and what this device knew of `did`'s devices by then.
    async fn set_confirmed_epoch(&self, did: &str, confirmed: Vec<u8>) -> Result<()> {
        let _ = (did, confirmed);
        Ok(())
    }
}

/// `mls-ds` reports which devices are conversation members; this device's MLS
/// group authenticates them independently. The devices the DS reports active
/// at the last entry the local group applied must be exactly that group's
/// leaves for the DID, so the DS can neither add a writer or sender
/// attestation key nor hide one.
/// ponytail: devices active only outside the local view (before this device
/// joined, after a removal it applied) stay DS-attested; a durable local leaf
/// log would cover them.
struct LocallyCheckedDirectory {
    inner: Box<dyn MailboxDirectory>,
    /// The `mls-ds` half of a two-source `inner`, read alone only for [`MemberOutage`].
    ds: Option<Box<dyn MailboxDirectory>>,
    authority: Arc<dyn LocalConversationAuthority>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for LocallyCheckedDirectory {
    async fn latest(
        &self,
        did: &str,
    ) -> labyrinth::Result<Option<labyrinth::mailbox::EpochPublic>> {
        if let Some(error) = self.known_outage(did) {
            return self.epoch_during_outage(did).await.map(Some).ok_or(error);
        }
        let removed = self.removed_before_read(did).await;
        let fetched = match self.inner.latest(did).await {
            Err(error @ labyrinth::Error::Backend(_)) => {
                return self.epoch_during_outage(did).await.map(Some).ok_or(error);
            }
            fetched => fetched?,
        };
        if let Some(ref epoch) = fetched {
            self.check_epoch_floor(did, epoch).await?;
            if let Some(removed) = removed {
                self.epoch_reported(did, epoch, removed);
            }
        }
        Ok(fetched)
    }

    async fn latest_two_source(
        &self,
        did: &str,
    ) -> labyrinth::Result<Option<labyrinth::mailbox::EpochPublic>> {
        let fetched = self.inner.latest_two_source(did).await?;
        if let Some(ref epoch) = fetched {
            let fetched_genesis_id = epoch.is_genesis().then(|| {
                labyrinth_protocol::leaf_extension::derive_partridge_genesis_id(&epoch.head)
            });
            self.authority
                .verify_peer_mailbox_key_floor(did, epoch, fetched_genesis_id)
                .await?;
        }
        Ok(fetched)
    }

    async fn epoch(
        &self,
        did: &str,
        seq: u64,
    ) -> labyrinth::Result<Option<labyrinth::mailbox::EpochPublic>> {
        self.inner.epoch(did, seq).await
    }

    async fn epoch_chain(
        &self,
        did: &str,
    ) -> labyrinth::Result<Option<(Vec<labyrinth_protocol::EpochPublicHeader>, u64)>> {
        self.inner.epoch_chain(did).await
    }

    async fn device_transport_keys(&self, did: &str) -> labyrinth::Result<Vec<ChatDeviceKey>> {
        if let Some(error) = self.known_outage(did) {
            return self.device_keys_during_outage(did).await.ok_or(error);
        }
        // The PDS directory may be a reused proof from before the account enrolled a device or
        // published a revocation. Prove it again once before failing closed on a shared leaf or
        // leaving out a live device: that device may attest the account's newest epoch, and a
        // sender that cannot see it drops the account from the archive roster.
        let mut checked = self.checked_device_transport_keys(did).await;
        let settled = matches!(
            checked,
            Err(_)
                | Ok(CheckedDeviceKeys::Keys {
                    unlisted_device: false,
                    ..
                })
        );
        if !settled && self.authority.forget_cached_chat_device_directory(did) {
            checked = self.checked_device_transport_keys(did).await;
        }
        let unproven = match &checked {
            Err(labyrinth::Error::Backend(_)) => true,
            // The server says that the repository is gone, which only a verified account
            // deletion proves.
            Ok(CheckedDeviceKeys::Keys { .. }) => self.is_unproven_tombstone(did).await?,
            _ => false,
        };
        if unproven {
            if let Some(keys) = self.device_keys_during_outage(did).await {
                return Ok(keys);
            }
        }
        match checked? {
            CheckedDeviceKeys::Keys {
                keys,
                proven_leaves,
                ..
            } => {
                // An account that is not proven gone must not be left out of a backup either.
                if let Some(error) = unproven.then(|| self.known_outage(did)).flatten() {
                    return Err(error);
                }
                if let Some(leaves) = proven_leaves {
                    self.devices_reported(did, &keys, &leaves).await;
                }
                Ok(keys)
            }
            CheckedDeviceKeys::SharedLeafMismatch(error) => Err(error),
        }
    }

    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> labyrinth::Result<Option<Vec<MemberDeviceKey>>> {
        let reported = self.inner.member_device_keys(thread_id, did).await?;
        let local = self
            .authority
            .leaf_keys(thread_id, did)
            .await
            .map_err(|error| labyrinth::Error::Backend(format!("local MLS group: {error}")))?;
        if let Some(local) = local {
            let active: std::collections::BTreeSet<[u8; 32]> = reported
                .iter()
                .flatten()
                .filter(|device| device.active_at(local.applied_chat_seq))
                .map(|device| device.key)
                .collect();
            if active != local.keys.into_iter().collect() {
                return Err(labyrinth::Error::Backend(
                    "mls-ds member devices disagree with the local MLS group".into(),
                ));
            }
        }
        Ok(reported)
    }

    async fn sequencer_receipt_key(
        &self,
        thread_id: &str,
    ) -> labyrinth::Result<Option<SequencerReceiptKey>> {
        self.inner.sequencer_receipt_key(thread_id).await
    }

    async fn sequencer_receipt_key_for_authority(
        &self,
        thread_id: &str,
        expected_authority: &str,
    ) -> labyrinth::Result<Option<SequencerReceiptKey>> {
        self.inner
            .sequencer_receipt_key_for_authority(thread_id, expected_authority)
            .await
    }

    async fn sequencer_receipt_key_by_id(
        &self,
        thread_id: &str,
        expected_authority: &str,
        key_id: &str,
    ) -> labyrinth::Result<Option<SequencerReceiptKey>> {
        self.inner
            .sequencer_receipt_key_by_id(thread_id, expected_authority, key_id)
            .await
    }
}

/// The DS device keys for one DID after the PDS and local MLS cross-checks.
enum CheckedDeviceKeys {
    Keys {
        keys: Vec<ChatDeviceKey>,
        /// `mls-ds` reports a live device that the PDS directory neither lists nor revokes.
        /// It is left out of `keys`.
        unlisted_device: bool,
        /// The device keys that live shared groups hold, if the PDS directory was read too.
        proven_leaves: Option<std::collections::BTreeSet<[u8; 32]>>,
    },
    /// A live shared MLS leaf is missing or revoked without a PDS revocation.
    SharedLeafMismatch(labyrinth::Error),
}

impl LocallyCheckedDirectory {
    async fn check_epoch_floor(
        &self,
        did: &str,
        epoch: &labyrinth::mailbox::EpochPublic,
    ) -> labyrinth::Result<()> {
        let genesis_id = epoch
            .is_genesis()
            .then(|| labyrinth_protocol::leaf_extension::derive_partridge_genesis_id(&epoch.head));
        self.authority
            .verify_peer_mailbox_key_floor(did, epoch, genesis_id)
            .await
    }

    async fn checked_device_transport_keys(
        &self,
        did: &str,
    ) -> labyrinth::Result<CheckedDeviceKeys> {
        let mut reported = self.inner.device_transport_keys(did).await?;
        // Snapshot the raw DS view before PDS filtering so mismatch diagnostics can distinguish
        // `omitted_from_ds`, `revoked_on_ds_without_pds_revocation`, and `omitted_from_pds`.
        let ds_raw_removed: std::collections::BTreeMap<[u8; 32], Option<u64>> = reported
            .iter()
            .map(|entry| (entry.key, entry.removed_at))
            .collect();
        let verified_deleted_ms = self
            .authority
            .verified_deleted_account_ms(did)
            .await
            .map_err(|error| {
                labyrinth::Error::Backend(format!("verified deleted account: {error}"))
            })?;
        let mut revoked_times = std::collections::BTreeMap::<[u8; 32], u64>::new();
        let (allowed, revoked) = self
            .authority
            .chat_device_authorization(did)
            .await
            .map_err(|error| labyrinth::Error::Backend(format!("verified PDS devices: {error}")))?;
        for (key, at_ms) in revoked {
            revoked_times
                .entry(key)
                .and_modify(|prev| *prev = (*prev).min(at_ms))
                .or_insert(at_ms);
        }
        for entry in &mut reported {
            if let Some(&rev_ms) = revoked_times.get(&entry.key) {
                entry.removed_at = Some(entry.removed_at.map_or(rev_ms, |ds| ds.min(rev_ms)));
            }
        }
        let mut had_pds_device_list = false;
        let mut unlisted_device = false;
        if let Some(allowed) = allowed {
            had_pds_device_list = true;
            let allowed_set: std::collections::BTreeSet<[u8; 32]> = allowed.into_iter().collect();
            reported.retain(|entry| {
                let listed =
                    allowed_set.contains(&entry.key) || revoked_times.contains_key(&entry.key);
                unlisted_device |= !listed && entry.is_current();
                listed
            });
            for entry in &mut reported {
                if !allowed_set.contains(&entry.key) {
                    let rev_ms = revoked_times.get(&entry.key).copied().unwrap_or(1);
                    entry.removed_at.get_or_insert(rev_ms);
                }
            }
        }
        let is_tombstoned = self
            .authority
            .is_pds_repo_tombstoned(did)
            .await
            .map_err(|error| {
                labyrinth::Error::Backend(format!("PDS repo tombstone check: {error}"))
            })?;
        if let Some(del_ms) = verified_deleted_ms {
            if !had_pds_device_list {
                let bound =
                    crate::client::deletion_authority::self_deletion_archive_revocation_bound_ms(
                        del_ms,
                    );
                for entry in &mut reported {
                    entry.removed_at = Some(entry.removed_at.map_or(bound, |ds| ds.min(bound)));
                }
            }
        } else if is_tombstoned {
            for entry in &mut reported {
                entry.removed_at.get_or_insert(u64::MAX);
            }
        }
        let mut proven_leaves = had_pds_device_list.then(std::collections::BTreeSet::new);
        // An old deletion cannot excuse a missing device after this account returns.
        // A terminal repository plus verified erasure is the only offline-history exception.
        if verified_deleted_ms.is_none() || !is_tombstoned || had_pds_device_list {
            if let Some(shared_leaves) = self
                .authority
                .shared_group_leaf_entries(did)
                .await
                .map_err(|error| labyrinth::Error::Backend(format!("shared MLS leaves: {error}")))?
            {
                if let Some(leaves) = &mut proven_leaves {
                    leaves.extend(shared_leaves.iter().map(|(_, leaf)| *leaf));
                }
                if is_tombstoned {
                    for (_, leaf_key) in shared_leaves {
                        if !reported.iter().any(|entry| entry.key == leaf_key) {
                            return Err(labyrinth::Error::DirectoryIncomplete {
                                pds_present: false,
                                ds_present: true,
                            });
                        }
                    }
                } else {
                    let active_reported: std::collections::BTreeSet<[u8; 32]> = reported
                        .iter()
                        .filter(|entry| entry.removed_at.is_none())
                        .map(|entry| entry.key)
                        .collect();
                    for (conversation_id, leaf_key) in shared_leaves {
                        // A verified `#atproto`-signed PDS `blue.catbird.chat.deviceRevocation`
                        // (`revoked_times`) independently proves this leaf is retired even if
                        // `mls-ds` no longer retains that historical pre-wipe device row. Any
                        // unrevoked leaf omitted or falsely revoked by `mls-ds` still fails closed.
                        let pds_revoked = revoked_times.contains_key(&leaf_key);
                        if !active_reported.contains(&leaf_key) && !pds_revoked {
                            let mismatch_kind = match ds_raw_removed.get(&leaf_key) {
                                None => "omitted_from_ds",
                                Some(Some(_)) => "revoked_on_ds_without_pds_revocation",
                                Some(None) => "omitted_from_pds",
                            };
                            let convo = conversation_id.as_deref().unwrap_or("unknown");
                            return Ok(CheckedDeviceKeys::SharedLeafMismatch(
                                labyrinth::Error::Backend(format!(
                                    "chat device directory omits or revokes a live shared MLS group leaf \
                                     (kind={mismatch_kind}, peer={did}, conversation={convo})"
                                )),
                            ));
                        }
                    }
                }
            }
        }
        Ok(CheckedDeviceKeys::Keys {
            keys: reported,
            unlisted_device,
            proven_leaves,
        })
    }
}

/// Everything needed to open a Spaces-only Labyrinth session for one account and chat device.
#[derive(Clone)]
pub struct SessionDeps {
    pub did: String,
    pub transport: Arc<GatewayXrpcTransport>,
    pub signer: Arc<dyn ChatKeySigner>,
    pub vault: Arc<dyn StateVault>,
    /// Public repo `mailboxKeys` CAS backend (`com.atproto.repo.*`), when enabled.
    pub pds: Option<Arc<dyn PublicRepoBackend>>,
    /// Personal & conversation Space RPC transport (`com.atproto.space.*`).
    pub space: Option<Arc<dyn SpaceRpc>>,
    /// Saved mailbox placement & conversation Space pins.
    pub placements: Arc<dyn StateVault>,
    /// Local OpenMLS/storage authority for cross-checking `mls-ds` state.
    pub local_authority: Option<Arc<dyn LocalConversationAuthority>>,
    /// Sequencer ES256 receipt verifying key (`I13`, Gate 1).
    pub sequencer_receipt_key: Option<SequencerReceiptKey>,
    /// Optional fallback authority DID for conversation Space resolution in tests.
    pub default_conversation_authority_did: Option<String>,
    /// Skips the open-time directory reconcile and epoch catch-up for [`EPOCH_SYNC_TTL`] after
    /// one succeeded on the same client handle (`None`: always sync).
    pub epoch_sync_mark: Option<EpochSyncMark>,
}

/// One page of decrypted history (`load_thread` over a time range).
#[derive(Debug, Clone, Default)]
pub struct HistoryPage {
    /// Ordered by `(timestamp, messageId)`.
    pub messages: Vec<LoadedMessage>,
    /// Corrupt or unauthenticated records that could not be opened.
    pub undecryptable: usize,
    /// Authenticated records whose MEK was not addressed to this account,
    /// as expected for history outside its membership interval.
    pub not_recipient: usize,
    /// Witness copies Labyrinth rejected because they contradict an accepted copy (ruling 3).
    pub rejected: usize,
    /// False if the Space refused the conversation's sender records; only the owner archive is included.
    pub space_readable: bool,
    /// Messages their authors unsent (verified author redactions only).
    pub redacted: Vec<RedactedMessage>,
    /// Message ids this account deleted for itself (owner tombstones in its own mailbox).
    pub deleted_for_me: Vec<String>,
    /// Messages whose GGM vault keys were punctured by a Hard Shred compaction cut.
    pub shredded: Vec<ShreddedMessage>,
    /// Missing `I13` receipt sequence numbers detected as gaps between verified
    /// application message receipts and verified control-seq markers (`P2-6`).
    pub missing_receipt_seqs: Vec<u64>,
    /// Sequence numbers of the verified control entries in the archive.
    pub control_seqs: Vec<u64>,
}

fn control_seqs(markers: &[labyrinth::client::LoadedControlMarker]) -> Vec<u64> {
    markers.iter().map(|loaded| loaded.marker.seq).collect()
}

fn history_error_counts(items: &[labyrinth::client::Undecryptable]) -> (usize, usize, usize) {
    let mut not_recipient = 0;
    let mut shredded = 0;
    for item in items {
        match item.error {
            labyrinth::Error::NotRecipient => not_recipient += 1,
            labyrinth::Error::Shredded => shredded += 1,
            _ => {}
        }
    }
    (
        items.len() - not_recipient - shredded,
        not_recipient,
        shredded,
    )
}

/// What importing a conversation's history into local storage did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: usize,
    pub already_present: usize,
    /// Copies flagged by `[CB-31]` (another copy shares the messageId).
    pub skipped_conflicts: usize,
    /// Owner-archive copies, which carry no sender DID.
    pub skipped_unattributed: usize,
    /// Frames that are not a displayable `MLSMessagePayload`.
    pub skipped_undecodable: usize,
    pub undecryptable: usize,
    /// Missing `I13` receipt sequence numbers observed across imported history pages (`P2-6`).
    pub missing_receipt_seqs: Vec<u64>,
}

fn surface(fault: &SignerFault) -> Result<()> {
    match fault.take() {
        Some(e) => Err(OrchestratorError::Credential(format!("labyrinth: {e}"))),
        None => Ok(()),
    }
}

fn space_unreachable() -> OrchestratorError {
    OrchestratorError::Api(
        "labyrinth: this account's history mailbox requires ATProto Spaces (`com.atproto.space.*`), \
         which is not reachable on this session"
            .into(),
    )
}

/// How many epoch numbers "Start fresh" will step past when the PDS already holds a public
/// snapshot for each. One orphan is the known case; the bound keeps a PDS that answers with
/// ever more of them from driving purges without end.
const MAX_RESTARTS_PAST_TAKEN_EPOCHS: u32 = 4;

/// True when publishing the genesis at `restart_epoch` ended with both directories holding
/// that epoch number under different heads: `mls-ds` took the head just made, and the PDS
/// already had another one there.
fn restart_epoch_is_taken(unfinished: Option<&labyrinth::Error>, restart_epoch: u64) -> bool {
    matches!(
        unfinished,
        Some(labyrinth::Error::DirectoryFork { pds, ds })
            if *pds == restart_epoch && *ds == restart_epoch
    )
}

/// The account's public key publisher as the mailbox Space store holds it. The store ends
/// its purge by retracting the published keys and has no way to say "these cannot be
/// retracted". A publisher that answers so (the PDS refused to delete the public key
/// records) leaves nothing more to remove, so the purge of everything else stands.
struct MailboxSpaceKeyPublisher(PdsPublisher);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KeyPublisher for MailboxSpaceKeyPublisher {
    async fn publish(
        &self,
        record: &labyrinth::records::MailboxKeysRecord,
    ) -> labyrinth::Result<()> {
        self.0.publish(record).await
    }

    async fn retract(&self) -> labyrinth::Result<()> {
        match self.0.retract().await {
            Err(labyrinth::Error::NotSupported(_)) => Ok(()),
            other => other,
        }
    }
}

/// Publishes `mls-ds` `publishEpochHead` strictly BEFORE public PDS `mailboxKeys` (`acf_00019fc8`)
/// so `(head, prevSig)` are never exposed publicly before the delivery service commits `E+1`.
struct OrderedTwoPhaseKeyPublisher {
    ds: DsDirectoryStore,
    pds: Option<MailboxSpaceKeyPublisher>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KeyPublisher for OrderedTwoPhaseKeyPublisher {
    async fn publish(
        &self,
        record: &labyrinth::records::MailboxKeysRecord,
    ) -> labyrinth::Result<()> {
        self.publish_with_promotion_sig(record, None).await
    }

    async fn publish_with_promotion_sig(
        &self,
        record: &labyrinth::records::MailboxKeysRecord,
        promotion_sig: Option<&[u8; 64]>,
    ) -> labyrinth::Result<()> {
        self.ds
            .publish_with_promotion_sig(record, promotion_sig)
            .await?;
        if let Some(ref pds) = self.pds {
            pds.publish(record).await?;
        }
        Ok(())
    }

    async fn retract(&self) -> labyrinth::Result<()> {
        match &self.pds {
            Some(pds) => pds.retract().await,
            None => self.ds.retract().await,
        }
    }
}

/// Companion publisher attached to `SpaceMailboxStore` inside [`SessionDeps::backends`].
/// Epoch head publication runs through [`OrderedTwoPhaseKeyPublisher`] in `Backends::publishers`
/// so `Labyrinth::publish_keys` supplies `promotionSig` and enforces DS-before-PDS ordering on
/// both genesis and chained rotations, while `SpaceMailboxStore::purge` still retracts public
/// keys cleanly through `retract`.
struct RetractOnlyMailboxKeyPublisher {
    ds: DsDirectoryStore,
    pds: Option<MailboxSpaceKeyPublisher>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KeyPublisher for RetractOnlyMailboxKeyPublisher {
    async fn publish(
        &self,
        _record: &labyrinth::records::MailboxKeysRecord,
    ) -> labyrinth::Result<()> {
        Ok(())
    }

    async fn retract(&self) -> labyrinth::Result<()> {
        match &self.pds {
            Some(pds) => pds.retract().await,
            None => self.ds.retract().await,
        }
    }
}

struct TransportClock(Arc<GatewayXrpcTransport>);

impl labyrinth::client::Clock for TransportClock {
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
}

impl SessionDeps {
    fn recovery_shares(&self) -> RecoveryShares {
        RecoveryShares::read_write(Box::new(GatewayRecoveryShareStore::new(
            self.did.clone(),
            self.transport.clone(),
            self.placements.clone(),
        )))
    }

    /// Check the mailbox and both public head sources independently. A
    /// partial publication still blocks a new genesis, and an unavailable
    /// source propagates an error instead of being treated as absent.
    pub async fn recovery_presence(&self) -> Result<RecoveryPresence> {
        Ok(RecoveryPresence {
            local_state: self.recovery_local_state()?,
            mailbox_epoch: self.recovery_mailbox_epoch().await?,
            pds_head: self.recovery_pds_head().await?,
            ds_head: self.recovery_ds_head().await?,
        })
    }

    // Native status checks also use these probes, but run the blocking platform
    // calls concurrently. Keep enrollment on the ordered path above.
    pub(crate) fn recovery_local_state(&self) -> Result<bool> {
        self.vault
            .has_state(&self.did)
            .map_err(OrchestratorError::Mls)
    }

    pub(crate) async fn recovery_mailbox_epoch(&self) -> Result<bool> {
        match self
            .space_store()
            .ok_or_else(space_unreachable)?
            .list_epochs()
            .await
        {
            Ok(epochs) => Ok(!epochs.is_empty()),
            Err(labyrinth::Error::NotFound("space")) => Ok(false),
            Err(err) => Err(map_error(err)),
        }
    }

    pub(crate) async fn recovery_pds_head(&self) -> Result<bool> {
        let Some(pds) = &self.pds else {
            return Ok(false);
        };
        Ok(PdsDirectory::new(pds.clone())
            .latest(&self.did)
            .await
            .map_err(map_error)?
            .is_some())
    }

    pub(crate) async fn recovery_ds_head(&self) -> Result<bool> {
        Ok(self
            .ds_directory()
            .latest(&self.did)
            .await
            .map_err(map_error)?
            .is_some())
    }

    /// Resolve the typo-corrected code against the live bundle inventory
    /// before deciding whether a recovery-share service proof is needed.
    pub async fn recovery_code_requires_share(&self, code: &str) -> Result<bool> {
        let bundles = self
            .space_store()
            .ok_or_else(space_unreachable)?
            .list_virtual_devices()
            .await
            .map_err(map_error)?;
        labyrinth::client::enroll::recovery_code_requires_share(&self.did, code, &bundles)
            .map_err(map_error)
    }

    /// Unwrap and match the passkey's live bundles without exposing the
    /// recovery code, returning only whether version-3 share access is possible.
    pub async fn passkey_recovery_requires_share(
        &self,
        credential_id: &[u8],
        prf_output_32: &[u8],
    ) -> Result<bool> {
        let bundles = self
            .space_store()
            .ok_or_else(space_unreachable)?
            .list_virtual_devices()
            .await
            .map_err(map_error)?;
        labyrinth::client::enroll::passkey_recovery_requires_share(
            &self.did,
            prf_output_32,
            credential_id,
            &bundles,
        )
        .map_err(map_error)
    }

    /// List verified passkey virtual-device bundles filtered by WebAuthn `rpId` (`U3`).
    pub async fn list_passkey_bundles_for_rp_id(
        &self,
        rp_id: &str,
    ) -> Result<Vec<labyrinth::client::PasskeyBundleInfo>> {
        let bundles = self
            .space_store()
            .ok_or_else(space_unreachable)?
            .list_virtual_devices()
            .await
            .map_err(map_error)?;
        Ok(labyrinth::client::list_passkey_bundles_for_rp_id(
            &self.did, &bundles, rp_id,
        ))
    }

    pub(crate) fn ds_directory(&self) -> DsDirectoryStore {
        DsDirectoryStore::new(self.transport.clone(), self.sequencer_receipt_key.clone())
            .with_placements(self.did.clone(), self.placements.clone())
    }

    fn space_store(&self) -> Option<SpaceMailboxStore> {
        let space = self.space.as_ref()?.clone();
        let pds = self
            .pds
            .as_ref()
            .map(|pds| MailboxSpaceKeyPublisher(PdsPublisher::new(pds.clone(), &self.did)));
        let publisher: Box<dyn KeyPublisher> = Box::new(OrderedTwoPhaseKeyPublisher {
            ds: self.ds_directory(),
            pds,
        });
        let transport = self.transport.clone();
        Some(
            SpaceMailboxStore::for_owner(&self.did, space, publisher)
                .with_clock(Arc::new(move || transport.now_ms())),
        )
    }

    fn space_store_retract_only(&self) -> Option<SpaceMailboxStore> {
        let space = self.space.as_ref()?.clone();
        let pds = self
            .pds
            .as_ref()
            .map(|pds| MailboxSpaceKeyPublisher(PdsPublisher::new(pds.clone(), &self.did)));
        let publisher: Box<dyn KeyPublisher> = Box::new(RetractOnlyMailboxKeyPublisher {
            ds: self.ds_directory(),
            pds,
        });
        let transport = self.transport.clone();
        Some(
            SpaceMailboxStore::for_owner(&self.did, space, publisher)
                .with_clock(Arc::new(move || transport.now_ms())),
        )
    }

    /// The epoch directory: `CompositeDirectory` (PDS `mailboxKeys` cross-checked
    /// against the DS head chain) when a PDS backend is configured, else the DS.
    fn directory(&self) -> Box<dyn MailboxDirectory> {
        let directory: Box<dyn MailboxDirectory> = match &self.pds {
            Some(pds) => Box::new(CompositeDirectory::new(
                Box::new(PdsDirectory::new(pds.clone())),
                Box::new(self.ds_directory()),
            )),
            None => Box::new(self.ds_directory()),
        };
        match &self.local_authority {
            Some(authority) => Box::new(LocallyCheckedDirectory {
                inner: directory,
                ds: self
                    .pds
                    .is_some()
                    .then(|| Box::new(self.ds_directory()) as Box<dyn MailboxDirectory>),
                authority: authority.clone(),
            }),
            None => directory,
        }
    }

    fn backends(&self, _placement: Placement) -> Result<Backends> {
        let space_rpc = self.space.clone().ok_or_else(space_unreachable)?;
        let space_mb = self
            .space_store_retract_only()
            .ok_or_else(space_unreachable)?;
        let ds_arc = Arc::new(self.ds_directory());

        let directory = self.directory();
        let pds_pub = self
            .pds
            .as_ref()
            .map(|pds| MailboxSpaceKeyPublisher(PdsPublisher::new(pds.clone(), &self.did)));
        let publishers: Vec<Box<dyn KeyPublisher>> = vec![Box::new(OrderedTwoPhaseKeyPublisher {
            ds: self.ds_directory(),
            pds: pds_pub,
        })];

        let persisted_floors = Self::load_writer_rev_floors(&*self.placements, &self.did);
        let mailbox: Box<dyn MailboxStore> = Box::new(SpaceMailbox::new(space_mb, Some(ds_arc)));
        mailbox.seed_writer_rev_floors(&persisted_floors);
        let threads = Box::new(ResolvingSpaceThreadStore::new(
            &self.did,
            space_rpc,
            Some(self.transport.clone()),
            self.placements.clone(),
            self.default_conversation_authority_did.clone(),
        ));
        threads.seed_writer_rev_floors(&persisted_floors);

        Ok(Backends {
            mailbox,
            threads,
            directory,
            publishers,
            clock: Box::new(TransportClock(self.transport.clone())),
        })
    }

    fn recovery_stages_key(did: &str) -> String {
        format!("recovery_share_stages:{did}")
    }

    pub(crate) fn writer_rev_floors_key(did: &str) -> String {
        format!("writer_rev_floors:{did}")
    }

    pub(crate) fn load_writer_rev_floors(
        placements: &dyn StateVault,
        did: &str,
    ) -> std::collections::BTreeMap<(String, String), String> {
        let key = Self::writer_rev_floors_key(did);
        let Ok(Some(raw)) = placements.load(&key) else {
            return std::collections::BTreeMap::new();
        };
        let Ok(entries) = serde_json::from_slice::<Vec<(String, String, String)>>(&raw) else {
            return std::collections::BTreeMap::new();
        };
        entries
            .into_iter()
            .map(|(space, writer, rev)| ((space, writer), rev))
            .collect()
    }

    pub(crate) fn persist_writer_rev_floors(
        placements: &dyn StateVault,
        did: &str,
        floors: &std::collections::BTreeMap<(String, String), String>,
    ) {
        let key = Self::writer_rev_floors_key(did);
        let mut merged = Self::load_writer_rev_floors(placements, did);
        let mut changed = false;
        for ((space, writer), rev) in floors {
            let entry = merged.entry((space.clone(), writer.clone()));
            match entry {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(rev.clone());
                    changed = true;
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    if rev.as_str() > o.get().as_str() {
                        o.insert(rev.clone());
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            return;
        }
        let encoded: Vec<(String, String, String)> =
            merged.into_iter().map(|((s, w), r)| (s, w, r)).collect();
        if let Ok(bytes) = serde_json::to_vec(&encoded) {
            let current = placements.load(&key).ok().flatten();
            let _ = placements.compare_exchange(&key, current.as_deref(), &bytes);
        }
    }

    /// Creates a standalone `ResolvingSpaceThreadStore` seeded with persisted `writer_rev_floors`.
    pub fn resolving_thread_store(&self) -> Result<ResolvingSpaceThreadStore> {
        let space_rpc = self.space.clone().ok_or_else(space_unreachable)?;
        let floors = Self::load_writer_rev_floors(&*self.placements, &self.did);
        let store = ResolvingSpaceThreadStore::new(
            &self.did,
            space_rpc,
            Some(self.transport.clone()),
            self.placements.clone(),
            self.default_conversation_authority_did.clone(),
        );
        store.seed_writer_rev_floors(&floors);
        Ok(store)
    }

    /// Opens a standalone `SpaceMailbox` seeded with persisted `writer_rev_floors`.
    pub fn open_mailbox_store(&self) -> Result<SpaceMailbox> {
        let space_mb = self.space_store().ok_or_else(space_unreachable)?;
        let ds_arc = Arc::new(self.ds_directory());
        let floors = Self::load_writer_rev_floors(&*self.placements, &self.did);
        let mailbox = SpaceMailbox::new(space_mb, Some(ds_arc));
        mailbox.seed_writer_rev_floors(&floors);
        Ok(mailbox)
    }

    /// Lists non-virtual device records currently stored in the account's `OwnerMailbox` Space.
    pub async fn list_mailbox_devices(&self) -> Result<Vec<labyrinth::records::Device>> {
        let space_mb = self.space_store().ok_or_else(space_unreachable)?;
        let ds_arc = Arc::new(self.ds_directory());
        let floors = Self::load_writer_rev_floors(&*self.placements, &self.did);
        let mailbox = SpaceMailbox::new(space_mb, Some(ds_arc));
        mailbox.seed_writer_rev_floors(&floors);
        let devices = mailbox.list_devices().await.map_err(map_error)?;
        Self::persist_writer_rev_floors(
            &*self.placements,
            &self.did,
            &mailbox.export_writer_rev_floors(),
        );
        Ok(devices)
    }

    fn saved_placement(&self) -> Result<Placement> {
        let saved = self
            .placements
            .load(&self.did)
            .map_err(OrchestratorError::Mls)?;
        match saved {
            None => Ok(Placement::Space),
            Some(b) => Placement::parse(&b).ok_or_else(|| {
                OrchestratorError::Storage(
                    "labyrinth: unsupported non-Space mailbox placement".into(),
                )
            }),
        }
    }

    fn save_placement(&self, placement: Placement) -> Result<()> {
        let current = self
            .placements
            .load(&self.did)
            .map_err(OrchestratorError::Mls)?;
        let next = placement.as_str().as_bytes();
        if current.as_deref() == Some(next) {
            return Ok(());
        }
        let swapped = self
            .placements
            .compare_exchange(&self.did, current.as_deref(), next)
            .map_err(OrchestratorError::Mls)?;
        if !swapped {
            return Err(OrchestratorError::Storage(
                "labyrinth: mailbox placement changed concurrently; reopen the session".into(),
            ));
        }
        Ok(())
    }

    /// Spaces-only mailbox probe (`G6`, `I14`, `I15`): requires reachable `com.atproto.space.*`.
    pub async fn probe_placement(&self) -> Result<Placement> {
        let space = self.space_store().ok_or_else(space_unreachable)?;
        match space.get_epoch(0).await {
            Ok(_) | Err(labyrinth::Error::NotFound("space" | "record" | "repo")) => {
                Ok(Placement::Space)
            }
            Err(e) => Err(map_error(e)),
        }
    }

    /// Remote half of account deletion without client state.
    pub async fn delete_account_remote(&self) -> labyrinth::Result<()> {
        let spaces = self.conversation_spaces()?;
        self.delete_account_remote_at(Some(Placement::Space))
            .await?;
        self.delete_conversation_records(&spaces, self.space.is_some())
            .await
    }

    /// Remote half of account deletion carrying pre-published PDS device &
    /// self-revocation CARv1 proofs so peers can verify deletion post-takedown.
    pub async fn delete_account_remote_prepared(
        &self,
        prepared: &PreparedAccountDeletion,
    ) -> labyrinth::Result<()> {
        let spaces = self.conversation_spaces()?;
        self.delete_account_remote_at_with_prepared(Some(Placement::Space), Some(prepared.clone()))
            .await?;
        self.delete_conversation_records(&spaces, self.space.is_some())
            .await
    }

    /// Confirm durable peer erasure before retracting account keys or changing any Space.
    pub async fn confirm_hosted_account_erasure(
        &self,
        prepared: &PreparedAccountDeletion,
    ) -> std::result::Result<(), super::transport::XrpcTransportError> {
        self.ds_directory()
            .submit_account_erasure(prepared, true)
            .await
    }

    pub async fn finish_confirmed_account_erasure(&self) -> labyrinth::Result<()> {
        let spaces = self.conversation_spaces()?;
        self.purge_account_mailbox(None).await?;
        self.delete_conversation_records(&spaces, self.space.is_some())
            .await
    }

    pub(crate) fn conversation_spaces(&self) -> labyrinth::Result<Vec<String>> {
        let key = thread_placement_key(&self.did);
        let Some(raw) = self
            .placements
            .load(&key)
            .map_err(|e| labyrinth::Error::Backend(e.to_string()))?
        else {
            return Ok(vec![]);
        };
        let pins: std::collections::BTreeMap<String, ThreadPlacement> =
            serde_json::from_slice(&raw)
                .map_err(|_| labyrinth::Error::Malformed("saved conversation placements"))?;
        let mut spaces = std::collections::BTreeSet::new();
        for placement in pins.into_values() {
            placement.validate()?;
            if let Some(space) = placement.space {
                spaces.insert(space);
            }
        }
        Ok(spaces.into_iter().collect())
    }

    pub(crate) async fn delete_conversation_records(
        &self,
        spaces: &[String],
        required: bool,
    ) -> labyrinth::Result<()> {
        if spaces.is_empty() && !required {
            return Ok(());
        }
        let transport = self.space.as_ref().ok_or(labyrinth::Error::NotSupported(
            "conversation Space account deletion",
        ))?;
        let mut owned =
            ResolvingSpaceThreadStore::owned_conversation_spaces(transport.as_ref()).await?;
        owned.extend(spaces.iter().cloned());
        owned.sort();
        owned.dedup();
        for space in owned {
            ResolvingSpaceThreadStore::purge_owned_records(&self.did, transport.clone(), &space)
                .await?;
        }
        Ok(())
    }

    pub async fn delete_account_remote_at(
        &self,
        placement: Option<Placement>,
    ) -> labyrinth::Result<()> {
        self.delete_account_remote_at_with_prepared(placement, None)
            .await
    }

    async fn delete_account_remote_at_with_prepared(
        &self,
        placement: Option<Placement>,
        prepared: Option<PreparedAccountDeletion>,
    ) -> labyrinth::Result<()> {
        let _ = placement;
        let ds = match prepared {
            Some(prepared) => self.ds_directory().with_prepared_deletion(prepared),
            None => self.ds_directory(),
        };
        self.purge_account_mailbox(Some(Arc::new(ds))).await
    }

    async fn purge_account_mailbox(
        &self,
        directory: Option<Arc<DsDirectoryStore>>,
    ) -> labyrinth::Result<()> {
        let space_mb = self.space_store().ok_or_else(|| {
            labyrinth::Error::Backend(
                "personal Space deletion requires the account's Space connection".into(),
            )
        })?;
        let mailbox = SpaceMailbox::new(space_mb, directory);
        let pds = self
            .pds
            .as_ref()
            .map(|p| PdsPublisher::new(p.clone(), &self.did));
        let publishers: Vec<&dyn KeyPublisher> =
            pds.iter().map(|p| p as &dyn KeyPublisher).collect();
        match delete_account_remote(&mailbox, &publishers).await {
            Ok(()) => Ok(()),
            Err(labyrinth::Error::NotFound("space")) => self.verify_mailbox_space_absent().await,
            Err(e) => Err(e),
        }
    }

    async fn verify_mailbox_space_absent(&self) -> labyrinth::Result<()> {
        let Some(space) = self.space.as_ref() else {
            return Ok(());
        };
        // Name the authority and the type: the session's grant covers this account's
        // mailbox, and a PDS refuses an unfiltered listing under such a grant.
        let body = space
            .query(
                "com.atproto.space.listSpaces",
                &[
                    ("spaceDid", self.did.clone()),
                    ("spaceType", MAILBOX_SPACE_TYPE.to_owned()),
                ],
            )
            .await
            .map_err(|e| {
                let detail = match (&e.error, &e.message) {
                    (Some(err), Some(msg)) => format!("{err}: {msg}"),
                    (Some(err), None) => err.clone(),
                    (None, Some(msg)) => msg.clone(),
                    (None, None) => "listSpaces failed".into(),
                };
                labyrinth::Error::Backend(format!("space {}: {detail}", e.status))
            })?;
        let parsed: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|_| labyrinth::Error::Malformed("listSpaces response is not JSON"))?;
        let spaces = parsed["spaces"]
            .as_array()
            .ok_or(labyrinth::Error::Malformed(
                "listSpaces spaces array is missing",
            ))?;
        let expected_mailbox = SpaceRef::mailbox(&self.did).to_string();
        let still_present = spaces.iter().any(|entry| {
            let uri = entry
                .as_str()
                .or_else(|| entry["uri"].as_str())
                .or_else(|| entry["space"].as_str());
            uri.is_some_and(|u| {
                u == expected_mailbox
                    || petrel_spaces::SpaceRef::parse(u).is_ok_and(|parsed| {
                        parsed.space_did().as_str() == self.did
                            && parsed.space_type().as_str() == "blue.catbird.partridge.mailbox"
                            && parsed.skey().as_str() == "self"
                    })
            })
        });
        if still_present {
            return Err(labyrinth::Error::Backend(
                "space mailbox still present in listSpaces after SpaceNotFound".into(),
            ));
        }
        Ok(())
    }

    async fn reconcile_directory_publication(
        &self,
        session: &mut LabyrinthSession,
    ) -> labyrinth::Result<()> {
        if session.lab.pending_directory_epoch().is_some() {
            session.lab.retry_pending_directory_publication().await?;
        }
        let Some(pds) = &self.pds else {
            return Ok(());
        };
        let local = session.lab.latest_public()?;
        let pds_latest = PdsDirectory::new(pds.clone()).latest(&self.did).await?;
        let ds_latest = self.ds_directory().latest(&self.did).await?;
        let agrees = |head: &Option<labyrinth::mailbox::EpochPublic>| {
            head.as_ref()
                .is_some_and(|head| head.seq == local.seq && head.head == local.head)
        };
        if agrees(&pds_latest) && agrees(&ds_latest) {
            return Ok(());
        }
        // Another enrolled device may have advanced both authenticated sources while this
        // device was dormant. Do not republish this device's stale local head first: that can
        // create the very PDS/DS split that `open` is meant to reconcile. Let the strict
        // CompositeDirectory sync below verify and adopt the remote chain.
        if pds_latest.is_some() && ds_latest.is_some() {
            let anchored = self.directory().latest(&self.did).await?;
            if anchored.as_ref().is_some_and(|head| {
                head.seq > local.seq || (head.seq == local.seq && head.head != local.head)
            }) {
                return Ok(());
            }
        }
        if (!agrees(&pds_latest) || !agrees(&ds_latest))
            && local.attestation.transport_public_key == self.signer.public_key()
        {
            session.lab.publish_latest_keys().await?;
        }
        Ok(())
    }

    fn transport_signer(&self, fault: &SignerFault) -> Box<LatchedTransportSigner> {
        Box::new(
            LatchedTransportSigner::new(self.signer.clone(), fault.clone())
                .with_device_id(self.transport.device_id().to_owned()),
        )
    }

    fn session(
        self,
        mut lab: Labyrinth,
        fault: SignerFault,
        persisted: Option<Zeroizing<Vec<u8>>>,
    ) -> LabyrinthSession {
        lab.set_recovery_shares(Some(self.recovery_shares()));
        let persisted = Arc::new(std::sync::Mutex::new(persisted));
        let directory = Arc::from(self.directory());
        let device_key = lab.device_public().device_key_pub.0;
        lab.set_state_sink(Box::new(VaultStateSink {
            did: self.did.clone(),
            device_key,
            placements: self.placements.clone(),
            vault: self.vault.clone(),
            persisted: persisted.clone(),
        }));
        LabyrinthSession {
            did: self.did.clone(),
            transport_key: self.signer.public_key(),
            transport: self.transport,
            lab,
            directory,
            local_authority: self.local_authority.clone(),
            space: self.space.clone(),
            fault,
            vault: self.vault,
            placements: self.placements,
            persisted,
            recovery_method_stale: false,
            passkeys_replaced: false,
            directory_publish_attempted: false,
            directory_publish_error: None,
            epoch_sync_mark: self.epoch_sync_mark.clone(),
        }
    }

    /// Opens the saved session and catches up with the mailbox; `None` if never enabled here.
    pub async fn open(self) -> Result<Option<LabyrinthSession>> {
        Ok(self
            .open_with_sync_status()
            .await?
            .map(|(session, _)| session))
    }

    /// Opens an enrolled mailbox and reads history without an intervening operation.
    /// A cached open, a change of epoch or outstanding work still forces a refresh.
    /// As with `open`, an unenrolled device stays unenrolled.
    #[cfg(any(feature = "browser", test))]
    pub async fn open_and_load_history(
        self,
        conversation_id: &str,
        range: TimeRange,
    ) -> Result<Option<HistoryPage>> {
        let Some((mut session, synced)) = self.open_with_sync_status().await? else {
            return Ok(None);
        };
        session
            .load_history_inner(conversation_id, range, !synced)
            .await
            .map(Some)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn open_for_native_restore(self) -> Result<Option<NativeRestoreSession>> {
        Ok(self
            .open_with_sync_status()
            .await?
            .map(|(session, synced)| NativeRestoreSession { session, synced }))
    }

    // The status is local to this open. Neither a recently checked-out session nor
    // a publication retry qualifies for reusing the check on an immediate read.
    async fn open_with_sync_status(self) -> Result<Option<(LabyrinthSession, bool)>> {
        let Some(saved) = self
            .vault
            .load_zeroizing(&self.did)
            .map_err(OrchestratorError::Mls)?
        else {
            return Ok(None);
        };
        let placement = self.saved_placement()?;
        let fault = SignerFault::default();
        let lab = Labyrinth::from_state(
            &saved,
            &self.did,
            self.transport_signer(&fault),
            self.backends(placement)?,
        )
        .await;
        surface(&fault)?;
        let lab = lab.map_err(map_error)?;
        let mut s = self.clone().session(lab, fault, Some(saved));
        if epoch_sync_is_fresh(&s.epoch_sync_mark) {
            // Another open of this device's session reconciled the directory and caught up with
            // the mailbox moments ago; an operation that meets an epoch it does not know fails
            // and clears this mark (`finish`), so the next open catches up again.
            return Ok(Some((s, false)));
        }
        let stable_epoch = (s.epoch_sync_mark.is_none()
            && s.pending_directory_epoch().is_none()
            && !s.has_pending_removals())
        .then(|| s.latest_epoch());
        let publication = self.reconcile_directory_publication(&mut s).await;
        s.note_directory_publication(&publication);
        if publication.is_ok() {
            let sync_res = s.sync_epochs_healing_squats().await;
            s.finish(sync_res)?;
        } else {
            s.save()?;
        }
        let synced = publication.is_ok()
            && stable_epoch == Some(s.latest_epoch())
            && s.pending_directory_epoch().is_none()
            && !s.has_pending_removals();
        Ok(Some((s, synced)))
    }

    fn mailbox_space_exists_key(&self) -> String {
        format!("mailbox_space_exists:{}", self.did)
    }

    fn has_cached_mailbox_space(&self) -> bool {
        matches!(
            self.placements.load(&self.mailbox_space_exists_key()),
            Ok(Some(_))
        )
    }

    fn record_mailbox_space_exists(&self) {
        let key = self.mailbox_space_exists_key();
        let _ = self.placements.compare_exchange(&key, None, b"1");
    }

    fn clear_mailbox_space_exists(&self) {
        let _ = self.placements.delete(&self.mailbox_space_exists_key());
    }

    /// Creates the account's personal mailbox Space on its PDS if it is not there yet.
    ///
    /// A PDS does not create a Space on first use: the Spaces reference PDS and Swan both
    /// answer `SpaceNotFound` for one that was never created, and the first thing `enable`
    /// does is read the mailbox. Without this step no account could ever enable its backup.
    /// The policy is `personalspace`: only the account itself can read or write it. A Space
    /// that already exists (another device, or an earlier attempt, created it) is left as
    /// it is and remembered locally so repeated background drains do not spam `createSpace`.
    async fn ensure_mailbox_space(&self) -> Result<()> {
        let Some(space) = &self.space else {
            return Ok(());
        };
        if self.has_cached_mailbox_space() {
            return Ok(());
        }
        let body = serde_json::json!({
            "spaceType": MAILBOX_SPACE_TYPE,
            "skey": MAILBOX_SKEY,
            "policy": { "$type": "com.atproto.personalspace.policy" },
        });
        let body = serde_json::to_vec(&body).map_err(|e| {
            OrchestratorError::InvalidInput(format!("labyrinth: createSpace request: {e}"))
        })?;
        match space
            .procedure("com.atproto.space.createSpace", &body)
            .await
        {
            Ok(_) => {
                self.record_mailbox_space_exists();
                Ok(())
            }
            Err(e) if e.error.as_deref() == Some("SpaceAlreadyExists") => {
                self.record_mailbox_space_exists();
                Ok(())
            }
            Err(e) => Err(OrchestratorError::Api(format!(
                "labyrinth: createSpace for the history mailbox failed: HTTP {} {}{}",
                e.status,
                e.error.as_deref().unwrap_or("no error name"),
                e.message
                    .as_deref()
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default(),
            ))),
        }
    }

    /// Deletes the account's personal mailbox Space on its PDS (`com.atproto.space.deleteSpace`)
    /// as the Space authority. `SpaceNotFound` is treated as already absent so retries are idempotent.
    async fn delete_mailbox_space(&self) -> Result<()> {
        let Some(space) = &self.space else {
            return Ok(());
        };
        let space_uri = SpaceRef::mailbox(&self.did).to_string();
        let body = serde_json::json!({ "space": space_uri });
        let body = serde_json::to_vec(&body).map_err(|e| {
            OrchestratorError::InvalidInput(format!("labyrinth: deleteSpace request: {e}"))
        })?;
        match space
            .procedure("com.atproto.space.deleteSpace", &body)
            .await
        {
            Ok(_) => {
                self.clear_mailbox_space_exists();
                Ok(())
            }
            Err(e) if e.status == 404 || e.error.as_deref() == Some("SpaceNotFound") => {
                self.clear_mailbox_space_exists();
                Ok(())
            }
            Err(e) => Err(OrchestratorError::Api(format!(
                "labyrinth: deleteSpace for the history mailbox failed: HTTP {} {}{}",
                e.status,
                e.error.as_deref().unwrap_or("no error name"),
                e.message
                    .as_deref()
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default(),
            ))),
        }
    }

    fn clear_mailbox_writer_rev_floors(&self) -> Result<()> {
        let key = Self::writer_rev_floors_key(&self.did);
        let mailbox_space = labyrinth::store::canonical_writer_floor_space(
            &SpaceRef::mailbox(&self.did).to_string(),
        );
        let mut floors = Self::load_writer_rev_floors(&*self.placements, &self.did);
        let before = floors.len();
        floors.retain(|(space, _), _| space != &mailbox_space);
        if floors.len() == before {
            return Ok(());
        }
        let current = self.placements.load(&key).map_err(OrchestratorError::Mls)?;
        if floors.is_empty() {
            self.placements
                .delete(&key)
                .map_err(OrchestratorError::Mls)?;
        } else {
            let encoded: Vec<(String, String, String)> = floors
                .into_iter()
                .map(|((space, author), rev)| (space, author, rev))
                .collect();
            let bytes = serde_json::to_vec(&encoded).map_err(|e| {
                OrchestratorError::InvalidInput(format!("labyrinth: writer floor encode: {e}"))
            })?;
            let swapped = self
                .placements
                .compare_exchange(&key, current.as_deref(), &bytes)
                .map_err(OrchestratorError::Mls)?;
            if !swapped {
                return Err(OrchestratorError::Mls(crate::MLSError::InvalidState(
                    "concurrent writer floor update during start fresh".into(),
                )));
            }
        }
        Ok(())
    }

    /// Deletes every public `mailboxKeys` record this account has in its PDS repo, so a
    /// restarted chain can publish at epoch numbers the old chain already used. Any failure,
    /// including a PDS that refuses to delete them, stops Start fresh before the mailbox Space
    /// or local state is touched.
    async fn retract_public_mailbox_keys(&self) -> Result<()> {
        let Some(pds) = &self.pds else {
            return Ok(());
        };
        PdsPublisher::new(pds.clone(), &self.did)
            .retract()
            .await
            .map_err(|e| {
                OrchestratorError::Api(format!(
                    "labyrinth: Start fresh could not remove this account's old public backup \
                     keys from its PDS, so it stopped before deleting anything else; retrying \
                     is safe: {e}"
                ))
            })
    }

    /// Destructively clears the account's old Labyrinth head chain and personal mailbox Space
    /// ("Start fresh") and establishes a brand-new unchained genesis at `restartEpochNumber`.
    ///
    /// Order of operations is fail-closed:
    /// 1. `mls-ds` `purgeMailbox` runs FIRST (admitting `pending_approval` only after its
    ///    pending-device hold, one hour unless the operator extends it, with no awake active
    ///    sibling) and returns the monotonic `restartEpochNumber`.
    ///    If `mls-ds` refuses, neither the PDS Space nor local state is modified.
    /// 2. Every public `blue.catbird.partridge.mailboxKeys` record in the account's PDS repo
    ///    (`self` and each epoch snapshot) is deleted. The new chain restarts at an epoch number
    ///    the old chain may already have used, and a snapshot left there would refuse the new
    ///    one (`store conflict: record already exists`). If the PDS refuses or fails, Start fresh
    ///    stops here with an error and neither the PDS Space nor local state is modified; the
    ///    purge in step 1 is idempotent, so the whole operation can be retried.
    /// 3. `com.atproto.space.deleteSpace` deletes the personal mailbox Space (`SpaceNotFound` ok).
    /// 4. Local Labyrinth session state and personal-mailbox writer floors are cleared (preserving
    ///    conversation Space placements and rollback floors).
    /// 5. `com.atproto.space.createSpace` creates a fresh personal mailbox Space.
    /// 6. `Labyrinth::initialize_at_with_report` creates an unchained genesis at `restartEpochNumber`
    ///    and publishes it to `mls-ds` (promoting a `pending_approval` caller) and PDS `mailboxKeys`.
    /// 7. Fallback: if the PDS still holds a public `mailboxKeys` snapshot for that epoch number
    ///    under another head (one written after step 2), steps 1 to 6 run again: the purge now
    ///    raises the floor to the head `mls-ds` just took, so the genesis restarts one higher.
    pub async fn start_fresh(self) -> Result<LabyrinthSession> {
        self.start_fresh_with_hook(|| Ok(())).await
    }

    pub async fn start_fresh_with_hook<F: FnOnce() -> Result<()>>(
        self,
        on_destructive_boundary: F,
    ) -> Result<LabyrinthSession> {
        let mut on_destructive_boundary = Some(on_destructive_boundary);
        let mut restarts_past_taken = 0u32;
        let mut previous_restart: Option<u64> = None;
        loop {
            let restart_epoch = self
                .ds_directory()
                .purge_mailbox_heads()
                .await
                .map_err(map_error)?;
            self.retract_public_mailbox_keys().await?;
            self.delete_mailbox_space().await?;
            self.vault
                .delete(&self.did)
                .map_err(OrchestratorError::Mls)?;
            self.placements
                .delete(&self.did)
                .map_err(OrchestratorError::Mls)?;
            self.placements
                .delete(&Self::recovery_stages_key(&self.did))
                .map_err(OrchestratorError::Mls)?;
            self.clear_mailbox_writer_rev_floors()?;
            circle_roster::clear_cache(&*self.placements, &self.did)?;
            if let Some(hook) = on_destructive_boundary.take() {
                hook()?;
            }
            self.ensure_mailbox_space().await?;
            let placement = self.probe_placement().await?;
            let fault = SignerFault::default();
            let initialized = Labyrinth::initialize_at_with_report(
                &self.did,
                restart_epoch,
                self.transport_signer(&fault),
                self.backends(placement)?,
            )
            .await;
            surface(&fault)?;
            let (lab, unfinished) = initialized.map_err(map_error)?;
            // The old snapshots were deleted above, but the PDS can still hold one for
            // `restart_epoch` that `mls-ds` never took, written after that deletion (by
            // another install racing this one). Snapshots are written once and never
            // overwritten, so the genesis just made can never match it. `mls-ds` did take
            // the new head, so purging again raises the floor to it and the next genesis
            // starts one higher. Every pass must move the restart forward, and the passes
            // are bounded; otherwise the result is reported as it is.
            if restart_epoch_is_taken(unfinished.as_ref(), restart_epoch)
                && restarts_past_taken < MAX_RESTARTS_PAST_TAKEN_EPOCHS
                && previous_restart.is_none_or(|previous| restart_epoch > previous)
            {
                restarts_past_taken += 1;
                previous_restart = Some(restart_epoch);
                continue;
            }
            self.save_placement(placement)?;
            let mut s = self.session(lab, fault, None);
            if let Some(error) = unfinished {
                let failed: labyrinth::Result<()> = Err(error);
                s.note_directory_publication(&failed);
            }
            s.save()?;
            return Ok(s);
        }
    }

    /// Opens the saved session, or initializes the account's Space mailbox (`D4` auto-enrollment).
    pub async fn enable(self) -> Result<LabyrinthSession> {
        self.try_enable().await?.ok_or_else(|| {
            OrchestratorError::InvalidInput(
                "labyrinth: this account already has history; restore it with a passkey, another device, or a recovery code".into(),
            )
        })
    }

    /// Opens or creates the archive. An existing archive without local keys requires
    /// recovery (`Ok(None)`). An unavailable directory or mailbox is an error.
    pub async fn try_enable(self) -> Result<Option<LabyrinthSession>> {
        if let Some(s) = self.clone().open().await? {
            return Ok(Some(s));
        }
        // Before the first read: a mailbox that does not exist cannot even be found empty.
        let cached_space = self.has_cached_mailbox_space();
        self.ensure_mailbox_space().await?;
        if self.recovery_presence().await?.requires_recovery() {
            return Ok(None);
        }
        let placement = self.probe_placement().await?;
        let mut fault = SignerFault::default();
        let mut initialized = Labyrinth::initialize_with_report(
            &self.did,
            self.transport_signer(&fault),
            self.backends(placement)?,
        )
        .await;
        if cached_space && matches!(initialized, Err(labyrinth::Error::NotFound("space"))) {
            // The Space was deleted externally after we cached its existence; recreate it once.
            self.clear_mailbox_space_exists();
            self.ensure_mailbox_space().await?;
            fault = SignerFault::default();
            initialized = Labyrinth::initialize_with_report(
                &self.did,
                self.transport_signer(&fault),
                self.backends(placement)?,
            )
            .await;
        }
        surface(&fault)?;
        let (lab, unfinished) = initialized.map_err(map_error)?;
        self.save_placement(placement)?;
        let mut s = self.session(lab, fault, None);
        if let Some(error) = unfinished {
            let failed: labyrinth::Result<()> = Err(error);
            s.note_directory_publication(&failed);
        }
        s.save()?;
        Ok(Some(s))
    }

    /// Enrolls this device from a 40-char recovery code (`Gate 3` atomic enrollment).
    pub async fn restore_with_recovery_code(self, code: &str) -> Result<LabyrinthSession> {
        let placement = self.probe_placement().await?;
        let fault = SignerFault::default();
        let restored = Labyrinth::restore_with_recovery_code_shared(
            &self.did,
            code,
            self.transport_signer(&fault),
            self.backends(placement)?,
            Some(self.recovery_shares()),
        )
        .await;
        surface(&fault)?;
        let (lab, enrollment) = restored.map_err(map_error)?;
        self.save_placement(placement)?;
        let existing = self
            .vault
            .load_zeroizing(&self.did)
            .map_err(OrchestratorError::Mls)?;
        circle_roster::mark_restored(&*self.placements, &self.did)?;
        let mut s = self.session(lab, fault, existing);
        s.recovery_method_stale = enrollment.stale_recovery_method;
        // The enrolled head may still be pending; saving the state keeps the
        // marker so `open` retries the publication (G15).
        if let Some(error) = enrollment.unfinished {
            s.note_directory_publication(&Err(error));
        }
        s.save()?;
        Ok(s)
    }

    /// Enrolls this device from a WebAuthn Passkey PRF secret (`Gate 3` atomic enrollment).
    pub async fn restore_with_passkey_prf(
        self,
        credential_id: &[u8],
        prf_output_32: &[u8],
    ) -> Result<LabyrinthSession> {
        let placement = self.probe_placement().await?;
        let fault = SignerFault::default();
        let restored = Labyrinth::restore_with_passkey_shared(
            &self.did,
            prf_output_32,
            credential_id,
            self.transport_signer(&fault),
            self.backends(placement)?,
            Some(self.recovery_shares()),
        )
        .await;
        surface(&fault)?;
        let (lab, enrollment) = restored.map_err(map_error)?;
        self.save_placement(placement)?;
        let existing = self
            .vault
            .load_zeroizing(&self.did)
            .map_err(OrchestratorError::Mls)?;
        circle_roster::mark_restored(&*self.placements, &self.did)?;
        let mut s = self.session(lab, fault, existing);
        s.recovery_method_stale = enrollment.stale_recovery_method;
        if let Some(error) = enrollment.unfinished {
            s.note_directory_publication(&Err(error));
        }
        s.save()?;
        Ok(s)
    }

    /// Starts a live 2-device CPace+ML-KEM-768 OTC session as the new device,
    /// writing the initiator offer record to the account's `OwnerMailbox` Space.
    pub async fn start_otc_session(
        &self,
        six_digit_code: &str,
        now_ms: u64,
    ) -> Result<(labyrinth::otc::Initiator, String, u64, u32)> {
        let space_mb = self.space_store().ok_or_else(space_unreachable)?;
        let cached_space = self.has_cached_mailbox_space();
        self.ensure_mailbox_space().await?;
        let ds_arc = Arc::new(self.ds_directory());
        let floors = Self::load_writer_rev_floors(&*self.placements, &self.did);
        let mailbox = SpaceMailbox::new(space_mb, Some(ds_arc));
        mailbox.seed_writer_rev_floors(&floors);
        let (initiator, msg) =
            Labyrinth::otc_start(&self.did, six_digit_code).map_err(map_error)?;
        let ek_len = msg.ek_otc.len() as u32;
        let session_id_hex = hex::encode(msg.sid);
        let expires_at_ms = now_ms.saturating_add(5 * 60 * 1000);
        let record = labyrinth::records::OtcSession {
            type_: labyrinth::records::nsid::OTC_SESSION.into(),
            session_id: session_id_hex.clone(),
            initiator_device_key_pubkey: labyrinth::records::Bytes(
                self.signer.public_key().to_vec(),
            ),
            ya: labyrinth::records::Bytes(msg.ya.to_vec()),
            ek_otc: labyrinth::records::Bytes(msg.ek_otc),
            yb: None,
            kem_ct: None,
            sealed_payload: None,
            expires_at: labyrinth::records::datetime_from_ms(expires_at_ms),
            created_at: labyrinth::records::datetime_from_ms(now_ms),
        };
        match mailbox.put_otc_session(&record).await {
            Ok(()) => {}
            Err(labyrinth::Error::NotFound("space")) if cached_space => {
                self.clear_mailbox_space_exists();
                self.ensure_mailbox_space().await?;
                mailbox.put_otc_session(&record).await.map_err(map_error)?;
            }
            Err(err) => return Err(map_error(err)),
        }
        Self::persist_writer_rev_floors(
            &*self.placements,
            &self.did,
            &mailbox.export_writer_rev_floors(),
        );
        Ok((initiator, session_id_hex, expires_at_ms, ek_len))
    }

    /// Lists unanswered, unexpired `otcSession` records in `OwnerMailbox`, newest first.
    pub async fn list_pending_otc_sessions(
        &self,
        now_ms: u64,
    ) -> Result<Vec<labyrinth::records::OtcSession>> {
        let mailbox = self.open_mailbox_store()?;
        let sessions = match mailbox.list_otc_sessions().await {
            Ok(sessions) => sessions,
            Err(labyrinth::Error::NotFound("space")) => Vec::new(),
            Err(err) => return Err(map_error(err)),
        };
        Self::persist_writer_rev_floors(
            &*self.placements,
            &self.did,
            &mailbox.export_writer_rev_floors(),
        );
        let mut pending: Vec<(u64, labyrinth::records::OtcSession)> = sessions
            .into_iter()
            .filter_map(|session| {
                if session.yb.is_some()
                    || session.kem_ct.is_some()
                    || session.sealed_payload.is_some()
                {
                    return None;
                }
                let expires_at_ms =
                    labyrinth::records::ms_from_datetime(&session.expires_at).ok()?;
                if now_ms >= expires_at_ms {
                    return None;
                }
                let created_at_ms =
                    labyrinth::records::ms_from_datetime(&session.created_at).ok()?;
                Some((created_at_ms, session))
            })
            .collect();
        pending.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.session_id.cmp(&b.1.session_id))
        });
        Ok(pending.into_iter().map(|(_, s)| s).collect())
    }

    /// Phase 1 of OTC completion: reads `OwnerMailbox` without consuming the initiator state.
    pub async fn fetch_otc_responder_reply(
        &self,
        session_id_hex: &str,
        now_ms: u64,
    ) -> Result<OtcReplyPoll> {
        use sha2::{Digest, Sha256};
        let mailbox = self.open_mailbox_store()?;
        let record = mailbox
            .get_otc_session(session_id_hex)
            .await
            .map_err(map_error)?;
        Self::persist_writer_rev_floors(
            &*self.placements,
            &self.did,
            &mailbox.export_writer_rev_floors(),
        );
        let Some(record) = record else {
            return Err(OrchestratorError::InvalidInput(
                "OTC session not found in OwnerMailbox".into(),
            ));
        };
        let expires_at_ms = labyrinth::records::ms_from_datetime(&record.expires_at)
            .map_err(|_| OrchestratorError::InvalidInput("Malformed OTC expiresAt".into()))?;
        if now_ms >= expires_at_ms {
            return Ok(OtcReplyPoll::Expired);
        }
        let Some(yb_bytes) = record.yb else {
            return Ok(OtcReplyPoll::Pending);
        };
        let yb: [u8; 32] = yb_bytes
            .0
            .try_into()
            .map_err(|_| OrchestratorError::InvalidInput("Malformed OTC yb".into()))?;
        let kem_ct = record
            .kem_ct
            .ok_or_else(|| OrchestratorError::InvalidInput("Missing OTC kemCt".into()))?
            .0;
        let kem_ct_len = kem_ct.len() as u32;
        let sealed_payload = record
            .sealed_payload
            .ok_or_else(|| OrchestratorError::InvalidInput("Missing OTC sealedPayload".into()))?
            .0;
        let ad = Sha256::digest(&kem_ct).to_vec();
        let responder_msg = labyrinth::otc::ResponderMessage { yb, kem_ct, ad };
        Ok(OtcReplyPoll::Ready {
            responder_msg,
            sealed_payload,
            kem_ct_len,
        })
    }

    /// Phase 2 of OTC completion: finishes `initiator` against a responder reply and enrolls.
    ///
    /// A failure reports whether the caller may try the same reply again with a copy of
    /// the initiator. That holds for a failure before the enrollment is committed that says
    /// nothing about the code or the reply: this device's placement, signer or backends, and
    /// a transport or backend error (`labyrinth::Error::Backend`). An authentication,
    /// integrity or conflict failure, and anything after the commit, ends the session.
    pub async fn complete_otc_session_with_reply(
        self,
        initiator: labyrinth::otc::Initiator,
        session_id_hex: &str,
        responder_msg: labyrinth::otc::ResponderMessage,
        sealed_payload: Vec<u8>,
        kem_ct_len: u32,
    ) -> std::result::Result<(LabyrinthSession, u64, u32), OtcCompletionError> {
        let placement = self
            .probe_placement()
            .await
            .map_err(OtcCompletionError::retryable)?;
        let backends = self
            .backends(placement)
            .map_err(OtcCompletionError::retryable)?;
        let fault = SignerFault::default();
        let enrolled = Labyrinth::enroll_via_otc_session(
            &self.did,
            initiator,
            &responder_msg,
            &sealed_payload,
            Some(session_id_hex.to_owned()),
            self.transport_signer(&fault),
            backends,
        )
        .await;
        surface(&fault).map_err(OtcCompletionError::retryable)?;
        let (lab, enrollment) = enrolled.map_err(|error| OtcCompletionError {
            may_retry_same_reply: matches!(error, labyrinth::Error::Backend(_)),
            error: map_error(error),
        })?;
        self.save_placement(placement)
            .map_err(OtcCompletionError::spent)?;
        let existing = self
            .vault
            .load_zeroizing(&self.did)
            .map_err(|error| OtcCompletionError::spent(OrchestratorError::Mls(error)))?;
        let mut s = self.session(lab, fault, existing);
        if let Some(error) = enrollment.unfinished {
            s.note_directory_publication(&Err(error));
        }
        let new_epoch = s.latest_epoch();
        s.save().map_err(OtcCompletionError::spent)?;
        Ok((s, new_epoch, kem_ct_len))
    }

    /// Completes a live 2-device OTC session on the new device once an already
    /// enrolled device has written the responder half into `OwnerMailbox`.
    pub async fn complete_otc_session(
        self,
        initiator: labyrinth::otc::Initiator,
        session_id_hex: &str,
        now_ms: u64,
    ) -> Result<(LabyrinthSession, u64, u32)> {
        match self
            .fetch_otc_responder_reply(session_id_hex, now_ms)
            .await?
        {
            OtcReplyPoll::Expired => Err(OrchestratorError::InvalidInput(
                "OTC session expired".into(),
            )),
            OtcReplyPoll::Pending => Err(OrchestratorError::InvalidInput(
                "OTC session awaiting responder completion from enrolled device".into(),
            )),
            OtcReplyPoll::Ready {
                responder_msg,
                sealed_payload,
                kem_ct_len,
            } => self
                .complete_otc_session_with_reply(
                    initiator,
                    session_id_hex,
                    responder_msg,
                    sealed_payload,
                    kem_ct_len,
                )
                .await
                .map_err(|failure| failure.error),
        }
    }
}

/// Why completing a live OTC session failed, and whether the same responder reply may be
/// tried again.
pub struct OtcCompletionError {
    pub error: OrchestratorError,
    pub may_retry_same_reply: bool,
}

impl OtcCompletionError {
    fn retryable(error: OrchestratorError) -> Self {
        Self {
            error,
            may_retry_same_reply: true,
        }
    }

    fn spent(error: OrchestratorError) -> Self {
        Self {
            error,
            may_retry_same_reply: false,
        }
    }
}

/// Non-destructive poll state for a live 2-device OTC handshake in `OwnerMailbox`.
pub enum OtcReplyPoll {
    Pending,
    Expired,
    Ready {
        responder_msg: labyrinth::otc::ResponderMessage,
        sealed_payload: Vec<u8>,
        kem_ct_len: u32,
    },
}

// Device-scoped recovery staging stays outside both frozen LBYS layouts.
// No recovery secrets are persisted here, only ownership and the earliest
// epoch at which the client may check whether a setup was abandoned.
#[derive(serde::Serialize, serde::Deserialize)]
struct RecoveryStage {
    device_key: [u8; 32],
    id: [u8; 16],
    after_epoch: u64,
}

struct VaultStateSink {
    did: String,
    device_key: [u8; 32],
    placements: Arc<dyn StateVault>,
    vault: Arc<dyn StateVault>,
    persisted: Arc<std::sync::Mutex<Option<Zeroizing<Vec<u8>>>>>,
}

impl VaultStateSink {
    fn read_stages(&self, key: &str) -> labyrinth::Result<Option<Vec<u8>>> {
        self.placements
            .load(key)
            .map_err(|e| labyrinth::Error::Backend(format!("recovery journal: {e}")))
    }

    fn decode_stages(raw: Option<&[u8]>) -> labyrinth::Result<Vec<RecoveryStage>> {
        let Some(raw) = raw else {
            return Ok(Vec::new());
        };
        serde_json::from_slice(raw)
            .map_err(|_| labyrinth::Error::Malformed("invalid recovery journal"))
    }
}

impl labyrinth::client::StateSink for VaultStateSink {
    fn staged_recovery_shares(
        &self,
    ) -> labyrinth::Result<std::collections::BTreeMap<[u8; 16], u64>> {
        let key = SessionDeps::recovery_stages_key(&self.did);
        let raw = self.read_stages(&key)?;
        Ok(Self::decode_stages(raw.as_deref())?
            .into_iter()
            .filter(|entry| entry.device_key == self.device_key)
            .map(|entry| (entry.id, entry.after_epoch))
            .collect())
    }

    fn checkpoint_recovery_share(
        &self,
        id: [u8; 16],
        after_epoch: Option<u64>,
    ) -> labyrinth::Result<()> {
        let key = SessionDeps::recovery_stages_key(&self.did);
        // Different handles can have active uploads. Update one entry via
        // compare/exchange, re-reading the other entries after a conflict.
        for _ in 0..8 {
            let raw = self.read_stages(&key)?;
            let mut stages = Self::decode_stages(raw.as_deref())?;
            let before = stages.len();
            stages.retain(|entry| entry.device_key != self.device_key || entry.id != id);
            if let Some(after_epoch) = after_epoch {
                stages.push(RecoveryStage {
                    device_key: self.device_key,
                    id,
                    after_epoch,
                });
            } else if before == stages.len() {
                return Ok(());
            }
            let encoded = serde_json::to_vec(&stages)
                .map_err(|_| labyrinth::Error::Malformed("cannot encode recovery journal"))?;
            if self
                .placements
                .compare_exchange(&key, raw.as_deref(), &encoded)
                .map_err(|e| labyrinth::Error::Backend(format!("recovery journal: {e}")))?
            {
                return Ok(());
            }
        }
        Err(labyrinth::Error::Conflict)
    }

    // Select the writer on the vault so a crash before finish() cannot
    // leave an intermediate security checkpoint in a different format.
    #[cfg(feature = "state-v4-compat")]
    fn requires_v4_with_bindings(&self) -> bool {
        true
    }

    fn save_state(&self, state: &[u8]) -> labyrinth::Result<()> {
        let mut guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().map(|p| p.as_slice()) == Some(state) {
            return Ok(());
        }
        let swapped = self
            .vault
            .compare_exchange(&self.did, guard.as_deref().map(|v| v.as_slice()), state)
            .map_err(|e| labyrinth::Error::Backend(format!("state vault: {e}")))?;
        if !swapped {
            return Err(labyrinth::Error::Backend(
                "labyrinth: client state changed concurrently; reopen the session".into(),
            ));
        }
        *guard = Some(Zeroizing::new(state.to_vec()));
        Ok(())
    }
}

/// One conversation's messages for [`LabyrinthSession::archive_many`]:
/// `(conversationId, member DIDs, [(messageId, timestampMs, frame)])`.
pub type ArchiveBatch = (String, Vec<String>, Vec<(String, u64, Vec<u8>)>);

/// Result of attempting an exclusive durable-queue archive operation on one conversation.
pub(crate) enum ExclusiveArchiveResult<T> {
    /// Another caller already holds staged sender or owner work for this conversation.
    Busy,
    /// Exclusive staging was acquired and attempted; temporary staging has been cleaned up.
    Attempted(labyrinth::Result<T>),
}

/// RAII guard for durable-queue temporary staging on one conversation.
///
/// Acquires exclusive ownership of `conversation_id`'s in-memory staging slot only
/// when it is empty (`self.lab.pending(conversation_id) == 0`), so unrelated sender
/// or owner entries staged by another caller are never clobbered. On every exit path
/// — success, retryable/terminal/verification error, persistence error, or async
/// cancellation (future drop) — [`Drop`] cleans up only this owned staging slot.
struct OwnedConversationStaging<'a> {
    session: &'a mut LabyrinthSession,
    conversation_id: String,
}

impl<'a> OwnedConversationStaging<'a> {
    fn try_acquire(session: &'a mut LabyrinthSession, conversation_id: &str) -> Option<Self> {
        if session.lab.pending(conversation_id) > 0 {
            return None;
        }
        Some(Self {
            session,
            conversation_id: conversation_id.to_owned(),
        })
    }

    fn session(&mut self) -> &mut LabyrinthSession {
        self.session
    }
}

impl Drop for OwnedConversationStaging<'_> {
    fn drop(&mut self) {
        self.session.lab.discard_pending(&self.conversation_id);
    }
}

/// Outcome of a peer-epoch trust check ([`LabyrinthSession::verify_peer_epoch_chain`],
/// [`LabyrinthSession::check_peer_epoch_attested`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEpochTrust {
    Verified,
    /// The epoch must not be trusted; the reason is safe to show.
    Untrusted(String),
}

/// How long a session open may skip directory reconciliation and the mailbox epoch catch-up
/// after one of them succeeded for the same device.
const EPOCH_SYNC_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// When one client handle last caught its device's epochs up with the mailbox. Shared by the
/// sessions that handle opens; `None` in [`SessionDeps`] disables the TTL (always sync).
pub type EpochSyncMark = Arc<crate::sync_primitives::StdMutex<Option<std::time::Instant>>>;

fn epoch_sync_is_fresh(mark: &Option<EpochSyncMark>) -> bool {
    mark.as_ref().is_some_and(|mark| {
        mark.lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|at| at.elapsed() < EPOCH_SYNC_TTL)
    })
}

fn mark_epoch_sync(mark: &Option<EpochSyncMark>, fresh: bool) {
    if let Some(mark) = mark {
        *mark.lock().unwrap_or_else(|e| e.into_inner()) = fresh.then(std::time::Instant::now);
    }
}

/// An enabled account on this device.
pub struct LabyrinthSession {
    did: String,
    transport_key: [u8; 32],
    transport: Arc<GatewayXrpcTransport>,
    lab: Labyrinth,
    directory: Arc<dyn MailboxDirectory>,
    local_authority: Option<Arc<dyn LocalConversationAuthority>>,
    space: Option<Arc<dyn SpaceRpc>>,
    fault: SignerFault,
    vault: Arc<dyn StateVault>,
    placements: Arc<dyn StateVault>,
    persisted: Arc<std::sync::Mutex<Option<Zeroizing<Vec<u8>>>>>,
    recovery_method_stale: bool,
    passkeys_replaced: bool,
    directory_publish_attempted: bool,
    directory_publish_error: Option<String>,
    epoch_sync_mark: Option<EpochSyncMark>,
}

/// Only the immediate native restore can consume the sync performed by open.
/// No freshness flag escapes onto a reusable session. Reading owner evidence
/// or importing a changed binding requires a new sync before loading history.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct NativeRestoreSession {
    session: LabyrinthSession,
    synced: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl NativeRestoreSession {
    pub(crate) fn import_thread_bindings(
        &mut self,
        bindings: labyrinth::client::ThreadBindings,
    ) -> Result<()> {
        let before = std::mem::take(&mut self.synced)
            .then(|| self.session.export_thread_bindings(&bindings.thread_id));
        // Always validate and checkpoint, even for an identical offline copy.
        self.session.import_thread_bindings(bindings)?;
        self.synced =
            before.is_some_and(|old| self.session.export_thread_bindings(&old.thread_id) == old);
        Ok(())
    }

    pub(crate) async fn load_owner_history_page(
        &mut self,
        conversation_id: &str,
    ) -> Result<HistoryPage> {
        self.synced = false;
        self.session.load_owner_history_page(conversation_id).await
    }

    pub(crate) async fn load_history(
        mut self,
        conversation_id: &str,
        range: TimeRange,
    ) -> Result<(LabyrinthSession, HistoryPage)> {
        let page = self
            .session
            .load_history_inner(conversation_id, range, !self.synced)
            .await?;
        Ok((self.session, page))
    }
}

impl LabyrinthSession {
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The device transport key this session signs with.
    pub fn transport_key(&self) -> [u8; 32] {
        self.transport_key
    }

    /// Underlying [`Labyrinth`] state machine.
    pub fn labyrinth(&self) -> &Labyrinth {
        &self.lab
    }

    /// Mutable access to the underlying [`Labyrinth`] state machine.
    pub fn labyrinth_mut(&mut self) -> &mut Labyrinth {
        &mut self.lab
    }

    /// Persist an epoch-scoped `I13` sequencer receipt key binding for offline
    /// verification (`CB-44`).
    pub fn register_sequencer_receipt_key_binding(
        &mut self,
        thread_id: &str,
        binding: labyrinth::protocol::bindings::SequencerReceiptKeyBinding,
    ) -> Result<()> {
        let out = self
            .lab
            .register_sequencer_receipt_key_binding(thread_id, binding);
        self.finish(out)
    }

    /// Close prior open sequencer receipt key binding(s) at `split_epoch - 1`
    /// and append `new_binding` starting at `split_epoch` (`CB-44`).
    pub fn record_sequencer_migration(
        &mut self,
        thread_id: &str,
        new_binding: labyrinth::protocol::bindings::SequencerReceiptKeyBinding,
        split_epoch: u64,
    ) -> Result<()> {
        let out = self
            .lab
            .record_sequencer_migration(thread_id, new_binding, split_epoch);
        self.finish(out)
    }

    /// Persist a conversation member device key binding for offline `[CB-27]`
    /// sender attestation verification (`CB-44`).
    pub fn register_member_device_binding(
        &mut self,
        thread_id: &str,
        binding: labyrinth::protocol::bindings::MemberDeviceKeyBinding,
    ) -> Result<()> {
        let out = self.lab.register_member_device_binding(thread_id, binding);
        self.finish(out)
    }

    /// Export archived receipt and member device bindings for `thread_id` (`CB-44`).
    pub fn export_thread_bindings(&self, thread_id: &str) -> labyrinth::client::ThreadBindings {
        self.lab.export_thread_bindings(thread_id)
    }

    /// Import archived receipt and member device bindings before `load_history` (`CB-44`).
    pub fn import_thread_bindings(
        &mut self,
        bindings: labyrinth::client::ThreadBindings,
    ) -> Result<()> {
        let out = self.lab.import_thread_bindings(bindings);
        self.finish(out)
    }

    /// Roll up verified history from `thread_id` into `ownerBatch` checkpoints
    /// in the personal mailbox Space (`CB-45`).
    pub async fn checkpoint_thread_to_owner_mailbox(&mut self, thread_id: &str) -> Result<usize> {
        let out = async {
            self.sync_epochs_healing_squats().await?;
            self.lab.checkpoint_thread_to_owner_mailbox(thread_id).await
        }
        .await;
        self.finish(out)
    }

    /// Whether the vault still holds exactly the state this session last saved: false when
    /// another handle or process (the NSE twin) advanced it, so a cached session must reopen.
    pub fn is_current(&self) -> Result<bool> {
        let stored = self
            .vault
            .load_zeroizing(&self.did)
            .map_err(OrchestratorError::Mls)?;
        let persisted = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        Ok(stored.as_ref().map(|v| v.as_slice()) == persisted.as_ref().map(|v| v.as_slice()))
    }

    /// Catches a reused session up with the mailbox once its last sync is older than the TTL.
    pub async fn refresh_epochs_if_due(&mut self) -> Result<()> {
        if epoch_sync_is_fresh(&self.epoch_sync_mark) {
            return Ok(());
        }
        let out = self.sync_epochs_healing_squats().await;
        self.finish(out)
    }

    /// Attaches a handle-level epoch-sync freshness mark to a session that was opened with
    /// `epoch_sync_mark: None` (forced reconciliation) before parking it for reuse.
    ///
    /// Marks the handle's epoch sync fresh only when `mark_fresh` is true and no directory
    /// publication is pending or errored.
    pub fn attach_epoch_sync_mark(&mut self, mark: EpochSyncMark, mark_fresh: bool) {
        let fresh = mark_fresh
            && self.pending_directory_epoch().is_none()
            && self.directory_publish_error.is_none();
        self.epoch_sync_mark = Some(mark);
        mark_epoch_sync(&self.epoch_sync_mark, fresh);
    }

    pub fn latest_epoch(&self) -> u64 {
        self.lab.latest_epoch()
    }

    /// The verified public record of this account's newest epoch.
    pub fn latest_public(&self) -> Result<EpochPublic> {
        self.lab.latest_public().map_err(map_error)
    }

    /// Resolve this account's deterministic 16-byte `partridge_genesis_id`
    /// (`SHA-256("partridge.genesis-id.v1\0" || genesis_epoch_head)[..16]`) from the current
    /// epoch chain (`Workstream D §1a`).
    pub async fn resolve_own_genesis_id(&self) -> Result<[u8; 16]> {
        let own_pub = self.latest_public()?;
        if own_pub.is_genesis() {
            return Ok(
                labyrinth_protocol::leaf_extension::derive_partridge_genesis_id(&own_pub.head),
            );
        }
        let mut cursor = own_pub.seq;
        while cursor > 0 {
            cursor -= 1;
            if let Some(ep) = self
                .directory
                .epoch(&self.did, cursor)
                .await
                .map_err(map_error)?
            {
                if ep.is_genesis() {
                    return Ok(
                        labyrinth_protocol::leaf_extension::derive_partridge_genesis_id(&ep.head),
                    );
                }
            }
        }
        Err(OrchestratorError::Api(
            "labyrinth: could not resolve genesis epoch for partridge_genesis_id".into(),
        ))
    }

    /// Build this account's current `0xFF02` `PartridgeEpochFloorExt` given its resolved
    /// `genesis_id` (`Workstream D §1a`).
    pub fn own_partridge_epoch_floor_ext(
        &self,
        genesis_id: [u8; 16],
    ) -> Result<labyrinth_protocol::leaf_extension::PartridgeEpochFloorExt> {
        let own_pub = self.latest_public()?;
        Ok(labyrinth_protocol::leaf_extension::PartridgeEpochFloorExt {
            genesis_id,
            epoch_floor: own_pub.seq,
            epoch_pk_hash: labyrinth_protocol::leaf_extension::derive_partridge_epoch_pk_hash(
                &own_pub.keys.enc.to_bytes(),
            ),
        })
    }

    /// Load and authenticate the active [`labyrinth::vault_key_table::VaultKeyTable`] from the
    /// most recent Hard Shred Compaction Cut epoch (`Workstream D §2`), if any.
    pub async fn load_vault_key_table(
        &mut self,
    ) -> Result<Option<labyrinth::vault_key_table::VaultKeyTable>> {
        let out = async {
            self.sync_epochs_healing_squats().await?;
            self.lab.load_vault_key_table().await
        }
        .await;
        self.finish(out)
    }

    /// Attach or replace the in-memory [`labyrinth::vault_key_table::VaultKeyTable`] (e.g. while
    /// archiving GGM-keyed owner items before an explicit Hard Shred Compaction Cut).
    pub fn set_vault_key_table(&mut self, table: labyrinth::vault_key_table::VaultKeyTable) {
        self.lab.set_vault_key_table(table);
    }

    /// Currently loaded [`labyrinth::vault_key_table::VaultKeyTable`], if any.
    pub fn vault_key_table(&self) -> Option<&labyrinth::vault_key_table::VaultKeyTable> {
        self.lab.vault_key_table()
    }

    #[cfg(test)]
    pub(crate) fn lab_mut(&mut self) -> &mut Labyrinth {
        &mut self.lab
    }

    #[cfg(test)]
    pub(crate) fn has_epoch_root(&self, seq: u64) -> bool {
        self.lab.has_epoch_root(seq)
    }

    /// Permanently puncture `(conversation_id, bucket_id, slot_index)` in `table`, zeroizing
    /// every split GGM parent node along the path so that slot's MEK becomes uncomputable
    /// (`Workstream D §2`).
    pub fn puncture_vault_message_key(
        table: &mut labyrinth::vault_key_table::VaultKeyTable,
        conversation_id: &str,
        bucket_id: u32,
        slot_index: u16,
    ) -> Result<bool> {
        table
            .puncture_slot(conversation_id, bucket_id, slot_index)
            .map_err(map_error)
    }

    /// Zeroize and permanently remove a 12-byte Conversation Space MEK from `table`
    /// (`Workstream D §2`).
    pub fn shred_vault_conversation_mek(
        table: &mut labyrinth::vault_key_table::VaultKeyTable,
        mek_id: &[u8; 12],
    ) -> bool {
        table.shred_conversation_mek(mek_id)
    }

    /// Archive an owner-mode message keyed by `(conversation_id, bucket_id, slot_index)` inside
    /// `table` (`Workstream D §2`) so surviving items remain decryptable across Hard Shred cuts.
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_owner_ggm(
        &mut self,
        conversation_id: &str,
        message_id: &str,
        timestamp_ms: u64,
        frame: &[u8],
        bucket_id: u32,
        slot_index: u16,
        table: &labyrinth::vault_key_table::VaultKeyTable,
    ) -> Result<()> {
        let out = async {
            self.sync_epochs_healing_squats().await?;
            self.lab
                .archive_owner_ggm(
                    conversation_id,
                    message_id,
                    timestamp_ms,
                    frame,
                    bucket_id,
                    slot_index,
                    table,
                )
                .await?;
            self.lab.flush_owner(conversation_id).await.map(|_| ())
        }
        .await;
        if out.is_err() {
            self.lab.discard_pending(conversation_id);
        }
        self.finish(out)
    }

    /// Archive an `I13` receipt-committed owner-mode message keyed by
    /// `(conversation_id, bucket_id, slot_index)` inside `table` (`Workstream D §2`).
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_owner_ggm_committed(
        &mut self,
        conversation_id: &str,
        message_id: &str,
        timestamp_ms: u64,
        frame_nonce: &[u8; 32],
        frame: &[u8],
        receipt: &labyrinth::message::ArchivedReceipt,
        bucket_id: u32,
        slot_index: u16,
        table: &labyrinth::vault_key_table::VaultKeyTable,
    ) -> Result<()> {
        let out = async {
            self.sync_epochs_healing_squats().await?;
            self.lab
                .archive_owner_ggm_committed(
                    conversation_id,
                    message_id,
                    timestamp_ms,
                    frame_nonce,
                    frame,
                    receipt,
                    bucket_id,
                    slot_index,
                    table,
                )
                .await?;
            self.lab.flush_owner(conversation_id).await.map(|_| ())
        }
        .await;
        if out.is_err() {
            self.lab.discard_pending(conversation_id);
        }
        self.finish(out)
    }

    /// **Explicit user-triggered Hard Shred Compaction Cut** (`Workstream D §2`).
    ///
    /// Never triggered automatically. Cuts Epoch `k + 1` with `encrypted_prev_root = None`, seals
    /// the surviving punctured `table` under Epoch `k + 1`, re-targets active virtual recovery
    /// methods/shares, and overwrites `StateVault` so zero pre-cut epoch roots remain persisted.
    pub async fn hard_shred_partridge_vault(
        &mut self,
        table: &labyrinth::vault_key_table::VaultKeyTable,
    ) -> Result<SessionRotationReport> {
        // The cut replaces every recovery method again, so its own report has the live code. The
        // passkeys and exclusions of the finished removal are reported with it.
        let finished = self.finish_pending_removals().await?;
        self.prepare_rosters_for_rotation(false).await?;
        let out = self.hard_shred_partridge_vault_only(table, finished).await;
        self.finish_rosters_after_rotation().await;
        out
    }

    async fn hard_shred_partridge_vault_only(
        &mut self,
        table: &labyrinth::vault_key_table::VaultKeyTable,
        finished: Option<SessionRotationReport>,
    ) -> Result<SessionRotationReport> {
        let recovery_methods = self.lab.list_recovery_methods().await.unwrap_or_default();
        let plan = RecoveryRekeyPlan::single_code_with_receipt();
        let out = match self
            .lab
            .hard_shred_compaction_cut_with_plan_and_report(table, &plan)
            .await
        {
            Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                if self.try_heal_squat(seq).await {
                    self.lab
                        .hard_shred_compaction_cut_with_plan_and_report(table, &plan)
                        .await
                } else {
                    Err(labyrinth::Error::EpochSquatted { seq, reason })
                }
            }
            other => other,
        };
        let mut report = match out {
            Ok((report, None)) => self.finish(Ok(rotation_report(report, &recovery_methods))),
            Ok((report, Some(pub_err))) => {
                self.note_directory_publication(&Err(pub_err));
                self.finish(Ok(rotation_report(report, &recovery_methods)))
            }
            Err(err) => self.finish(Err(err)),
        }?;
        if let Some(finished) = finished {
            report.rekeyed_passkeys.extend(finished.rekeyed_passkeys);
            report.exclusions.extend(finished.exclusions);
        }
        Ok(report)
    }

    /// `(seq, head, keys)` for up to `max_epochs` most recent OwnerMailbox epochs.
    ///
    /// The keys are secret: use them only inside the process, never log,
    /// serialize, or pass them across an FFI boundary.
    pub async fn recent_mailbox_keys(
        &mut self,
        max_epochs: usize,
    ) -> Result<Vec<(u64, [u8; 32], MailboxKeys)>> {
        let out = self.lab.recent_mailbox_keys(max_epochs).await;
        self.finish(out)
    }

    /// `(seq, head, keys)` for the latest epoch and the one before it.
    pub async fn mailbox_keys_current_and_previous(
        &mut self,
    ) -> Result<Vec<(u64, [u8; 32], MailboxKeys)>> {
        self.recent_mailbox_keys(2).await
    }

    /// Each member's latest epoch, verified, `[CB-18]`-attested and checked
    /// against its `[CB-29]` pin, plus this account's own latest epoch;
    /// members that fail a trust check are reported in `excluded`.
    pub async fn resolve_roster_report(&mut self, dids: &[&str]) -> Result<ResolvedRoster> {
        let out = self.lab.resolve_roster_report(dids).await;
        self.finish(out)
    }

    /// [`resolve_roster_report`](Self::resolve_roster_report) for one other
    /// account. The inner error is about that account alone: this account's
    /// own epoch was read without trouble, or the outer error says so.
    pub(crate) async fn resolve_member_report(
        &mut self,
        did: &str,
    ) -> Result<labyrinth::Result<ResolvedRoster>> {
        let out = self.lab.resolve_roster_report(&[did]).await;
        if out.is_err() {
            self.resolve_roster_report(&[]).await?;
            // As in `finish`: the next open catches up with the mailbox.
            mark_epoch_sync(&self.epoch_sync_mark, false);
        }
        self.try_finish(out)
    }

    /// `did`'s latest epoch as [`resolve_roster_report`](Self::resolve_roster_report)
    /// verifies it, or why it can't be trusted. The outer error is for
    /// failures that may pass, such as an unreachable directory.
    pub async fn latest_peer_epoch(
        &mut self,
        did: &str,
    ) -> Result<std::result::Result<EpochPublic, String>> {
        let mut roster = match self.resolve_member_report(did).await? {
            Ok(roster) => roster,
            Err(error) => ResolvedRoster {
                excluded: vec![RosterExclusion {
                    did: did.to_owned(),
                    error,
                }],
                ..Default::default()
            },
        };
        if let Some(at) = roster.excluded.iter().position(|x| x.did == did) {
            let error = roster.excluded.swap_remove(at).error;
            if super::is_operational_failure(&error) {
                return Err(map_error(error));
            }
            return Ok(Err(format!("{did} failed directory verification: {error}")));
        }
        Ok(roster
            .roster
            .into_iter()
            .find_map(|(d, latest)| (d == did).then_some(latest))
            .ok_or_else(|| format!("{did} has no published Labyrinth epoch")))
    }

    /// Whether `offered` is a genuine epoch of `did`: it must chain by
    /// `prev_head`/`prev_sig` links, through epochs fetched from the
    /// directory, to `did`'s latest epoch as [`resolve_roster_report`](Self::resolve_roster_report)
    /// verifies it (pins and `[CB-18]` applied; this account's own verified
    /// latest when `did` is this account).
    pub async fn verify_peer_epoch_chain(
        &mut self,
        did: &str,
        offered: &EpochPublic,
    ) -> Result<PeerEpochTrust> {
        let untrusted = |r: String| Ok(PeerEpochTrust::Untrusted(r));
        let latest = match self.latest_peer_epoch(did).await? {
            Ok(latest) => latest,
            Err(reason) => return untrusted(reason),
        };
        if let Err(e) = offered.verify(did, None) {
            return untrusted(format!("epoch failed verification: {e}"));
        }
        if offered.seq > latest.seq {
            return untrusted(format!(
                "epoch {} is newer than the verified latest epoch {}",
                offered.seq, latest.seq
            ));
        }
        if offered.seq == latest.seq {
            return if offered.head == latest.head {
                Ok(PeerEpochTrust::Verified)
            } else {
                untrusted("epoch head differs from the verified latest epoch".into())
            };
        }
        if latest.seq - offered.seq > labyrinth::client::pins::MAX_PIN_ADVANCE {
            return untrusted("epoch is too far behind the verified latest epoch".into());
        }
        let mut prev = labyrinth::client::PeerPin::of(offered);
        for seq in offered.seq + 1..latest.seq {
            let fetched = match self.directory.epoch(did, seq).await {
                Ok(e) => e,
                Err(err) if super::is_trust_failure(&err) => {
                    return untrusted(format!("directory epoch {seq} failed verification: {err}"));
                }
                Err(err) => return Err(map_error(err)),
            };
            let Some(e) = fetched else {
                return untrusted(format!("directory has no epoch {seq} to link the chain"));
            };
            if e.seq != seq {
                return untrusted("directory epoch under the wrong number".into());
            }
            if let Err(err) = e
                .verify(did, None)
                .and_then(|()| e.verify_link(prev.seq, &prev.head, &prev.sig_key))
            {
                return untrusted(format!("epoch chain broken at {seq}: {err}"));
            }
            prev = labyrinth::client::PeerPin::of(&e);
        }
        match latest.verify_link(prev.seq, &prev.head, &prev.sig_key) {
            Ok(()) => Ok(PeerEpochTrust::Verified),
            Err(err) => untrusted(format!("epoch chain broken at {}: {err}", latest.seq)),
        }
    }

    /// `[CB-18]`/`[CB-27]` for a stored record: `epoch` verifies for `did`
    /// and its attestation key is one of `did`'s chat devices that may vouch
    /// at `at`. A sender-chosen time can only authorize a current device.
    /// Callers using server order must authenticate it against the record.
    pub async fn check_peer_epoch_attested(
        &self,
        did: &str,
        epoch: &EpochPublic,
        at: VouchAt,
    ) -> Result<PeerEpochTrust> {
        let at = match at {
            VouchAt::SenderClaim(_) => VouchAt::Current,
            other => other,
        };
        self.check_peer_attestation_with(did, epoch, |key| {
            keys_valid_for(std::slice::from_ref(key), None, at).contains(&key.key)
        })
        .await
    }

    /// Authorize a Circle record after its post signature, decryption, and
    /// payload checks pass. Only a successful current-device check can create
    /// a local observation. Later directory revocations bound that observation.
    pub(crate) async fn check_circle_post_attested(
        &self,
        did: &str,
        epoch: &EpochPublic,
        post_uri: &str,
        record_digest: [u8; 32],
    ) -> Result<PeerEpochTrust> {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(self.device_key_pub());
        hash.update(epoch.attestation.transport_public_key);
        hash.update(record_digest);
        hash.update(post_uri.as_bytes());
        let key = format!(
            "circle-post-observation-v1:{}",
            hex::encode(hash.finalize())
        );
        let observed = self.placements.load(&key).map_err(OrchestratorError::Mls)?;
        let observed_ms = observed
            .as_deref()
            .map(|bytes| {
                bytes.try_into().map(u64::from_be_bytes).map_err(|_| {
                    OrchestratorError::Storage("invalid Circle post observation".into())
                })
            })
            .transpose()?;
        let trust = self
            .check_peer_attestation_with(did, epoch, |device| {
                device.is_current() || observed_ms.is_some_and(|ms| ms > 0 && device.valid_at(ms))
            })
            .await?;
        if trust == PeerEpochTrust::Verified && observed_ms.is_none() {
            // A concurrent successful reader can win this write. Preserve its
            // observation on subsequent reads, including after revocation.
            let now = self.transport.now_ms();
            if now > 0 {
                self.placements
                    .compare_exchange(&key, None, &now.to_be_bytes())
                    .map_err(OrchestratorError::Mls)?;
            }
        }
        Ok(trust)
    }

    async fn check_peer_attestation_with(
        &self,
        did: &str,
        epoch: &EpochPublic,
        may_vouch: impl FnOnce(&ChatDeviceKey) -> bool,
    ) -> Result<PeerEpochTrust> {
        if let Err(e) = epoch.verify(did, None) {
            return Ok(PeerEpochTrust::Untrusted(format!(
                "epoch failed verification: {e}"
            )));
        }
        let keys = match self.directory.device_transport_keys(did).await {
            Ok(keys) => keys,
            Err(err) if super::is_trust_failure(&err) => {
                return Ok(PeerEpochTrust::Untrusted(format!(
                    "chat device keys of {did} failed verification: {err}"
                )));
            }
            Err(err) => return Err(map_error(err)),
        };
        // Conflicting entries for the same device must honor the earliest
        // revocation even if another entry still lists the key as current.
        let device = keys
            .iter()
            .filter(|device| device.key == epoch.attestation.transport_public_key)
            .min_by_key(|device| (device.is_current(), device.removed_at));
        if device.is_some_and(may_vouch) {
            Ok(PeerEpochTrust::Verified)
        } else {
            Ok(PeerEpochTrust::Untrusted(format!(
                "epoch has no chat device of {did} authorized for this record"
            )))
        }
    }

    pub fn recovery_method_stale(&self) -> bool {
        self.recovery_method_stale
    }

    pub async fn list_recovery_methods(&self) -> Result<Vec<RecoveryMethod>> {
        self.lab.list_recovery_methods().await.map_err(map_error)
    }

    pub fn pending_directory_epoch(&self) -> Option<u64> {
        self.lab.pending_directory_epoch()
    }

    pub fn directory_publish_attempted(&self) -> bool {
        self.directory_publish_attempted
    }

    pub fn directory_publish_error(&self) -> Option<&str> {
        self.directory_publish_error.as_deref()
    }

    fn note_directory_publication(&mut self, result: &labyrinth::Result<()>) {
        self.directory_publish_attempted = true;
        self.directory_publish_error = result.as_ref().err().map(ToString::to_string);
    }

    pub fn is_for(&self, did: &str, transport_key: &[u8; 32]) -> bool {
        self.did == did && self.transport_key == *transport_key
    }

    pub fn forget(&mut self) -> Result<()> {
        self.vault
            .delete(&self.did)
            .map_err(OrchestratorError::Mls)?;
        self.placements
            .delete(&self.did)
            .map_err(OrchestratorError::Mls)?;
        self.placements
            .delete(&thread_placement_key(&self.did))
            .map_err(OrchestratorError::Mls)?;
        self.placements
            .delete(&SessionDeps::recovery_stages_key(&self.did))
            .map_err(OrchestratorError::Mls)?;
        self.placements
            .delete(&SessionDeps::writer_rev_floors_key(&self.did))
            .map_err(OrchestratorError::Mls)?;
        circle_roster::clear_cache(&*self.placements, &self.did)?;
        *self.persisted.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(())
    }

    /// Safely clear an unanchored, unverified squatted epoch record (`[CB-40]`)
    /// from the personal mailbox Space if `seq` is strictly ahead of the
    /// verified local epoch and not anchored in `CompositeDirectory`.
    pub async fn clear_squatted_epoch(&mut self, seq: u64) -> Result<bool> {
        let out = self.lab.clear_squatted_epoch(seq).await;
        self.finish(out)
    }

    async fn try_heal_squat(&mut self, seq: u64) -> bool {
        if seq <= self.lab.latest_epoch() {
            return false;
        }
        matches!(self.lab.clear_squatted_epoch(seq).await, Ok(true))
    }

    async fn sync_epochs_healing_squats(&mut self) -> labyrinth::Result<()> {
        let out = self.sync_epochs_healing_squats_uncached().await;
        mark_epoch_sync(&self.epoch_sync_mark, out.is_ok());
        out
    }

    async fn sync_epochs_healing_squats_uncached(&mut self) -> labyrinth::Result<()> {
        if self.lab.pending_directory_epoch().is_some() {
            let retry = self
                .lab
                .retry_pending_directory_publication()
                .await
                .map(|_| ());
            self.note_directory_publication(&retry);
            retry?;
        }
        // A removal this device decided but could not finish leaves the removed device in the
        // current epoch. The strict `sync_epochs` refuses that state, which would lock the
        // session out of the very operations that finish the removal. This sync accepts it only
        // up to the epoch where the removal was decided; a later re-admission is still refused.
        for _ in 0..8 {
            match self.lab.sync_epochs_for_archive().await {
                Ok(_) => return Ok(()),
                Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                    if self.try_heal_squat(seq).await {
                        continue;
                    }
                    if !self.has_pending_removals() {
                        return Err(labyrinth::Error::EpochSquatted { seq, reason });
                    }
                    // Another device opened an anchored epoch before it could learn of the
                    // removal pending here. Refusing it would block finishing the removal.
                    return self
                        .lab
                        .sync_epochs_to_finish_revocations()
                        .await
                        .map(|_| ());
                }
                Err(e) => return Err(e),
            }
        }
        self.lab.sync_epochs_for_archive().await.map(|_| ())
    }

    pub async fn purge_account(&mut self) -> Result<PurgeReport> {
        let out = self.lab.purge_account().await;
        let fault = self.fault.take();
        self.forget()?;
        let mut report = out.unwrap_or_else(|e| PurgeReport {
            remote_pending: Some(e),
            ..PurgeReport::default()
        });
        if let Some(e) = fault {
            report
                .remote_pending
                .get_or_insert(labyrinth::Error::Backend(format!("chat key signer: {e}")));
        }
        Ok(report)
    }

    pub async fn propose_repin(&mut self, did: &str) -> Result<RepinProposal> {
        let out = match self.lab.propose_repin(did).await {
            Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                if self.try_heal_squat(seq).await {
                    self.lab.propose_repin(did).await
                } else {
                    Err(labyrinth::Error::EpochSquatted { seq, reason })
                }
            }
            other => other,
        };
        self.finish(out)
    }

    pub async fn repin_peer(&mut self, did: &str, confirmed_head: [u8; 32]) -> Result<()> {
        let out = match self.lab.repin_peer(did, &confirmed_head).await {
            Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                if self.try_heal_squat(seq).await {
                    self.lab.repin_peer(did, &confirmed_head).await
                } else {
                    Err(labyrinth::Error::EpochSquatted { seq, reason })
                }
            }
            other => other,
        }
        .map(|_| ());
        self.finish(out)
    }

    /// Return `(seq, head)` of the currently pinned Partridge epoch for `did`, if any (`[CB-29]`).
    pub fn peer_pin_anchor(&self, did: &str) -> Option<(u64, [u8; 32])> {
        self.lab.peer_pin(did).map(|p| (p.seq, p.head))
    }

    pub async fn list_threads(&mut self) -> Result<ThreadList> {
        let out = self.lab.list_threads_report().await;
        self.finish(out)
    }

    pub async fn revoke_chat_device(
        &mut self,
        chat_key: [u8; 32],
    ) -> Result<Vec<SessionRotationReport>> {
        // Another device may already have rotated this one out without replacing the recovery
        // methods. The lookup below would then find nothing left to revoke.
        let finished = self.finish_pending_removals().await?;
        self.prepare_rosters_for_rotation(true).await?;
        let out = self.revoke_chat_device_only(chat_key, finished).await;
        self.finish_rosters_after_rotation().await;
        out
    }

    async fn revoke_chat_device_only(
        &mut self,
        chat_key: [u8; 32],
        finished: Option<SessionRotationReport>,
    ) -> Result<Vec<SessionRotationReport>> {
        let recovery_methods = self.lab.list_recovery_methods().await.unwrap_or_default();
        let plan = RecoveryRekeyPlan::single_code_with_receipt();
        let out = match self
            .lab
            .revoke_chat_device_with_plan(&chat_key, &plan)
            .await
        {
            Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                if self.try_heal_squat(seq).await {
                    self.lab
                        .revoke_chat_device_with_plan(&chat_key, &plan)
                        .await
                } else {
                    Err(labyrinth::Error::EpochSquatted { seq, reason })
                }
            }
            other => other,
        }
        .map(|reports| {
            reports
                .into_iter()
                .map(|report| rotation_report(report, &recovery_methods))
                .collect()
        });
        match out {
            Err(error @ labyrinth::Error::EpochUnanchored { .. }) => {
                let report = self
                    .lab
                    .last_unanchored_rotation()
                    .cloned()
                    .ok_or_else(|| map_error(error.clone()))?;
                self.note_directory_publication(&Err(error));
                self.finish(Ok(vec![rotation_report(report, &recovery_methods)]))
            }
            other => self.finish(other),
        }
        .map(|reports: Vec<SessionRotationReport>| {
            self.passkeys_replaced |= reports.iter().any(|r| !r.rekeyed_passkeys.is_empty());
            finished.into_iter().chain(reports).collect()
        })
    }

    pub fn device_key_hex(&self) -> String {
        hex::encode(self.lab.device_public().device_key_pub.0)
    }

    pub fn device_key_pub(&self) -> [u8; 32] {
        self.lab.device_public().device_key_pub.0
    }

    fn capture_directory_failure<R>(&mut self, out: &labyrinth::Result<R>) {
        if self.lab.pending_directory_epoch().is_some() {
            if let Err(error) = out {
                self.directory_publish_attempted = true;
                self.directory_publish_error = Some(error.to_string());
            }
        } else if out.is_ok() {
            self.directory_publish_error = None;
        }
    }

    fn try_finish<R>(&mut self, out: labyrinth::Result<R>) -> Result<labyrinth::Result<R>> {
        self.capture_directory_failure(&out);
        let save_res = self.save();
        surface(&self.fault)?;
        save_res?;
        Ok(out)
    }

    fn finish<R>(&mut self, out: labyrinth::Result<R>) -> Result<R> {
        self.capture_directory_failure(&out);
        if out.is_err() {
            // Any failure (an unknown or squatted epoch among them) makes the next open or
            // checkout catch up with the mailbox instead of trusting the recent sync.
            mark_epoch_sync(&self.epoch_sync_mark, false);
        }
        let save_res = self.save();
        surface(&self.fault)?;
        match out {
            Ok(val) => {
                save_res?;
                Ok(val)
            }
            Err(err) => {
                save_res?;
                Err(map_error(err))
            }
        }
    }

    fn save(&mut self) -> Result<()> {
        SessionDeps::persist_writer_rev_floors(
            &*self.placements,
            &self.did,
            self.lab.writer_rev_floors(),
        );
        let next = self.lab.export_state().map_err(map_error)?;
        let mut guard = self.persisted.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().map(|p| p.as_slice()) == Some(next.as_slice()) {
            return Ok(());
        }
        let swapped = self
            .vault
            .compare_exchange(&self.did, guard.as_deref().map(|v| v.as_slice()), &next)
            .map_err(OrchestratorError::Mls)?;
        if !swapped {
            return Err(OrchestratorError::Storage(
                "labyrinth: client state changed concurrently; reopen the session".into(),
            ));
        }
        *guard = Some(next);
        Ok(())
    }

    /// Whether a device removal was decided here but its backup key change never committed.
    pub fn has_pending_removals(&self) -> bool {
        self.lab.pending_revocation_devices().next().is_some()
    }

    /// Whether a device removal in this session replaced the account's passkey recovery methods.
    pub fn passkeys_replaced(&self) -> bool {
        self.passkeys_replaced
    }

    /// Finishes device removals that were interrupted before their backup key change committed.
    /// `None` when there was nothing left to finish. The report can hold a replacement recovery
    /// code nobody has seen: show it, or remind the user to create one.
    pub async fn finish_pending_removals(&mut self) -> Result<Option<SessionRotationReport>> {
        if !self.has_pending_removals() {
            return Ok(None);
        }
        // A removed device may hold the Circle keys, so every owned Circle owes a new one.
        self.prepare_rosters_for_rotation(true).await?;
        let out = self.finish_pending_removals_only().await;
        self.finish_rosters_after_rotation().await;
        out
    }

    async fn finish_pending_removals_only(&mut self) -> Result<Option<SessionRotationReport>> {
        let recovery_methods = self.lab.list_recovery_methods().await.unwrap_or_default();
        let plan = RecoveryRekeyPlan::single_code_with_receipt();
        let out = match self.lab.finish_pending_revocations_with_plan(&plan).await {
            Err(labyrinth::Error::EpochSquatted { seq, reason: _ })
                if self.try_heal_squat(seq).await =>
            {
                self.lab.finish_pending_revocations_with_plan(&plan).await
            }
            other => other,
        };
        let report = match out {
            Ok(None) => return self.finish(Ok(None)),
            Ok(Some(report)) => self.finish_rotation(Ok(report), &recovery_methods)?,
            Err(error) => self.finish_rotation(Err(error), &recovery_methods)?,
        };
        self.passkeys_replaced |= !report.rekeyed_passkeys.is_empty();
        Ok(Some(report))
    }

    /// Deletes recovery shares that outlived a committed key change because an earlier deletion
    /// failed or the app stopped first.
    pub async fn finish_revoked_recovery_deletions(&mut self) -> Result<usize> {
        let out = async {
            let removed = self.lab.finish_revoked_recovery_deletions().await?;
            Ok(removed + self.lab.reconcile_recovery_shares().await?)
        }
        .await;
        self.finish(out)
    }

    pub async fn create_recovery_code(&mut self) -> Result<String> {
        // Finishing an interrupted removal mints a fresh code that nobody has seen: that is the
        // code being asked for.
        if let Some(code) = self
            .finish_pending_removals()
            .await?
            .and_then(|report| report.rekeyed_recovery_code)
        {
            return Ok(code);
        }
        self.prepare_rosters_for_rotation(false).await?;
        let out = self.create_recovery_code_only().await;
        self.finish_rosters_after_rotation().await;
        out
    }

    async fn create_recovery_code_only(&mut self) -> Result<String> {
        let out = match self.lab.create_recovery_code(Mechanism::Code).await {
            Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                if self.try_heal_squat(seq).await {
                    self.lab.create_recovery_code(Mechanism::Code).await
                } else {
                    Err(labyrinth::Error::EpochSquatted { seq, reason })
                }
            }
            other => other,
        }
        .map(|setup| setup.code.to_string());
        self.finish(out)
    }

    pub async fn create_passkey_recovery(
        &mut self,
        prf_output: &[u8],
        credential_id: &[u8],
    ) -> Result<()> {
        self.create_passkey_recovery_with_rp_id(prf_output, credential_id, None)
            .await
    }

    pub async fn create_passkey_recovery_with_rp_id(
        &mut self,
        prf_output: &[u8],
        credential_id: &[u8],
        rp_id: Option<&str>,
    ) -> Result<()> {
        // Finishing an interrupted removal later would revoke a passkey made before it.
        self.finish_pending_removals().await?;
        self.prepare_rosters_for_rotation(false).await?;
        let out = self
            .create_passkey_recovery_with_rp_id_only(prf_output, credential_id, rp_id)
            .await;
        self.finish_rosters_after_rotation().await;
        out
    }

    async fn create_passkey_recovery_with_rp_id_only(
        &mut self,
        prf_output: &[u8],
        credential_id: &[u8],
        rp_id: Option<&str>,
    ) -> Result<()> {
        let out = async {
            self.sync_epochs_healing_squats().await?;
            match self
                .lab
                .create_passkey_recovery_with_rp_id(prf_output, credential_id, rp_id)
                .await
            {
                Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                    if self.try_heal_squat(seq).await {
                        // Enrollment now rolls back its staged bundle on a
                        // failed commit. Retrying a bare rotation would report
                        // success without the requested passkey.
                        self.lab
                            .create_passkey_recovery_with_rp_id(prf_output, credential_id, rp_id)
                            .await
                            .map(|_| ())
                    } else {
                        Err(labyrinth::Error::EpochSquatted { seq, reason })
                    }
                }
                other => other.map(|_| ()),
            }
        }
        .await;
        match out {
            Err(error)
                if matches!(&error, labyrinth::Error::EpochUnanchored { report, .. }
                if report.staged_passkey_recovery.is_some()) =>
            {
                // The mailbox already contains this passkey. Persist the
                // pending publication instead of prompting for a second setup.
                self.note_directory_publication(&Err(error));
                self.finish(Ok(()))
            }
            other => self.finish(other),
        }
    }

    /// Sign a canonical `PARTRIDGE-PROMOTE-V1:` `promotionSig` for the latest
    /// Partridge epoch, returning `(epoch_number, epoch_head, promotion_sig)`
    /// suitable for embedding in `blue.catbird.chat.defs#recoveryChainProof`.
    pub async fn sign_latest_recovery_chain_proof(&self) -> Result<(u64, [u8; 32], [u8; 64])> {
        let epoch_number = self.lab.latest_epoch();
        let (head, sig) = self
            .lab
            .sign_promotion_sig(self.transport.device_id())
            .await
            .map_err(map_error)?;
        Ok((epoch_number, head, sig))
    }

    pub async fn archive_sent(
        &mut self,
        conversation_id: &str,
        members: &[String],
        message_id: &str,
        timestamp_ms: u64,
        frame: &[u8],
    ) -> Result<()> {
        self.archive_many(&[(
            conversation_id.to_owned(),
            members.to_vec(),
            vec![(message_id.to_owned(), timestamp_ms, frame.to_vec())],
        )])
        .await
    }

    /// Archive one outgoing `I13` receipt-committed MLS application frame using version-6
    /// MLS-transcript-bound `AES-256-DNDK-GCM` AAD (`CIPHER_VERSION_SENDER_MLS_BOUND = 6`,
    /// `Workstream D §1b`).
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_sent_mls_bound(
        &mut self,
        conversation_id: &str,
        members: &[String],
        message_id: &str,
        timestamp_ms: u64,
        frame_nonce: &[u8; 32],
        payload_bytes: &[u8],
        receipt: &labyrinth::message::ArchivedReceipt,
        binding: &labyrinth::message::MlsTranscriptBinding,
    ) -> Result<()> {
        let out = async {
            self.sync_epochs_healing_squats().await?;
            let members: Vec<&str> = members.iter().map(String::as_str).collect();
            let roster = self.lab.resolve_roster(&members).await?;
            self.lab
                .send_mls_bound(
                    conversation_id,
                    &roster,
                    message_id,
                    timestamp_ms,
                    frame_nonce,
                    payload_bytes,
                    receipt,
                    binding,
                )
                .await?;
            self.lab.flush_thread(conversation_id).await.map(|_| ())
        }
        .await;
        if out.is_err() {
            self.lab.discard_pending(conversation_id);
        }
        self.finish(out)
    }

    fn load_pinned_thread_placement(
        &self,
        conversation_id: &str,
    ) -> labyrinth::Result<Option<ThreadPlacement>> {
        let key = thread_placement_key(&self.did);
        let Some(raw) = self
            .placements
            .load(&key)
            .map_err(|e| labyrinth::Error::Backend(e.to_string()))?
        else {
            return Ok(None);
        };
        let map: std::collections::BTreeMap<String, ThreadPlacement> = serde_json::from_slice(&raw)
            .map_err(|_| labyrinth::Error::Malformed("saved conversation placements"))?;
        Ok(map.get(conversation_id).cloned())
    }

    async fn resolve_space_uri_for_v6_binding(
        &self,
        conversation_id: &str,
        explicit_item_space: Option<&str>,
    ) -> labyrinth::Result<Option<String>> {
        let item_space = match explicit_item_space.filter(|s| !s.trim().is_empty()) {
            Some(raw) => Some(SpaceRef::parse(raw)?.to_string()),
            None => None,
        };
        let pinned_space = self
            .load_pinned_thread_placement(conversation_id)?
            .and_then(|pin| pin.space);
        if let (Some(ref item_uri), Some(ref pin_uri)) = (&item_space, &pinned_space) {
            if item_uri != pin_uri {
                return Err(labyrinth::Error::ReceiptCommitmentMismatch);
            }
        }
        if let Some(uri) = pinned_space.or(item_space) {
            return Ok(Some(uri));
        }
        if self.space.is_none() {
            return Ok(None);
        }
        let body = match self
            .transport
            .query(
                "blue.catbird.chat.getConversationState",
                &[("conversationId", conversation_id.to_owned())],
            )
            .await
        {
            Ok(b) => b,
            Err(_) => return Ok(None),
        };
        let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return Ok(None);
        };
        let generation = parsed["state"]["coordinates"]["generation"]
            .as_u64()
            .unwrap_or(0);
        let raw_ds = parsed["state"]["sequencerDid"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.split('#').next().unwrap_or(s).trim_end_matches('/'));
        let space_ref = if let Some(explicit_uri) = parsed["state"]["conversationSpace"]
            .as_str()
            .filter(|s| !s.is_empty())
        {
            SpaceRef::parse(explicit_uri)?
        } else if let Some(authority) = raw_ds {
            SpaceRef::conversation(authority, &format!("{conversation_id}-{generation}"))
        } else {
            return Ok(None);
        };
        let uri = space_ref.to_string();
        let key = thread_placement_key(&self.did);
        if let Ok(current) = self.placements.load(&key) {
            let mut map: std::collections::BTreeMap<String, ThreadPlacement> = current
                .as_deref()
                .and_then(|b| serde_json::from_slice(b).ok())
                .unwrap_or_default();
            map.entry(conversation_id.to_owned())
                .or_insert_with(|| ThreadPlacement {
                    space: Some(uri.clone()),
                    generation,
                    group_id: None,
                    sequencer_did: raw_ds.map(str::to_owned),
                });
            if let Ok(encoded) = serde_json::to_vec(&map) {
                let _ = self
                    .placements
                    .compare_exchange(&key, current.as_deref(), &encoded);
            }
        }
        Ok(Some(uri))
    }

    fn verify_loaded_history_mls_bindings(
        &self,
        conversation_id: &str,
        messages: &[LoadedMessage],
    ) -> Result<()> {
        let pin = self
            .load_pinned_thread_placement(conversation_id)
            .map_err(map_error)?;
        let expected_space_uri = pin.as_ref().and_then(|p| p.space.as_deref());
        let pinned_group = pin.as_ref().and_then(|p| {
            p.group_id
                .as_deref()
                .and_then(|h| hex::decode(h).ok())
                .map(|gid| (p.generation, gid))
        });
        for msg in messages {
            if msg.mls_binding.is_none() {
                continue;
            }
            let expected_group_id = pinned_group.as_ref().and_then(|(gen, gid)| {
                msg.archived_receipt
                    .as_ref()
                    .is_some_and(|r| r.generation == *gen)
                    .then_some(gid.as_slice())
            });
            crate::client::verify_loaded_message_mls_binding(
                msg,
                expected_group_id,
                expected_space_uri,
                None,
            )
            .map_err(|e| OrchestratorError::Api(format!("labyrinth: {e}")))?;
        }
        Ok(())
    }

    pub async fn archive_many(&mut self, batches: &[ArchiveBatch]) -> Result<()> {
        let out = async {
            self.sync_epochs_healing_squats().await?;
            for (conversation_id, members, items) in batches {
                let members: Vec<&str> = members.iter().map(String::as_str).collect();
                let roster = self.lab.resolve_roster(&members).await?;
                for (message_id, ts, frame) in items {
                    self.lab
                        .archive_outgoing(conversation_id, &roster, message_id, *ts, frame)
                        .await?;
                }
            }
            self.lab.flush().await.map(|_| ())
        }
        .await;
        if out.is_err() {
            for (conversation_id, _, _) in batches {
                self.lab.discard_pending(conversation_id);
            }
        }
        self.finish(out)
    }

    pub async fn has_archived(
        &mut self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<labyrinth::Result<bool>> {
        let did = self.did.clone();
        let raw = self.lab.load_message(conversation_id, message_id).await;
        let h = self.try_finish(raw)?;
        // Another member's witness copy or a personal mailbox copy is not a normal sender write.
        Ok(h.map(|h| {
            h.messages.iter().any(|m| {
                m.thread_id == conversation_id
                    && m.message_id == message_id
                    && m.source == labyrinth::client::MessageSource::Sender
                    && m.sender.as_deref() == Some(did.as_str())
            }) || h
                .redacted
                .iter()
                .any(|r| r.message_id == message_id && r.sender == did)
        }))
    }

    /// Loads this account's personal owner archive for `conversation_id` without
    /// consulting the conversation Space or resetting session state on read failure.
    pub(crate) async fn load_owner_thread_for_reconcile(
        &mut self,
        conversation_id: &str,
    ) -> Result<labyrinth::Result<labyrinth::client::ThreadHistory>> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            self.lab.load_owner_thread(conversation_id).await
        }
        .await;
        self.try_finish(raw)
    }

    pub async fn archive_conversation(
        &mut self,
        conversation_id: &str,
        members: &[String],
        items: &[(String, u64, Vec<u8>)],
    ) -> Result<labyrinth::Result<Vec<RosterExclusion>>> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            let members: Vec<&str> = members.iter().map(String::as_str).collect();
            let r = self.lab.resolve_roster_report(&members).await?;
            for (message_id, ts, frame) in items {
                self.lab
                    .archive_outgoing(conversation_id, &r.roster, message_id, *ts, frame)
                    .await?;
            }
            self.lab.flush_thread(conversation_id).await?;
            Ok(r.excluded)
        }
        .await;
        let out = self.try_finish(raw);
        if !matches!(out, Ok(Ok(_))) {
            self.lab.discard_pending(conversation_id);
        }
        out
    }

    /// `[CB-22]` / `[CB-37]` owner-mode (`v5`, `KIND_ATTRIBUTED_FRAME = 0x03`)
    /// fallback used when this account has been involuntarily removed (kicked)
    /// from `conversation_id` and can no longer write to or read from the
    /// conversation Space. Seals `(message_id, timestamp_ms, sender_did, frame)`
    /// items into the personal mailbox Space while preserving `sender_did`.
    pub async fn archive_owner_fallback(
        &mut self,
        conversation_id: &str,
        items: &[(String, u64, String, Vec<u8>)],
    ) -> Result<labyrinth::Result<usize>> {
        if items.is_empty() {
            return Ok(Ok(0));
        }
        self.lab.discard_pending(conversation_id);
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            let mut count = 0usize;
            for (message_id, ts, sender_did, frame) in items {
                self.lab
                    .archive_owner_attributed(conversation_id, message_id, *ts, sender_did, frame)
                    .await?;
                count += 1;
            }
            self.lab.flush_owner(conversation_id).await?;
            Ok(count)
        }
        .await;
        let out = self.try_finish(raw);
        if !matches!(out, Ok(Ok(_))) {
            self.lab.discard_pending(conversation_id);
        }
        out
    }

    /// Returns `true` when `conversation_id` already has staged sender or owner
    /// entries in the in-memory outbox.
    pub(crate) fn has_pending(&self, conversation_id: &str) -> bool {
        self.lab.pending(conversation_id) > 0
    }

    /// Durable-queue sender archive with exclusive temporary staging.
    ///
    /// Returns [`ExclusiveArchiveResult::Busy`] without mutating the outbox if
    /// another caller already has staged sender or owner work for
    /// `conversation_id`. Otherwise borrows the empty staging slot exclusively
    /// and cleans up only that owned staging on every exit, including async
    /// cancellation (future drop).
    pub(crate) async fn archive_conversation_exclusive(
        &mut self,
        conversation_id: &str,
        members: &[String],
        items: &[(String, u64, Vec<u8>)],
    ) -> Result<ExclusiveArchiveResult<Vec<RosterExclusion>>> {
        let Some(mut staging) = OwnedConversationStaging::try_acquire(self, conversation_id) else {
            return Ok(ExclusiveArchiveResult::Busy);
        };
        let raw = async {
            let session = staging.session();
            session.sync_epochs_healing_squats().await?;
            let members: Vec<&str> = members.iter().map(String::as_str).collect();
            let r = session.lab.resolve_roster_report(&members).await?;
            for (message_id, ts, frame) in items {
                session
                    .lab
                    .archive_outgoing(conversation_id, &r.roster, message_id, *ts, frame)
                    .await?;
            }
            session.lab.flush_thread(conversation_id).await?;
            Ok(r.excluded)
        }
        .await;
        let out = staging.session().try_finish(raw);
        drop(staging);
        out.map(ExclusiveArchiveResult::Attempted)
    }

    /// Durable-queue owner-fallback archive with exclusive temporary staging.
    ///
    /// Returns [`ExclusiveArchiveResult::Busy`] without mutating the outbox if
    /// another caller already has staged sender or owner work for
    /// `conversation_id`. Otherwise borrows the empty staging slot exclusively
    /// and cleans up only that owned staging on every exit, including async
    /// cancellation (future drop).
    pub(crate) async fn archive_owner_fallback_exclusive(
        &mut self,
        conversation_id: &str,
        items: &[(String, u64, String, Vec<u8>)],
    ) -> Result<ExclusiveArchiveResult<usize>> {
        if items.is_empty() {
            return Ok(ExclusiveArchiveResult::Attempted(Ok(0)));
        }
        let Some(mut staging) = OwnedConversationStaging::try_acquire(self, conversation_id) else {
            return Ok(ExclusiveArchiveResult::Busy);
        };
        let raw = async {
            let session = staging.session();
            session.sync_epochs_healing_squats().await?;
            let mut count = 0usize;
            for (message_id, ts, sender_did, frame) in items {
                session
                    .lab
                    .archive_owner_attributed(conversation_id, message_id, *ts, sender_did, frame)
                    .await?;
                count += 1;
            }
            session.lab.flush_owner(conversation_id).await?;
            Ok(count)
        }
        .await;
        let out = staging.session().try_finish(raw);
        drop(staging);
        out.map(ExclusiveArchiveResult::Attempted)
    }

    pub fn discard_pending(&mut self, conversation_id: &str) {
        self.lab.discard_pending(conversation_id);
    }

    #[cfg(test)]
    pub(crate) fn pending_count(&self, conversation_id: &str) -> usize {
        self.lab.pending(conversation_id)
    }

    #[cfg(test)]
    pub(crate) async fn stage_sender_for_test(
        &mut self,
        conversation_id: &str,
        members: &[String],
        message_id: &str,
        ts: u64,
        frame: &[u8],
    ) -> Result<()> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            let members: Vec<&str> = members.iter().map(String::as_str).collect();
            let roster = self.lab.resolve_roster(&members).await?;
            self.lab
                .archive_outgoing(conversation_id, &roster, message_id, ts, frame)
                .await
                .map(|_| ())
        }
        .await;
        self.finish(raw)
    }

    #[cfg(test)]
    pub(crate) async fn stage_owner_for_test(
        &mut self,
        conversation_id: &str,
        message_id: &str,
        ts: u64,
        sender_did: &str,
        frame: &[u8],
    ) -> Result<()> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            self.lab
                .archive_owner_attributed(conversation_id, message_id, ts, sender_did, frame)
                .await
                .map(|_| ())
        }
        .await;
        self.finish(raw)
    }

    #[cfg(test)]
    pub(crate) async fn flush_staged_for_test(&mut self, conversation_id: &str) -> Result<()> {
        let raw = self.lab.flush_thread(conversation_id).await.map(|_| ());
        self.finish(raw)
    }

    /// Publish the author's immutable message-scoped redaction through the
    /// same Conversation Space used by native send/archive.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn unsend_native_message(
        &mut self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<labyrinth::Result<usize>> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            self.lab.unsend(conversation_id, message_id).await
        }
        .await;
        self.try_finish(raw)
    }

    /// Merge Partridge v2 `channelKeyring` entries into sharded `OwnerMailbox` records
    /// (`rkey = <conversationId>-<generation>-<chunk4>`, max 256 entries/shard) via CAS.
    pub async fn upsert_channel_keyring_entries(
        &mut self,
        conversation_id: &str,
        generation: u64,
        incoming: Vec<labyrinth::channel_archive::ChannelKeyringEntry>,
    ) -> Result<labyrinth::Result<Vec<labyrinth::records::ChannelKeyringRecord>>> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            self.lab
                .upsert_channel_keyring_entries(conversation_id, generation, incoming)
                .await
        }
        .await;
        self.try_finish(raw)
    }

    /// Fetch and decrypt all `OwnerMailbox` `channelKeyring` entries for `(conversation_id, generation)`.
    pub async fn get_channel_keyring(
        &mut self,
        conversation_id: &str,
        generation: u64,
    ) -> Result<labyrinth::Result<Vec<labyrinth::channel_archive::ChannelKeyringEntry>>> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            self.lab
                .get_channel_keyring(conversation_id, generation)
                .await
        }
        .await;
        self.try_finish(raw)
    }

    /// List and decrypt every `OwnerMailbox` `channelKeyring` shard across all channels.
    pub async fn list_channel_keyrings(
        &mut self,
    ) -> Result<labyrinth::Result<Vec<labyrinth::channel_archive::ChannelKeyringChunk>>> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            self.lab.list_channel_keyrings().await
        }
        .await;
        self.try_finish(raw)
    }

    /// Delete for me: seal an owner tombstone for `message_id` (sent at `timestamp_ms` by
    /// `author`) into this account's personal mailbox. The conversation Space is untouched.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn delete_native_message_for_me(
        &mut self,
        conversation_id: &str,
        message_id: &str,
        timestamp_ms: u64,
        author: Option<&str>,
    ) -> Result<labyrinth::Result<()>> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            self.lab
                .delete_for_me(conversation_id, message_id, timestamp_ms, author, &[])
                .await
        }
        .await;
        self.try_finish(raw)
    }

    /// Lets this backup write address `members` whose own server is down under the epoch this
    /// device last accepted for each, until the returned guard is dropped.
    fn begin_backup_write(&self, members: &[String]) -> BackupWrite {
        let accepted = members
            .iter()
            .filter_map(|did| {
                let pin = self.lab.peer_pin(did)?;
                Some((did.clone(), (pin.seq, pin.head)))
            })
            .collect();
        BackupWrite::begin(self.local_authority.clone(), accepted)
    }

    /// Whether the last backup write stopped at a message whose sender only a server that is down
    /// may still prove. Writes of other messages can still succeed.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn awaits_sender_server(&self) -> bool {
        self.member_outage()
            .is_some_and(MemberOutage::refused_sender)
    }

    /// Whether the last backup write met a member whose own server is down and whom this device
    /// may not address. Writes for other rosters can still succeed.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn awaits_member_server(&self) -> bool {
        self.member_outage()
            .is_some_and(MemberOutage::stopped_last_write)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn member_outage(&self) -> Option<&MemberOutage> {
        self.local_authority.as_deref()?.member_outage()
    }

    /// Roster resolution starts with a fresh `sync_epochs_for_archive` for our own
    /// account, before reading any peer. On the ordinary forced-open flush path,
    /// doing that same audit immediately beforehand just doubles its requests.
    /// Retain the explicit sync for publication retries, removals, freshness marks
    /// and recovery from a squatted epoch. All other failures propagate directly.
    #[cfg(not(target_arch = "wasm32"))]
    async fn native_sender_roster(
        &mut self,
        members: &[&str],
    ) -> labyrinth::Result<ResolvedRoster> {
        if self.epoch_sync_mark.is_none()
            && self.pending_directory_epoch().is_none()
            && !self.has_pending_removals()
        {
            match self.lab.resolve_roster_report(members).await {
                Err(labyrinth::Error::EpochSquatted { .. }) => {}
                result => return result,
            }
        }
        self.sync_epochs_healing_squats().await?;
        self.lab.resolve_roster_report(members).await
    }

    /// Native queue entries keep the verified receipt and blinded frame nonce;
    /// delegate MEK verification/distribution and sender sealing to Labyrinth.
    ///
    /// `Ok(true)` is narrowly an established Conversation Space write denial:
    /// roster/directory and mailbox preparation have already succeeded. A
    /// `Forbidden` from those prerequisite stages remains an error so callers
    /// retain their durable queue rather than misclassifying it as a kick.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn archive_native_sender(
        &mut self,
        conversation_id: &str,
        members: &[String],
        items: &[crate::client::QueuedLabyrinthArchivePayload],
    ) -> Result<labyrinth::Result<bool>> {
        use base64::Engine as _;
        let _write = self.begin_backup_write(members);
        let raw = async {
            let members: Vec<&str> = members.iter().map(String::as_str).collect();
            let resolved = self.native_sender_roster(&members).await?;
            for excluded in &resolved.excluded {
                tracing::warn!(conversation_id, did = %excluded.did, error = %excluded.error,
                    "labyrinth: member excluded from the native archive roster");
            }
            let roster = resolved.roster;
            for item in items {
                let write = match (&item.frame_nonce_b64, &item.sequencer_receipt_json) {
                    (Some(nonce), Some(receipt)) => {
                        let nonce: [u8; 32] = base64::engine::general_purpose::STANDARD
                            .decode(nonce)
                            .map_err(|_| labyrinth::Error::Malformed("archive nonce"))?
                            .try_into()
                            .map_err(|_| labyrinth::Error::Malformed("archive nonce length"))?;
                        let receipt: crate::client::chat_wire::StoredArchivedReceipt =
                            serde_json::from_str(receipt)
                                .map_err(|_| labyrinth::Error::Malformed("archive receipt"))?;
                        let attestation: crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope =
                            serde_json::from_str(
                                item.original_sender_attestation_json
                                    .as_ref()
                                    .ok_or(labyrinth::Error::ReceiptCommitmentMismatch)?,
                            )
                            .map_err(|_| {
                                labyrinth::Error::Malformed(
                                    "archive original sender attestation",
                                )
                            })?;
                        if receipt.original_sender_attestation.as_ref() != Some(&attestation) {
                            return Err(labyrinth::Error::ReceiptCommitmentMismatch);
                        }
                        let archived = receipt
                            .to_labyrinth_archived()
                            .map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
                        if !item.group_id_hex.is_empty() {
                            let expected_gid = hex::decode(&item.group_id_hex).map_err(|_| {
                                labyrinth::Error::Malformed("archive group_id_hex")
                            })?;
                            if expected_gid != archived.signed.payload.group_id {
                                return Err(labyrinth::Error::ReceiptCommitmentMismatch);
                            }
                        }
                        if item.epoch >= 0
                            && (item.epoch as u64) != archived.signed.payload.epoch
                        {
                            return Err(labyrinth::Error::ReceiptCommitmentMismatch);
                        }
                        let space_uri = self
                            .resolve_space_uri_for_v6_binding(
                                conversation_id,
                                item.space_uri.as_deref(),
                            )
                            .await?;
                        if let Some(space_uri) = space_uri {
                            let binding = labyrinth::message::MlsTranscriptBinding::from_receipt(
                                space_uri, &archived,
                            )?;
                            self.lab
                                .archive_outgoing_mls_bound(
                                    conversation_id,
                                    &roster,
                                    &item.message_id,
                                    item.created_at_ms.max(0) as u64,
                                    &nonce,
                                    item.labyrinth_frame_json.as_bytes(),
                                    &archived,
                                    &binding,
                                )
                                .await
                        } else {
                            self.lab
                                .archive_outgoing_committed(
                                    conversation_id,
                                    &roster,
                                    &item.message_id,
                                    item.created_at_ms.max(0) as u64,
                                    &nonce,
                                    item.labyrinth_frame_json.as_bytes(),
                                    &archived,
                                )
                                .await
                        }
                    }
                    _ => return Err(labyrinth::Error::ReceiptCommitmentMismatch),
                };
                match write {
                    Ok(_) => {}
                    Err(labyrinth::Error::Forbidden) => return Ok(true),
                    Err(error) => return Err(error),
                }
            }
            match self.lab.flush_thread(conversation_id).await {
                Ok(_) => Ok(false),
                Err(labyrinth::Error::Forbidden) => Ok(true),
                Err(error) => Err(error),
            }
        }
        .await;
        if matches!(raw, Err(labyrinth::Error::BadSignature)) {
            if let Some(outage) = self.member_outage() {
                outage.refuse_sender();
            }
        }
        let out = self.try_finish(raw);
        if !matches!(out, Ok(Ok(false))) {
            self.lab.discard_pending(conversation_id);
        }
        out
    }

    /// Kick/leave fallback preserves the same canonical frame and I13 evidence as sender batches.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn archive_native_owner(
        &mut self,
        conversation_id: &str,
        items: &[&crate::client::native_client::NativeArchiveEvidence],
    ) -> Result<labyrinth::Result<()>> {
        use base64::Engine as _;
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            for item in items {
                let nonce: [u8; 32] = base64::engine::general_purpose::STANDARD
                    .decode(
                        item.frame_nonce_b64
                            .as_ref()
                            .ok_or(labyrinth::Error::ReceiptCommitmentMismatch)?,
                    )
                    .map_err(|_| labyrinth::Error::Malformed("archive nonce"))?
                    .try_into()
                    .map_err(|_| labyrinth::Error::Malformed("archive nonce length"))?;
                let receipt: crate::client::chat_wire::StoredArchivedReceipt =
                    serde_json::from_str(
                        item.sequencer_receipt_json
                            .as_ref()
                            .ok_or(labyrinth::Error::ReceiptCommitmentMismatch)?,
                    )
                    .map_err(|_| labyrinth::Error::Malformed("archive receipt"))?;
                let attestation: crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope =
                    serde_json::from_str(
                        item.original_sender_attestation_json
                            .as_ref()
                            .ok_or(labyrinth::Error::ReceiptCommitmentMismatch)?,
                    )
                    .map_err(|_| {
                        labyrinth::Error::Malformed("archive original sender attestation")
                    })?;
                if receipt.original_sender_attestation.as_ref() != Some(&attestation) {
                    return Err(labyrinth::Error::ReceiptCommitmentMismatch);
                }
                let archived = receipt
                    .to_labyrinth_archived()
                    .map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
                self.lab
                    .archive_owner_committed(
                        conversation_id,
                        &item.message_id,
                        item.created_at_ms.max(0) as u64,
                        &nonce,
                        item.labyrinth_frame_json.as_bytes(),
                        &archived,
                    )
                    .await?;
            }
            self.lab.flush_owner(conversation_id).await?;
            Ok(())
        }
        .await;
        let out = self.try_finish(raw);
        if !matches!(out, Ok(Ok(()))) {
            self.lab.discard_pending(conversation_id);
        }
        out
    }

    /// Archive encrypted `I13` control-seq markers (`P2-6`) into `conversation_id`'s
    /// sender Space batches under `members`'s resolved MEK roster.
    pub async fn archive_control_markers(
        &mut self,
        conversation_id: &str,
        members: &[String],
        markers: &[labyrinth::message::ControlSeqMarker],
    ) -> Result<labyrinth::Result<Vec<RosterExclusion>>> {
        if markers.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        let _write = self.begin_backup_write(members);
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            let members: Vec<&str> = members.iter().map(String::as_str).collect();
            let r = self.lab.resolve_roster_report(&members).await?;
            for marker in markers {
                self.lab
                    .archive_control_marker(conversation_id, &r.roster, marker)
                    .await?;
            }
            self.lab.flush_thread(conversation_id).await?;
            Ok(r.excluded)
        }
        .await;
        let out = self.try_finish(raw);
        if !matches!(out, Ok(Ok(_))) {
            self.lab.discard_pending(conversation_id);
        }
        out
    }

    /// Native sender-batch writer for encrypted `I13` control-seq markers (`P2-6`).
    ///
    /// Returns `Ok(true)` strictly on an established Conversation Space `Forbidden`
    /// write denial so callers can fall back to [`Self::archive_owner_control_markers`].
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn archive_native_control_markers(
        &mut self,
        conversation_id: &str,
        members: &[String],
        markers: &[labyrinth::message::ControlSeqMarker],
    ) -> Result<labyrinth::Result<bool>> {
        if markers.is_empty() {
            return Ok(Ok(false));
        }
        let _write = self.begin_backup_write(members);
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            // Readers accept a Space item only from a device that held a leaf at its seq. A
            // joining device also sees control entries from before its leaf existed (its own
            // invitation acceptance, for one); writing those would fail every history restore.
            // Without a leaf list nothing can be judged: report a denial, so that the caller
            // checks the removal and keeps the markers instead of counting them as archived.
            let leaves = match self
                .directory
                .member_device_keys(conversation_id, &self.did)
                .await
            {
                Ok(Some(leaves)) => leaves,
                Ok(None) | Err(labyrinth::Error::Forbidden) => return Ok(true),
                Err(error) => return Err(error),
            };
            let markers: Vec<_> = markers
                .iter()
                .filter(|marker| {
                    leaves
                        .iter()
                        .any(|leaf| leaf.key == self.transport_key && leaf.active_at(marker.seq))
                })
                .collect();
            if markers.is_empty() {
                return Ok(false);
            }
            let members: Vec<&str> = members.iter().map(String::as_str).collect();
            let resolved = self.lab.resolve_roster_report(&members).await?;
            for excluded in &resolved.excluded {
                tracing::warn!(
                    conversation_id,
                    did = %excluded.did,
                    error = %excluded.error,
                    "labyrinth: member excluded from control-marker archive roster"
                );
            }
            let roster = resolved.roster;
            for marker in markers {
                match self
                    .lab
                    .archive_control_marker(conversation_id, &roster, marker)
                    .await
                {
                    Ok(_) => {}
                    Err(labyrinth::Error::Forbidden) => return Ok(true),
                    Err(error) => return Err(error),
                }
            }
            match self.lab.flush_thread(conversation_id).await {
                Ok(_) => Ok(false),
                Err(labyrinth::Error::Forbidden) => Ok(true),
                Err(error) => Err(error),
            }
        }
        .await;
        let out = self.try_finish(raw);
        if !matches!(out, Ok(Ok(false))) {
            self.lab.discard_pending(conversation_id);
        }
        out
    }

    /// Archive encrypted `I13` control-seq markers (`P2-6`) into this account's
    /// personal mailbox (`ownerBatch`, v5 `KIND_CONTROL_MARKER = 0x04`).
    pub async fn archive_owner_control_markers(
        &mut self,
        conversation_id: &str,
        markers: &[labyrinth::message::ControlSeqMarker],
    ) -> Result<labyrinth::Result<usize>> {
        if markers.is_empty() {
            return Ok(Ok(0));
        }
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            let mut count = 0usize;
            for marker in markers {
                self.lab
                    .archive_owner_control_marker(conversation_id, marker)
                    .await?;
                count += 1;
            }
            self.lab.flush_owner(conversation_id).await?;
            Ok(count)
        }
        .await;
        let out = self.try_finish(raw);
        if !matches!(out, Ok(Ok(_))) {
            self.lab.discard_pending(conversation_id);
        }
        out
    }

    pub async fn load_owner_history(
        &mut self,
        conversation_id: &str,
    ) -> Result<Vec<LoadedMessage>> {
        Ok(self
            .load_owner_history_page(conversation_id)
            .await?
            .messages)
    }

    /// The owner mailbox's copies of a conversation together with the erasures that apply
    /// to them: verified author redactions and this account's delete-for-me tombstones.
    pub async fn load_owner_history_page(&mut self, conversation_id: &str) -> Result<HistoryPage> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            self.lab.load_owner_thread(conversation_id).await
        }
        .await;
        let history = self.finish(raw)?;
        let (undecryptable, not_recipient, _shredded) =
            history_error_counts(&history.undecryptable);
        if undecryptable > 0 {
            return Err(OrchestratorError::Api(
                "labyrinth: owner archive contains undecryptable messages".into(),
            ));
        }
        if !history.missing_receipt_seqs.is_empty() {
            tracing::warn!(
                conversation_id,
                missing_count = history.missing_receipt_seqs.len(),
                missing_receipt_seqs = ?history.missing_receipt_seqs,
                "labyrinth: detected missing I13 receipt sequence gaps in owner history"
            );
        }
        Ok(HistoryPage {
            undecryptable,
            not_recipient,
            rejected: history.rejected.len(),
            space_readable: history.space_readable,
            messages: history.messages,
            redacted: history.redacted,
            deleted_for_me: history.deleted_for_me,
            shredded: history.shredded,
            control_seqs: control_seqs(&history.control_markers),
            missing_receipt_seqs: history.missing_receipt_seqs,
        })
    }

    pub async fn open_owner_record(
        &mut self,
        batch: labyrinth::records::OwnerBatch,
    ) -> Result<Vec<LoadedMessage>> {
        let raw = async {
            self.sync_epochs_healing_squats().await?;
            self.lab.open_owner_record(batch).await
        }
        .await;
        let history = self.finish(raw)?;
        if !history.undecryptable.is_empty() {
            return Err(OrchestratorError::Api(
                "labyrinth: owner record is undecryptable".into(),
            ));
        }
        Ok(history.messages)
    }

    pub async fn load_history(
        &mut self,
        conversation_id: &str,
        range: TimeRange,
    ) -> Result<HistoryPage> {
        self.load_history_inner(conversation_id, range, true).await
    }

    async fn load_history_inner(
        &mut self,
        conversation_id: &str,
        range: TimeRange,
        sync: bool,
    ) -> Result<HistoryPage> {
        let raw = async {
            if sync {
                self.sync_epochs_healing_squats().await?;
            }
            self.lab.load_thread(conversation_id, range).await
        }
        .await;
        let h = self.finish(raw)?;
        self.verify_loaded_history_mls_bindings(conversation_id, &h.messages)?;
        let (undecryptable, not_recipient, _shredded) = history_error_counts(&h.undecryptable);
        if !h.missing_receipt_seqs.is_empty() {
            tracing::warn!(
                conversation_id,
                missing_count = h.missing_receipt_seqs.len(),
                missing_receipt_seqs = ?h.missing_receipt_seqs,
                "labyrinth: detected missing I13 receipt sequence gaps in conversation history"
            );
        }
        Ok(HistoryPage {
            undecryptable,
            not_recipient,
            rejected: h.rejected.len(),
            space_readable: h.space_readable,
            messages: h.messages,
            redacted: h.redacted,
            deleted_for_me: h.deleted_for_me,
            shredded: h.shredded,
            control_seqs: control_seqs(&h.control_markers),
            missing_receipt_seqs: h.missing_receipt_seqs,
        })
    }

    pub async fn load_history_page(
        &mut self,
        conversation_id: &str,
        before: Option<&ThreadCursor>,
        limit: usize,
        sync: bool,
    ) -> Result<(HistoryPage, Option<ThreadCursor>)> {
        let raw = async {
            if sync {
                self.sync_epochs_healing_squats().await?;
            }
            self.lab
                .load_thread_page(conversation_id, before, limit)
                .await
        }
        .await;
        let p = self.finish(raw)?;
        self.verify_loaded_history_mls_bindings(conversation_id, &p.history.messages)?;
        let (undecryptable, not_recipient, _shredded) =
            history_error_counts(&p.history.undecryptable);
        if !p.history.missing_receipt_seqs.is_empty() {
            tracing::warn!(
                conversation_id,
                missing_count = p.history.missing_receipt_seqs.len(),
                missing_receipt_seqs = ?p.history.missing_receipt_seqs,
                "labyrinth: detected missing I13 receipt sequence gaps in conversation history page"
            );
        }
        Ok((
            HistoryPage {
                undecryptable,
                not_recipient,
                rejected: p.history.rejected.len(),
                space_readable: p.history.space_readable,
                messages: p.history.messages,
                redacted: p.history.redacted,
                deleted_for_me: p.history.deleted_for_me,
                shredded: p.history.shredded,
                control_seqs: control_seqs(&p.history.control_markers),
                missing_receipt_seqs: p.history.missing_receipt_seqs,
            },
            p.next,
        ))
    }

    pub async fn rotate_epoch(&mut self) -> Result<SessionRotationReport> {
        if let Some(report) = self.finish_pending_removals().await? {
            return Ok(report);
        }
        self.prepare_rosters_for_rotation(false).await?;
        let out = self.rotate_epoch_only().await;
        self.finish_rosters_after_rotation().await;
        out
    }

    async fn rotate_epoch_only(&mut self) -> Result<SessionRotationReport> {
        let recovery_methods = self.lab.list_recovery_methods().await.unwrap_or_default();
        let out = match self.lab.rotate_epoch().await {
            Err(labyrinth::Error::EpochSquatted { seq, reason: _ })
                if self.try_heal_squat(seq).await =>
            {
                self.lab.rotate_epoch().await
            }
            other => other,
        };
        self.finish_rotation(out, &recovery_methods)
    }

    pub async fn revoke_device(&mut self, device_key: [u8; 32]) -> Result<SessionRotationReport> {
        self.prepare_rosters_for_rotation(true).await?;
        let out = self.revoke_device_only(device_key).await;
        self.finish_rosters_after_rotation().await;
        out
    }

    async fn revoke_device_only(&mut self, device_key: [u8; 32]) -> Result<SessionRotationReport> {
        let recovery_methods = self.lab.list_recovery_methods().await.unwrap_or_default();
        let plan = RecoveryRekeyPlan::single_code_with_receipt();
        let out = match self
            .lab
            .revoke_device_with_plan(&XVerifyingKey(device_key), &plan)
            .await
        {
            Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                if self.try_heal_squat(seq).await {
                    self.lab
                        .revoke_device_with_plan(&XVerifyingKey(device_key), &plan)
                        .await
                } else {
                    Err(labyrinth::Error::EpochSquatted { seq, reason })
                }
            }
            other => other,
        };
        self.finish_rotation(out, &recovery_methods)
    }

    pub async fn remove_recovery_method(
        &mut self,
        vdevice_id: [u8; 16],
    ) -> Result<SessionRotationReport> {
        self.prepare_rosters_for_rotation(true).await?;
        let out = self.remove_recovery_method_only(vdevice_id).await;
        self.finish_rosters_after_rotation().await;
        out
    }

    async fn remove_recovery_method_only(
        &mut self,
        vdevice_id: [u8; 16],
    ) -> Result<SessionRotationReport> {
        let recovery_methods = self.lab.list_recovery_methods().await.unwrap_or_default();
        let out = match self.lab.remove_recovery_method(&vdevice_id).await {
            Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                if self.try_heal_squat(seq).await {
                    self.lab.remove_recovery_method(&vdevice_id).await
                } else {
                    Err(labyrinth::Error::EpochSquatted { seq, reason })
                }
            }
            other => other,
        };
        self.finish_rotation(out, &recovery_methods)
    }

    /// A rotation may have committed to the mailbox before directory
    /// publication failed. Labyrinth retains the complete report, including
    /// a newly minted replacement code. Save that report and the pending
    /// publication marker rather than discarding the only visible code.
    fn finish_rotation(
        &mut self,
        out: labyrinth::Result<RotationReport>,
        recovery_methods: &[RecoveryMethod],
    ) -> Result<SessionRotationReport> {
        match out {
            Err(error @ labyrinth::Error::EpochUnanchored { .. }) => {
                let report = self
                    .lab
                    .last_unanchored_rotation()
                    .cloned()
                    .ok_or_else(|| map_error(error.clone()))?;
                self.note_directory_publication(&Err(error));
                self.finish(Ok(rotation_report(report, recovery_methods)))
            }
            other => self.finish(other.map(|report| rotation_report(report, recovery_methods))),
        }
    }

    /// `[CB-22]` / `Gate 5`: copies every readable message and own encrypted
    /// attachment of `conversation_id` into the personal mailbox Space before
    /// leaving. The conversation Space keeps this account's records.
    pub async fn rearchive_before_leave(&mut self, conversation_id: &str) -> Result<usize> {
        let out = self
            .lab
            .rearchive_before_leave(conversation_id)
            .await
            .map(|r| r.messages_archived);
        self.finish(out)
    }

    /// Responds to a pending 2-device OTC session in `OwnerMailbox` as an
    /// already enrolled device, sealing the recovery payload under CPace + ML-KEM-768.
    pub async fn respond_otc_session(
        &mut self,
        mailbox: &dyn MailboxStore,
        session_id_hex: &str,
        six_digit_code: &str,
        now_ms: u64,
    ) -> Result<()> {
        use sha2::{Digest, Sha256};
        let mut record = mailbox
            .get_otc_session(session_id_hex)
            .await
            .map_err(map_error)?
            .ok_or_else(|| {
                OrchestratorError::InvalidInput("OTC session not found in OwnerMailbox".into())
            })?;
        let expires_at_ms = labyrinth::records::ms_from_datetime(&record.expires_at)
            .map_err(|_| OrchestratorError::InvalidInput("Malformed OTC expiresAt".into()))?;
        if now_ms >= expires_at_ms {
            return Err(OrchestratorError::InvalidInput(
                "OTC session expired".into(),
            ));
        }
        if record.yb.is_some() || record.kem_ct.is_some() || record.sealed_payload.is_some() {
            return Err(OrchestratorError::InvalidInput(
                "OTC session already answered".into(),
            ));
        }
        let sid_bytes = hex::decode(session_id_hex)
            .map_err(|_| OrchestratorError::InvalidInput("Invalid OTC sessionId hex".into()))?;
        let sid: [u8; 16] = sid_bytes.try_into().map_err(|_| {
            OrchestratorError::InvalidInput("OTC sessionId must be 16 bytes".into())
        })?;
        let ya: [u8; 32] = record
            .ya
            .0
            .clone()
            .try_into()
            .map_err(|_| OrchestratorError::InvalidInput("Malformed OTC ya".into()))?;
        let ek_otc = record.ek_otc.0.clone();
        let ad = Sha256::digest(&ek_otc).to_vec();
        let init_msg = labyrinth::otc::InitiatorMessage {
            sid,
            ya,
            ek_otc,
            ad,
        };
        let code = labyrinth::otc::OneTimeCode::parse(six_digit_code).map_err(map_error)?;
        let mut responder = labyrinth::otc::Responder::new(code, &self.did);
        let out = self.lab.otc_respond(&mut responder, &init_msg).await;
        let resp = self.finish(out)?;
        record.yb = Some(labyrinth::records::Bytes(resp.message.yb.to_vec()));
        record.kem_ct = Some(labyrinth::records::Bytes(resp.message.kem_ct));
        record.sealed_payload = Some(labyrinth::records::Bytes(resp.sealed_payload));
        mailbox.put_otc_session(&record).await.map_err(map_error)?;
        SessionDeps::persist_writer_rev_floors(
            &*self.placements,
            &self.did,
            &mailbox.export_writer_rev_floors(),
        );
        Ok(())
    }

    pub async fn get_read_state(
        &mut self,
        conversation_id: &str,
    ) -> Result<Option<labyrinth::client::ReadState>> {
        let out = self.lab.get_read_state(conversation_id).await;
        self.finish(out)
    }

    pub async fn advance_read_state(
        &mut self,
        conversation_id: &str,
        candidate_seq: u64,
    ) -> Result<labyrinth::client::ReadState> {
        let out = match self
            .lab
            .advance_read_state(conversation_id, candidate_seq)
            .await
        {
            Err(labyrinth::Error::EpochSquatted { seq, reason }) => {
                if self.try_heal_squat(seq).await {
                    self.lab
                        .advance_read_state(conversation_id, candidate_seq)
                        .await
                } else {
                    Err(labyrinth::Error::EpochSquatted { seq, reason })
                }
            }
            other => other,
        };
        self.finish(out)
    }

    pub async fn list_read_states(&mut self) -> Result<Vec<labyrinth::client::ReadState>> {
        let out = self.lab.list_read_states().await;
        self.finish(out)
    }

    // -----------------------------------------------------------------------
    // Admin invite-link secret storage in personal OwnerMailbox (`Spec §5.3`)
    // Collection: `blue.catbird.partridge.inviteLinkSecret`, `rkey = inviteLinkId`
    // -----------------------------------------------------------------------

    fn invite_link_secret_key(
        epoch_sig_secret: &[u8; 32],
        did: &str,
        epoch_seq: u64,
    ) -> Zeroizing<[u8; 32]> {
        let mut info = Vec::with_capacity(64 + did.len() + 8);
        info.extend_from_slice(b"catbird.labyrinth.invite_link_secret.v1\0");
        info.extend_from_slice(did.as_bytes());
        info.push(0);
        info.extend_from_slice(&epoch_seq.to_be_bytes());
        Zeroizing::new(labyrinth::encoding::kdf32(
            epoch_sig_secret,
            Some(&labyrinth::encoding::minos_salt()),
            &info,
        ))
    }

    fn invite_link_secret_aad(did: &str, rkey: &str, epoch_seq: u64) -> Vec<u8> {
        const PREFIX: &[u8] = b"catbird.labyrinth.invite_link_secret_aad.v1\0";
        const COLLECTION: &str = "blue.catbird.partridge.inviteLinkSecret";
        let mut aad =
            Vec::with_capacity(PREFIX.len() + 12 + did.len() + COLLECTION.len() + rkey.len() + 8);
        aad.extend_from_slice(PREFIX);
        for part in [did.as_bytes(), COLLECTION.as_bytes(), rkey.as_bytes()] {
            let len = u32::try_from(part.len()).expect("identifier fits in u32");
            aad.extend_from_slice(&len.to_be_bytes());
            aad.extend_from_slice(part);
        }
        aad.extend_from_slice(&epoch_seq.to_be_bytes());
        aad
    }

    async fn seal_invite_link_secret(
        &mut self,
        record: &crate::client::invite_link::AdminInviteLinkSecretRecord,
        updated_at: &str,
    ) -> Result<serde_json::Value> {
        let _ = self.lab.sync_epochs().await;
        let epoch_seq = self.lab.latest_epoch();
        let keys = self
            .lab
            .mailbox_keys_for(epoch_seq)
            .await
            .map_err(map_error)?;
        let secret_bytes = Zeroizing::new(keys.sig_secret.to_bytes());
        let aead_key = Self::invite_link_secret_key(&secret_bytes, &self.did, epoch_seq);
        let aad = Self::invite_link_secret_aad(&self.did, &record.invite_link_id, epoch_seq);
        let plain_json =
            Zeroizing::new(serde_json::to_vec(record).map_err(|e| {
                OrchestratorError::Storage(format!("encode inviteLinkSecret: {e}"))
            })?);
        let padded = Zeroizing::new(labyrinth::padding::pad(&plain_json));
        let ciphertext = labyrinth::aead::seal(&aead_key, &aad, &padded).map_err(map_error)?;
        if ciphertext.is_empty() || ciphertext.len() > 16_384 {
            return Err(OrchestratorError::Storage(
                "inviteLinkSecret ciphertext out of bounds".into(),
            ));
        }
        use base64::Engine as _;
        Ok(serde_json::json!({
            "$type": "blue.catbird.partridge.inviteLinkSecret",
            "ciphertext": { "$bytes": base64::engine::general_purpose::STANDARD.encode(&ciphertext) },
            "epoch": epoch_seq,
            "updatedAt": updated_at,
        }))
    }

    async fn open_invite_link_secret(
        &mut self,
        rkey: &str,
        value: &serde_json::Value,
    ) -> Result<crate::client::invite_link::AdminInviteLinkSecretRecord> {
        let epoch_seq = value["epoch"].as_u64().ok_or_else(|| {
            OrchestratorError::Storage("inviteLinkSecret missing integer epoch".into())
        })?;
        let ct_bytes = crate::client::chat_wire::json_bytes(&value["ciphertext"])
            .map_err(|e| OrchestratorError::Storage(format!("inviteLinkSecret ciphertext: {e}")))?;
        if epoch_seq > self.lab.latest_epoch() {
            let _ = self.lab.sync_epochs().await;
        }
        let keys = self
            .lab
            .mailbox_keys_for(epoch_seq)
            .await
            .map_err(map_error)?;
        let secret_bytes = Zeroizing::new(keys.sig_secret.to_bytes());
        let aead_key = Self::invite_link_secret_key(&secret_bytes, &self.did, epoch_seq);
        let aad = Self::invite_link_secret_aad(&self.did, rkey, epoch_seq);
        let padded = Zeroizing::new(
            labyrinth::aead::decrypt_suite(
                labyrinth::aead::Suite::DndkGcm,
                &aead_key,
                &aad,
                &ct_bytes,
            )
            .map_err(map_error)?,
        );
        let plain = Zeroizing::new(labyrinth::padding::unpad(&padded).map_err(map_error)?);
        let parsed: crate::client::invite_link::AdminInviteLinkSecretRecord =
            serde_json::from_slice(&plain).map_err(|e| {
                OrchestratorError::Storage(format!("decode inviteLinkSecret plaintext: {e}"))
            })?;
        if parsed.invite_link_id != rkey {
            return Err(OrchestratorError::Storage(
                "inviteLinkSecret rkey mismatch".into(),
            ));
        }
        let _ = parsed
            .invite_secret_bytes()
            .map_err(|e| OrchestratorError::Storage(format!("invalid inviteSecret: {e}")))?;
        Ok(parsed)
    }

    /// Persist an encrypted `blue.catbird.partridge.inviteLinkSecret` record into the admin's
    /// personal `OwnerMailbox` Space (`Spec §5.3`).
    pub async fn put_invite_link_secret(
        &mut self,
        record: &crate::client::invite_link::AdminInviteLinkSecretRecord,
        updated_at: &str,
    ) -> Result<()> {
        let space_rpc = self.space.clone().ok_or_else(space_unreachable)?;
        let space_uri = SpaceRef::mailbox(&self.did).to_string();
        let envelope = self.seal_invite_link_secret(record, updated_at).await?;
        let build_payload = |write_type: &str| {
            serde_json::to_vec(&serde_json::json!({
                "space": space_uri,
                "repo": self.did,
                "validate": false,
                "writes": [{
                    "$type": write_type,
                    "collection": "blue.catbird.partridge.inviteLinkSecret",
                    "rkey": record.invite_link_id,
                    "value": envelope,
                }],
            }))
            .map_err(|e| OrchestratorError::Storage(format!("encode applyWrites: {e}")))
        };
        let create_payload = build_payload("com.atproto.space.applyWrites#create")?;
        match space_rpc
            .procedure("com.atproto.space.applyWrites", &create_payload)
            .await
        {
            Ok(_) => Ok(()),
            Err(err)
                if matches!(
                    err.error.as_deref(),
                    Some("RecordAlreadyExists" | "AlreadyExists")
                ) =>
            {
                let update_payload = build_payload("com.atproto.space.applyWrites#update")?;
                space_rpc
                    .procedure("com.atproto.space.applyWrites", &update_payload)
                    .await
                    .map_err(|e| {
                        OrchestratorError::Api(format!(
                            "applyWrites update inviteLinkSecret: {e:?}"
                        ))
                    })?;
                Ok(())
            }
            Err(e) => Err(OrchestratorError::Api(format!(
                "applyWrites create inviteLinkSecret: {e:?}"
            ))),
        }
    }

    /// Fetch and decrypt one `blue.catbird.partridge.inviteLinkSecret` record by `inviteLinkId`.
    pub async fn get_invite_link_secret(
        &mut self,
        invite_link_id: &str,
    ) -> Result<Option<crate::client::invite_link::AdminInviteLinkSecretRecord>> {
        let space_rpc = self.space.clone().ok_or_else(space_unreachable)?;
        let space_uri = SpaceRef::mailbox(&self.did).to_string();
        let resp = match space_rpc
            .query(
                "com.atproto.space.getRecord",
                &[
                    ("space", space_uri),
                    ("repo", self.did.clone()),
                    (
                        "collection",
                        "blue.catbird.partridge.inviteLinkSecret".to_owned(),
                    ),
                    ("rkey", invite_link_id.to_owned()),
                ],
            )
            .await
        {
            Ok(body) => body,
            Err(err)
                if err.status == 404
                    || matches!(
                        err.error.as_deref(),
                        Some("RecordNotFound" | "NotFound" | "RepoNotFound")
                    ) =>
            {
                return Ok(None)
            }
            Err(err) => {
                return Err(OrchestratorError::Api(format!(
                    "getRecord inviteLinkSecret: {err:?}"
                )))
            }
        };
        let parsed: serde_json::Value = serde_json::from_slice(&resp)
            .map_err(|e| OrchestratorError::Api(format!("decode getRecord: {e}")))?;
        let value = parsed.get("value").unwrap_or(&parsed);
        self.open_invite_link_secret(invite_link_id, value)
            .await
            .map(Some)
    }

    /// List and decrypt all `blue.catbird.partridge.inviteLinkSecret` records in `OwnerMailbox`.
    pub async fn list_invite_link_secrets(
        &mut self,
    ) -> Result<Vec<crate::client::invite_link::AdminInviteLinkSecretRecord>> {
        let space_rpc = self.space.clone().ok_or_else(space_unreachable)?;
        let space_uri = SpaceRef::mailbox(&self.did).to_string();
        let mut cursor: Option<String> = None;
        let mut out = Vec::new();
        for _ in 0..20 {
            let mut params = vec![
                ("space", space_uri.clone()),
                ("repo", self.did.clone()),
                (
                    "collection",
                    "blue.catbird.partridge.inviteLinkSecret".to_owned(),
                ),
                ("limit", "100".to_owned()),
            ];
            if let Some(c) = &cursor {
                params.push(("cursor", c.clone()));
            }
            let body = match space_rpc
                .query("com.atproto.space.listRecords", &params)
                .await
            {
                Ok(b) => b,
                Err(err)
                    if err.status == 404
                        || matches!(err.error.as_deref(), Some("RepoNotFound" | "NotFound")) =>
                {
                    break
                }
                Err(err) => {
                    return Err(OrchestratorError::Api(format!(
                        "listRecords inviteLinkSecret: {err:?}"
                    )))
                }
            };
            let page: serde_json::Value = serde_json::from_slice(&body)
                .map_err(|e| OrchestratorError::Api(format!("decode listRecords: {e}")))?;
            if let Some(records) = page["records"].as_array() {
                for item in records {
                    let rkey = item["rkey"]
                        .as_str()
                        .or_else(|| item["uri"].as_str().and_then(|u| u.rsplit('/').next()))
                        .unwrap_or_default();
                    if rkey.is_empty() {
                        continue;
                    }
                    let Some(val) = item.get("value").filter(|v| v.is_object()) else {
                        continue;
                    };
                    if let Ok(rec) = self.open_invite_link_secret(rkey, val).await {
                        out.push(rec);
                    }
                }
            }
            match page["cursor"].as_str().filter(|s| !s.is_empty()) {
                Some(next) => cursor = Some(next.to_owned()),
                None => break,
            }
        }
        Ok(out)
    }

    /// Delete one `blue.catbird.partridge.inviteLinkSecret` record from `OwnerMailbox` (idempotent).
    pub async fn delete_invite_link_secret(&mut self, invite_link_id: &str) -> Result<()> {
        let space_rpc = self.space.clone().ok_or_else(space_unreachable)?;
        let space_uri = SpaceRef::mailbox(&self.did).to_string();
        let payload = serde_json::to_vec(&serde_json::json!({
            "space": space_uri,
            "repo": self.did,
            "collection": "blue.catbird.partridge.inviteLinkSecret",
            "rkey": invite_link_id,
        }))
        .map_err(|e| OrchestratorError::Storage(format!("encode deleteRecord: {e}")))?;
        match space_rpc
            .procedure("com.atproto.space.deleteRecord", &payload)
            .await
        {
            Ok(_) => Ok(()),
            Err(err)
                if err.status == 404
                    || matches!(
                        err.error.as_deref(),
                        Some("RecordNotFound" | "NotFound" | "RepoNotFound")
                    ) =>
            {
                Ok(())
            }
            Err(err) => Err(OrchestratorError::Api(format!(
                "deleteRecord inviteLinkSecret: {err:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod history_error_tests {
    use super::history_error_counts;

    #[tokio::test]
    async fn returned_account_still_requires_every_live_shared_leaf() {
        use super::{
            LocalConversationAuthority, LocalGroupSnapshot, LocallyCheckedDirectory, Result,
        };
        use labyrinth::store::{memory::MemoryBackend, MailboxDirectory};

        struct ReturnedAccount;
        #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
        #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
        impl LocalConversationAuthority for ReturnedAccount {
            async fn current_group_snapshot(
                &self,
                _: &str,
                _: Option<&str>,
            ) -> Result<Option<LocalGroupSnapshot>> {
                Ok(None)
            }
            async fn authorized_chat_device_keys(&self, _: &str) -> Result<Option<Vec<[u8; 32]>>> {
                Ok(Some(vec![[1; 32], [2; 32]]))
            }
            async fn shared_group_leaf_keys(&self, _: &str) -> Result<Option<Vec<[u8; 32]>>> {
                Ok(Some(vec![[1; 32], [2; 32]]))
            }
            async fn verified_deleted_account_ms(&self, _: &str) -> Result<Option<u64>> {
                Ok(Some(100))
            }
        }
        let backend = MemoryBackend::new();
        let did = "did:plc:returned";
        backend.register_chat_device(did, [1; 32]);
        let directory = LocallyCheckedDirectory {
            inner: Box::new(backend.directory()),
            ds: None,
            authority: std::sync::Arc::new(ReturnedAccount),
        };
        assert!(directory.device_transport_keys(did).await.is_err());
        backend.register_chat_device(did, [2; 32]);
        assert_eq!(directory.device_transport_keys(did).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn pds_revoked_pre_wipe_leaf_passes_while_unrevoked_mismatches_fail_closed_with_context()
    {
        use super::{
            LocalConversationAuthority, LocalGroupSnapshot, LocallyCheckedDirectory, Result,
        };
        use labyrinth::store::{memory::MemoryBackend, MailboxDirectory};

        struct PeerAuthority {
            allowed: Vec<[u8; 32]>,
            revoked: Vec<([u8; 32], u64)>,
            leaves: Vec<(Option<String>, [u8; 32])>,
        }
        #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
        #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
        impl LocalConversationAuthority for PeerAuthority {
            async fn current_group_snapshot(
                &self,
                _: &str,
                _: Option<&str>,
            ) -> Result<Option<LocalGroupSnapshot>> {
                Ok(None)
            }
            async fn authorized_chat_device_keys(&self, _: &str) -> Result<Option<Vec<[u8; 32]>>> {
                Ok(Some(self.allowed.clone()))
            }
            async fn revoked_chat_device_keys_with_times(
                &self,
                _: &str,
            ) -> Result<Vec<([u8; 32], u64)>> {
                Ok(self.revoked.clone())
            }
            async fn shared_group_leaf_entries(
                &self,
                _: &str,
            ) -> Result<Option<Vec<(Option<String>, [u8; 32])>>> {
                Ok(Some(self.leaves.clone()))
            }
        }

        let peer = "did:plc:peer7nmnou7umkr46rp7u2hbd3nb";
        let live_key = [0x11; 32];
        let pds_revoked_pre_wipe_key = [0x22; 32];
        let unrevoked_missing_key = [0x33; 32];

        // 1. Pre-wipe leaf covered by a signed PDS `deviceRevocation` (`revoked_times`) passes even
        //    though `mls-ds` no longer retains that historical row.
        let backend = MemoryBackend::new();
        backend.register_chat_device(peer, live_key);
        let dir_ok = LocallyCheckedDirectory {
            inner: Box::new(backend.directory()),
            ds: None,
            authority: std::sync::Arc::new(PeerAuthority {
                allowed: vec![live_key],
                revoked: vec![(pds_revoked_pre_wipe_key, 1_700_000_000_000)],
                leaves: vec![
                    (Some("convo-live".into()), live_key),
                    (Some("convo-old".into()), pds_revoked_pre_wipe_key),
                ],
            }),
        };
        let keys = dir_ok
            .device_transport_keys(peer)
            .await
            .expect("PDS-revoked pre-wipe leaf must not block active peer directory");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key, live_key);

        // 2. Unrevoked leaf omitted from `mls-ds` MUST still fail closed with `omitted_from_ds`.
        let dir_omitted_ds = LocallyCheckedDirectory {
            inner: Box::new(backend.directory()),
            ds: None,
            authority: std::sync::Arc::new(PeerAuthority {
                allowed: vec![live_key, unrevoked_missing_key],
                revoked: Vec::new(),
                leaves: vec![
                    (Some("convo-live".into()), live_key),
                    (Some("convo-omitted-ds".into()), unrevoked_missing_key),
                ],
            }),
        };
        let err = dir_omitted_ds
            .device_transport_keys(peer)
            .await
            .expect_err("unrevoked leaf omitted from DS must fail closed")
            .to_string();
        assert!(err.contains("kind=omitted_from_ds"), "{err}");
        assert!(err.contains(peer), "{err}");
        assert!(err.contains("conversation=convo-omitted-ds"), "{err}");

        // 3. Leaf revoked on `mls-ds` WITHOUT a PDS revocation MUST fail closed with
        //    `revoked_on_ds_without_pds_revocation`.
        let backend_forged_revoke = MemoryBackend::new();
        backend_forged_revoke.register_chat_device(peer, live_key);
        backend_forged_revoke.remove_chat_device(peer, live_key, 1_700_000_000_001);
        let dir_forged_revoke = LocallyCheckedDirectory {
            inner: Box::new(backend_forged_revoke.directory()),
            ds: None,
            authority: std::sync::Arc::new(PeerAuthority {
                allowed: vec![live_key],
                revoked: Vec::new(),
                leaves: vec![(Some("convo-ds-revoke".into()), live_key)],
            }),
        };
        let err = dir_forged_revoke
            .device_transport_keys(peer)
            .await
            .expect_err("DS revocation without PDS revocation must fail closed")
            .to_string();
        assert!(
            err.contains("kind=revoked_on_ds_without_pds_revocation"),
            "{err}"
        );
        assert!(err.contains(peer), "{err}");
        assert!(err.contains("conversation=convo-ds-revoke"), "{err}");

        // 4. Leaf active on `mls-ds` but missing from PDS `blue.catbird.chat.device` (with no PDS
        //    revocation) MUST fail closed with `omitted_from_pds`.
        let backend_pds_missing = MemoryBackend::new();
        backend_pds_missing.register_chat_device(peer, live_key);
        let dir_omitted_pds = LocallyCheckedDirectory {
            inner: Box::new(backend_pds_missing.directory()),
            ds: None,
            authority: std::sync::Arc::new(PeerAuthority {
                allowed: Vec::new(),
                revoked: Vec::new(),
                leaves: vec![(Some("convo-omitted-pds".into()), live_key)],
            }),
        };
        let err = dir_omitted_pds
            .device_transport_keys(peer)
            .await
            .expect_err("leaf omitted from PDS device list without revocation must fail closed")
            .to_string();
        assert!(err.contains("kind=omitted_from_pds"), "{err}");
        assert!(err.contains(peer), "{err}");
        assert!(err.contains("conversation=convo-omitted-pds"), "{err}");
    }

    #[tokio::test]
    async fn reused_peer_directory_is_proven_again_before_a_shared_leaf_mismatch_fails() {
        use super::{
            LocalConversationAuthority, LocalGroupSnapshot, LocallyCheckedDirectory, Result,
        };
        use labyrinth::store::{memory::MemoryBackend, MailboxDirectory};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        /// Serves a reused directory from before the peer revoked `retired` until it is
        /// forgotten; a fresh proof then carries the PDS revocation.
        struct ReusedDirectory {
            retired: [u8; 32],
            reused: AtomicBool,
            revocation_published: bool,
            proofs: AtomicUsize,
        }
        #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
        #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
        impl LocalConversationAuthority for ReusedDirectory {
            async fn current_group_snapshot(
                &self,
                _: &str,
                _: Option<&str>,
            ) -> Result<Option<LocalGroupSnapshot>> {
                Ok(None)
            }
            async fn chat_device_authorization(
                &self,
                _: &str,
            ) -> Result<(Option<Vec<[u8; 32]>>, Vec<([u8; 32], u64)>)> {
                if self.reused.load(Ordering::SeqCst) || !self.revocation_published {
                    return Ok((Some(vec![self.retired]), Vec::new()));
                }
                self.proofs.fetch_add(1, Ordering::SeqCst);
                Ok((Some(Vec::new()), vec![(self.retired, 1_700_000_000_001)]))
            }
            async fn shared_group_leaf_entries(
                &self,
                _: &str,
            ) -> Result<Option<Vec<(Option<String>, [u8; 32])>>> {
                Ok(Some(vec![(Some("convo-retired".into()), self.retired)]))
            }
            fn forget_cached_chat_device_directory(&self, _: &str) -> bool {
                self.reused.swap(false, Ordering::SeqCst)
            }
        }

        let peer = "did:plc:peer7nmnou7umkr46rp7u2hbd3nb";
        let retired = [0x44; 32];
        let backend = MemoryBackend::new();
        backend.register_chat_device(peer, retired);
        backend.remove_chat_device(peer, retired, 1_700_000_000_001);

        // The peer published its PDS revocation after this device cached its directory.
        let published = std::sync::Arc::new(ReusedDirectory {
            retired,
            reused: AtomicBool::new(true),
            revocation_published: true,
            proofs: AtomicUsize::new(0),
        });
        let directory = LocallyCheckedDirectory {
            inner: Box::new(backend.directory()),
            ds: None,
            authority: published.clone(),
        };
        let keys = directory
            .device_transport_keys(peer)
            .await
            .expect("a fresh proof of the published revocation replaces the reused directory");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].removed_at, Some(1_700_000_000_001));
        assert_eq!(published.proofs.load(Ordering::SeqCst), 1);

        // Without a PDS revocation the fresh proof still fails closed.
        let unpublished = LocallyCheckedDirectory {
            inner: Box::new(backend.directory()),
            ds: None,
            authority: std::sync::Arc::new(ReusedDirectory {
                retired,
                reused: AtomicBool::new(true),
                revocation_published: false,
                proofs: AtomicUsize::new(0),
            }),
        };
        let err = unpublished
            .device_transport_keys(peer)
            .await
            .expect_err("a DS revocation the PDS never published fails closed")
            .to_string();
        assert!(
            err.contains("kind=revoked_on_ds_without_pds_revocation"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn reused_directory_is_proven_again_when_it_lacks_a_live_device() {
        use super::{
            LocalConversationAuthority, LocalGroupSnapshot, LocallyCheckedDirectory, Result,
        };
        use labyrinth::store::{memory::MemoryBackend, MailboxDirectory};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const PEER: &str = "did:plc:peer7nmnou7umkr46rp7u2hbd3nb";
        const OLD: [u8; 32] = [0x51; 32];
        const LINKED: [u8; 32] = [0x52; 32];

        /// Serves a directory from before `LINKED` was enrolled until it is forgotten.
        struct Authority {
            reused: AtomicBool,
            linked_is_published: bool,
            forgets: AtomicUsize,
        }
        #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
        #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
        impl LocalConversationAuthority for Authority {
            async fn current_group_snapshot(
                &self,
                _: &str,
                _: Option<&str>,
            ) -> Result<Option<LocalGroupSnapshot>> {
                Ok(None)
            }
            async fn chat_device_authorization(
                &self,
                _: &str,
            ) -> Result<(Option<Vec<[u8; 32]>>, Vec<([u8; 32], u64)>)> {
                let fresh = !self.reused.load(Ordering::SeqCst);
                Ok(if fresh && self.linked_is_published {
                    (Some(vec![OLD, LINKED]), Vec::new())
                } else {
                    (Some(vec![OLD]), Vec::new())
                })
            }
            fn forget_cached_chat_device_directory(&self, _: &str) -> bool {
                self.forgets.fetch_add(1, Ordering::SeqCst);
                self.reused.swap(false, Ordering::SeqCst)
            }
        }

        async fn keys_and_forgets(
            ds_reports_linked: bool,
            linked_is_published: bool,
        ) -> (Vec<[u8; 32]>, usize) {
            let backend = MemoryBackend::new();
            backend.register_chat_device(PEER, OLD);
            if ds_reports_linked {
                backend.register_chat_device(PEER, LINKED);
            }
            let authority = std::sync::Arc::new(Authority {
                reused: AtomicBool::new(true),
                linked_is_published,
                forgets: AtomicUsize::new(0),
            });
            let directory = LocallyCheckedDirectory {
                inner: Box::new(backend.directory()),
                ds: None,
                authority: authority.clone(),
            };
            let mut keys: Vec<[u8; 32]> = directory
                .device_transport_keys(PEER)
                .await
                .expect("device keys")
                .into_iter()
                .map(|entry| entry.key)
                .collect();
            keys.sort_unstable();
            (keys, authority.forgets.load(Ordering::SeqCst))
        }

        assert_eq!(keys_and_forgets(true, true).await, (vec![OLD, LINKED], 1));
        // A device the account never published stays out, after one fresh proof.
        assert_eq!(keys_and_forgets(true, false).await, (vec![OLD], 1));
        // A directory covering every reported device is reused as is.
        assert_eq!(keys_and_forgets(false, true).await, (vec![OLD], 0));
    }

    #[test]
    fn expected_not_recipient_is_separate_from_corruption() {
        let items = [
            labyrinth::client::Undecryptable {
                message_id: "before-join".into(),
                timestamp: 1,
                sender: Some("did:plc:alice".into()),
                error: labyrinth::Error::NotRecipient,
            },
            labyrinth::client::Undecryptable {
                message_id: "shredded".into(),
                timestamp: 2,
                sender: Some("did:plc:alice".into()),
                error: labyrinth::Error::Shredded,
            },
            labyrinth::client::Undecryptable {
                message_id: "tampered".into(),
                timestamp: 3,
                sender: Some("did:plc:alice".into()),
                error: labyrinth::Error::BadSignature,
            },
        ];
        assert_eq!(history_error_counts(&items), (1, 1, 1));
    }

    #[test]
    fn recovery_journal_survives_reopen_and_preserves_other_devices() {
        use labyrinth::client::StateSink;
        let placements = std::sync::Arc::new(crate::labyrinth::tests::MemoryVault::default());
        let sink = |device| super::VaultStateSink {
            did: "did:plc:recoveryjournal".into(),
            device_key: [device; 32],
            placements: placements.clone(),
            vault: std::sync::Arc::new(crate::labyrinth::tests::MemoryVault::default()),
            persisted: Default::default(),
        };
        sink(1).checkpoint_recovery_share([7; 16], Some(4)).unwrap();
        sink(2).checkpoint_recovery_share([8; 16], Some(5)).unwrap();
        sink(1).checkpoint_recovery_share([9; 16], Some(6)).unwrap();
        sink(1).checkpoint_recovery_share([7; 16], Some(0)).unwrap();
        sink(1).checkpoint_recovery_share([9; 16], None).unwrap();
        assert_eq!(
            sink(1).staged_recovery_shares().unwrap(),
            [([7; 16], 0)].into()
        );
        assert_eq!(
            sink(2).staged_recovery_shares().unwrap(),
            [([8; 16], 5)].into()
        );
        sink(1).checkpoint_recovery_share([7; 16], None).unwrap();
        assert!(sink(1).staged_recovery_shares().unwrap().is_empty());
        assert_eq!(sink(2).staged_recovery_shares().unwrap().len(), 1);
        let key = super::SessionDeps::recovery_stages_key("did:plc:recoveryjournal");
        let vault = sink(1).placements;
        let raw = vault.load(&key).unwrap();
        assert!(vault
            .compare_exchange(&key, raw.as_deref(), b"invalid")
            .unwrap());
        assert!(sink(1).checkpoint_recovery_share([4; 16], Some(8)).is_err());
        assert_eq!(
            vault.load(&key).unwrap().as_deref(),
            Some(b"invalid".as_slice())
        );
    }

    #[test]
    fn rotation_exclusions_keep_recovery_method_identity() {
        let key = labyrinth::sign::XVerifyingKey([7; 32]);
        let report = labyrinth::client::RotationReport {
            new_epoch: 9,
            revoked: Some(labyrinth::sign::XVerifyingKey([8; 32])),
            evicted_revoked: Vec::new(),
            excluded: vec![
                labyrinth::client::ExcludedMember {
                    device_key: Some(key),
                    reason: labyrinth::client::ExclusionReason::InvalidMac,
                },
                labyrinth::client::ExcludedMember {
                    device_key: None,
                    reason: labyrinth::client::ExclusionReason::MalformedMember,
                },
            ],
            invalidated_recovery_methods: vec![labyrinth::client::InvalidatedRecoveryMethod {
                vdevice_id: [4; 16],
                mechanism: labyrinth::virtual_device::Mechanism::Passkey,
                device_key: key,
            }],
            rekeyed_recovery: None,
            rekeyed_recoveries: Vec::new(),
            staged_passkey_recovery: None,
            unreplaced_recovery_methods: Vec::new(),
        };
        let methods = [labyrinth::client::RecoveryMethod {
            vdevice_id: [4; 16],
            mechanism: labyrinth::virtual_device::Mechanism::Passkey,
            device_key: key,
            created_at_ms: 1,
            last_used_at_ms: None,
            stale_at_ms: Some(2),
            revoked: false,
            passkey_credential_id: None,
            rp_id: None,
        }];

        let mapped = super::rotation_report(report, &methods);
        assert_eq!(mapped.new_epoch, 9);
        assert!(
            mapped.rekeyed_passkeys.is_empty(),
            "successfully rewrapped passkeys need no reminder"
        );
        assert_eq!(
            mapped.exclusions[0].recovery_method,
            Some(labyrinth::virtual_device::Mechanism::Passkey)
        );
        assert_eq!(mapped.exclusions[0].reason, "invalid-membership");
        assert_eq!(mapped.exclusions[1].device_key, None);
    }
}
