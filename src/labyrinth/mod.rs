//! Clean-slate Spaces-only Labyrinth 1.1 encrypted chat history (`feature = "labyrinth"`).
//!
//! Personal mailboxes live strictly in each account's personal Space on its PDS
//! (`at:space/{did}/blue.catbird.partridge.mailbox/self`), and conversation
//! history lives strictly in each conversation's Option A Space on the
//! sequencing `mls-ds` (`at:space/{authorityDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}`).
//! `mls-ds` stores zero mailboxes, sender batches, MEKs, attachment manifests,
//! or ORF state (`G6`, `I14`, `2A`).

pub mod decoupled;
pub mod flush;
pub mod hooks;
pub mod hooks_status;
pub mod journal;
pub mod mac_gate;
pub mod queue;
pub mod recovery_shares;
pub mod repo_proof;
pub mod service_auth;
pub mod session;
pub mod signer;
pub mod space;
pub mod state;
pub mod status;
pub mod transport;
pub mod write_auth;

pub use mac_gate as mac_guard;
pub use mac_gate as mek_scope;

#[cfg(test)]
mod tests;

use std::sync::Arc;

pub use crate::orchestrator::error::OrchestratorError;

pub use flush::FlushReport;
pub use hooks_status::ArchiveStatusReport;
pub use queue::{ArchiveQueueStore, ArchiveWorker, MlsArchiveQueue, PendingArchive, QueueConfig};
pub use recovery_shares::{
    load_pinned_custodian_binding, verify_and_pin_custodian_binding,
    verify_witnessed_custodian_binding, CustodianRecoveryShareStore, GatewayRecoveryShareStore,
    WitnessedCustodianBinding,
};
pub use session::{
    ArchiveBatch, EpochSyncMark, HistoryPage, ImportReport, LabyrinthSession, OtcReplyPoll,
    PeerEpochTrust, RotationExclusion, SessionDeps, SessionRotationReport,
};
#[cfg(not(target_arch = "wasm32"))]
pub use signer::OrchestratorChatSigner;
pub use signer::{ChatKeySigner, ContextIdentitySigner, SignerFault};
pub use space::{
    LabyrinthSpaceGateway, LabyrinthSpaceRequest, LabyrinthSpaceResponse, MlsPlacementVault,
    Placement, ResolvingSpaceThreadStore, SpaceMailbox, SpaceResponseMacVerifier,
    SpaceXrpcTransport, ThreadPlacement, PLACEMENT_NAMESPACE,
};
pub use state::{MlsStateVault, StateVault, STATE_NAMESPACE};
pub use status::ArchiveStatus;
pub use transport::{
    ApiGateway, DsDirectoryStore, GatewayXrpcTransport, LabyrinthGateway, PreparedAccountDeletion,
    XrpcTransportError,
};

/// Owner records are local proof that this account held authenticated conversation material.
/// Their verified I13 receipts can bootstrap a Space pin but never replace its authority. The
/// receipt signature covers the sequencer and MLS group, not the generation the Space name
/// uses: every owner copy from the newest signed group must name one generation, and the pin
/// keeps that signed group. The authority signs its group into a denial, so a denial for a
/// Space named by a wrong generation never matches the pin.
pub fn owner_history_pin<'a>(
    conversation_id: &str,
    history: &'a [labyrinth::client::LoadedMessage],
) -> Result<&'a labyrinth::message::ArchivedReceipt, crate::MLSError> {
    use crate::MLSError;

    let mut authority: Option<&str> = None;
    let mut newest: Option<&labyrinth::message::ArchivedReceipt> = None;
    for message in history {
        let receipt = message.archived_receipt.as_ref().ok_or_else(|| {
            MLSError::Cryptography("owner archive frame missing sequencer receipt".into())
        })?;
        let payload = &receipt.signed.payload;
        if message.thread_id != conversation_id
            || payload.conversation_id != conversation_id
            || authority.is_some_and(|did| did != payload.sequencer_did.as_str())
        {
            return Err(MLSError::Cryptography(
                "owner archive receipt conflicts with conversation coordinates".into(),
            ));
        }
        authority = Some(&payload.sequencer_did);
        if newest.is_none_or(|current| payload.seq > current.signed.payload.seq) {
            newest = Some(receipt);
        }
    }
    let Some(newest) = newest else {
        return Err(MLSError::InvalidState("ArchiveRemovalUnproven".into()));
    };
    let group_id = &newest.signed.payload.group_id;
    if history
        .iter()
        .filter_map(|message| message.archived_receipt.as_ref())
        .any(|receipt| {
            receipt.signed.payload.group_id == *group_id && receipt.generation != newest.generation
        })
    {
        return Err(MLSError::InvalidState("ArchiveRemovalUnproven".into()));
    }
    Ok(newest)
}

/// One `blue.catbird.partridge.*` XRPC request ready for the platform gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabyrinthRequest {
    /// The endpoint NSID; the gateway's service-auth `lxm`.
    pub nsid: String,
    /// `GET` for queries, `POST` for procedures.
    pub method: String,
    /// `/xrpc/{nsid}` plus the URL-encoded query string.
    pub path: String,
    /// JSON body of a procedure.
    pub body: Option<Vec<u8>>,
    /// Extra headers: signed `catbird-partridge-write*` or `catbird-partridge-read*`.
    pub headers: Vec<(String, String)>,
}

/// Async mutex slot holding the current account's Labyrinth session.
pub type LabyrinthSlot = Arc<tokio::sync::Mutex<Option<LabyrinthSession>>>;

/// `Malformed` texts that are directory/receipt verification failures.
const TRUST_MALFORMED: &[&str] = &[
    "directory epoch gap too long",
    "directory epoch under the wrong number",
];

/// `Malformed` texts about the answer of a server, such as an error page in
/// place of JSON, or two reads with a new epoch between them. They say nothing
/// about the account that was looked up.
const UNREADABLE_ANSWER: &[&str] = &[
    "DID document JSON",
    "PDS get JSON",
    "PDS getRecord missing cid",
    "ds epoch_chain non-empty without latest",
    "ds latest diverges from ds epoch_chain",
    "getChatDeviceKeys response",
    "getChatDeviceKeys status",
    "getEpochHead JSON",
    "getEpochHead chain",
    "getEpochHead epoch",
    "getEpochHead response",
    "getMemberDevices response",
];

fn is_trust_malformed(m: &str) -> bool {
    TRUST_MALFORMED.contains(&m)
        || (m.starts_with("sequencer receipt ") && m.ends_with(" mismatch"))
}

/// Whether `error` means a peer's evidence failed verification (signature,
/// chain, fork, attestation, receipt, tamper), as opposed to I/O, stale
/// state or a missing record. `DirectoryIncomplete` is NOT a trust failure:
/// it is the normal state after a chat-side rotation until the PDS copy is
/// backfilled.
pub(crate) fn is_trust_failure(error: &labyrinth::Error) -> bool {
    use labyrinth::Error as E;
    match error {
        E::Decrypt
        | E::BadSignature
        | E::BadPublicKey
        | E::DeviceTampered
        | E::EpochTruncated { .. }
        | E::EpochRollback { .. }
        | E::DirectoryFork { .. }
        | E::Unattested
        | E::WrongEpoch
        | E::RosterMismatch
        | E::MekMismatch
        | E::EpochSquatted { .. }
        | E::MemberTampered { .. }
        | E::ReceiptCommitmentMismatch
        | E::WriterRollback { .. } => true,
        E::Malformed(m) => is_trust_malformed(m),
        _ => false,
    }
}

/// Whether `error` is operational (reachability, stale or missing evidence,
/// store state): retrying later may succeed. Everything else about a peer's
/// record is treated as untrusted.
pub(crate) fn is_operational_failure(error: &labyrinth::Error) -> bool {
    use labyrinth::Error as E;
    match error {
        E::Backend(_)
        | E::DirectoryIncomplete { .. }
        | E::NotFound(_)
        | E::NotSupported(_)
        | E::Forbidden
        | E::Conflict
        | E::Rng
        | E::PendingWrites => true,
        E::Malformed(m) => UNREADABLE_ANSWER.contains(m),
        _ => false,
    }
}

/// Typed disposition for a failed pending-outbox flush attempt.
///
/// Isolates retryable forward epoch/roster rotations and transient operational
/// errors from terminal conversation errors and cryptographic verification
/// failures, while preserving [`is_trust_failure`] for `WrongEpoch` and
/// `RosterMismatch` everywhere else in the crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingFlushDisposition {
    /// A forward epoch or roster rotation raced or is still backfilling; keep
    /// queued rows for retry without treating the failure as a trust violation.
    RetryForwardRotation,
    /// A transient operational/network/store error; keep queued rows for retry.
    RetryOperational,
    /// The conversation or Space is terminally inaccessible (`Forbidden`,
    /// `NotFound`) or session persistence failed; discard buffered pending
    /// outbox items.
    DiscardTerminal,
    /// Cryptographic or directory verification failed (trust failure); discard
    /// buffered pending outbox items and surface the failure.
    DiscardVerificationFailure,
}

impl PendingFlushDisposition {
    #[cfg(test)]
    pub(crate) const fn should_discard_pending(self) -> bool {
        matches!(
            self,
            Self::DiscardTerminal | Self::DiscardVerificationFailure
        )
    }

    #[cfg(test)]
    pub(crate) const fn is_retryable(self) -> bool {
        matches!(self, Self::RetryForwardRotation | Self::RetryOperational)
    }
}

/// Classify a failed pending-outbox flush error into a typed
/// [`PendingFlushDisposition`].
///
/// `forward_rotation_observed` is `true` only when the session's own verified
/// epoch advanced during the flush attempt. Without an observed forward
/// rotation, `WrongEpoch` and `RosterMismatch` remain
/// [`PendingFlushDisposition::DiscardVerificationFailure`].
pub(crate) fn classify_pending_flush_error(
    error: &labyrinth::Error,
    forward_rotation_observed: bool,
) -> PendingFlushDisposition {
    use labyrinth::Error as E;
    match error {
        E::DirectoryIncomplete { .. } => PendingFlushDisposition::RetryForwardRotation,
        E::WrongEpoch | E::RosterMismatch if forward_rotation_observed => {
            PendingFlushDisposition::RetryForwardRotation
        }
        e if is_trust_failure(e) => PendingFlushDisposition::DiscardVerificationFailure,
        E::Forbidden | E::NotFound(_) => PendingFlushDisposition::DiscardTerminal,
        e if is_operational_failure(e) => PendingFlushDisposition::RetryOperational,
        _ => PendingFlushDisposition::DiscardTerminal,
    }
}

/// [`is_trust_failure`] for an error already rendered by [`map_error`] into
/// `OrchestratorError::Api`. Matches only the fixed `Display` prefixes of
/// labyrinth's own variants after the `labyrinth: ` tag, so the free text of
/// a `Backend` (remote) error can never classify as a trust failure.
pub(crate) fn is_trust_failure_text(api_message: &str) -> bool {
    const EXACT: &[&str] = &[
        "authentication failed",
        "invalid signature",
        "invalid public key",
        "virtual device record names a non-virtual or active physical device",
        "epoch is not attested by one of the account's chat devices",
        "epoch does not match the one the record names",
        "MEK roster hash does not match its recipients",
        "MEK id does not match the MEK",
        "archived item commitment does not match sequencer receipt",
    ];
    const PREFIX: &[&str] = &[
        "epoch chain truncated: published epoch ",
        "peer epoch rolled back or forked: pinned epoch ",
        "directories disagree on the account's epoch chain: ",
        "a member this device verified in epoch ",
        "space writer revision rolled back for ",
    ];
    let Some(rest) = api_message.strip_prefix("labyrinth: ") else {
        return false;
    };
    if EXACT.contains(&rest) || PREFIX.iter().any(|p| rest.starts_with(p)) {
        return true;
    }
    if let Some(m) = rest.strip_prefix("malformed input: ") {
        return is_trust_malformed(m);
    }
    rest.strip_prefix("epoch ")
        .map(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()))
        .is_some_and(|r| r.starts_with(" is squatted by an invalid record: "))
}

pub(crate) fn map_error(error: labyrinth::Error) -> OrchestratorError {
    match error {
        labyrinth::Error::BadRecoveryCode => {
            OrchestratorError::InvalidInput("labyrinth: recovery code is invalid".into())
        }
        labyrinth::Error::UnsupportedCodeVersion => OrchestratorError::InvalidInput(
            "labyrinth: recovery code version is not supported by this app".into(),
        ),
        labyrinth::Error::Backend(m) if m.contains(transport::SIGNING_FAILED) => {
            OrchestratorError::Credential(format!("labyrinth: {m}"))
        }
        other => OrchestratorError::Api(format!("labyrinth: {other}")),
    }
}
