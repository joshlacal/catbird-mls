//! Live `mls-ds` `/xrpc/blue.catbird.chat.*` data plane for `CatbirdMlsClient` (`Spec §6.3`, `I4`, `I6`, `I13`, `C33`).
//!
//! All network dispatches execute strictly outside `MlsAccountDb::write_tx` (`I6`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{LazyLock, Mutex};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

use crate::chat_v2::transcript::direct_request::{self as dr_transcript, DirectRequestKind};
use crate::chat_v2::transcript::SignedMutationKind;
use crate::chat_v2::wire::{
    BATCH_MEMBERSHIP_FULFILLMENT_ENTRY_KIND, COMMIT_ENTRY_KIND, CONVERSATION_CLOSE_ENTRY_KIND,
    CREATION_ENTRY_KIND, LEAVE_COMMIT_FULFILLMENT_ENTRY_KIND, METADATA_ENTRY_KIND,
    POLICY_ENTRY_KIND, RESET_ACTIVATION_ENTRY_KIND, SET_WORKSPACE_BINDING_ENTRY_KIND,
    ZERO_LEAF_LEAVE_ENTRY_KIND,
};
use crate::client::channel_scaling::{
    self, ChannelNotificationMode, ChannelRosterLeaf, ChannelRosterParticipant, PaginatedRosterPage,
};
use crate::client::chat_wire;
use crate::client::traits::{
    PlatformChangeEvent, PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse,
    PlatformTransport,
};
use crate::client::{
    ConversationMemberInfo, CreateInviteLinkInput, InviteLinkInfo, LeaveConversationOutcome,
    QueuedLabyrinthArchivePayload,
};
use crate::error::MLSError;
use crate::groups::lifecycle::MemberRole;
use crate::groups::metadata_v1::{validate_metadata_snapshot_size, SpaceAvatarPointer};
use crate::messaging::receive::{
    OriginalSenderArchiveAttestationEnvelope, PrivateMessagePlaintextEnvelope,
};
use crate::metadata::{
    decrypt_metadata_snapshot_plaintext, derive_metadata_key_from_group,
    encrypt_metadata_snapshot_plaintext_with_nonce, encrypt_metadata_snapshot_with_nonce,
    GroupMetadataV1,
};
use crate::orchestrator::canonical_transport::{
    canonical_application_aad_bytes, canonical_commit_aad_bytes, derive_key_id,
    is_transient_wire_failure, retry_after_secs, CanonicalOperation, PreparedRequest,
    MAX_RETRY_AFTER_SECS,
};
use crate::orchestrator::direct_request_bootstrap::{self, DirectRequestBootstrapInput};
use crate::orchestrator::direct_request_keys::{
    DirectRequestKeyPublication, DirectRequestKeyPublicationInput,
};
use crate::orchestrator::direct_request_shared_crypto::build_request_key_publication_with_partridge_ext;
use crate::push::{AuthorizedPeerDeviceKey, NSE_DEFERRED_CONTROL_OP};
const ORDINARY_KP_LIFETIME_SECS: u64 = 29 * 86_400;
/// Number of ordinary recovery KeyPackages uploaded right after device enrollment (in addition to
/// the 2 inline packages in `enrollDevice`), starting fresh devices safely above the low-water mark.
pub(super) const INITIAL_ENROLLMENT_KEY_PACKAGE_REPLENISH_COUNT: u32 = 16;
/// Direct-request keys published at enrollment.
const INITIAL_ENROLLMENT_REQUEST_KEY_COUNT: u32 = 8;
/// Automatically top up ordinary recovery KeyPackages whenever available count drops below this mark.
pub(super) const KEY_PACKAGE_LOW_WATER: u64 = 8;
/// Target ordinary recovery KeyPackage pool size on `mls-ds` (well below the 1000 live-package cap
/// and within `replenish_key_packages`'s 1..=32 single-batch clamp).
pub(super) const KEY_PACKAGE_TARGET_POOL: u64 = 20;
/// Periodic interval for re-checking server `availablePackageCount` via `getOwnDevices` during
/// clean full syncs, catching server-side expiries without adding an extra RTT to every sync.
pub(super) const KEY_PACKAGE_SERVER_RECHECK_INTERVAL_MS: i64 = 15 * 60 * 1_000;
/// Debounce window after a transient background KeyPackage check/replenish failure.
pub(super) const KEY_PACKAGE_REPLENISH_FAILURE_COOLDOWN_MS: i64 = 60 * 1_000;
/// Longer debounce window when `mls-ds` reports `RateLimited` or `KeyPackageInventoryLimitReached`.
const KEY_PACKAGE_REPLENISH_BACKOFF_COOLDOWN_MS: i64 = 5 * 60 * 1_000;

const KEY_PACKAGE_KNOWN_AVAILABLE_META: &str = "key_package_known_available_count";
const KEY_PACKAGE_LAST_CHECKED_META: &str = "key_package_last_checked_ms";
const KEY_PACKAGE_COOLDOWN_UNTIL_META: &str = "key_package_replenish_cooldown_until_ms";
use crate::storage::driver_native::map_rusqlite_err;
use crate::storage::{
    ConversationRow, GroupMetadataRow, KvWriteBatch, KvWriteOverlay, MessageRow, OpenMlsKvStorage,
    RequestRow, RusqliteKvBackend,
};

use super::native_client::CatbirdMlsClient;

/// How many times a device directory is read before a repository that keeps committing
/// between record proofs is refused.
pub(crate) const DEVICE_DIRECTORY_READ_ATTEMPTS: usize = 4;

/// One read of an account device directory from its repository.
pub(crate) enum DeviceDirectoryRead<T> {
    /// Every record was proven under one repository commit.
    Verified(T),
    /// The repository committed between two record proofs, so they name different commits.
    /// Nothing was published; the records have to be listed and proven again.
    RepositoryMoved,
}

impl<T> DeviceDirectoryRead<T> {
    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> DeviceDirectoryRead<U> {
        match self {
            Self::Verified(value) => DeviceDirectoryRead::Verified(f(value)),
            Self::RepositoryMoved => DeviceDirectoryRead::RepositoryMoved,
        }
    }
}

/// Repeat `read` (list the device records, then prove each one) until its proofs name a
/// single repository commit. A PDS serves each proof at the newest commit, so an unrelated
/// write to the account between two proofs moves the commit under the read. The rule that
/// one commit must cover the whole directory is unchanged: a read is only ever accepted
/// whole, and a repository that has not settled after
/// [`DEVICE_DIRECTORY_READ_ATTEMPTS`] reads is refused.
pub(crate) fn read_settled_device_directory<T, E>(
    refused: impl FnOnce(MLSError) -> E,
    mut read: impl FnMut() -> Result<DeviceDirectoryRead<T>, E>,
) -> Result<T, E> {
    for _ in 0..DEVICE_DIRECTORY_READ_ATTEMPTS {
        if let DeviceDirectoryRead::Verified(directory) = read()? {
            return Ok(directory);
        }
    }
    Err(refused(MLSError::Cryptography(
        "I4 device records name different repository commits".into(),
    )))
}

/// The two public collections in a device directory are independent. Overlap only
/// their first GETs. Consume the answers in device-first order, so a failed device
/// read cannot trigger revocation pagination or apply a speculative tombstone.
/// Every retry of a moving repository starts a new pair. No proof is cached here.
/// Without a worker the second response is absent and the normal paginator loads
/// it only after the device collection succeeds.
pub(crate) fn directory_first_pages<R: Send>(
    hooks: &crate::sim_hooks::SimClientHooks,
    did: &str,
    get: impl Fn(&str) -> R + Sync,
) -> (R, Option<R>) {
    use super::deletion_authority::{DEVICE_RECORD_COLLECTION, DEVICE_REVOCATION_COLLECTION};
    let fetch = |collection| get(&directory_page_path(did, collection, None));
    // Simulation transports bind the run to the current thread. Preserve the
    // original request order for them and for host-language fixture callbacks.
    if !hooks.permits_parallel_reads() {
        return (fetch(DEVICE_RECORD_COLLECTION), None);
    }
    std::thread::scope(|scope| {
        // Keep one GET on the caller. Failure to start a worker falls back to
        // ordinary serial pagination.
        let worker = std::thread::Builder::new()
            .spawn_scoped(scope, || fetch(DEVICE_REVOCATION_COLLECTION))
            .ok();
        let devices = fetch(DEVICE_RECORD_COLLECTION);
        let revoked = worker.map(|handle| {
            handle
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        });
        (devices, revoked)
    })
}

pub(crate) fn directory_page_path(did: &str, collection: &str, cursor: Option<&str>) -> String {
    let mut path = format!(
        "/xrpc/com.atproto.repo.listRecords?repo={}&collection={}&limit={}",
        chat_wire::urlencode_form_component(did),
        chat_wire::urlencode_form_component(collection),
        chat_wire::PDS_LIST_RECORDS_PAGE_LIMIT,
    );
    if let Some(cursor) = cursor {
        path.push_str("&cursor=");
        path.push_str(&chat_wire::urlencode_form_component(cursor));
    }
    path
}

pub(crate) fn verified_device_directory_key(did: &str) -> String {
    format!("verified_device_directory_v1:{did}")
}

pub(crate) fn verified_device_directory_digest(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

const CIPHERSUITE: Ciphersuite = crate::CLEAN_CHAT_CIPHERSUITE;

#[derive(Serialize, Deserialize)]
pub(crate) struct PendingApplicationSend {
    pub(crate) body: Value,
    pub(crate) archive: QueuedLabyrinthArchivePayload,
    #[serde(skip)]
    pub(crate) piggybacked_ack: Option<(i64, i64)>,
}

type ReservedApplicationSend = (
    std::sync::Arc<SignatureKeyPair>,
    i64,
    PendingApplicationSend,
    bool,
);

enum ApplicationSendReservation {
    Submit(ReservedApplicationSend),
    Confirmed(MessageRow, Option<ConversationRow>),
    CatchUpControls,
}

// Hosts can reserialize the same structured message on retry (for example, with reordered keys),
// and `archive_policy::stamp_outgoing` stamps `"backupPolicy": 1` (plus `"noBackup": true` when
// opted out) onto the stored frame. Only the comparison uses parsed JSON. The signed bytes in the
// pending journal are immutable.
fn same_display_payload(original: &str, retry: &str) -> bool {
    if original == retry {
        return true;
    }
    let (Ok(mut left), Ok(mut right)) = (
        serde_json::from_str::<Value>(original),
        serde_json::from_str::<Value>(retry),
    ) else {
        return false;
    };
    if let (Some(l_obj), Some(r_obj)) = (left.as_object_mut(), right.as_object_mut()) {
        if l_obj.get("backupPolicy") == Some(&json!(1)) && !r_obj.contains_key("backupPolicy") {
            l_obj.remove("backupPolicy");
        }
        if l_obj.get("noBackup") == Some(&json!(true)) && !r_obj.contains_key("noBackup") {
            l_obj.remove("noBackup");
        }
    }
    left == right
}

/// The AEAD/exporter construction of an authenticated metadata snapshot.
enum MetadataCarryScheme {
    Legacy,
    Canonical { origin_transition_id: String },
}

/// Authenticated prior metadata held only across one Commit build.
pub(crate) struct MetadataCarryForward {
    snapshot: Value,
    plaintext: Vec<u8>,
    nonce: [u8; 12],
    ciphertext_len: usize,
    scheme: MetadataCarryScheme,
}

fn canonical_metadata_coordinates_from_wire(coordinate: &Value) -> Result<Value, MLSError> {
    let refused = |what: &str| MLSError::Cryptography(format!("metadata carry-forward: {what}"));
    let conversation_id = uuid::Uuid::from_slice(&chat_wire::json_bytes(
        coordinate
            .get("conversationId")
            .ok_or_else(|| refused("missing conversation id"))?,
    )?)
    .map_err(|_| refused("invalid conversation id"))?;
    let group_id = chat_wire::json_bytes(
        coordinate
            .get("groupId")
            .ok_or_else(|| refused("missing group id"))?,
    )?;
    let generation = coordinate
        .get("generation")
        .and_then(Value::as_u64)
        .ok_or_else(|| refused("missing generation"))?;
    let epoch = coordinate
        .get("epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| refused("missing epoch"))?;
    let group_context_hash = chat_wire::json_bytes(
        coordinate
            .get("groupContextHash")
            .ok_or_else(|| refused("missing group context hash"))?,
    )?;
    let confirmation_tag = chat_wire::json_bytes(
        coordinate
            .get("confirmationTag")
            .ok_or_else(|| refused("missing confirmation tag"))?,
    )?;
    Ok(direct_request_bootstrap::canonical_metadata_coordinates(
        &conversation_id.to_string(),
        &group_id,
        generation,
        epoch,
        &group_context_hash,
        &confirmation_tag,
    ))
}

pub(crate) use super::chat_wire::PendingCommitTransition;

/// The membership effect of a generic `#commitTransitionBody` Commit (besides the mandatory
/// sender update). The generic form forbids participant changes: removing a participant is
/// this leaf removal followed by a `#policyTransitionBody` once the target has zero leaves.
#[derive(Clone, Copy)]
pub(crate) enum GenericCommitOp<'a> {
    RemoveLeaves {
        target_did: &'a str,
    },
    RemoveSpecificDevice {
        target_did: &'a str,
        target_device_id: &'a str,
        /// `true` when removing a revoked/retired device leaf (triggers channel era roll per
        /// `Spec §7.1`); `false` for dormant still-registered leaf pruning.
        is_revoked_device_leaf: bool,
    },
    #[cfg_attr(not(feature = "sim"), allow(dead_code))]
    SelfUpdate,
}

fn require_send_coordinate<P: OpenMlsProvider>(
    conversation: &ConversationRow,
    coordinate: &Value,
    group: &MlsGroup,
    provider: &P,
) -> Result<(), MLSError> {
    if coordinate["generation"].as_i64() != Some(conversation.generation)
        || coordinate["epoch"].as_i64() != Some(conversation.epoch)
        || chat_wire::require_coordinate_names_group(coordinate, group, provider).is_err()
    {
        return Err(MLSError::InvalidState("StaleCoordinates".into()));
    }
    Ok(())
}

/// `pending_ops` kind of a participant removal whose policy step has not been accepted.
pub(super) const PARTICIPANT_REMOVAL_OP: &str = "participant_removal";

pub(super) fn participant_removal_key(conversation_id: &str, target_did: &str) -> String {
    format!("{conversation_id}:{target_did}")
}

pub(super) fn participant_removal_payload(conversation_id: &str, target_did: &str) -> String {
    json!({ "conversation_id": conversation_id, "target_did": target_did }).to_string()
}

/// `pending_ops` kind holding the exact signed `acceptConversation` request per direct request:
/// the DS retains the first acceptance even when relaying it fails, so retries replay it.
pub(super) const DIRECT_REQUEST_ACCEPTANCE_OP: &str = "direct_request_acceptance";

/// `pending_ops` kind holding this device's exact signed close per conversation (the
/// `signedRequest` JSON), journaled before HTTP and replayed byte for byte until applied.
const CONVERSATION_CLOSE_OP: &str = "conversation_close";
/// `pending_ops` kind holding the exact signed creation request and staged epoch-zero MLS state.
pub(super) const GROUP_CREATION_OP: &str = "group_creation";
fn group_creation_record(
    connection: &rusqlite::Connection,
    conversation_id: &str,
) -> Result<Option<(String, String)>, MLSError> {
    let mut statement = connection
        .prepare(
            "SELECT op_key, payload_json FROM pending_ops \
             WHERE op_kind = ?1 AND json_extract(payload_json, '$.conversation_id') = ?2 \
             ORDER BY created_at_ms, op_key LIMIT 2",
        )
        .map_err(|e| map_rusqlite_err("prepare group creation lookup", &e))?;
    let mut rows = statement
        .query(rusqlite::params![GROUP_CREATION_OP, conversation_id])
        .map_err(|e| map_rusqlite_err("query group creation lookup", &e))?;
    let Some(row) = rows
        .next()
        .map_err(|e| map_rusqlite_err("read group creation lookup", &e))?
    else {
        return Ok(None);
    };
    let found = (
        row.get(0)
            .map_err(|e| map_rusqlite_err("read group creation operation id", &e))?,
        row.get(1)
            .map_err(|e| map_rusqlite_err("read group creation payload", &e))?,
    );
    if rows
        .next()
        .map_err(|e| map_rusqlite_err("read duplicate group creation", &e))?
        .is_some()
    {
        return Err(MLSError::InvalidState(
            "multiple pending creations for one conversation".into(),
        ));
    }
    Ok(Some(found))
}

struct VerifiedGroupCreationAttempt {
    submitted: Value,
    body: Value,
    digest: [u8; 32],
}

enum GroupCreationPresence {
    Absent,
    Exists,
}

#[derive(Clone, Copy)]
enum GroupCreationResolutionMode {
    Retry,
    ExplicitRetry,
    Cancel,
}

enum GroupCreationResolution {
    Missing,
    Adopted(ConversationRow),
    Cancelled,
}

enum GroupCreationEntryProof {
    Own(usize),
    Foreign,
}

static GROUP_CREATION_FLIGHTS: LazyLock<Mutex<BTreeSet<String>>> =
    LazyLock::new(|| Mutex::new(BTreeSet::new()));

struct GroupCreationFlightGuard {
    key: String,
}

impl GroupCreationFlightGuard {
    fn try_acquire(storage_root: &str, account_did: &str, conversation_id: &str) -> Option<Self> {
        let key = format!("{storage_root}\0{account_did}\0{conversation_id}");
        let mut flights = GROUP_CREATION_FLIGHTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        flights.insert(key.clone()).then(|| Self { key })
    }

    fn is_active(storage_root: &str, account_did: &str, conversation_id: &str) -> bool {
        let key = format!("{storage_root}\0{account_did}\0{conversation_id}");
        GROUP_CREATION_FLIGHTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&key)
    }
}

impl Drop for GroupCreationFlightGuard {
    fn drop(&mut self) {
        GROUP_CREATION_FLIGHTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// Drops this account's cached verified device directory when it goes out of scope
/// ([`CatbirdMlsClient::own_device_directory_change`]).
pub(crate) struct OwnDeviceDirectoryChange<'a>(&'a CatbirdMlsClient);

impl Drop for OwnDeviceDirectoryChange<'_> {
    fn drop(&mut self) {
        self.0.invalidate_own_device_directory();
    }
}

/// `pending_ops` kind of this device's own reset activation, keyed by its `transitionId` and
/// journaled before HTTP ([`CatbirdMlsClient::reset_conversation`]). Only the verified activation,
/// its answer or its echo in sync, applies it; any reset of the conversation drops it.
pub(super) const RESET_ACTIVATION_OP: &str = "reset_activation";

/// The successor generation this device's own reset activation opens, as journaled.
#[derive(Serialize, Deserialize)]
pub(super) struct PendingResetActivation {
    pub(super) conversation_id: String,
    /// The canonical `successor` coordinate the activation signs.
    pub(super) successor: Value,
    /// The staged writes of the successor's genesis group, this device its only leaf.
    pub(super) kv_batch: KvWriteBatch,
    /// Optional target delivery service DID when activating a sequencer migration (`P2-5a`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) new_sequencer_did: Option<String>,
    /// Optional strictly increasing sequencer term paired with `new_sequencer_did` (`P2-5a`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) new_sequencer_term: Option<i64>,
}

/// `pending_ops` kind holding the one outgoing `C33` creation per normalized peer DID. The DS
/// fences one live preparation per pair while the app names a new conversation on every tap,
/// so the peer keys it. Retries replay the exact signed prepare and, once prepared, the exact
/// publication over the unapplied MLS bootstrap: a transient failure never rebuilds MLS or
/// reserves another recipient key package.
const DIRECT_REQUEST_CREATION_OP: &str = "direct_request_creation";
const DIRECT_REQUEST_CREATION_VERSION: u32 = 1;

/// `pending_ops` kind preserving a caller's opening `intro_text` when losing a simultaneous 1:1
/// direct-request creation tie (`ExistingDirect`, `P1-4c`), keyed by the winning conversation ID.
pub(super) const EXISTING_DIRECT_INTRO_OP: &str = "existing_direct_intro";

#[derive(Serialize, Deserialize)]
struct PendingExistingDirectIntro {
    conversation_id: String,
    message_id: String,
    peer_did: String,
    intro_text: String,
}

enum PrepareC33Outcome {
    ReadyToPublish,
    ReloadJournal,
    AdoptedExisting(ConversationRow),
}

#[derive(Serialize, Deserialize)]
struct PendingDirectRequestCreation {
    version: u32,
    request_id: String,
    first_message_id: String,
    conversation_id: String,
    intro_text: String,
    prepare_wrapper: Vec<u8>,
    /// `hooks.now_ms()` before which a retry answers `retry_code` without any request.
    retry_at_ms: i64,
    retry_code: Option<String>,
    /// Present once the verified preparation is built into a signed publication.
    publish: Option<PendingDirectRequestPublication>,
    /// Present once cancellation has been signed so cancel retries replay the exact same request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cancel_wrapper: Option<Vec<u8>>,
}

impl PendingDirectRequestCreation {
    fn status(&self, peer_did: &str) -> chat_wire::PendingDirectRequestStatus {
        chat_wire::PendingDirectRequestStatus {
            peer_did: peer_did.to_string(),
            conversation_id: self.conversation_id.clone(),
            request_id: self.request_id.clone(),
            state: if self.publish.is_some() {
                chat_wire::PendingDirectRequestState::PendingPublish
            } else {
                chat_wire::PendingDirectRequestState::PendingPrepare
            },
            retry_at_ms: (self.retry_at_ms > 0).then_some(self.retry_at_ms),
            last_error_code: self.retry_code.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PendingDirectRequestPublication {
    group_id: Vec<u8>,
    sequencer_did: String,
    /// Peer home delivery service DID resolved at genesis (`P0-2`) and pinned immutably per
    /// `(conversation_id, generation)` upon publication commit.
    #[serde(default)]
    peer_home_ds_did: String,
    bootstrap: direct_request_bootstrap::DirectRequestBootstrap,
    kv_batch: KvWriteBatch,
    publish_wrapper: Vec<u8>,
}

fn same_direct_request_attempt(
    left: &PendingDirectRequestCreation,
    right: &PendingDirectRequestCreation,
) -> Result<bool, MLSError> {
    Ok(left.version == right.version
        && left.request_id == right.request_id
        && left.first_message_id == right.first_message_id
        && left.conversation_id == right.conversation_id
        && left.intro_text == right.intro_text
        && left.prepare_wrapper == right.prepare_wrapper
        && serde_json::to_vec(&left.publish)
            .map_err(|e| MLSError::Internal(format!("serialize C33 publication: {e}")))?
            == serde_json::to_vec(&right.publish)
                .map_err(|e| MLSError::Internal(format!("serialize C33 publication: {e}")))?)
}
/// `{"signedRequest":<wrapper>}`, byte-identical on every replay of a journaled wrapper.
fn signed_request_body(wrapper: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(wrapper.len() + 18);
    body.extend_from_slice(b"{\"signedRequest\":");
    body.extend_from_slice(wrapper);
    body.push(b'}');
    body
}

/// Whether the DS will refuse these exact bytes again: a semantic 4xx. A transient failure
/// ([`is_transient_wire_failure`], e.g. `503 CapacityUnavailable`, `429`), OD-1C reactive
/// `ChannelAuthorizationRequired` challenge, and every 5xx keep the journaled bytes for the
/// identical retry.
fn is_terminal_rejection(resp: &PlatformHttpResponse) -> bool {
    let failure = serde_json::from_slice::<ChatProtocolFailure<'_>>(&resp.body).ok();
    let code = failure.as_ref().map(|f| &*f.error);
    if matches!(code, Some("ChannelAuthorizationRequired")) {
        return false;
    }
    (400..500).contains(&resp.status) && !is_transient_wire_failure(resp.status, code)
}

#[derive(Deserialize)]
struct ChatProtocolFailure<'a> {
    #[serde(borrow)]
    error: std::borrow::Cow<'a, str>,
    #[serde(default)]
    message: Option<String>,
}

/// Whether a refused `createRecord` may mean the record key is already taken.
///
/// Swan answers a duplicate key with 400 and some servers with 409. The reference PDS
/// answers 500: its repository layer throws an untyped error ("There is already a value at
/// key") that `createRecord` does not map. The caller then reads the existing record back
/// and requires it to match, so a genuine server failure still ends in an error.
pub(super) fn create_refusal_may_mean_record_exists(status: u16) -> bool {
    matches!(status, 400 | 409 | 500)
}

/// Crate-internal classification of a non-2xx HTTP response from `mls-ds`.
///
/// Decouples JSON/header decoding and `ChatErrorCode` classification from the exported
/// UniFFI error surface so the public FFI representation stays stable until coordinated
/// consumer updates land.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodedChatErrorKind {
    AuthRequired,
    AccountTakedown,
    DevicePendingApproval,
    DeviceNotRegistered,
    DeviceRevoked,
    DeviceBindingMismatch,
    DeviceTombstoned,
    DeviceUnattested,
    DeviceKeyMismatch,
    NotAuthorized,
    InvalidSignature,
    InsufficientPermissions,
    RelationshipPolicyDenied,
    Transient,
    ServerError,
    Protocol,
    NonJsonTransport,
}

/// Crate-internal decoded representation of an `mls-ds` HTTP failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecodedChatResponseError {
    pub(crate) kind: DecodedChatErrorKind,
    pub(crate) status: u16,
    pub(crate) retryable: bool,
    pub(crate) retry_after_secs: Option<u64>,
    pub(crate) protocol_code: Option<String>,
    pub(crate) detail: Option<String>,
}

pub(crate) fn decode_chat_response_error(resp: &PlatformHttpResponse) -> DecodedChatResponseError {
    use crate::chat_v2::endpoint_error::{ChatErrorClass, ChatErrorCode};

    let status = resp.status;
    let retry_after = retry_after_secs(resp.header("retry-after"));

    match serde_json::from_slice::<ChatProtocolFailure<'_>>(&resp.body) {
        Ok(failure) => {
            let code_str = failure.error.as_ref();
            let bounded_detail = failure.message.and_then(|msg| {
                let trimmed = msg.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.chars().take(256).collect::<String>())
                }
            });

            // Preserve legacy/gateway auth codes, server `protocol_http_status` codes not yet
            // in the exported closed `ChatErrorCode` enum, and explicit transport-only 5xx
            // server error codes emitted when no protocol code applies.
            let extra_classification = match code_str {
                "AuthRequired" => Some((DecodedChatErrorKind::AuthRequired, false, None)),
                "InsufficientPermissions" => {
                    Some((DecodedChatErrorKind::InsufficientPermissions, false, None))
                }
                "DeviceKeyMismatch" => Some((DecodedChatErrorKind::DeviceKeyMismatch, false, None)),
                "AccountTakedown" => Some((DecodedChatErrorKind::AccountTakedown, false, None)),
                "DevicePendingApproval" => {
                    Some((DecodedChatErrorKind::DevicePendingApproval, false, None))
                }
                "DeviceUnattested" => Some((DecodedChatErrorKind::DeviceUnattested, false, None)),
                "FederationRelayUnavailable" => {
                    Some((DecodedChatErrorKind::Transient, true, retry_after))
                }
                "InternalServerError" | "ServiceUnavailable" if (500..=599).contains(&status) => {
                    Some((DecodedChatErrorKind::ServerError, true, retry_after))
                }
                _ => None,
            };
            if let Some((kind, retryable, effective_retry_after)) = extra_classification {
                return DecodedChatResponseError {
                    kind,
                    status,
                    retryable,
                    retry_after_secs: effective_retry_after,
                    protocol_code: Some(code_str.to_owned()),
                    detail: bounded_detail,
                };
            }

            let parsed = ChatErrorCode::parse(code_str);
            let class = parsed.classify();

            let (kind, retryable, effective_retry_after) = match parsed {
                ChatErrorCode::AccountSessionExpired => {
                    (DecodedChatErrorKind::AuthRequired, false, None)
                }
                ChatErrorCode::DeviceNotRegistered => {
                    (DecodedChatErrorKind::DeviceNotRegistered, false, None)
                }
                ChatErrorCode::DeviceRevoked => (DecodedChatErrorKind::DeviceRevoked, false, None),
                ChatErrorCode::DeviceBindingMismatch => {
                    (DecodedChatErrorKind::DeviceBindingMismatch, false, None)
                }
                ChatErrorCode::DeviceTombstoned => {
                    (DecodedChatErrorKind::DeviceTombstoned, false, None)
                }
                ChatErrorCode::NotAuthorized => (DecodedChatErrorKind::NotAuthorized, false, None),
                ChatErrorCode::InvalidSignature => {
                    (DecodedChatErrorKind::InvalidSignature, false, None)
                }
                _ => match class {
                    ChatErrorClass::RelationshipPolicy => {
                        (DecodedChatErrorKind::RelationshipPolicyDenied, false, None)
                    }
                    ChatErrorClass::Transient => {
                        (DecodedChatErrorKind::Transient, true, retry_after)
                    }
                    // Keep the typed protocol code authoritative regardless of HTTP status:
                    // unknown codes stay terminal and stale-coordinate/conflict codes stay
                    // non-retryable so callers trigger state refresh instead of an unchanged retry.
                    _ => (DecodedChatErrorKind::Protocol, false, None),
                },
            };

            DecodedChatResponseError {
                kind,
                status,
                retryable,
                retry_after_secs: effective_retry_after,
                protocol_code: Some(code_str.to_owned()),
                detail: bounded_detail,
            }
        }
        Err(_) => {
            let body_preview = String::from_utf8_lossy(&resp.body);
            let bounded_preview: String = body_preview.chars().take(256).collect();
            let retryable = matches!(status, 408 | 425 | 429 | 500..=599);
            DecodedChatResponseError {
                kind: DecodedChatErrorKind::NonJsonTransport,
                status,
                retryable,
                retry_after_secs: retry_after.filter(|_| retryable),
                protocol_code: None,
                detail: Some(bounded_preview),
            }
        }
    }
}

impl DecodedChatResponseError {
    /// Converts this internal decoded error into the existing public `MLSError` shape.
    pub(crate) fn to_mls_error(&self, context: impl std::fmt::Display) -> MLSError {
        let status = self.status;
        let code = self.protocol_code.as_deref();

        match self.kind {
            DecodedChatErrorKind::AuthRequired => MLSError::AuthRequired {
                reason: code.unwrap_or("AuthRequired").to_owned(),
            },
            DecodedChatErrorKind::DevicePendingApproval => MLSError::PendingDeviceAccess {
                reason: code.unwrap_or("DevicePendingApproval").to_owned(),
            },
            DecodedChatErrorKind::DeviceNotRegistered => MLSError::DeviceNotRegistered {
                reason: code.unwrap_or("DeviceNotRegistered").to_owned(),
            },
            DecodedChatErrorKind::DeviceRevoked => MLSError::DeviceRevoked {
                reason: code.unwrap_or("DeviceRevoked").to_owned(),
            },
            DecodedChatErrorKind::DeviceKeyMismatch => MLSError::DeviceKeyMismatch {
                reason: code.unwrap_or("DeviceKeyMismatch").to_owned(),
            },
            DecodedChatErrorKind::NotAuthorized => MLSError::NotAuthorized {
                reason: code.unwrap_or("NotAuthorized").to_owned(),
            },
            DecodedChatErrorKind::InvalidSignature => MLSError::InvalidSignature {
                reason: code.unwrap_or("InvalidSignature").to_owned(),
            },
            DecodedChatErrorKind::InsufficientPermissions => MLSError::InsufficientPermissions {
                operation: code.unwrap_or("InsufficientPermissions").to_owned(),
            },
            DecodedChatErrorKind::Transient | DecodedChatErrorKind::ServerError => {
                let code_str = code.unwrap_or_default();
                MLSError::Transport {
                    status: Some(status),
                    retryable: true,
                    message: format!("{context} failed with HTTP {status} ({code_str})"),
                }
            }
            DecodedChatErrorKind::NonJsonTransport => {
                let bounded_preview = self.detail.as_deref().unwrap_or_default();
                MLSError::Transport {
                    status: Some(status),
                    retryable: self.retryable,
                    message: format!("{context} failed with HTTP {status}: {bounded_preview}"),
                }
            }
            DecodedChatErrorKind::AccountTakedown
            | DecodedChatErrorKind::RelationshipPolicyDenied
            | DecodedChatErrorKind::DeviceBindingMismatch
            | DecodedChatErrorKind::DeviceTombstoned
            | DecodedChatErrorKind::DeviceUnattested
            | DecodedChatErrorKind::Protocol => {
                MLSError::InvalidState(code.unwrap_or_default().to_owned())
            }
        }
    }
}

pub(super) fn chat_response_error(
    context: impl std::fmt::Display,
    resp: &PlatformHttpResponse,
) -> MLSError {
    chat_response_error_for_space(context, resp, None)
}

pub(super) fn chat_response_error_for_space(
    context: impl std::fmt::Display,
    resp: &PlatformHttpResponse,
    channel_space_uri: Option<&str>,
) -> MLSError {
    if let Some(od1c_kind) = crate::workspaces::classify_od1c_wire_error(resp) {
        if channel_space_uri.is_some()
            || !matches!(
                od1c_kind,
                crate::workspaces::ChannelDelegationErrorKind::RateLimitExceeded { .. }
            )
        {
            let detail = serde_json::from_slice::<Value>(&resp.body)
                .ok()
                .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned));
            return crate::workspaces::od1c_error_to_mls_error(
                od1c_kind,
                channel_space_uri.unwrap_or_default(),
                None,
                detail.as_deref(),
            );
        }
    }
    decode_chat_response_error(resp).to_mls_error(context)
}

/// Whether `mls-ds` refused a signed read because the request signature did not verify
/// against the key it holds for the device.
///
/// This is deliberately narrower than [`is_chat_ds_auth_error`]. `AuthRequired`,
/// `InsufficientPermissions` and a bare HTTP 401 come from the session, scope and gateway
/// layers and say nothing about the device key. Even these codes are not proof of a key
/// mismatch on their own: `mls-ds` also answers `NotAuthorized` for a replayed request.
pub(super) fn is_device_key_rejection(error: &MLSError) -> bool {
    matches!(
        error,
        MLSError::NotAuthorized { .. }
            | MLSError::InvalidSignature { .. }
            | MLSError::DeviceKeyMismatch { .. }
    )
}

/// Whether a signed `mls-ds` read failed for any authentication or authorization reason
/// (device key, account session, scope or gateway). Callers surface it instead of falling
/// back to unsigned data; it is not evidence that the device key is wrong.
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(super) fn is_chat_ds_auth_error(error: &MLSError) -> bool {
    matches!(
        error,
        MLSError::InsufficientPermissions { .. }
            | MLSError::AuthRequired { .. }
            | MLSError::NotAuthorized { .. }
            | MLSError::InvalidSignature { .. }
            | MLSError::DeviceKeyMismatch { .. }
            | MLSError::DeviceNotRegistered { .. }
            | MLSError::DeviceRevoked { .. }
            | MLSError::Transport {
                status: Some(401),
                ..
            }
    ) || matches!(
        error,
        MLSError::InvalidState(code)
            if matches!(
                code.as_str(),
                "DeviceBindingMismatch" | "DeviceTombstoned" | "DeviceUnattested"
            )
    )
}

/// Terminal caller-device auth refusal codes returned by `mls-ds` when this device itself is
/// unregistered, revoked, or awaiting approval.
fn device_auth_refusal_code(error: &MLSError) -> Option<&'static str> {
    match error {
        MLSError::PendingDeviceAccess { .. } => Some("DevicePendingApproval"),
        MLSError::DeviceNotRegistered { .. } => Some("DeviceNotRegistered"),
        MLSError::DeviceRevoked { .. } => Some("DeviceRevoked"),
        _ => None,
    }
}

/// The 2xx answer to this device's own signed control, verified before anything moves: its
/// `entry` is either an `entry_kind` tagged presentation or the untagged ref output, names
/// `conversation_id`, and carries exactly `sent`, the signed request this device submitted.
/// Its `coordinates` are that request's signed `next`. Returns the entry seq. Callers write only
/// the signed coordinates; an answer that does not verify is refused like a lost response, so
/// the journal stays and sync applies the own echo.
pub(super) fn verify_own_answer(
    answer: &Value,
    sent: &Value,
    conversation_id: &str,
    entry_kind: &str,
) -> Result<i64, MLSError> {
    let refused = |why: String| MLSError::Cryptography(format!("own {entry_kind} answer: {why}"));
    // `createConversation` and `closeConversation` answer `{"result": {...}}`.
    let answer = answer.get("result").unwrap_or(answer);
    let entry = answer
        .get("entry")
        .ok_or_else(|| refused("missing entry".into()))?;
    let kind = sent
        .pointer("/body/$type")
        .and_then(Value::as_str)
        .and_then(SignedMutationKind::from_type_id)
        .ok_or_else(|| refused("submitted request has no control kind".into()))?;
    let submitted = serde_json::to_vec(&chat_wire::normalize_signed_mutation_presentation(
        sent, kind,
    )?)?;
    let returned = serde_json::to_vec(&chat_wire::normalize_signed_mutation_presentation(
        &entry["signedRequest"],
        kind,
    )?)?;
    if entry
        .get("$type")
        .is_some_and(|presented_kind| presented_kind != entry_kind)
        || entry["conversationId"] != conversation_id
        || returned != submitted
    {
        return Err(refused("not this device's signed request".into()));
    }
    if let Some(next) = sent["body"].get("next") {
        let answered = answer
            .get("coordinates")
            .ok_or_else(|| refused("missing coordinates".into()))?;
        if chat_wire::canonicalize_wire_coordinate(answered, None)?
            != chat_wire::canonicalize_wire_coordinate(next, None)?
        {
            return Err(refused("coordinates are not the signed next".into()));
        }
    }
    entry["seq"]
        .as_i64()
        .ok_or_else(|| refused("missing seq".into()))
}

fn active_member_dids(group: &MlsGroup) -> Result<Vec<String>, MLSError> {
    group
        .members()
        .map(|member| {
            crate::push::root_did_from_credential_bytes(member.credential.serialized_content())
                .map(|(did, _)| did)
        })
        .collect::<Result<BTreeSet<_>, _>>()
        .map(|dids| dids.into_iter().collect())
}

/// Queue verified archive evidence for `flush_labyrinth_queue`, inside the caller's write
/// transaction: an own send, or a witness copy of a received message whose frame, nonce and
/// `I13` receipt were verified at receive time (the receive-time MLS roster travels with it).
pub(super) fn enqueue_labyrinth_archive(
    tx: &crate::storage::SqlTx<'_>,
    payload: &QueuedLabyrinthArchivePayload,
) -> Result<(), MLSError> {
    #[cfg(feature = "labyrinth")]
    if tx
        .get_labyrinth_state(super::native_client::MISSING_ATPROTO_KEM_STATE)?
        .is_some()
    {
        // Keep conversation archive-policy flips consistent while refusing to accumulate
        // hopeless queue rows on accounts whose DID document lacks `#atproto_kem`.
        super::archive_policy::observe_frame(tx, payload)?;
        return Ok(());
    }
    super::archive_policy::enqueue(tx, payload).map(drop)
}

/// Older Swift, Kotlin and Rust hosts pass pre-encoded application messages to
/// send_message. Keep their original fields intact (including edit and reply metadata),
/// but never treat a control frame or archive-policy setting as an application message.
/// New callers can always send a JSON-looking string literally via the typed Text case.
pub(super) fn is_legacy_application_frame(input: &str) -> bool {
    if !input.trim_start().starts_with('{') {
        return false;
    }
    let Ok(payload) = crate::orchestrator::MLSMessagePayload::decode(input.as_bytes()) else {
        return false;
    };
    if payload.version != 1 {
        return false;
    }
    let Ok(Value::Object(fields)) = serde_json::from_str(input) else {
        return false;
    };
    let only = |allowed: &[&str]| {
        fields.keys().all(|key| {
            matches!(key.as_str(), "version" | "messageType") || allowed.contains(&key.as_str())
        })
    };
    let nonempty = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    };
    match fields.get("messageType").and_then(Value::as_str) {
        Some("text") => {
            only(&["text", "embed", "replyTo"])
                && (payload.text.is_some() || payload.embed.is_some())
        }
        Some("reaction") => {
            if let Some(reaction) = payload.reaction {
                only(&["reaction"])
                    && !reaction.message_id.trim().is_empty()
                    && !reaction.emoji.trim().is_empty()
                    && reaction.emoji.len() <= 64
            } else {
                // Android v1 encoded these fields at the top level.
                only(&["messageId", "emoji", "action", "text"])
                    && nonempty(fields.get("messageId"))
                    && nonempty(fields.get("emoji"))
                    && fields["emoji"].as_str().is_some_and(|s| s.len() <= 64)
                    && matches!(
                        fields.get("action").and_then(Value::as_str),
                        Some("add" | "remove")
                    )
            }
        }
        Some("edit") => {
            only(&["edit"])
                && fields
                    .get("edit")
                    .and_then(Value::as_object)
                    .is_some_and(|edit| {
                        nonempty(edit.get("targetMessageId")) && nonempty(edit.get("newText"))
                    })
        }
        _ => false,
    }
}

/// Wrap arbitrary user plain text into one canonical `MLSMessagePayload` JSON envelope.
/// Never inspects or parses `input` as JSON, and always returns identical local and wire frames.
pub(super) fn canonical_labyrinth_frame_for_text(input: &str) -> (String, String) {
    let canonical = serde_json::to_string(&crate::orchestrator::MLSMessagePayload::text(input))
        .expect("MLSMessagePayload::text serialization is infallible");
    (canonical.clone(), canonical)
}

/// Parses a client-generated ID that must be a UUIDv4 (`InvalidInput` otherwise).
/// `"<status> <code>"` for a refused creation attempt. The code comes from the server, so only
/// a short ASCII identifier is kept; anything else is reported without a code.
fn group_creation_refusal_summary(status: u16, code: Option<&str>) -> String {
    match code.filter(|code| {
        !code.is_empty() && code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric())
    }) {
        Some(code) => format!("{status} {code}"),
        None => status.to_string(),
    }
}

fn uuid_v4(raw: &str, field: &str) -> Result<uuid::Uuid, MLSError> {
    uuid::Uuid::parse_str(raw.trim())
        .ok()
        .filter(|u| {
            u.get_version() == Some(uuid::Version::Random)
                && u.get_variant() == uuid::Variant::RFC4122
        })
        .ok_or_else(|| MLSError::invalid_input(format!("{field} must be a UUIDv4")))
}

impl CatbirdMlsClient {
    pub(crate) fn canonical_uuid_v4_device_id(&self) -> Option<String> {
        if crate::chat_v2::ids::BareDid::parse(&self.normalized_did).is_err() {
            return None;
        }
        uuid::Uuid::parse_str(self.config.device_id.trim())
            .ok()
            .filter(|u| u.get_version_num() == 4)
            .map(|u| u.hyphenated().to_string())
    }

    /// The device ID a live mutation acts as; there is no local-only fallback.
    pub(super) fn live_device_id(&self) -> Result<String, MLSError> {
        self.canonical_uuid_v4_device_id()
            .ok_or_else(|| MLSError::invalid_input("device_id must be a UUIDv4"))
    }

    pub(crate) fn ds_base(&self) -> String {
        self.config
            .home_ds_endpoint
            .trim_end_matches('/')
            .to_string()
    }

    pub(crate) fn pds_base(&self) -> String {
        self.config.pds_endpoint.trim_end_matches('/').to_string()
    }

    pub(crate) fn enrolled_signer_in(
        tx: &crate::storage::SqlReadTx<'_>,
    ) -> Result<SignatureKeyPair, MLSError> {
        let signer_json = tx
            .get_account_meta("enrolled_signer_json")?
            .ok_or_else(|| {
                MLSError::InvalidState("MLS device signer is not enrolled".to_string())
            })?;
        serde_json::from_str(&signer_json)
            .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))
    }

    pub(crate) fn load_enrolled_signer_and_auth_gen(
        &self,
    ) -> Result<(SignatureKeyPair, i64), MLSError> {
        self.db.read_tx(|tx| {
            let signer = Self::enrolled_signer_in(tx)?;
            let auth_gen = tx
                .get_account_meta("auth_generation")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            Ok((signer, auth_gen))
        })
    }

    pub(crate) fn persist_pending_commit_transition(
        &self,
        pending: PendingCommitTransition,
    ) -> Result<KvWriteBatch, MLSError> {
        let payload = serde_json::to_string(&pending)
            .map_err(|e| MLSError::Internal(format!("serialize pending commit: {e}")))?;
        self.db.write_tx(|tx| {
            tx.put_pending_op(
                "commit_transition",
                &pending.transition_id,
                &payload,
                self.hooks.now_ms(),
            )
        })?;
        Ok(pending.kv_batch)
    }

    /// Retire private staged epoch keys as soon as their prior MLS state is superseded.
    pub(crate) fn prune_pending_commit_transitions(
        tx: &crate::storage::SqlTx<'_>,
        conversation_id: &str,
        generation: i64,
        epoch: i64,
        kicked: bool,
    ) -> Result<(), MLSError> {
        tx.conn()
            .execute(
                "DELETE FROM pending_ops WHERE op_kind = 'commit_transition' \
                 AND json_extract(payload_json, '$.conversation_id') = ?1 \
                 AND (?4 OR json_extract(payload_json, '$.prior.generation') < ?2 \
                   OR (json_extract(payload_json, '$.prior.generation') = ?2 \
                       AND json_extract(payload_json, '$.prior.epoch') < ?3))",
                rusqlite::params![conversation_id, generation, epoch, kicked],
            )
            .map_err(|e| map_rusqlite_err("prune pending commit transitions", &e))?;
        Ok(())
    }

    pub(crate) fn execute_json_post(
        &self,
        url: String,
        body: Vec<u8>,
    ) -> Result<PlatformHttpResponse, MLSError> {
        self.execute_json_post_with_pending_commit(url, body, None)
    }

    /// POST JSON outside `write_tx` (`I6`; planted `P3` moves it inside) and return the raw
    /// response.
    pub(super) fn post_json_raw(
        &self,
        url: &str,
        body: Vec<u8>,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let req = PlatformHttpRequest {
            method: "POST".to_string(),
            url: url.to_string(),
            headers: vec![PlatformHttpHeader {
                name: "content-type".to_string(),
                value: "application/json".to_string(),
            }],
            body: Some(body),
        };
        if crate::planted::is_planted_bug_active(crate::planted::PlantedBug::P3NetworkInsideWriteTx)
        {
            self.db.write_tx(|_tx| self.transport.execute_http(req))
        } else {
            self.transport.execute_http(req)
        }
    }

    /// Load `(workspaceBinding, od1c_active)` for `conversation_id` when it is a workspace
    /// channel carrying a binding in `channel_workspace_binding:{cid}` (server-registered OD-1C
    /// binding), `GroupMetadataV1.workspace_binding`, or `expected_channel_binding:{cid}` (for
    /// unwelcomed devices recovering a channel leaf before receiving their Welcome).
    pub(crate) fn load_channel_od1c_binding_context(
        &self,
        conversation_id: &str,
    ) -> Result<Option<(crate::metadata::WorkspaceBinding, bool)>, MLSError> {
        self.db.read_tx(|tx| {
            let binding_from_meta = tx
                .get_account_meta(&crate::workspaces::channel_workspace_binding_meta_key(
                    conversation_id,
                ))?
                .and_then(|raw| {
                    serde_json::from_str::<crate::metadata::WorkspaceBinding>(&raw).ok()
                });
            let binding = match binding_from_meta {
                Some(b) => Some(b),
                None => tx
                    .get_group_metadata(conversation_id)?
                    .as_ref()
                    .map(chat_wire::group_metadata_v1_from_row)
                    .and_then(|m| m.workspace_binding)
                    .or_else(|| {
                        tx.get_account_meta(&format!("expected_channel_binding:{conversation_id}"))
                            .ok()
                            .flatten()
                            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                            .and_then(|v| {
                                Some(crate::metadata::WorkspaceBinding {
                                    group_did: v.get("groupDid")?.as_str()?.to_owned(),
                                    channel_space_uri: v
                                        .get("channelSpaceUri")?
                                        .as_str()?
                                        .to_owned(),
                                    channel_rkey: v.get("channelRkey")?.as_str()?.to_owned(),
                                    channel_mode: "mls".to_owned(),
                                    history_policy: crate::metadata::ChannelHistoryPolicy::Shared,
                                    post_policy: crate::metadata::ChannelPostPolicy::AllMembers,
                                    predecessor_conversation_id: None,
                                    history_rolling_days: None,
                                })
                            })
                    }),
            };
            let Some(binding) = binding else {
                return Ok(None);
            };
            let global_od1c = tx
                .get_account_meta(crate::workspaces::OD1C_GLOBAL_ENABLED_META_KEY)?
                .is_some_and(|v| v == "true");
            let channel_od1c = tx
                .get_account_meta(&crate::workspaces::channel_od1c_enabled_meta_key(
                    conversation_id,
                ))?
                .is_some_and(|v| v == "true");
            Ok(Some((binding, global_od1c || channel_od1c)))
        })
    }

    /// Enforce any active SQLCipher `429 Retry-After` backoff window for `(self.normalized_did,
    /// channel_space_uri)` before hitting the PDS or `mls-ds` (prevents spinning and never grants
    /// stale-allow).
    pub(crate) fn enforce_channel_auth_retry_after_window(
        &self,
        channel_space_uri: &str,
    ) -> Result<(), MLSError> {
        let now_ms = self.hooks.now_ms();
        let lease = self.db.read_tx(|tx| {
            tx.get_channel_delegation_lease(&self.normalized_did, channel_space_uri)
        })?;
        if let Some(row) = lease {
            if let Some(until) = row.retry_after_until_ms.filter(|u| *u > now_ms) {
                let remaining_secs = ((until.saturating_sub(now_ms) + 999) / 1_000).max(1) as u64;
                return Err(MLSError::ChannelAuthRateLimited {
                    channel_space_uri: channel_space_uri.to_owned(),
                    retry_after_seconds: remaining_secs,
                    reason: format!(
                        "RateLimitExceeded: honoring Retry-After ({remaining_secs}s remaining)"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Prepare an optional single-use OD-1C delegation token for an outbound channel call:
    /// - Always enforces any active `429 Retry-After` window first (zero network traffic).
    /// - When `!force_mint`: returns `Ok(None)` if `!od1c_enabled` OR if the shared SQLCipher
    ///   proactive ~4.5-minute lease (`lease_expires_at_ms > now_ms`) is warm.
    /// - Otherwise mints one fresh, non-deduplicated single-use delegation token from the PDS.
    pub(crate) fn prepare_channel_delegation_token_for_send(
        &self,
        binding: &crate::metadata::WorkspaceBinding,
        od1c_enabled: bool,
        force_mint: bool,
    ) -> Result<Option<String>, MLSError> {
        self.enforce_channel_auth_retry_after_window(&binding.channel_space_uri)?;
        let now_ms = self.hooks.now_ms();
        if !force_mint {
            if !od1c_enabled {
                return Ok(None);
            }
            let warm = self.db.read_tx(|tx| {
                Ok(tx
                    .get_channel_delegation_lease(&self.normalized_did, &binding.channel_space_uri)?
                    .is_some_and(|row| row.lease_expires_at_ms > now_ms))
            })?;
            if warm {
                return Ok(None);
            }
        }
        let token =
            self.mint_channel_delegation_token(&binding.channel_space_uri, &binding.group_did)?;
        Ok(Some(token))
    }

    fn execute_json_post_with_pending_commit_and_od1c(
        &self,
        url: String,
        body: Vec<u8>,
        pending_transition_id: Option<&str>,
        od1c_ctx: Option<(&crate::metadata::WorkspaceBinding, bool)>,
        force_mint_when_enabled: bool,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let mut attached_token = false;
        let wire_body = if let Some((binding, od1c_enabled)) = od1c_ctx {
            let force_mint = force_mint_when_enabled && od1c_enabled;
            if let Some(tok) =
                self.prepare_channel_delegation_token_for_send(binding, od1c_enabled, force_mint)?
            {
                attached_token = true;
                crate::workspaces::inject_delegation_token_into_request_json(&body, &tok)?
            } else {
                body.clone()
            }
        } else {
            body.clone()
        };

        let mut resp = self.post_json_raw(&url, wire_body)?;
        // Reactive single-retry on `ChannelAuthorizationRequired` for OD-1C channels.
        if !(200..300).contains(&resp.status) {
            if let Some((binding, _)) = od1c_ctx {
                if matches!(
                    crate::workspaces::classify_od1c_wire_error(&resp),
                    Some(
                        crate::workspaces::ChannelDelegationErrorKind::ChannelAuthorizationRequired
                    )
                ) {
                    let now_ms = self.hooks.now_ms();
                    let _ = self.db.write_tx(|tx| {
                        tx.invalidate_channel_delegation_lease(
                            &self.normalized_did,
                            &binding.channel_space_uri,
                            &binding.group_did,
                            now_ms,
                        )
                    });
                    if let Some(fresh_tok) =
                        self.prepare_channel_delegation_token_for_send(binding, true, true)?
                    {
                        attached_token = true;
                        let retry_body =
                            crate::workspaces::inject_delegation_token_into_request_json(
                                &body, &fresh_tok,
                            )?;
                        resp = self.post_json_raw(&url, retry_body)?;
                    }
                }
            }
        }

        if !(200..300).contains(&resp.status) {
            if serde_json::from_slice::<ChatProtocolFailure<'_>>(&resp.body)
                .is_ok_and(|failure| failure.error == "StaleCoordinates")
            {
                return Err(MLSError::InvalidState("StaleCoordinates".into()));
            }
            if let Some((binding, _)) = od1c_ctx {
                let now_ms = self.hooks.now_ms();
                if let Some(kind) = crate::workspaces::classify_od1c_wire_error(&resp) {
                    match kind {
                        crate::workspaces::ChannelDelegationErrorKind::RateLimitExceeded {
                            retry_after_seconds,
                        } => {
                            let _ = self.db.write_tx(|tx| {
                                tx.record_channel_auth_rate_limited(
                                    &self.normalized_did,
                                    &binding.channel_space_uri,
                                    &binding.group_did,
                                    now_ms,
                                    retry_after_seconds,
                                )
                            });
                        }
                        crate::workspaces::ChannelDelegationErrorKind::ChannelAccessDenied
                        | crate::workspaces::ChannelDelegationErrorKind::DelegationTokenRejected => {
                            let _ = self.db.write_tx(|tx| {
                                tx.invalidate_channel_delegation_lease(
                                    &self.normalized_did,
                                    &binding.channel_space_uri,
                                    &binding.group_did,
                                    now_ms,
                                )
                            });
                        }
                        _ => {}
                    }
                    if is_terminal_rejection(&resp) {
                        if let Some(transition_id) = pending_transition_id {
                            self.db.write_tx(|tx| {
                                tx.delete_pending_op("commit_transition", transition_id)?;
                                Ok(())
                            })?;
                        }
                    }
                    return Err(chat_response_error_for_space(
                        format_args!("POST {url}"),
                        &resp,
                        Some(&binding.channel_space_uri),
                    ));
                }
            }
            // A terminal refusal deterministically rejects this attempt and must not retain
            // epoch keys; a transient one (e.g. `503 CapacityUnavailable`) keeps them.
            if is_terminal_rejection(&resp) {
                if let Some(transition_id) = pending_transition_id {
                    self.db.write_tx(|tx| {
                        tx.delete_pending_op("commit_transition", transition_id)?;
                        Ok(())
                    })?;
                }
            }
            return Err(chat_response_error_for_space(
                format_args!("POST {url}"),
                &resp,
                od1c_ctx.map(|(b, _)| b.channel_space_uri.as_str()),
            ));
        }

        if let Some((binding, _)) = od1c_ctx {
            let now_ms = self.hooks.now_ms();
            let parsed_body = serde_json::from_slice::<Value>(&resp.body).ok();
            if crate::workspaces::parse_stale_allow_signal(&resp.headers, parsed_body.as_ref()) {
                let _ = self.db.write_tx(|tx| {
                    tx.record_channel_auth_stale_allow(
                        &self.normalized_did,
                        &binding.channel_space_uri,
                        &binding.group_did,
                        now_ms,
                        None,
                    )
                });
            } else if attached_token {
                let _ = self.db.write_tx(|tx| {
                    tx.record_delegation_lease(
                        &self.normalized_did,
                        &binding.channel_space_uri,
                        &binding.group_did,
                        now_ms,
                        Some(crate::workspaces::OD1C_PROACTIVE_LEASE_TTL_MS),
                    )
                });
            } else {
                let _ = self.db.write_tx(|tx| {
                    tx.clear_channel_auth_outage_if_active(
                        &self.normalized_did,
                        &binding.channel_space_uri,
                        now_ms,
                    )
                });
            }
        }
        Ok(resp)
    }

    pub(super) fn execute_json_post_with_pending_commit(
        &self,
        url: String,
        body: Vec<u8>,
        pending_transition_id: Option<&str>,
    ) -> Result<PlatformHttpResponse, MLSError> {
        self.execute_json_post_with_pending_commit_and_od1c(
            url,
            body,
            pending_transition_id,
            None,
            false,
        )
    }

    pub(crate) fn submit_signed_chat_op(
        &self,
        device_id: &str,
        auth_generation: Option<i64>,
        operation: CanonicalOperation,
        body_value: &Value,
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.normalized_did,
            device_id,
            auth_generation,
            operation,
            body_value,
            signer,
        )?;
        self.submit_prepared(prepared, body_value)
    }

    /// [`Self::submit_signed_chat_op`] for this device's own control: also returns the exact
    /// `signedRequest` it sent, which [`verify_own_answer`] holds the answer to.
    pub(super) fn submit_own_control(
        &self,
        device_id: &str,
        auth_generation: i64,
        operation: CanonicalOperation,
        body_value: &Value,
        signer: &SignatureKeyPair,
    ) -> Result<(Value, Value), MLSError> {
        self.submit_own_control_for_authority(
            device_id,
            auth_generation,
            operation,
            body_value,
            signer,
            None,
        )
    }

    pub(super) fn submit_own_control_for_authority(
        &self,
        device_id: &str,
        auth_generation: i64,
        operation: CanonicalOperation,
        body_value: &Value,
        signer: &SignatureKeyPair,
        receipt_authority: Option<&str>,
    ) -> Result<(Value, Value), MLSError> {
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.normalized_did,
            device_id,
            Some(auth_generation),
            operation,
            body_value,
            signer,
        )?;
        let mut sent: Value = serde_json::from_slice(prepared.body.as_deref().unwrap_or_default())?;
        let answer = self.submit_prepared(prepared, body_value)?;
        let signed_request = &sent["signedRequest"];
        let kind = signed_request
            .pointer("/body/$type")
            .and_then(Value::as_str)
            .and_then(SignedMutationKind::from_type_id)
            .ok_or_else(|| MLSError::Cryptography("own answer has no control kind".into()))?;
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            signed_request,
            kind,
            signer.public(),
        )?;
        let cid = verified_body
            .get("next")
            .or_else(|| verified_body.get("prior"))
            .or_else(|| verified_body.get("successor"))
            .and_then(|coordinate| coordinate["conversationId"].as_str())
            .or_else(|| verified_body["conversationId"].as_str())
            .ok_or_else(|| MLSError::Cryptography("own control has no conversationId".into()))?;
        if receipt_authority.is_some() {
            verify_own_answer(
                &answer,
                &sent["signedRequest"],
                cid,
                chat_wire::entry_kind_of(kind).ok_or_else(|| {
                    MLSError::Cryptography("own answer has no sequenced entry kind".into())
                })?,
            )?;
        }
        let response = answer.get("result").unwrap_or(&answer);
        let entry = response
            .get("entry")
            .ok_or_else(|| MLSError::Cryptography("own control answer missing entry".into()))?;
        let seq = entry["seq"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("own control answer missing seq".into()))?;
        let sequencer_did = match receipt_authority {
            Some(authority) => authority.to_owned(),
            None => self.db.read_tx(|tx| {
                let Some(conversation) = tx.get_conversation(cid)? else {
                    return Ok(self.config.home_ds_did.clone());
                };
                tx.effective_conversation_sequencer(
                    cid,
                    conversation.generation,
                    &conversation.sequencer_did,
                )
            })?,
        };
        let verified_ctrl = self.verify_control_entry_receipt(
            &sequencer_did,
            cid,
            entry,
            seq,
            &verified_body,
            &request_digest,
        )?;
        self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
        Ok((answer, sent["signedRequest"].take()))
    }

    fn submit_prepared(
        &self,
        prepared: PreparedRequest,
        body_value: &Value,
    ) -> Result<Value, MLSError> {
        let operation = prepared.operation;
        let url = format!("{}{}", self.ds_base(), prepared.path);
        let pending_transition_id = if matches!(operation, CanonicalOperation::SubmitTransition) {
            body_value.get("transitionId").and_then(Value::as_str)
        } else {
            None
        };
        let od1c_ctx = if matches!(
            operation,
            CanonicalOperation::SubmitTransition
                | CanonicalOperation::RequestLeafRecovery
                | CanonicalOperation::PublishTyping
        ) {
            let cid = body_value
                .get("prior")
                .or_else(|| body_value.get("boundCoordinate"))
                .or_else(|| body_value.get("next"))
                .and_then(|c| c.get("conversationId"))
                .and_then(Value::as_str)
                .or_else(|| body_value.get("conversationId").and_then(Value::as_str));
            match cid {
                Some(cid) => self.load_channel_od1c_binding_context(cid)?,
                None => None,
            }
        } else {
            None
        };
        // `mls-ds` enforces `authorize_join` on `requestLeafRecovery` (always requires a fresh
        // single-use `delegationToken`, never accepts warm cache), so proactively force-mint when
        // OD-1C is active for the channel to avoid wasting a challenge RTT.
        let force_mint_when_enabled = matches!(operation, CanonicalOperation::RequestLeafRecovery);
        let resp = self.execute_json_post_with_pending_commit_and_od1c(
            url,
            prepared.body.unwrap_or_default(),
            pending_transition_id,
            od1c_ctx.as_ref().map(|(b, e)| (b, *e)),
            force_mint_when_enabled,
        )?;
        if resp.body.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(MLSError::Internal(format!(
                "empty HTTP {} response body for {operation:?}",
                resp.status
            )));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse {operation:?} JSON response: {e}")))
    }

    pub(crate) fn query_signed_chat_ds(
        &self,
        nsid: &str,
        params: &[(&str, &str)],
        device_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        self.try_signed_chat_query(nsid, params, device_id, signer)?
            .ok_or_else(|| MLSError::InvalidState("InvalidRequest".into()))
    }

    /// Execute a signed `CATBIRD-CHAT-READ\0` GET returning raw binary bytes (used for
    /// `blue.catbird.chat.getRatchetTree` `application/octet-stream` responses, `Spec §6.2 #1`).
    pub(crate) fn query_signed_chat_ds_bytes(
        &self,
        nsid: &str,
        params: &[(&str, &str)],
        device_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Vec<u8>, MLSError> {
        let (url, resp) = self.signed_chat_query_response(nsid, params, device_id, signer)?;
        if resp.status >= 400 {
            return Err(chat_response_error(format_args!("GET {url}"), &resp));
        }
        if resp.body.is_empty() {
            return Err(MLSError::Cryptography(format!(
                "GET {url} returned empty HTTP {} binary body",
                resp.status
            )));
        }
        Ok(resp.body)
    }

    /// Fetch and TLS-deserialize an out-of-band `RatchetTree` from `blue.catbird.chat.getRatchetTree`
    /// (`Spec §6.2 #1`). OpenMLS verifies `tree_hash(fetched) == GroupContext.tree_hash` fail-closed
    /// before installing the Welcome (`O8`).
    pub(crate) fn fetch_out_of_band_ratchet_tree(
        &self,
        conversation_id: &str,
        generation: i64,
        epoch: u64,
        tree_hash: &[u8],
        device_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<RatchetTreeIn, MLSError> {
        let gen_str = generation.to_string();
        let epoch_str = epoch.to_string();
        let tree_hash_hex = hex::encode(tree_hash);
        let raw = self.query_signed_chat_ds_bytes(
            "blue.catbird.chat.getRatchetTree",
            &[
                ("actorDeviceId", device_id),
                ("conversationId", conversation_id),
                ("epoch", &epoch_str),
                ("generation", &gen_str),
                ("treeHash", &tree_hash_hex),
            ],
            device_id,
            signer,
        )?;
        RatchetTreeIn::tls_deserialize_exact(&raw).map_err(|e| {
            MLSError::Cryptography(format!(
                "O8: invalid out-of-band RatchetTree TLS bytes from getRatchetTree: {e:?}"
            ))
        })
    }

    /// Only an HTTP 400 with the XRPC code InvalidRequest can negotiate an older
    /// query shape. Keep transport, authorization and all other failures intact.
    pub(super) fn try_signed_chat_query(
        &self,
        nsid: &str,
        params: &[(&str, &str)],
        device_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Option<Value>, MLSError> {
        let (url, resp) = self.signed_chat_query_response(nsid, params, device_id, signer)?;
        Self::decode_signed_chat_query(nsid, &url, &resp)
    }

    fn signed_chat_query_response(
        &self,
        nsid: &str,
        params: &[(&str, &str)],
        device_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<(String, PlatformHttpResponse), MLSError> {
        let canonical_query = chat_wire::canonical_query_string(params);
        let headers = chat_wire::build_chat_read_headers(
            nsid,
            &canonical_query,
            &self.normalized_did,
            device_id,
            signer,
            self.hooks.now_ms(),
        )?;
        let url = if canonical_query.is_empty() {
            format!("{}/xrpc/{nsid}", self.ds_base())
        } else {
            format!("{}/xrpc/{nsid}?{canonical_query}", self.ds_base())
        };
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".to_string(),
            url: url.clone(),
            headers,
            body: None,
        })?;
        Ok((url, resp))
    }

    fn decode_signed_chat_query(
        nsid: &str,
        url: &str,
        resp: &PlatformHttpResponse,
    ) -> Result<Option<Value>, MLSError> {
        if !(200..300).contains(&resp.status) {
            let error = chat_response_error(format_args!("GET {url}"), resp);
            if resp.status == 400
                && matches!(&error, MLSError::InvalidState(code) if code == "InvalidRequest")
            {
                return Ok(None);
            }
            return Err(error);
        }
        if resp.body.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(MLSError::Internal(format!(
                "GET {url} returned empty HTTP {} body",
                resp.status
            )));
        }
        serde_json::from_slice(&resp.body)
            .map(Some)
            .map_err(|e| MLSError::Internal(format!("parse {nsid} JSON: {e}")))
    }

    /// A missing page means that this exact device's inventory is rate-limited. The deadline
    /// survives reopening the account database and is shared by foreground and Darwin wakeups.
    pub(super) fn query_inventory_page(
        &self,
        params: &[(&str, &str)],
        device_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Option<Value>, MLSError> {
        const NSID: &str = "blue.catbird.chat.getConversations";
        const MAX_INVENTORY_RETRY_AFTER_MS: i64 = 15 * 60 * 1_000;
        let _read = self
            .inventory_read_lock
            .lock()
            .map_err(|_| MLSError::LockPoisoned {
                message: "inventory read".into(),
            })?;
        let key = format!(
            "inventory_retry_at_ms:{}:{device_id}",
            self.config.home_ds_did
        );
        let stored_deadline = |tx: &crate::storage::SqlReadTx<'_>| {
            tx.get_account_meta(&key)?
                .map(|value| value.parse::<i64>().map_err(|_| MLSError::StorageError))
                .transpose()
        };
        let now = self.hooks.now_ms();
        let max_deadline = now.saturating_add(MAX_INVENTORY_RETRY_AFTER_MS);
        if let Some(at) = self.db.read_tx(stored_deadline)? {
            let clamped = at.min(max_deadline);
            if clamped < at {
                self.db
                    .write_tx(|tx| tx.put_account_meta(&key, &clamped.to_string(), now))?;
            }
            if now < clamped {
                return Ok(None);
            }
        }
        let (url, resp) = self.signed_chat_query_response(NSID, params, device_id, signer)?;
        if resp.status == 429
            && serde_json::from_slice::<ChatProtocolFailure<'_>>(&resp.body)
                .is_ok_and(|failure| failure.error == "RateLimited")
        {
            // Inventory snapshots can live for fifteen minutes. Clamp Retry-After to 15m so a
            // misbehaving server cannot wedge inventory reads until i64::MAX.
            let now = self.hooks.now_ms();
            let deadline = resp
                .header("retry-after")
                .map(str::trim)
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|seconds| *seconds > 0)
                .map(|seconds| {
                    seconds
                        .saturating_mul(1_000)
                        .min(MAX_INVENTORY_RETRY_AFTER_MS)
                })
                .and_then(|ms| now.checked_add(ms));
            if let Some(deadline) = deadline {
                self.db.write_tx(|tx| {
                    // Another process using the same account database may have received a longer
                    // deferral. Only extend it up to the 15-minute ceiling; an expired value never
                    // blocks a new read.
                    let prev_clamped = stored_deadline(tx)?
                        .map(|p| p.min(now.saturating_add(MAX_INVENTORY_RETRY_AFTER_MS)));
                    if prev_clamped.is_none_or(|previous| previous < deadline) {
                        tx.put_account_meta(&key, &deadline.to_string(), now)?;
                    }
                    Ok(())
                })?;
            }
            return Ok(None);
        }
        let page = Self::decode_signed_chat_query(NSID, &url, &resp)?
            .ok_or_else(|| MLSError::InvalidState("InvalidRequest".into()))?;
        Ok(Some(page))
    }

    /// Resolve `did`'s DID document through the crate's one strict resolver
    /// ([`super::did_resolution::resolve_did_document_strict`]): PLC directory or the `did:web`
    /// host only, never an account PDS, with a bounded, provenance-tagged cache.
    pub(crate) fn resolve_did_document(&self, did: &str) -> Result<Option<Vec<u8>>, MLSError> {
        let (doc, observation) = super::did_resolution::resolve_did_document_observed(
            &self.db,
            self.transport.as_ref(),
            self.hooks.now_ms(),
            did,
        )?;
        if let Some(observation) = observation {
            self.observe_did_document(&observation)?;
        }
        Ok(doc)
    }

    /// The PDS that hosts `target_did`'s repository: the `#atproto_pds` service of its
    /// independently resolved DID document. No account PDS fallback is allowed, including for
    /// this account's own repository.
    pub(crate) fn repo_pds_endpoint(
        &self,
        target_did: &str,
        resolved_doc: Option<&[u8]>,
    ) -> Result<String, MLSError> {
        if let Some(endpoint) = resolved_doc
            .and_then(|doc| chat_wire::extract_pds_endpoint_from_did_doc(doc, target_did))
        {
            return Ok(endpoint);
        }
        Err(MLSError::Cryptography(format!(
            "no #atproto_pds service in the DID document of `{target_did}`"
        )))
    }

    /// Hook for identity observations made while resolving a DID document (`P0 S4`).
    pub(crate) fn observe_did_document(
        &self,
        observation: &super::did_resolution::DidDocObservation,
    ) -> Result<(), MLSError> {
        if observation.previous_atproto_key.is_some()
            && observation.previous_atproto_key != observation.current_atproto_key
        {
            self.notify_change(PlatformChangeEvent::PeerIdentityKeyChanged {
                peer_did: observation.did.clone(),
            });
        }
        Ok(())
    }

    pub(crate) fn resolve_sequencer_receipt_key(
        &self,
        sequencer_did: &str,
        kid_hint: &str,
    ) -> Result<Option<Vec<u8>>, MLSError> {
        super::did_resolution::validate_did_target(sequencer_did)?;
        if let Some(cached_doc) = super::did_resolution::fresh_cached_did_document_within(
            &self.db,
            sequencer_did,
            self.hooks.now_ms(),
            super::did_resolution::ONLINE_SEQUENCER_DID_CACHE_TTL_MS,
        )? {
            if let Ok(key) =
                chat_wire::decode_p256_sec1_from_did_doc(&cached_doc, sequencer_did, kid_hint)
            {
                return Ok(Some(key));
            }
        }
        if let Some(doc_bytes) = self.resolve_did_document(sequencer_did)? {
            let key =
                chat_wire::decode_p256_sec1_from_did_doc(&doc_bytes, sequencer_did, kid_hint)?;
            return Ok(Some(key));
        }
        Ok(None)
    }

    /// Resolve and cache `ADR-009` `blue.catbird.chat.device` records for `target_did` (`Spec §5 I4`).
    ///
    /// Always proves the directory afresh, then cross-checks it against the firehose witness.
    pub(crate) fn fetch_and_cache_authorized_pds_device_keys(
        &self,
        target_did: &str,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        let result = self.refresh_authorized_pds_device_keys(target_did);
        if let Ok(ref keys) = result {
            // P0 S4: best-effort firehose witness cross-check during peer verification.
            let pds_map: std::collections::BTreeMap<String, Vec<u8>> = keys
                .iter()
                .map(|k| (k.device_id.clone(), k.signature_public_key.clone()))
                .collect();
            if let Ok(report) = self.cross_check_witness_for_did(target_did, &pds_map) {
                if report.anomalies_detected {
                    if target_did == self.normalized_did {
                        for dev in &report.missing_from_pds_devices {
                            self.notify_unrecognized_own_device(dev, "witness_only");
                        }
                        for dev in &report.divergent_device_keys {
                            self.notify_unrecognized_own_device(dev, "witness_divergent");
                        }
                    } else {
                        self.notify_change(PlatformChangeEvent::PeerIdentityKeyChanged {
                            peer_did: target_did.to_owned(),
                        });
                    }
                }
            }
        }
        result
    }

    /// The authorized devices of `target_did`, reusing a directory verified within
    /// [`super::caches::VERIFIED_DEVICE_DIRECTORY_TTL_MS`] (by any `I4` read, archive or
    /// Circle check) before proving it afresh. For views such as the Devices screen. Entry
    /// verification in `sync()` and group admission use
    /// [`Self::authorized_pds_device_keys_within_window`], which also requires the reused
    /// directory to list the devices they rely on.
    pub(crate) fn authorized_pds_device_keys_reusing_verified_directory(
        &self,
        target_did: &str,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        if let Some(Some((authorized, _))) = self
            .verified_device_directories
            .get(target_did, self.hooks.now_ms())
        {
            if !authorized.is_empty() {
                return Ok(authorized);
            }
        }
        self.refresh_authorized_pds_device_keys(target_did)
    }

    /// The authorized devices of `target_did` for admitting a device to a group: creating a
    /// conversation, fulfilling a leaf recovery and joining from a Welcome. One invitation
    /// asks for the same two or three accounts about nine times across those steps, and each
    /// fresh proof costs seconds, so a directory verified within
    /// [`super::caches::VERIFIED_DEVICE_DIRECTORY_TTL_MS`] is reused. A revocation is
    /// therefore honoured within that window, as on the live-push path.
    ///
    /// `devices` names the devices the caller is about to rely on. A reused directory that
    /// lacks one (enrolled after the directory was proven) is proven afresh instead of
    /// refusing it.
    pub(crate) fn authorized_pds_device_keys_for_admission(
        &self,
        target_did: &str,
        devices: &[&str],
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        self.authorized_pds_device_keys_within_window(target_did, devices)
            .map(|(authorized, _)| authorized)
    }

    /// The authorized devices of `target_did` and whether they came from a directory verified
    /// within [`super::caches::VERIFIED_DEVICE_DIRECTORY_TTL_MS`] instead of a fresh proof.
    /// A reused directory must list every one of `devices`.
    pub(crate) fn authorized_pds_device_keys_within_window(
        &self,
        target_did: &str,
        devices: &[&str],
    ) -> Result<(Vec<AuthorizedPeerDeviceKey>, bool), MLSError> {
        if let Some(Some((authorized, _))) = self
            .verified_device_directories
            .get(target_did, self.hooks.now_ms())
        {
            if !authorized.is_empty()
                && devices
                    .iter()
                    .all(|id| authorized.iter().any(|key| key.device_id == *id))
            {
                return Ok((authorized, true));
            }
        }
        self.fetch_and_cache_authorized_pds_device_keys(target_did)
            .map(|authorized| (authorized, false))
    }

    /// Forget `did`'s reused directory so the next read proves it afresh.
    pub(crate) fn forget_verified_device_directory(&self, did: &str) {
        self.verified_device_directories.invalidate(did);
    }

    /// [`Self::authorized_pds_device_keys_for_admission`] for several accounts at once.
    /// Directories that need a fresh proof are read concurrently; the first failure in
    /// `dids` order is returned.
    pub(crate) fn verify_admission_directories(&self, dids: &[&str]) -> Result<(), MLSError> {
        super::live_sync::prefetch::bounded_parallel_map(
            dids,
            super::live_sync::prefetch::READ_AHEAD_CONCURRENCY,
            |did| {
                self.authorized_pds_device_keys_for_admission(did, &[])
                    .map(|_| ())
            },
        )
        .into_iter()
        .collect()
    }

    /// Forget this account's verified device directory at once, so the next read after an
    /// enrollment or revocation proves the changed directory instead of a cached one.
    pub(crate) fn invalidate_own_device_directory(&self) {
        self.verified_device_directories
            .invalidate(&self.normalized_did);
    }

    /// Mark the start of a change to this account's device directory. The cached directory
    /// is dropped now and again when the guard goes out of scope, on every exit path, so a
    /// read that overlapped the PDS write can never be reused afterwards.
    pub(crate) fn own_device_directory_change(&self) -> OwnDeviceDirectoryChange<'_> {
        self.invalidate_own_device_directory();
        OwnDeviceDirectoryChange(self)
    }

    /// Report an unrecognized own device once per handle session. Every list and directory
    /// read can observe the same device again; the platform raises one security alert for it.
    pub(crate) fn notify_unrecognized_own_device(&self, device_id: &str, status: &str) {
        let first_report = self
            .reported_unrecognized_own_devices
            .lock()
            .map(|mut reported| reported.insert(device_id.to_owned()))
            .unwrap_or(true);
        if first_report {
            self.notify_change(PlatformChangeEvent::UnrecognizedOwnDeviceDetected {
                device_id: device_id.to_owned(),
                status: status.to_owned(),
            });
        }
    }

    /// Prove `target_did`'s directory afresh and store it in the in-memory, persisted and
    /// shared verified-directory caches. A failed read clears all three.
    fn refresh_authorized_pds_device_keys(
        &self,
        target_did: &str,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        let cache_key = format!("authorized_device_keys:{target_did}");
        let result = self.fetch_verified_device_directory(target_did);
        if let Ok(mut guard) = self.cached_pds_device_keys.lock() {
            match &result {
                Ok(keys) => {
                    guard.insert(target_did.to_string(), (self.hooks.now_ms(), keys.clone()));
                }
                Err(_) => {
                    guard.remove(target_did);
                }
            }
        }
        if result.is_err() {
            self.verified_device_directories.invalidate(target_did);
            self.db.write_tx(|tx| {
                tx.delete_account_meta(&cache_key)?;
                tx.delete_account_meta(&verified_device_directory_key(target_did))
            })?;
        }
        result
    }

    fn paginate_pds_list_records(
        &self,
        pds_endpoint: &str,
        target_did: &str,
        collection: &str,
        allow_404_empty: bool,
        mut first_page: Option<PlatformHttpResponse>,
    ) -> Result<Option<Vec<Value>>, MLSError> {
        let mut all_records = Vec::new();
        let mut total_bytes = 0;
        let mut cursor: Option<String> = None;
        let mut seen_cursors = std::collections::BTreeSet::new();
        let base = pds_endpoint.trim_end_matches('/');

        for page_idx in 0..chat_wire::MAX_PDS_LIST_RECORDS_PAGES {
            let resp = match first_page.take() {
                Some(response) => response,
                None => {
                    let path = directory_page_path(target_did, collection, cursor.as_deref());
                    self.transport
                        .get_public(&format!("{base}{path}"), chat_wire::MAX_PDS_LIST_PAGE_BYTES)?
                }
            };
            chat_wire::account_pds_page_bytes(&mut total_bytes, resp.body.len())?;
            if page_idx == 0
                && resp.status == 503
                && collection == "blue.catbird.chat.device"
                && crate::planted::is_planted_bug_active(
                    crate::planted::PlantedBug::P14TofuOnDeviceDirectory503,
                )
            {
                return Ok(None);
            }
            if page_idx == 0 && resp.status == 404 && allow_404_empty {
                return Ok(Some(Vec::new()));
            }
            if resp.status >= 400 {
                return Err(super::live_sync::directories::directory_read_refused(
                    &format!("listRecords({target_did}, {collection})"),
                    resp.status,
                    &resp.body,
                ));
            }
            let (page_records, next_cursor) =
                chat_wire::parse_pds_list_records_page(target_did, collection, &resp.body)?;
            all_records.extend(page_records);
            if all_records.len() > chat_wire::MAX_PDS_LIST_RECORDS_ITEMS {
                return Err(MLSError::Cryptography(format!(
                    "I4 PDS listRecords({target_did}, {collection}) exceeded {} record ceiling",
                    chat_wire::MAX_PDS_LIST_RECORDS_ITEMS
                )));
            }
            match next_cursor {
                None => return Ok(Some(all_records)),
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(MLSError::Cryptography(format!(
                            "I4 PDS listRecords({target_did}, {collection}) repeated pagination cursor"
                        )));
                    }
                    if page_idx + 1 == chat_wire::MAX_PDS_LIST_RECORDS_PAGES {
                        return Err(MLSError::Cryptography(format!(
                            "I4 PDS listRecords({target_did}, {collection}) truncated past {} pages",
                            chat_wire::MAX_PDS_LIST_RECORDS_PAGES
                        )));
                    }
                    cursor = Some(next);
                }
            }
        }
        Ok(Some(all_records))
    }

    fn inline_record_proof(record_entry: &Value) -> Option<&str> {
        record_entry.get("proof").and_then(|p| {
            p.as_str()
                .or_else(|| p.get("$bytes").and_then(Value::as_str))
        })
    }

    fn record_proof_url(pds_endpoint: &str, did: &str, collection: &str, rkey: &str) -> String {
        format!(
            "{}/xrpc/com.atproto.sync.getRecord?did={}&collection={}&rkey={}",
            pds_endpoint.trim_end_matches('/'),
            chat_wire::urlencode_form_component(did),
            chat_wire::urlencode_form_component(collection),
            chat_wire::urlencode_form_component(rkey),
        )
    }

    fn verified_device_record_proof(
        transport: &dyn PlatformTransport,
        pds_endpoint: &str,
        target_did: &str,
        collection: &str,
        rkey: &str,
        record_entry: &Value,
        atproto_key: &petrel_crypto::PublicKey,
        prefetched: Option<Result<PlatformHttpResponse, MLSError>>,
    ) -> Result<(Vec<u8>, cid::Cid, String), MLSError> {
        let expected_uri = format!("at://{target_did}/{collection}/{rkey}");
        let Some(expected_cid) = record_entry["cid"].as_str().filter(|c| !c.is_empty()) else {
            return Err(MLSError::Cryptography(format!(
                "I4 missing record CID for `{expected_uri}`"
            )));
        };
        let Some(record_val) = record_entry.get("value") else {
            return Err(MLSError::Cryptography(format!(
                "I4 missing record value for `{expected_uri}`"
            )));
        };
        let inline_proof = Self::inline_record_proof(record_entry);
        let max_car_bytes = super::deletion_authority::MAX_REVOCATION_PROOF_BYTES;
        let car_bytes = if let Some(b64) = inline_proof {
            if b64.len() > max_car_bytes.saturating_mul(2) {
                return Err(MLSError::Cryptography(format!(
                    "I4 inline CAR proof exceeds {max_car_bytes}-byte ceiling for `{expected_uri}`"
                )));
            }
            STANDARD.decode(b64).map_err(|error| {
                MLSError::Cryptography(format!(
                    "I4 inline CAR proof base64 decode failed for `{expected_uri}`: {error}"
                ))
            })?
        } else {
            let proof_resp = match prefetched {
                Some(answer) => answer?,
                None => transport.get_public(
                    &Self::record_proof_url(pds_endpoint, target_did, collection, rkey),
                    max_car_bytes,
                )?,
            };
            if proof_resp.status >= 400 {
                if matches!(proof_resp.status, 408 | 429) || proof_resp.status >= 500 {
                    return Err(MLSError::Transport {
                        status: Some(proof_resp.status),
                        retryable: true,
                        message: format!(
                            "I4 sync.getRecord({expected_uri}) transient HTTP {}",
                            proof_resp.status
                        ),
                    });
                }
                return Err(MLSError::Cryptography(format!(
                    "I4 sync.getRecord({expected_uri}) failed with HTTP {}",
                    proof_resp.status
                )));
            }
            proof_resp.body
        };
        if car_bytes.is_empty() || car_bytes.len() > max_car_bytes {
            return Err(MLSError::Cryptography(format!(
                "I4 CAR proof for `{expected_uri}` has invalid length {} (limit {max_car_bytes})",
                car_bytes.len()
            )));
        }
        let (_, commit_rev) = crate::repo_proof::verify_car_record_json_match_with_rev(
            &car_bytes,
            target_did,
            collection,
            rkey,
            Some(expected_cid),
            record_val,
            atproto_key,
        )
        .map_err(|error| {
            MLSError::Cryptography(format!("I4 CAR proof failed for `{expected_uri}`: {error}"))
        })?;
        let (root, _) =
            crate::repo_proof::parse_verified_car_v1(&car_bytes).map_err(MLSError::Cryptography)?;
        Ok((car_bytes, root, commit_rev))
    }

    /// Resolve `ADR-009` `blue.catbird.chat.device` records for `target_did`, reusing an in-memory
    /// or `account_meta` snapshot fetched within the last 60s when `actor_dev_id` is already present.
    ///
    /// Used on the 0-RTT live WebSocket push path (`WP-1`) so warm steady-state pushes execute in
    /// zero PDS/DS HTTP round-trips while refreshing device revocations at least every 60s and
    /// immediately on any newly enrolled `actor_dev_id` or full `sync()`. A persisted snapshot is
    /// reused only when its verified-directory digest matches, so it must have been written by
    /// [`Self::verify_device_directory_records`].
    pub(crate) fn fresh_or_fetch_authorized_pds_device_keys(
        &self,
        target_did: &str,
        actor_dev_id: &str,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        const LIVE_PUSH_PDS_KEYS_TTL_MS: i64 = 60_000;
        let now_ms = self.hooks.now_ms();
        if let Ok(guard) = self.cached_pds_device_keys.lock() {
            if let Some((fetched_at_ms, keys)) = guard.get(target_did) {
                if now_ms >= *fetched_at_ms
                    && now_ms.saturating_sub(*fetched_at_ms) < LIVE_PUSH_PDS_KEYS_TTL_MS
                    && keys.iter().any(|k| k.device_id == actor_dev_id)
                {
                    return Ok(keys.clone());
                }
            }
        }
        let cache_key = format!("authorized_device_keys:{target_did}");
        let meta_row: Option<(String, i64, Option<String>)> = self.db.read_tx(|tx| {
            use rusqlite::OptionalExtension as _;
            let row: Option<(String, i64)> = tx
                .conn()
                .prepare_cached(
                    "SELECT value_json, updated_at_ms FROM account_meta WHERE key = ?1;",
                )
                .and_then(|mut s| {
                    s.query_row(rusqlite::params![&cache_key], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .optional()
                })
                .map_err(|e| map_rusqlite_err("read cached pds device keys", &e))?;
            let Some((encoded, updated_at_ms)) = row else {
                return Ok(None);
            };
            let proof = tx.get_account_meta(&verified_device_directory_key(target_did))?;
            Ok(Some((encoded, updated_at_ms, proof)))
        })?;
        if let Some((encoded, updated_at_ms, proof)) = meta_row {
            if now_ms >= updated_at_ms
                && now_ms.saturating_sub(updated_at_ms) < LIVE_PUSH_PDS_KEYS_TTL_MS
                && proof.as_deref() == Some(verified_device_directory_digest(&encoded).as_str())
            {
                if let Ok(keys) = serde_json::from_str::<Vec<AuthorizedPeerDeviceKey>>(&encoded) {
                    if keys.iter().any(|k| k.device_id == actor_dev_id) {
                        if let Ok(mut guard) = self.cached_pds_device_keys.lock() {
                            guard.insert(target_did.to_string(), (updated_at_ms, keys.clone()));
                        }
                        return Ok(keys);
                    }
                }
            }
        }
        self.fetch_and_cache_authorized_pds_device_keys(target_did)
    }

    /// The enrollment proof often includes the whole revocation range. For a larger tree,
    /// fetch exactly the missing evidence under the same signed commit.
    fn device_revocation_inventory(
        transport: &dyn PlatformTransport,
        pds_endpoint: &str,
        did: &str,
        proof: &[u8],
        root: &str,
        rev: &str,
        key: &petrel_crypto::PublicKey,
    ) -> Result<Vec<(String, String)>, MLSError> {
        use crate::repo_proof::{verify_revocation_inventory, RevocationInventory};
        if let Ok(inventory) = verify_revocation_inventory(proof, did, root, rev, key) {
            return Ok(inventory);
        }
        /// Blocks named in one `getBlocks` request; keeps the URL well under common limits.
        const BLOCKS_PER_REQUEST: usize = 32;
        let sync_url = |method: &str, cids: &[String]| {
            let mut url = format!(
                "{}/xrpc/com.atproto.sync.{method}?did={}",
                pds_endpoint.trim_end_matches('/'),
                chat_wire::urlencode_form_component(did)
            );
            for cid in cids {
                url.push_str("&cids=");
                url.push_str(&chat_wire::urlencode_form_component(cid));
            }
            url
        };
        let new_verifier =
            || RevocationInventory::new(did, root, rev, key).map_err(MLSError::Cryptography);
        // The record proof is under the same commit and already holds the signed commit and
        // the tree path next to the revocation range, so only the blocks it lacks are fetched.
        let mut verifier = new_verifier()?;
        let seeded = crate::repo_proof::parse_verified_car_v1(proof)
            .and_then(|(_, blocks)| verifier.offer(blocks));
        if seeded.is_err() {
            verifier = new_verifier()?;
        }
        loop {
            let wanted = verifier.wanted_blocks();
            if wanted.is_empty() {
                break;
            }
            // One request per tree level: every subtree found so far is asked for together.
            let urls: Vec<String> = wanted
                .chunks(BLOCKS_PER_REQUEST)
                .map(|cids| sync_url("getBlocks", cids))
                .collect();
            let mut used = 0;
            for reply in transport.get_public_many(&urls, crate::repo_proof::MAX_CAR_ARCHIVE_BYTES)
            {
                let reply = reply?;
                let unsupported = matches!(reply.status, 404 | 405 | 501)
                    || reply.status == 400
                        && serde_json::from_slice::<Value>(&reply.body)
                            .ok()
                            .is_some_and(|body| {
                                matches!(
                                    body["error"].as_str(),
                                    Some("MethodNotImplemented" | "XRPCNotSupported")
                                )
                            });
                if unsupported {
                    let repo = transport.get_public(
                        &sync_url("getRepo", &[]),
                        crate::repo_proof::MAX_CAR_ARCHIVE_BYTES,
                    )?;
                    if repo.status != 200 {
                        if matches!(repo.status, 408 | 429) || repo.status >= 500 {
                            return Err(MLSError::Transport {
                                status: Some(repo.status),
                                retryable: true,
                                message: format!(
                                    "I4 repository snapshot transient HTTP {}",
                                    repo.status
                                ),
                            });
                        }
                        return Err(MLSError::Cryptography(
                            "I4 repository snapshot unavailable".into(),
                        ));
                    }
                    return verify_revocation_inventory(&repo.body, did, root, rev, key)
                        .map_err(MLSError::Cryptography);
                }
                if reply.status != 200 {
                    if matches!(reply.status, 408 | 429) || reply.status >= 500 {
                        return Err(MLSError::Transport {
                            status: Some(reply.status),
                            retryable: true,
                            message: format!(
                                "I4 revocation inventory transient HTTP {}",
                                reply.status
                            ),
                        });
                    }
                    return Err(MLSError::Cryptography(
                        "I4 revocation inventory incomplete".into(),
                    ));
                }
                used += verifier
                    .ingest_blocks(&reply.body)
                    .map_err(MLSError::Cryptography)?;
            }
            if used == 0 {
                // The PDS answered without any block the walk asked for.
                return Err(MLSError::Cryptography(
                    "I4 revocation inventory incomplete".into(),
                ));
            }
        }
        verifier.finish().map_err(MLSError::Cryptography)
    }

    fn fetch_verified_device_directory(
        &self,
        target_did: &str,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        let resolved = self.resolve_did_document(target_did)?;
        let atproto_key = resolved
            .as_deref()
            .and_then(|bytes| chat_wire::extract_atproto_key_from_did_doc(target_did, bytes))
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "I4 missing #atproto repository signing key in DID document for `{target_did}`"
                ))
            })?;
        let pds_endpoint = self.repo_pds_endpoint(target_did, resolved.as_deref())?;

        let generation = self.verified_device_directories.generation();
        let read = read_settled_device_directory(std::convert::identity, || {
            let (devices, revocations) = directory_first_pages(&self.hooks, target_did, |path| {
                self.transport.get_public(
                    &format!("{}{path}", pds_endpoint.trim_end_matches('/')),
                    chat_wire::MAX_PDS_LIST_PAGE_BYTES,
                )
            });
            let Some(raw_device_records) = self.paginate_pds_list_records(
                &pds_endpoint,
                target_did,
                super::deletion_authority::DEVICE_RECORD_COLLECTION,
                false,
                Some(devices?),
            )?
            else {
                return Ok(DeviceDirectoryRead::Verified(None));
            };
            let raw_revocation_records = self
                .paginate_pds_list_records(
                    &pds_endpoint,
                    target_did,
                    super::deletion_authority::DEVICE_REVOCATION_COLLECTION,
                    false,
                    revocations.transpose()?,
                )?
                .ok_or_else(|| {
                    MLSError::Cryptography("I4 revocation inventory unavailable".into())
                })?;
            Ok(Self::verify_device_directory_records(
                &self.db,
                self.transport.as_ref(),
                self.hooks.now_ms(),
                target_did,
                &pds_endpoint,
                &atproto_key,
                &raw_device_records,
                &raw_revocation_records,
            )?
            .map(Some))
        })?;
        let Some((authorized, retired)) = read else {
            // Available only to the explicit simulation fault.
            return Ok(Vec::new());
        };
        if authorized.is_empty() {
            return Err(MLSError::insufficient_permissions(format!(
                "I4: all blue.catbird.chat.device records on PDS for `{target_did}` are revoked"
            )));
        }
        self.verified_device_directories.insert(
            target_did,
            self.hooks.now_ms(),
            generation,
            Some((authorized.clone(), retired)),
        );
        Ok(authorized)
    }

    /// Verify a consistent signed directory and atomically publish its live and historical
    /// authorization evidence. Historical keys carry the exclusive archive-validity cutoff.
    ///
    /// Every device record must be proven under one repository commit. When the proofs name
    /// different commits nothing is published and the answer is
    /// [`DeviceDirectoryRead::RepositoryMoved`]: call through
    /// [`read_settled_device_directory`], which lists the records again and repeats the read.
    pub(crate) fn verify_device_directory_records(
        db: &crate::storage::MlsAccountDb,
        transport: &dyn PlatformTransport,
        now_ms: i64,
        target_did: &str,
        pds_endpoint: &str,
        atproto_key: &petrel_crypto::PublicKey,
        raw_device_records: &[Value],
        raw_revocation_records: &[Value],
    ) -> Result<DeviceDirectoryRead<(Vec<AuthorizedPeerDeviceKey>, Vec<([u8; 32], u64)>)>, MLSError>
    {
        let cache_key = format!("authorized_device_keys:{target_did}");
        let entries = chat_wire::parse_pds_device_entries(target_did, raw_device_records);
        let mut snapshot: Option<(cid::Cid, String)> = None;
        let mut proven_revocations = BTreeMap::new();
        let mut enrolled_map = BTreeMap::new();
        // Fetch every proof the listing did not carry inline in one batch: one TLS
        // connection instead of one per device record. Verification below still walks
        // the records in order, so the first failure or moved commit decides as before.
        let collection = super::deletion_authority::DEVICE_RECORD_COLLECTION;
        let remote: Vec<usize> = (0..entries.len())
            .filter(|&i| Self::inline_record_proof(&entries[i].2).is_none())
            .collect();
        let urls: Vec<String> = remote
            .iter()
            .map(|&i| Self::record_proof_url(pds_endpoint, target_did, collection, &entries[i].0))
            .collect();
        let mut prefetched: Vec<Option<Result<PlatformHttpResponse, MLSError>>> =
            (0..entries.len()).map(|_| None).collect();
        for (i, answer) in remote.into_iter().zip(
            transport.get_public_many(&urls, super::deletion_authority::MAX_REVOCATION_PROOF_BYTES),
        ) {
            prefetched[i] = Some(answer);
        }
        for ((device_id, pk, record), prefetched) in entries.iter().zip(prefetched) {
            let (car, root, rev) = Self::verified_device_record_proof(
                transport,
                pds_endpoint,
                target_did,
                collection,
                device_id,
                record,
                atproto_key,
                prefetched,
            )?;
            if let Some((expected, _)) = &snapshot {
                if *expected != root {
                    return Ok(DeviceDirectoryRead::RepositoryMoved);
                }
            } else {
                proven_revocations = Self::device_revocation_inventory(
                    transport,
                    pds_endpoint,
                    target_did,
                    &car,
                    &root.to_string(),
                    &rev,
                    atproto_key,
                )?
                .into_iter()
                .collect();
                snapshot = Some((root, rev));
            }
            if enrolled_map.insert(device_id.clone(), pk.clone()).is_some() {
                return Err(MLSError::Cryptography("I4 duplicate device record".into()));
            }
        }
        let (_, revision) = snapshot.ok_or_else(|| {
            MLSError::insufficient_permissions(format!(
                "I4: zero valid blue.catbird.chat.device records on PDS for `{target_did}`"
            ))
        })?;
        let revocation_prefix = format!("at://{target_did}/blue.catbird.chat.deviceRevocation/");
        let mut verified_revocations = Vec::new();
        for rev_entry in raw_revocation_records {
            let rkey = rev_entry["uri"]
                .as_str()
                .and_then(|uri| uri.strip_prefix(&revocation_prefix))
                .ok_or_else(|| MLSError::Cryptography("I4 invalid revocation URI".into()))?;
            let record_val = &rev_entry["value"];
            let (actual_cid, _) = crate::repo_proof::encode_atproto_json_record_dagcbor(record_val)
                .map_err(MLSError::Cryptography)?;
            let actual_cid = actual_cid.to_string();
            if proven_revocations.remove(rkey).as_deref() != Some(actual_cid.as_str())
                || rev_entry["cid"].as_str() != Some(actual_cid.as_str())
            {
                return Err(MLSError::Cryptography(
                    "I4 revocation differs from signed repository inventory".into(),
                ));
            }
            let target_id = chat_wire::verify_pds_device_revocation_record(
                target_did,
                rkey,
                record_val,
                &enrolled_map,
            )?;
            let revoked_at_ms = record_val["createdAt"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|at| at.timestamp_millis())
                .ok_or_else(|| {
                    MLSError::Cryptography("I4 verified revocation has invalid createdAt".into())
                })?;
            // Record the exact revocation timestamp plus, only when the earliest
            // revocation is a self-deletion (`deleteAccountData:<op>`), that specific
            // operation ID. A sibling revocation at or before that timestamp clears the
            // self-op allowance so it always blocks `deleteAccountData`.
            let self_op_id = record_val["actorDeviceId"]
                .as_str()
                .filter(|actor| *actor == target_id.as_str())
                .and_then(|_| record_val["reason"].as_str())
                .and_then(|r| {
                    r.strip_prefix(
                        super::deletion_authority::DELETE_ACCOUNT_DATA_REVOCATION_REASON_PREFIX,
                    )
                })
                .filter(|op| {
                    op.len() == 32
                        && op
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                });
            verified_revocations.push((target_id, revoked_at_ms, self_op_id));
        }
        if !proven_revocations.is_empty() {
            return Err(MLSError::Cryptography(
                "I4 directory omitted a proven device revocation".into(),
            ));
        }
        db.write_tx(|tx| {
            let floor_key = format!("pds_repo_rev_floor:{target_did}");
            if tx.get_account_meta(&floor_key)?.is_some_and(|floor| {
                !crate::repo_proof::is_valid_tid(&floor) || floor.as_str() > revision.as_str()
            }) {
                return Err(MLSError::Cryptography(format!(
                    "I4 repository commit rev rolled back for `{target_did}`"
                )));
            }
            tx.put_account_meta(&floor_key, &revision, now_ms)?;
            let cutoff_key = |device: &str| {
                format!("native.verified_device_archive_cutoff:{target_did}:{device}")
            };
            let cutoff = |raw: i64, self_deleted: bool| {
                let millis = raw.max(1) as u64;
                if self_deleted {
                    super::deletion_authority::self_deletion_archive_revocation_bound_ms(millis)
                } else {
                    millis
                }
            };
            let read_time = |value: &str| {
                value.parse::<i64>().map_err(|_| {
                    MLSError::Cryptography("corrupt retained device revocation".into())
                })
            };
            for (target_id, revoked_at_ms, self_op_id) in verified_revocations {
                let key = super::deletion_authority::verified_device_revocation_key(
                    target_did, &target_id,
                );
                let self_op_key = super::deletion_authority::verified_device_revocation_self_op_key(
                    target_did, &target_id,
                );
                let old_earliest = tx
                    .get_account_meta(&key)?
                    .as_deref()
                    .map(read_time)
                    .transpose()?;
                let existing_self_op = tx.get_account_meta(&self_op_key)?;
                let retained_cutoff = tx
                    .get_account_meta(&cutoff_key(&target_id))?
                    .map(|s| {
                        s.parse::<u64>().map_err(|_| {
                            MLSError::Cryptography("corrupt retained archive cutoff".into())
                        })
                    })
                    .transpose()?
                    .or_else(|| old_earliest.map(|raw| cutoff(raw, existing_self_op.is_some())));
                let current_cutoff = cutoff(revoked_at_ms, self_op_id.is_some());
                let archive_cutoff =
                    retained_cutoff.map_or(current_cutoff, |old| old.min(current_cutoff));
                tx.put_account_meta(&cutoff_key(&target_id), &archive_cutoff.to_string(), now_ms)?;
                let earliest = old_earliest.map_or(revoked_at_ms, |old| old.min(revoked_at_ms));
                tx.put_account_meta(&key, &earliest.to_string(), now_ms)?;
                if let Some(op) = self_op_id {
                    let should_store = old_earliest.is_none()
                        || old_earliest.is_some_and(|old| revoked_at_ms < old)
                        || (old_earliest == Some(revoked_at_ms)
                            && existing_self_op.as_deref() == Some(op));
                    if should_store {
                        tx.put_account_meta(&self_op_key, op, now_ms)?;
                    }
                } else if old_earliest.is_none_or(|old| revoked_at_ms <= old) {
                    tx.delete_account_meta(&self_op_key)?;
                }
            }
            // Archive signatures identify the device key itself. A second enrollment of
            // retired key material must respect the earliest cutoff for those same bytes.
            let retirement_key = |pk: &[u8]| {
                format!(
                    "native.verified_archive_key_cutoff:{target_did}:{}",
                    hex::encode(pk)
                )
            };
            let parse_cutoff = |value: String| {
                value
                    .parse::<u64>()
                    .map_err(|_| MLSError::Cryptography("corrupt retained archive cutoff".into()))
            };
            for (device_id, pk) in &enrolled_map {
                let revoked_key = super::deletion_authority::verified_device_revocation_key(
                    target_did, device_id,
                );
                if let Some(raw) = tx.get_account_meta(&revoked_key)? {
                    let historical_cutoff =
                        if let Some(saved) = tx.get_account_meta(&cutoff_key(device_id))? {
                            saved.parse::<u64>().map_err(|_| {
                                MLSError::Cryptography("corrupt retained archive cutoff".into())
                            })?
                        } else {
                            let self_op_key =
                                super::deletion_authority::verified_device_revocation_self_op_key(
                                    target_did, device_id,
                                );
                            cutoff(
                                read_time(&raw)?,
                                tx.get_account_meta(&self_op_key)?.is_some(),
                            )
                        };
                    let retired = retirement_key(pk);
                    let current = tx
                        .get_account_meta(&retired)?
                        .map(parse_cutoff)
                        .transpose()?
                        .map_or(historical_cutoff, |old| old.min(historical_cutoff));
                    tx.put_account_meta(&retired, &current.to_string(), now_ms)?;
                    super::live_sync::directories::retain_retired_device_key(
                        tx, target_did, device_id, pk, current, now_ms,
                    )?;
                }
            }
            let mut authorized = Vec::new();
            let mut historical = BTreeMap::new();
            for (device_id, signature_public_key) in enrolled_map {
                let retired = retirement_key(&signature_public_key);
                if let Some(end) = tx
                    .get_account_meta(&retired)?
                    .map(parse_cutoff)
                    .transpose()?
                {
                    let pk: [u8; 32] =
                        signature_public_key.as_slice().try_into().map_err(|_| {
                            MLSError::Cryptography("invalid enrolled device key size".into())
                        })?;
                    historical.insert(pk, end);
                } else {
                    authorized.push(AuthorizedPeerDeviceKey {
                        did: target_did.to_string(),
                        device_id,
                        signature_public_key,
                    });
                }
            }
            if authorized.is_empty() {
                tx.delete_account_meta(&cache_key)?;
                tx.delete_account_meta(&verified_device_directory_key(target_did))?;
            } else {
                let encoded = serde_json::to_string(&authorized)?;
                tx.put_account_meta(&cache_key, &encoded, now_ms)?;
                tx.put_account_meta(
                    &verified_device_directory_key(target_did),
                    &verified_device_directory_digest(&encoded),
                    now_ms,
                )?;
            }
            Ok(DeviceDirectoryRead::Verified((
                authorized,
                historical.into_iter().collect(),
            )))
        })
    }

    /// `mls-ds` bootstrap: `enrollDevice`, PDS device + declaration records, request keys and
    /// KeyPackages. Completion is bound to the authoritative generation, canonical device ID and
    /// signer key; a retry after a crash or lost response confirms the exact enrollment because
    /// `enrollDevice` is create-only and request-key revisions must advance by one. The PDS
    /// records are written only once `mls-ds` holds this device under this exact key, so a
    /// device ID registered under another key keeps that key's PDS record.
    pub(crate) fn enroll_device_live(
        &self,
        canonical_device_id: &str,
        pub_key: &[u8],
    ) -> Result<(), MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let key_id = derive_key_id(pub_key);
        let completion = self.db.read_tx(|tx| {
            Ok((
                tx.get_account_meta("auth_generation")?,
                tx.get_account_meta("enrolled_device_id")?,
                tx.get_account_meta("enrolled_signer_key_id")?,
                tx.get_account_meta("scoped_identity")?,
                tx.get_account_meta("enrolled_signer_json")?,
                tx.get_account_meta("enrollment_status")?,
            ))
        })?;
        let was_pending_approval = completion.5.as_deref() == Some("pending_approval");
        let was_unregistered = completion.5.as_deref() == Some("unregistered");
        if let (
            Some(auth_generation),
            bound_device,
            bound_key,
            scoped_identity,
            signer_json,
            enrollment_status,
        ) = completion
        {
            let expected_identity = format!("{}#{canonical_device_id}", self.normalized_did);
            let device_matches = bound_device.as_deref() == Some(canonical_device_id)
                || (bound_device.is_none()
                    && scoped_identity.as_deref() == Some(expected_identity.as_str()));
            if !device_matches
                || bound_key
                    .as_deref()
                    .is_some_and(|bound| bound != key_id.as_str())
            {
                return Err(MLSError::EnrollmentDeviceIdentityMismatch);
            }
            if bound_key.as_deref() == Some(key_id.as_str())
                && !matches!(
                    enrollment_status.as_deref(),
                    Some("pending_approval" | "unregistered")
                )
            {
                return Ok(());
            }
            if bound_key.is_none() {
                // Migrate a legacy completion marker only after the DS confirms this exact signer and
                // device. An account-wide generation alone is never an enrollment identity.
                let signer: SignatureKeyPair = serde_json::from_str(
                    signer_json
                        .as_deref()
                        .ok_or_else(|| MLSError::InvalidState("signer missing".into()))?,
                )
                .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))?;
                if signer.public() != pub_key {
                    return Err(MLSError::InvalidState(
                        "EnrollmentSignerIdentityMismatch".into(),
                    ));
                }
                let own = self.own_enrolled_device(canonical_device_id, &signer)?;
                if own
                    .pointer("/device/authGeneration")
                    .or_else(|| own.get("authGeneration"))
                    .and_then(Value::as_i64)
                    != auth_generation.parse::<i64>().ok()
                {
                    return Err(MLSError::EnrollmentDeviceIdentityMismatch);
                }
                self.db.write_tx(|tx| {
                    tx.put_account_meta(
                        "enrolled_device_id",
                        canonical_device_id,
                        self.hooks.now_ms(),
                    )?;
                    tx.put_account_meta("enrolled_signer_key_id", &key_id, self.hooks.now_ms())
                })?;
                return Ok(());
            }
        }
        if was_unregistered {
            self.require_device_not_revoked_before_reenrollment(canonical_device_id, pub_key)?;
        }
        // 1. Build 2 X-Wing KeyPackages in `write_tx` (`MlsMessageOut` framing, sorted by hash_ref).
        let now_secs = self.hooks.now_secs();
        let (signer, key_packages_json) = self.db.write_tx(|tx| {
            let signer_json = tx
                .get_account_meta("enrolled_signer_json")?
                .ok_or_else(|| MLSError::InvalidState("signer missing".to_string()))?;
            let signer: SignatureKeyPair = serde_json::from_str(&signer_json)
                .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))?;
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let scoped_id = format!("{}#{}", self.normalized_did, canonical_device_id);
            let cred_with_key = CredentialWithKey {
                credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                signature_key: signer.public().into(),
            };
            let own_partridge_ext = self.own_partridge_leaf_ext_for_emission(tx)?;
            let mut items: Vec<(Vec<u8>, Value)> = Vec::with_capacity(2);
            for _ in 0..2 {
                let kp_bundle = super::partridge_leaf_ext::apply_partridge_leaf_ext_to_kp_builder(
                    KeyPackage::builder().key_package_lifetime(Lifetime::init(
                        now_secs.saturating_sub(60),
                        now_secs + ORDINARY_KP_LIFETIME_SECS,
                    )),
                    own_partridge_ext.as_ref(),
                )?
                .build(CIPHERSUITE, &provider, &signer, cred_with_key.clone())
                .map_err(|e| MLSError::Cryptography(format!("build enroll KP: {e:?}")))?;
                let kp_bytes = MlsMessageOut::from(kp_bundle.key_package().clone())
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize enroll KP: {e:?}")))?;
                let kp_ref = kp_bundle
                    .key_package()
                    .hash_ref(provider.crypto())
                    .map_err(|e| MLSError::Cryptography(format!("hash_ref: {e:?}")))?
                    .as_slice()
                    .to_vec();
                let sha_b64 = STANDARD.encode(Sha256::digest(&kp_bytes));
                let entry = json!({
                    "framing": "mlsMessage",
                    "contentType": "keyPackage",
                    "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                    "sha256": sha_b64,
                    "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                });
                items.push((kp_ref, entry));
            }
            items.sort_by(|a, b| a.0.cmp(&b.0));
            let kps: Vec<Value> = items.into_iter().map(|(_, v)| v).collect();
            Ok((signer, kps))
        })?;

        // The Devices screen labels siblings that were already part of the account before this
        // device joined it. Taken before this device's own records exist; best effort.
        self.snapshot_own_directory_before_enrollment(canonical_device_id);

        let idem = self.hooks.uuid_v4().to_string();
        let enroll_body = json!({
            "$type": "blue.catbird.chat.defs#deviceEnrollmentBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-ENROLL\0",
            "actorDid": self.normalized_did,
            "deviceId": canonical_device_id,
            "deviceName": "Catbird",
            "keyId": key_id,
            "signaturePublicKey": { "$bytes": STANDARD.encode(pub_key) },
            "expectedAuthGeneration": 0,
            "capability": {
                "protocolVersion": "1",
                "mlsVersion": "1.0",
                "cipherSuite": crate::CLEAN_CHAT_CIPHERSUITE_NAME,
                "credentialType": "basic",
                "addByValue": "supported",
                "updatePath": "supported",
                "removeByValue": "supported",
                "ratchetTreeGroupInfo": "supported",
                "externalPubGroupInfo": "presentButExternalCommitsForbidden",
                "applicationFrameProfile": "dagCborApplication1",
                "controlProfile": "publicGroup1",
                "attachmentProfile": "aes256GcmBlob1",
                "metadataProfile": "exporterAes256Gcm1",
                "typingProfile": "signedClearEphemeral1"
            },
            "keyPackages": key_packages_json,
            "idempotencyKey": idem,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });

        // 2. `enrollDevice`, or adopt the enrollment a lost response left behind.
        let (enroll_resp, request_keys_published) = match self.submit_signed_chat_op(
            canonical_device_id,
            None,
            CanonicalOperation::EnrollDevice,
            &enroll_body,
            &signer,
        ) {
            Ok(resp) => (resp, false),
            // An earlier attempt registered this device, but its response was lost (or it was
            // previously `pending_approval` and is now completing post-approval setup).
            Err(MLSError::InvalidState(code)) if code == "DeviceAlreadyExists" => {
                let own = self.adopt_existing_enrollment(canonical_device_id, &signer)?;
                let published = own.get("directRequestKeyPool").is_some();
                (own, published)
            }
            Err(e) => return Err(e),
        };
        // The key check precedes every PDS write: a fresh answer or an adopted enrollment
        // naming another device, key or generation leaves both PDS records untouched.
        let (auth_generation, enrolled_status) = {
            let dev_view = enroll_resp.get("device").unwrap_or(&enroll_resp);
            let status_str = dev_view["status"].as_str().unwrap_or("");
            let matches_identity = dev_view["deviceId"].as_str() == Some(canonical_device_id)
                && dev_view["keyId"].as_str() == Some(key_id.as_str())
                && chat_wire::json_bytes(&dev_view["signaturePublicKey"])
                    .ok()
                    .as_deref()
                    == Some(pub_key)
                && matches!(status_str, "active" | "pending_approval");
            let gen_opt = dev_view["authGeneration"].as_i64().filter(|g| *g >= 1);
            match (matches_identity, gen_opt) {
                (true, Some(g)) => (g, status_str.to_owned()),
                _ => return Err(MLSError::EnrollmentDeviceIdentityMismatch),
            }
        };
        let is_pending_approval = enrolled_status == "pending_approval";

        // 3. Publish ADR-009 PDS `blue.catbird.chat.device/{device_id}` + `blue.catbird.chat.declaration/self`
        //    via `com.atproto.repo.createRecord`. They are created, never overwritten: an existing
        //    record must already match, because peers pin and verify device history.
        let dev_record_body = chat_wire::build_pds_device_put_record_body_at(
            &self.normalized_did,
            canonical_device_id,
            pub_key,
            &self.hooks.now_rfc3339_millis(),
        )?;
        self.publish_pds_record_create_only(
            "blue.catbird.chat.device",
            canonical_device_id,
            dev_record_body,
            |existing_val| chat_wire::pds_device_record_matches(existing_val, pub_key),
        )?;

        let decl_body = chat_wire::build_pds_chat_declaration_put_record_body_at(
            &self.normalized_did,
            &self.config.home_ds_did,
            &self.hooks.now_rfc3339_millis(),
        )?;
        // Create-only, like the device record: the session's OAuth scope grants no update.
        // An existing declaration naming this home DS is success; one naming another DS is a
        // conflict this device cannot resolve on its own.
        let home_ds_did = self.config.home_ds_did.clone();
        self.publish_pds_record_create_only(
            super::declaration_proof::DECLARATION_COLLECTION,
            "self",
            decl_body,
            |existing_val| chat_wire::pds_chat_declaration_matches(existing_val, &home_ds_did),
        )?;

        // 4. Generate + publish the C33 DirectRequestKeyPublication once the device is active and
        //    the DS does not yet hold it (real `mls-ds` rejects `pending_approval` callers with
        //    `400 PreparationConflict`).
        let now_ms = self.hooks.now_ms();
        if !request_keys_published && !is_pending_approval {
            self.publish_request_keys(
                canonical_device_id,
                &signer,
                auth_generation,
                1,
                INITIAL_ENROLLMENT_REQUEST_KEY_COUNT,
                now_secs,
            )?;
        }

        let enroll_available_kps = enroll_resp
            .pointer("/device/availablePackageCount")
            .or_else(|| enroll_resp.get("availablePackageCount"))
            .and_then(Value::as_u64);

        // 5. Persist the authoritative completion binding atomically. The generation, exact
        // canonical device, and signer key must all match before a future call is a local no-op.
        self.db.write_tx(|tx| {
            tx.put_account_meta("auth_generation", &auth_generation.to_string(), now_ms)?;
            tx.put_account_meta("enrolled_device_id", canonical_device_id, now_ms)?;
            if is_pending_approval {
                tx.put_account_meta("enrollment_status", "pending_approval", now_ms)?;
            } else if was_pending_approval || was_unregistered {
                tx.delete_account_meta("enrollment_status")?;
            }
            if let Some(count) = enroll_available_kps {
                tx.put_account_meta(KEY_PACKAGE_KNOWN_AVAILABLE_META, &count.to_string(), now_ms)?;
                tx.put_account_meta(KEY_PACKAGE_LAST_CHECKED_META, &now_ms.to_string(), now_ms)?;
            }
            tx.put_account_meta("enrolled_signer_key_id", &key_id, now_ms)
        })?;
        if !is_pending_approval {
            self.replenish_key_packages(INITIAL_ENROLLMENT_KEY_PACKAGE_REPLENISH_COUNT)?;
        }
        Ok(())
    }

    /// Record that `mls-ds` explicitly reported `DeviceNotRegistered` for this locally enrolled
    /// device so the next `enroll_device` call re-registers it instead of taking the local no-op.
    pub(super) fn mark_device_unregistered_if_applicable(&self, error: &MLSError) {
        if !matches!(error, MLSError::DeviceNotRegistered { .. }) {
            return;
        }
        let now_ms = self.hooks.now_ms();
        let _ = self.db.write_tx(|tx| {
            let has_local_enrollment = tx.get_account_meta("enrolled_device_id")?.is_some()
                || tx.get_account_meta("auth_generation")?.is_some();
            if has_local_enrollment {
                tx.put_account_meta("enrollment_status", "unregistered", now_ms)?;
            }
            Ok(())
        });
    }

    /// Guard automatic re-enrollment of a device that `mls-ds` reported `DeviceNotRegistered`:
    /// never resurrect a device that was legitimately revoked locally or on the account's PDS.
    fn require_device_not_revoked_before_reenrollment(
        &self,
        canonical_device_id: &str,
        pub_key: &[u8],
    ) -> Result<(), MLSError> {
        let revoked_key = super::deletion_authority::verified_device_revocation_key(
            &self.normalized_did,
            canonical_device_id,
        );
        if self
            .db
            .read_tx(|tx| tx.get_account_meta(&revoked_key))?
            .is_some()
        {
            return Err(MLSError::DeviceRevoked {
                reason: "DeviceRevoked".into(),
            });
        }
        let get_url = format!(
            "{}/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
            self.pds_base(),
            chat_wire::urlencode_form_component(&self.normalized_did),
            chat_wire::urlencode_form_component("blue.catbird.chat.deviceRevocation"),
            chat_wire::urlencode_form_component(canonical_device_id),
        );
        if let Ok(resp) = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".to_string(),
            url: get_url,
            headers: Vec::new(),
            body: None,
        }) {
            if resp.status == 200 {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&resp.body) {
                    if let Some(record_val) = parsed.get("value") {
                        let mut own_only = BTreeMap::new();
                        own_only.insert(canonical_device_id.to_owned(), pub_key.to_vec());
                        if chat_wire::verify_pds_device_revocation_record(
                            &self.normalized_did,
                            canonical_device_id,
                            record_val,
                            &own_only,
                        )
                        .is_ok()
                        {
                            return Err(MLSError::DeviceRevoked {
                                reason: "DeviceRevoked".into(),
                            });
                        }
                        if self
                            .fetch_and_cache_authorized_pds_device_keys(&self.normalized_did)
                            .is_ok()
                            && self
                                .db
                                .read_tx(|tx| tx.get_account_meta(&revoked_key))?
                                .is_some()
                        {
                            return Err(MLSError::DeviceRevoked {
                                reason: "DeviceRevoked".into(),
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn publish_pds_record_create_only(
        &self,
        collection: &str,
        rkey: &str,
        create_body: Vec<u8>,
        matches_expected: impl FnOnce(&Value) -> bool,
    ) -> Result<(), MLSError> {
        let create_url = format!("{}/xrpc/com.atproto.repo.createRecord", self.pds_base());
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "POST".to_string(),
            url: create_url.clone(),
            headers: vec![PlatformHttpHeader {
                name: "Content-Type".to_string(),
                value: "application/json".to_string(),
            }],
            body: Some(create_body),
        })?;
        if (200..300).contains(&resp.status) {
            return Ok(());
        }
        if create_refusal_may_mean_record_exists(resp.status) {
            let get_url = format!(
                "{}/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
                self.pds_base(),
                chat_wire::urlencode_form_component(&self.normalized_did),
                chat_wire::urlencode_form_component(collection),
                chat_wire::urlencode_form_component(rkey),
            );
            let get_resp = self.transport.execute_http(PlatformHttpRequest {
                method: "GET".to_string(),
                url: get_url,
                headers: Vec::new(),
                body: None,
            })?;
            if get_resp.status == 200 {
                let parsed: Value = serde_json::from_slice(&get_resp.body).map_err(|e| {
                    MLSError::Cryptography(format!(
                        "parse existing PDS {collection}/{rkey} getRecord JSON: {e}"
                    ))
                })?;
                let expected_uri = format!("at://{}/{collection}/{rkey}", self.normalized_did);
                if let Some(uri) = parsed.get("uri").and_then(Value::as_str) {
                    if uri != expected_uri {
                        return Err(MLSError::Cryptography(format!(
                            "PDS getRecord({collection}/{rkey}) returned mismatched URI `{uri}`"
                        )));
                    }
                }
                let Some(existing_val) = parsed.get("value") else {
                    return Err(MLSError::Cryptography(format!(
                        "PDS getRecord({collection}/{rkey}) missing record value"
                    )));
                };
                if matches_expected(existing_val) {
                    return Ok(());
                }
                return Err(MLSError::InvalidState(format!(
                    "EnrollmentPdsRecordConflict:{collection}/{rkey}"
                )));
            }
        }
        Err(chat_response_error(
            format_args!("POST {create_url}"),
            &resp,
        ))
    }

    /// Whether this device's latest DS enrollment recorded `status == "pending_approval"`.
    pub fn is_device_pending_approval(&self) -> Result<bool, MLSError> {
        Ok(self
            .db
            .read_tx(|tx| tx.get_account_meta("enrollment_status"))?
            .as_deref()
            == Some("pending_approval"))
    }

    /// Approve a sibling `pending_approval` device on `mls-ds` from an active enrolled device,
    /// signing `CATBIRD-CHAT-DEVICE-APPROVE\0` (`blue.catbird.chat.approveDevice`).
    ///
    /// Resolves the target device's `signaturePublicKey` and `authGeneration` via `getOwnDevices`
    /// and cross-checks against the account's PDS `blue.catbird.chat.device/{target_device_id}`
    /// record (including CARv1 repo proof when `#atproto` is published) before signing.
    pub fn approve_device(&self, target_device_id: &str) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let target_uuid = uuid_v4(target_device_id, "target_device_id")?;
        let canonical_target = target_uuid.hyphenated().to_string();
        let actor_dev_id = self.live_device_id()?;
        if canonical_target == actor_dev_id {
            return Err(MLSError::invalid_input(
                "cannot self-approve the current device",
            ));
        }
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let own_devices = self.query_signed_chat_ds(
            "blue.catbird.chat.getOwnDevices",
            &[("actorDeviceId", &actor_dev_id), ("limit", "100")],
            &actor_dev_id,
            &signer,
        )?;
        let items = own_devices
            .get("items")
            .and_then(Value::as_array)
            .ok_or_else(|| MLSError::Internal("getOwnDevices missing items array".into()))?;
        let target_item = items
            .iter()
            .find(|item| {
                item.pointer("/device/deviceId")
                    .or_else(|| item.get("deviceId"))
                    .and_then(Value::as_str)
                    == Some(canonical_target.as_str())
            })
            .ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "target device {canonical_target} not found in getOwnDevices"
                ))
            })?;
        let dev_view = target_item.get("device").unwrap_or(target_item);
        let ds_pub_key = chat_wire::json_bytes(&dev_view["signaturePublicKey"])?;
        let target_auth_gen = dev_view["authGeneration"]
            .as_i64()
            .filter(|g| *g >= 1)
            .ok_or_else(|| {
                MLSError::Cryptography("target device missing valid authGeneration".into())
            })?;

        // Cross-verify against PDS `blue.catbird.chat.device` (enforcing CARv1 repo proof if `#atproto` is present).
        let authorized_pds =
            self.fetch_and_cache_authorized_pds_device_keys(&self.normalized_did)?;
        let pds_match = authorized_pds
            .iter()
            .find(|k| k.device_id == canonical_target)
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "target device {canonical_target} missing verified PDS blue.catbird.chat.device record"
                ))
            })?;
        if pds_match.signature_public_key != ds_pub_key {
            return Err(MLSError::Cryptography(format!(
                "target device {canonical_target} signaturePublicKey mismatch between mls-ds and PDS"
            )));
        }

        // A sibling the home DS already holds as active and verified (for example the device
        // that was in use before this one was restored with the recovery code) cannot be
        // approved again: `mls-ds` answers `TargetAlreadyActive`. Confirming it is then a
        // decision of this device alone, made on the same DS/PDS key match: record the
        // recognition and the sibling certificate exactly as an approval would.
        if dev_view["status"].as_str() == Some("active")
            && dev_view["verificationTier"].as_str() == Some("verified")
        {
            return self.record_confirmed_sibling(
                &signer,
                &actor_dev_id,
                &canonical_target,
                &ds_pub_key,
                target_auth_gen,
            );
        }

        self.approve_device_with_key(&canonical_target, &ds_pub_key, target_auth_gen)
    }

    /// Sign and submit `blue.catbird.chat.approveDevice` (`CATBIRD-CHAT-DEVICE-APPROVE\0`)
    /// binding the exact `(target_device_id, target_signature_public_key, target_auth_generation)`.
    pub fn approve_device_with_key(
        &self,
        target_device_id: &str,
        target_signature_public_key: &[u8],
        target_auth_generation: i64,
    ) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let target_uuid = uuid_v4(target_device_id, "target_device_id")?;
        let canonical_target = target_uuid.hyphenated().to_string();
        if target_signature_public_key.len() != 32 {
            return Err(MLSError::invalid_input(
                "target_signature_public_key must be a 32-byte Ed25519 key",
            ));
        }
        if target_auth_generation < 1 {
            return Err(MLSError::invalid_input(
                "target_auth_generation must be >= 1",
            ));
        }
        let actor_dev_id = self.live_device_id()?;
        if canonical_target == actor_dev_id {
            return Err(MLSError::invalid_input(
                "cannot self-approve the current device",
            ));
        }
        let (signer, actor_auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let body = json!({
            "$type": "blue.catbird.chat.defs#deviceApprovalBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-APPROVE\0",
            "actorDid": self.normalized_did,
            "actorDeviceId": actor_dev_id,
            "authGeneration": actor_auth_gen,
            "keyId": derive_key_id(signer.public()),
            "targetDeviceId": canonical_target,
            "targetKeyId": derive_key_id(target_signature_public_key),
            "targetAuthGeneration": target_auth_generation,
            "targetSignaturePublicKey": { "$bytes": STANDARD.encode(target_signature_public_key) },
            "idempotencyKey": self.hooks.uuid_v4().to_string(),
            "signedAt": self.hooks.now_rfc3339_millis(),
        });
        let confirmation = self.submit_signed_chat_op(
            &actor_dev_id,
            Some(actor_auth_gen),
            CanonicalOperation::ApproveDevice,
            &body,
            &signer,
        )?;
        // Bind the acknowledgement to the signed target before recording trust.
        let device = &confirmation["device"];
        if device["deviceId"] != canonical_target
            || device["status"] != "active"
            || device["authGeneration"] != target_auth_generation
            || device["keyId"] != body["targetKeyId"]
            || chat_wire::json_bytes(&device["signaturePublicKey"])? != target_signature_public_key
        {
            return Err(MLSError::InvalidState(
                "Sibling approval not confirmed".into(),
            ));
        }
        self.record_confirmed_sibling(
            &signer,
            &actor_dev_id,
            &canonical_target,
            target_signature_public_key,
            target_auth_generation,
        )
    }

    // Called only after the DS accepts approval or an explicit confirmation matches
    // the active, verified DS device against its PDS record. Persist both facts atomically.
    fn record_confirmed_sibling(
        &self,
        signer: &SignatureKeyPair,
        actor_dev_id: &str,
        canonical_target: &str,
        target_signature_public_key: &[u8],
        target_auth_generation: i64,
    ) -> Result<(), MLSError> {
        let target_pk_arr: [u8; 32] = target_signature_public_key
            .try_into()
            .map_err(|_| MLSError::invalid_input("target_signature_public_key must be 32 bytes"))?;
        let sibling_proof = chat_wire::build_sibling_leaf_approval(
            signer,
            actor_dev_id,
            &self.normalized_did,
            canonical_target,
            &target_pk_arr,
            target_auth_generation,
            &self.hooks.now_rfc3339_millis(),
        )?;
        let sibling_proof_json = serde_json::to_string(&sibling_proof)
            .map_err(|e| MLSError::Internal(format!("serialize siblingLeafApproval: {e}")))?;
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            tx.put_account_meta(
                &format!("recognized_own_device:{canonical_target}"),
                &hex::encode(target_signature_public_key),
                now_ms,
            )?;
            tx.put_account_meta(
                &chat_wire::sibling_approval_issued_key(canonical_target),
                &sibling_proof_json,
                now_ms,
            )
        })?;
        Ok(())
    }

    /// Sign and return a canonical `blue.catbird.chat.defs#siblingLeafApproval` JSON
    /// certificate (`P0 S2b`) for `target_device_id` (used in QR pairing handoffs and
    /// out-of-band approval delivery). This caches the certificate without recognizing
    /// the sibling. Delivery and server approval may still fail or be cancelled.
    pub fn sign_sibling_leaf_approval(
        &self,
        target_device_id: &str,
        target_signature_public_key: &[u8],
        target_auth_generation: i64,
    ) -> Result<String, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let target_uuid = uuid_v4(target_device_id, "target_device_id")?;
        let canonical_target = target_uuid.hyphenated().to_string();
        let target_pk: [u8; 32] = target_signature_public_key.try_into().map_err(|_| {
            MLSError::invalid_input("target_signature_public_key must be a 32-byte Ed25519 key")
        })?;
        let actor_dev_id = self.live_device_id()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let proof = chat_wire::build_sibling_leaf_approval(
            &signer,
            &actor_dev_id,
            &self.normalized_did,
            &canonical_target,
            &target_pk,
            target_auth_generation,
            &self.hooks.now_rfc3339_millis(),
        )?;
        let encoded = serde_json::to_string(&proof)
            .map_err(|e| MLSError::Internal(format!("serialize siblingLeafApproval: {e}")))?;
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::sibling_approval_issued_key(&canonical_target),
                &encoded,
                now_ms,
            )?;
            Ok(())
        })?;
        Ok(encoded)
    }

    /// Read the most recently issued `#siblingLeafApproval` JSON certificate signed by this
    /// device for `target_device_id`. Its presence alone does not confirm approval.
    pub fn issued_sibling_leaf_approval(
        &self,
        target_device_id: &str,
    ) -> Result<Option<String>, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let canonical_target = uuid_v4(target_device_id, "target_device_id")?
            .hyphenated()
            .to_string();
        self.db.read_tx(|tx| {
            tx.get_account_meta(&chat_wire::sibling_approval_issued_key(&canonical_target))
        })
    }

    /// Persist a `blue.catbird.chat.defs#siblingLeafApproval` or `#recoveryChainProof` JSON
    /// certificate in SQLCipher so this device automatically attaches it as `admissionProof`
    /// on outgoing `requestLeafRecovery` (`recoveryKind = "add"`) calls (`P0 S2b`).
    pub fn store_own_admission_proof(&self, proof_json: &str) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let parsed: Value = serde_json::from_str(proof_json)
            .map_err(|e| MLSError::invalid_input(format!("invalid admissionProof JSON: {e}")))?;
        let ty = parsed.get("$type").and_then(Value::as_str);
        if !matches!(
            ty,
            Some(
                "blue.catbird.chat.defs#siblingLeafApproval"
                    | "blue.catbird.chat.defs#recoveryChainProof"
            )
        ) {
            return Err(MLSError::invalid_input(
                "admissionProof $type must be siblingLeafApproval or recoveryChainProof",
            ));
        }
        let canonical = serde_json::to_string(&parsed)
            .map_err(|e| MLSError::Internal(format!("serialize admissionProof: {e}")))?;
        self.db.write_tx(|tx| {
            tx.put_account_meta(
                chat_wire::OWN_ADMISSION_PROOF_META_KEY,
                &canonical,
                self.hooks.now_ms(),
            )
        })
    }

    /// Adopt the enrollment an earlier attempt left on `mls-ds`, or prove that `mls-ds` holds
    /// this device ID under another key.
    ///
    /// `EnrollmentDeviceIdentityMismatch` makes the app discard this device's local identity,
    /// so it is reported, and the uncommitted local enrollment rolled back, only on evidence:
    /// two freshly signed reads are both refused as a signature or key failure, and the
    /// account's verified PDS record for this device ID does not carry this key. That record
    /// is written only once `mls-ds` holds the device under a key, so a record carrying this
    /// key proves the refusals have another cause. A session, scope, gateway or transport
    /// failure, a refusal that does not repeat, and an unreadable PDS all return the original
    /// error unchanged, leaving local state intact for a retry.
    fn adopt_existing_enrollment(
        &self,
        canonical_device_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        let first = match self.own_enrolled_device(canonical_device_id, signer) {
            Ok(own) => return Ok(own),
            Err(error) if is_device_key_rejection(&error) => error,
            Err(error) => return Err(error),
        };
        // A second read is signed at a later instant, so it cannot be refused as a replay.
        match self.own_enrolled_device(canonical_device_id, signer) {
            Ok(own) => return Ok(own),
            Err(error) if is_device_key_rejection(&error) => {}
            Err(error) => return Err(error),
        }
        match self.pds_lists_own_device_under_key(canonical_device_id, signer.public()) {
            Ok(false) => {}
            Ok(true) | Err(_) => return Err(first),
        }
        self.rollback_uncommitted_enrollment_meta()?;
        Err(MLSError::EnrollmentDeviceIdentityMismatch)
    }

    /// Whether this account's PDS lists a `blue.catbird.chat.device` record for `device_id`
    /// carrying `public_key`. `Ok(false)` means the listing was read and holds no such record;
    /// an unreadable PDS is an error, never `false`.
    ///
    /// The listing is read without a repository proof on purpose. It only ever withholds a
    /// mismatch verdict, so a forged record cannot cause a local identity to be discarded.
    fn pds_lists_own_device_under_key(
        &self,
        device_id: &str,
        public_key: &[u8],
    ) -> Result<bool, MLSError> {
        let did = self.normalized_did.as_str();
        let resolved = self.resolve_did_document(did)?;
        let pds_endpoint = self.repo_pds_endpoint(did, resolved.as_deref())?;
        let records = self
            .paginate_pds_list_records(&pds_endpoint, did, "blue.catbird.chat.device", true, None)?
            .unwrap_or_default();
        Ok(chat_wire::parse_pds_device_entries(did, &records)
            .iter()
            .any(|(listed_id, listed_key, _)| {
                listed_id == device_id && listed_key.as_slice() == public_key
            }))
    }

    fn rollback_uncommitted_enrollment_meta(&self) -> Result<(), MLSError> {
        self.db.write_tx(|tx| {
            if tx.get_account_meta("enrolled_device_id")?.is_some() {
                return Ok(());
            }
            tx.delete_account_meta("enrolled_signer_json")?;
            tx.delete_account_meta("scoped_identity")?;
            tx.delete_account_meta(&format!("authorized_device_keys:{}", self.normalized_did))?;
            Ok(())
        })
    }

    /// Publish `count` fresh direct-request keys as `revision`. Their private halves are stored
    /// before the DS can hand any of them out.
    pub(super) fn publish_request_keys(
        &self,
        canonical_device_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        revision: i64,
        count: u32,
        now_secs: u64,
    ) -> Result<(), MLSError> {
        let exact_request = self.db.write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let own_partridge_ext = self.own_partridge_leaf_ext_for_emission(tx)?;
            let (raw_pub_rec, _) = build_request_key_publication_with_partridge_ext(
                &provider,
                signer,
                &DirectRequestKeyPublicationInput {
                    actor_did: self.normalized_did.clone(),
                    actor_device_id: canonical_device_id.to_string(),
                    auth_generation,
                    revision,
                    enabled: true,
                    count,
                },
                now_secs as i64,
                own_partridge_ext.as_ref(),
            )?;
            let parsed_rec: DirectRequestKeyPublication = serde_json::from_slice(&raw_pub_rec)
                .map_err(|e| {
                    MLSError::Internal(format!("parse DirectRequestKeyPublication: {e}"))
                })?;
            Ok(parsed_rec.exact_request)
        })?;
        let url = format!(
            "{}/xrpc/blue.catbird.chat.publishDirectRequestKeys",
            self.ds_base()
        );
        self.execute_json_post(url, exact_request)?;
        Ok(())
    }

    /// The DS's enrollment of this device under `signer` (`active` or `pending_approval`).
    /// The DS also verifies this signed read against the device's registered key.
    pub(super) fn own_enrolled_device(
        &self,
        canonical_device_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        let expected_key_id = derive_key_id(signer.public());
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        for _ in 0..1024 {
            let mut params = vec![("actorDeviceId", canonical_device_id), ("limit", "100")];
            if let Some(cursor) = &cursor {
                params.push(("pageCursor", cursor));
            }
            let devices = self.query_signed_chat_ds(
                "blue.catbird.chat.getOwnDevices",
                &params,
                canonical_device_id,
                signer,
            )?;
            let items = devices["items"].as_array().ok_or_else(|| {
                MLSError::InvalidState("Device inventory is missing its items".into())
            })?;
            if let Some(item) = items.iter().find(|item| {
                let dev = item.get("device").unwrap_or(item);
                dev["deviceId"].as_str() == Some(canonical_device_id)
                    && dev["keyId"].as_str() == Some(expected_key_id.as_str())
                    && chat_wire::json_bytes(&dev["signaturePublicKey"])
                        .ok()
                        .as_deref()
                        == Some(signer.public())
                    && matches!(dev["status"].as_str(), Some("active" | "pending_approval"))
            }) {
                return Ok(item.clone());
            }
            if devices["hasMore"].as_bool() != Some(true) {
                return Err(MLSError::InvalidState(format!(
                    "DeviceAlreadyExists: mls-ds holds no matching signer for device {canonical_device_id}"
                )));
            }
            let next = devices["nextPageCursor"]
                .as_str()
                .filter(|v| !v.is_empty() && v.len() <= 512 && seen.insert((*v).to_owned()))
                .ok_or_else(|| MLSError::InvalidState("Invalid device inventory cursor".into()))?;
            cursor = Some(next.to_owned());
        }
        Err(MLSError::InvalidState(
            "Device inventory exceeded the pagination limit".into(),
        ))
    }

    /// Read the delivery service's available key-package count for this enrolled device.
    pub fn available_key_package_count(&self) -> Result<u64, MLSError> {
        let device = self.live_device_id()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let item = self.own_enrolled_device(&device, &signer)?;
        let count = item.get("device").unwrap_or(&item)["availablePackageCount"]
            .as_u64()
            .ok_or_else(|| MLSError::InvalidState("Invalid available key-package count".into()))?;
        self.record_known_available_key_packages(count);
        Ok(count)
    }

    pub(super) fn record_known_available_key_packages(&self, count: u64) {
        let now_ms = self.hooks.now_ms();
        let _ = self.db.write_tx(|tx| {
            tx.put_account_meta(KEY_PACKAGE_KNOWN_AVAILABLE_META, &count.to_string(), now_ms)?;
            tx.put_account_meta(KEY_PACKAGE_LAST_CHECKED_META, &now_ms.to_string(), now_ms)?;
            if count >= KEY_PACKAGE_LOW_WATER {
                tx.delete_account_meta(KEY_PACKAGE_COOLDOWN_UNTIL_META)?;
            }
            Ok(())
        });
    }

    pub(super) fn decrement_known_available_key_packages(&self, consumed: u64) {
        if consumed == 0 {
            return;
        }
        let now_ms = self.hooks.now_ms();
        let _ = self.db.write_tx(|tx| {
            let Some(raw) = tx.get_account_meta(KEY_PACKAGE_KNOWN_AVAILABLE_META)? else {
                return Ok(());
            };
            let Ok(current) = raw.parse::<u64>() else {
                return Ok(());
            };
            let updated = current.saturating_sub(consumed);
            tx.put_account_meta(
                KEY_PACKAGE_KNOWN_AVAILABLE_META,
                &updated.to_string(),
                now_ms,
            )
        });
    }

    fn record_replenish_key_packages_success(
        &self,
        server_available: Option<u64>,
        uploaded_count: u64,
    ) {
        self.kp_replenish_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let now_ms = self.hooks.now_ms();
        let _ = self.db.write_tx(|tx| {
            let updated = match server_available {
                Some(exact) => exact,
                None => tx
                    .get_account_meta(KEY_PACKAGE_KNOWN_AVAILABLE_META)?
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .unwrap_or(0)
                    .saturating_add(uploaded_count),
            };
            tx.put_account_meta(
                KEY_PACKAGE_KNOWN_AVAILABLE_META,
                &updated.to_string(),
                now_ms,
            )?;
            tx.put_account_meta(KEY_PACKAGE_LAST_CHECKED_META, &now_ms.to_string(), now_ms)?;
            tx.delete_account_meta(KEY_PACKAGE_COOLDOWN_UNTIL_META)
        });
    }

    fn record_replenish_key_packages_failure_cooldown(&self, error: &MLSError) {
        let now_ms = self.hooks.now_ms();
        let cooldown_ms = match error {
            MLSError::Transport {
                status: Some(429),
                retryable: true,
                ..
            } => KEY_PACKAGE_REPLENISH_BACKOFF_COOLDOWN_MS,
            MLSError::InvalidState(code)
                if matches!(
                    code.as_str(),
                    "RateLimited" | "KeyPackageInventoryLimitReached"
                ) =>
            {
                KEY_PACKAGE_REPLENISH_BACKOFF_COOLDOWN_MS
            }
            _ => KEY_PACKAGE_REPLENISH_FAILURE_COOLDOWN_MS,
        };
        let until_ms = now_ms.saturating_add(cooldown_ms);
        let _ = self.db.write_tx(|tx| {
            tx.put_account_meta(
                KEY_PACKAGE_COOLDOWN_UNTIL_META,
                &until_ms.to_string(),
                now_ms,
            )
        });
    }

    pub(super) fn current_kp_replenish_epoch(&self) -> u64 {
        self.kp_replenish_epoch
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Reactive self-heal when `mls-ds` rejects `acceptConversation` or `requestLeafRecovery`
    /// with `KeyPackageUnavailable`: synchronize on `kp_replenish_lock`, skip duplicate upload if
    /// another caller already completed a replenish after `epoch_before`, otherwise upload a full
    /// batch so the caller can retry once.
    pub(super) fn replenish_key_packages_after_unavailable(
        &self,
        epoch_before: u64,
    ) -> Result<u32, MLSError> {
        let _guard = self
            .kp_replenish_lock
            .lock()
            .map_err(|_| MLSError::LockPoisoned {
                message: "key package replenish".into(),
            })?;
        if self.current_kp_replenish_epoch() != epoch_before {
            return Ok(0);
        }
        self.record_known_available_key_packages(0);
        match self.replenish_key_packages(KEY_PACKAGE_TARGET_POOL as u32) {
            Ok(uploaded) => Ok(uploaded),
            Err(error) => {
                self.record_replenish_key_packages_failure_cooldown(&error);
                Err(error)
            }
        }
    }

    /// Proactive, debounced, non-fatal background KeyPackage replenishment after full `sync()`.
    ///
    /// - If the locally tracked available pool dropped below [`KEY_PACKAGE_LOW_WATER`], tops up to
    ///   [`KEY_PACKAGE_TARGET_POOL`] directly (no extra `getOwnDevices` round-trip).
    /// - Otherwise, when `allow_server_recheck` is true and either no count has ever been recorded
    ///   (e.g., an upgraded device enrolled before this check existed) or the last server check is
    ///   older than [`KEY_PACKAGE_SERVER_RECHECK_INTERVAL_MS`], reads server `availablePackageCount`
    ///   and tops up if below [`KEY_PACKAGE_LOW_WATER`].
    pub(super) fn maybe_replenish_key_packages(&self, allow_server_recheck: bool) {
        if self.is_handle_closed()
            || self.canonical_uuid_v4_device_id().is_none()
            || self.is_device_pending_approval().unwrap_or(true)
        {
            return;
        }
        let Ok(_guard) = self.kp_replenish_lock.try_lock() else {
            return;
        };
        let Ok((known, last_checked_ms, cooldown_until_ms)) = self.db.read_tx(|tx| {
            let known = tx
                .get_account_meta(KEY_PACKAGE_KNOWN_AVAILABLE_META)?
                .and_then(|raw| raw.parse::<u64>().ok());
            let last_checked_ms = tx
                .get_account_meta(KEY_PACKAGE_LAST_CHECKED_META)?
                .and_then(|raw| raw.parse::<i64>().ok());
            let cooldown_until_ms = tx
                .get_account_meta(KEY_PACKAGE_COOLDOWN_UNTIL_META)?
                .and_then(|raw| raw.parse::<i64>().ok());
            Ok((known, last_checked_ms, cooldown_until_ms))
        }) else {
            return;
        };
        let now_ms = self.hooks.now_ms();
        if cooldown_until_ms.is_some_and(|until| now_ms < until) {
            return;
        }
        let effective_available = match known {
            Some(count) if count < KEY_PACKAGE_LOW_WATER => count,
            Some(count) => {
                let is_stale = last_checked_ms.is_none_or(|ts| {
                    now_ms.saturating_sub(ts) >= KEY_PACKAGE_SERVER_RECHECK_INTERVAL_MS
                });
                if !allow_server_recheck || !is_stale {
                    return;
                }
                match self.available_key_package_count() {
                    Ok(server_count) => server_count,
                    Err(error) => {
                        tracing::warn!(%error, cached = count, "background KeyPackage count check failed");
                        self.record_replenish_key_packages_failure_cooldown(&error);
                        return;
                    }
                }
            }
            None => {
                if !allow_server_recheck {
                    return;
                }
                match self.available_key_package_count() {
                    Ok(server_count) => server_count,
                    Err(error) => {
                        tracing::warn!(%error, "initial KeyPackage count check failed");
                        self.record_replenish_key_packages_failure_cooldown(&error);
                        return;
                    }
                }
            }
        };
        if effective_available >= KEY_PACKAGE_LOW_WATER {
            return;
        }
        let needed = KEY_PACKAGE_TARGET_POOL
            .saturating_sub(effective_available)
            .clamp(1, 32) as u32;
        if let Err(error) = self.replenish_key_packages(needed) {
            tracing::warn!(
                %error,
                available = effective_available,
                requested = needed,
                "background KeyPackage replenishment failed"
            );
            self.record_replenish_key_packages_failure_cooldown(&error);
        }
    }

    /// Read the full conversation state using the current enrolled device, including paged deletions.
    pub fn signed_conversation_state(&self, conversation_id: &str) -> Result<Value, MLSError> {
        let cid = uuid_v4(conversation_id, "conversation_id")?.to_string();
        let device = self.live_device_id()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        self.conversation_state_with_deletions(&cid, &device, &signer)
    }

    /// Read the local MLS tree hash after verifying it belongs to the delivery service's current group context.
    pub fn confirmed_tree_hash(&self, conversation_id: &str) -> Result<Vec<u8>, MLSError> {
        let cid = uuid_v4(conversation_id, "conversation_id")?.to_string();
        let state = self.signed_conversation_state(&cid)?;
        let coordinate =
            chat_wire::canonicalize_wire_coordinate(&state["state"]["coordinates"], Some(&cid))?;
        self.db.read_tx(|tx| {
            let conversation = tx
                .get_conversation(&cid)?
                .ok_or_else(|| MLSError::InvalidState("Conversation not found locally".into()))?;
            let provider = self
                .hooks
                .openmls_provider(OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn())));
            let group = MlsGroup::load(
                provider.storage(),
                &GroupId::from_slice(&conversation.group_id),
            )
            .map_err(|error| MLSError::Internal(format!("load group: {error:?}")))?
            .ok_or_else(|| MLSError::InvalidState("MLS group not found locally".into()))?;
            require_send_coordinate(&conversation, &coordinate, &group, &provider)?;
            Ok(group.public_group().group_context().tree_hash().to_vec())
        })
    }

    pub(super) fn conversation_state_with_deletions(
        &self,
        cid: &str,
        device: &str,
        signer: &SignatureKeyPair,
    ) -> Result<serde_json::Value, MLSError> {
        let mut after = 0i64;
        let mut entries = Vec::new();
        // Bound work if the sequencer appends new entries continuously.
        for _ in 0..1024 {
            let mut state = self.query_signed_chat_ds(
                "blue.catbird.chat.getConversationState",
                &[
                    ("actorDeviceId", device),
                    ("conversationId", cid),
                    ("deletionsAfter", &after.to_string()),
                ],
                device,
                signer,
            )?;
            let page = state["accountDeletions"]
                .as_array_mut()
                .ok_or_else(|| MLSError::Cryptography("missing deletion inventory page".into()))?;
            if page.len() > 100 {
                return Err(MLSError::Cryptography(
                    "oversized deletion inventory page".into(),
                ));
            }
            let mut last = after;
            for entry in page.iter() {
                let seq = entry["seq"]
                    .as_i64()
                    .filter(|s| *s > last && *s <= 9_007_199_254_740_991)
                    .ok_or_else(|| {
                        MLSError::Cryptography("invalid deletion inventory order".into())
                    })?;
                last = seq;
            }
            entries.append(page);
            match state.get("deletionsCursor") {
                None => {
                    state["accountDeletions"] = serde_json::Value::Array(entries);
                    return Ok(state);
                }
                Some(cursor) if cursor.as_i64() == Some(last) && last > after => after = last,
                _ => {
                    return Err(MLSError::Cryptography(
                        "invalid deletion inventory cursor".into(),
                    ))
                }
            }
        }
        Err(MLSError::InvalidState(
            "ArchiveDeletionInventoryUnavailable".into(),
        ))
    }

    /// Generate and upload `count` fresh `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` key packages.
    pub fn replenish_key_packages(&self, count: u32) -> Result<u32, MLSError> {
        if self.is_device_pending_approval()? {
            return Err(MLSError::PendingDeviceAccess {
                reason: "DevicePendingApproval".to_string(),
            });
        }
        let clamped = count.clamp(1, 32);
        let now_secs = self.hooks.now_secs();
        let device_str = self
            .canonical_uuid_v4_device_id()
            .unwrap_or_else(|| self.config.device_id.clone());

        // 1. Short read_tx: fetch enrolled signer, auth generation, and Partridge leaf extension.
        let (signer, auth_generation, own_partridge_ext) = self.db.read_tx(|tx| {
            let signer_json = tx
                .get_account_meta("enrolled_signer_json")?
                .ok_or_else(|| {
                    MLSError::InvalidState("MLS device signer not enrolled".to_string())
                })?;
            let signer: SignatureKeyPair = serde_json::from_str(&signer_json)
                .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))?;
            let auth_gen = tx
                .get_account_meta("auth_generation")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            let own_partridge_ext = self.own_partridge_leaf_ext_for_emission(tx)?;
            Ok((signer, auth_gen, own_partridge_ext))
        })?;

        // 2. Off-lock cryptographic work: generate and serialize up to 32 PQ KeyPackages into
        // an in-memory staging KvBackend without holding `MlsAccountDb.state` or `BEGIN IMMEDIATE`.
        let staging = std::rc::Rc::new(crate::storage::KvWriteOverlay::new(
            crate::storage::EmptyKvBackend,
        ));
        let storage = OpenMlsKvStorage::new(std::rc::Rc::clone(&staging));
        let provider = self.hooks.openmls_provider(storage);
        let scoped_id = format!("{}#{}", self.normalized_did, device_str);
        let cred_with_key = CredentialWithKey {
            credential: BasicCredential::new(scoped_id.into_bytes()).into(),
            signature_key: signer.public().into(),
        };
        let mut items: Vec<(Vec<u8>, Value)> = Vec::with_capacity(clamped as usize);
        for _ in 0..clamped {
            let bundle = super::partridge_leaf_ext::apply_partridge_leaf_ext_to_kp_builder(
                KeyPackage::builder().key_package_lifetime(Lifetime::init(
                    now_secs.saturating_sub(60),
                    now_secs + ORDINARY_KP_LIFETIME_SECS,
                )),
                own_partridge_ext.as_ref(),
            )?
            .build(CIPHERSUITE, &provider, &signer, cred_with_key.clone())
            .map_err(|e| MLSError::Cryptography(format!("build replenish KP: {e:?}")))?;
            let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("serialize replenish KP: {e:?}")))?;
            let kp_ref = bundle
                .key_package()
                .hash_ref(provider.crypto())
                .map_err(|e| MLSError::Cryptography(format!("hash_ref: {e:?}")))?
                .as_slice()
                .to_vec();
            let sha_b64 = STANDARD.encode(Sha256::digest(&kp_bytes));
            items.push((
                kp_ref.clone(),
                json!({
                    "framing": "mlsMessage",
                    "contentType": "keyPackage",
                    "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                    "sha256": sha_b64,
                    "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                }),
            ));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        let kps_json: Vec<Value> = items.into_iter().map(|(_, v)| v).collect();
        drop(provider);
        let staged_batch = std::rc::Rc::try_unwrap(staging)
            .map(crate::storage::KvWriteOverlay::into_batch)
            .unwrap_or_else(|rc| rc.clone_batch());

        // 3. One brief write_tx: persist all staged `openmls_kv` rows atomically.
        self.db.write_tx(|tx| {
            let backend = RusqliteKvBackend(tx.conn());
            staged_batch.apply(&backend).map_err(MLSError::from)
        })?;

        if let Some(canonical_dev_id) = self.canonical_uuid_v4_device_id() {
            let pub_key = signer.public();
            let key_id = derive_key_id(pub_key);
            let idem = self.hooks.uuid_v4().to_string();
            let body = json!({
                "$type": "blue.catbird.chat.defs#keyPackageReplenishmentBody",
                "signatureDomain": "CATBIRD-CHAT-DEVICE-REPLENISH\0",
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "authGeneration": auth_generation,
                "idempotencyKey": idem,
                "keyId": key_id,
                "keyPackages": kps_json,
                "signaturePublicKey": { "$bytes": STANDARD.encode(pub_key) },
                "signedAt": self.hooks.now_rfc3339_millis(),
            });
            let response = self.submit_signed_chat_op(
                &canonical_dev_id,
                Some(auth_generation),
                CanonicalOperation::ReplenishKeyPackages,
                &body,
                &signer,
            )?;
            let server_available = response
                .pointer("/device/availablePackageCount")
                .or_else(|| response.get("availablePackageCount"))
                .and_then(Value::as_u64);
            self.record_replenish_key_packages_success(server_available, u64::from(clamped));
        }

        Ok(clamped)
    }

    pub(crate) fn create_group_live(
        &self,
        conversation_id: &str,
        sequencer_did: &str,
        member_dids: Vec<String>,
        title: Option<String>,
        description: Option<String>,
    ) -> Result<ConversationRow, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let mut peer_set = BTreeSet::new();
        for raw_did in member_dids {
            let trimmed = raw_did.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = super::normalize_account_did(trimmed)?;
            if norm != self.normalized_did {
                peer_set.insert(norm);
            }
        }
        let peers: Vec<String> = peer_set.into_iter().collect();

        let canonical_dev_id = self.live_device_id()?;
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        for peer in &peers {
            if let Err(e) = crate::chat_v2::ids::BareDid::parse(peer) {
                return Err(MLSError::invalid_input(format!(
                    "peer DID '{peer}' is not a valid bare DID: {e}"
                )));
            }
        }
        let canonical_convo_id = convo_uuid.hyphenated().to_string();
        if let Some(conversation) = self
            .db
            .read_tx(|tx| tx.get_conversation(&canonical_convo_id))?
        {
            return Ok(conversation);
        }
        if let Some(conversation) = self.resume_pending_group_creation(&canonical_convo_id)? {
            return Ok(conversation);
        }

        // Verify PDS `blue.catbird.chat.device` keys (`I4`) for all peers up front.
        let mut accounts = vec![self.normalized_did.as_str()];
        accounts.extend(peers.iter().map(String::as_str));
        self.verify_admission_directories(&accounts)?;

        self.create_group_conversation_live(
            &canonical_convo_id,
            &convo_uuid,
            sequencer_did,
            &canonical_dev_id,
            &peers,
            title,
            description,
        )
    }

    pub(crate) fn create_direct_request_live(
        &self,
        conversation_id: &str,
        peer_did: &str,
        intro_text: &str,
    ) -> Result<ConversationRow, MLSError> {
        const MAX_DIRECT_REQUEST_INTRO_BYTES: usize = 16_384;
        if intro_text.trim().is_empty() {
            return Err(MLSError::invalid_input(
                "Direct request intro_text must not be empty",
            ));
        }
        if intro_text.len() > MAX_DIRECT_REQUEST_INTRO_BYTES {
            return Err(MLSError::invalid_input(format!(
                "Direct request intro_text exceeds {MAX_DIRECT_REQUEST_INTRO_BYTES}-byte limit"
            )));
        }

        let canonical_dev_id = self.live_device_id()?;
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        let canonical_convo_id = convo_uuid.hyphenated().to_string();
        let trimmed_peer = peer_did.trim();
        if trimmed_peer.is_empty() {
            return Err(MLSError::invalid_input("peer_did must not be empty"));
        }
        let normalized_peer = super::normalize_account_did(trimmed_peer)?;
        if let Err(e) = crate::chat_v2::ids::BareDid::parse(&normalized_peer) {
            return Err(MLSError::invalid_input(format!(
                "peer DID '{normalized_peer}' is not a valid bare DID: {e}"
            )));
        }
        if normalized_peer == self.normalized_did {
            return Err(MLSError::invalid_input(
                "cannot create direct request with self",
            ));
        }

        if let Some((conversation, matches_peer)) = self.db.read_tx(|tx| {
            let Some(conversation) = tx.get_conversation(&canonical_convo_id)? else {
                return Ok(None);
            };
            let matches = self.existing_direct_conversation_matches_peer(
                tx,
                &conversation,
                &normalized_peer,
            )?;
            Ok(Some((conversation, matches)))
        })? {
            if matches_peer {
                return Ok(conversation);
            }
            return Err(MLSError::invalid_input(format!(
                "conversation {canonical_convo_id} already exists and is not a 1:1 direct conversation with {normalized_peer}"
            )));
        }

        self.create_c33_direct_request_live(
            &canonical_dev_id,
            &normalized_peer,
            Some((&canonical_convo_id, intro_text)),
        )?
        .ok_or_else(|| {
            MLSError::Internal("direct request creation returned no conversation".into())
        })
    }

    /// Returns `true` only when `conversation` is locally proven to be a 1:1 direct conversation
    /// with `normalized_peer`. Fails closed for group conversations, direct conversations with
    /// another peer, or unattributed rows.
    fn existing_direct_conversation_matches_peer(
        &self,
        tx: &crate::storage::SqlReadTx<'_>,
        conversation: &ConversationRow,
        normalized_peer: &str,
    ) -> Result<bool, MLSError> {
        use rusqlite::OptionalExtension as _;

        let cid = &conversation.conversation_id;
        let is_direct = tx
            .get_account_meta(&format!("conversation_kind:{cid}"))?
            .as_deref()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("direct"));
        if !is_direct {
            return Ok(false);
        }

        let mut verified_peer = false;

        let pin = match tx.get_pair_coordinator_pin(cid, conversation.generation)? {
            Some(pin) => Some(pin),
            None if conversation.generation != 0 => tx.get_pair_coordinator_pin(cid, 0)?,
            None => None,
        };
        if let Some(pin_peer) = pin.and_then(|p| p.peer_did) {
            let pin_peer = super::normalize_account_did(&pin_peer)?;
            if pin_peer != normalized_peer {
                return Ok(false);
            }
            verified_peer = true;
        }

        if let Some((sender, recipient)) = tx
            .conn()
            .query_row(
                "SELECT sender_did, recipient_did FROM requests WHERE conversation_id = ?1 LIMIT 1",
                [cid],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(|e| map_rusqlite_err("read direct request peer", &e))?
        {
            let sender = super::normalize_account_did(&sender)?;
            let recipient = super::normalize_account_did(&recipient)?;
            let req_peer = if sender == self.normalized_did {
                recipient
            } else if recipient == self.normalized_did {
                sender
            } else {
                return Ok(false);
            };
            if req_peer != normalized_peer {
                return Ok(false);
            }
            verified_peer = true;
        }

        if !verified_peer {
            let mut members = BTreeSet::new();
            if let Some(roster) = super::live_sync::stored_roster(tx, cid)? {
                if let Some(map) = roster.as_object() {
                    for did in map.keys() {
                        members.insert(super::normalize_account_did(did)?);
                    }
                }
            }
            if members.is_empty() {
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                if let Some(group) =
                    MlsGroup::load(&storage, &GroupId::from_slice(&conversation.group_id))
                        .map_err(|e| {
                            MLSError::Internal(format!(
                                "load direct group for existing conversation check: {e:?}"
                            ))
                        })?
                        .filter(|g| g.is_active())
                {
                    for member in group.members() {
                        if let Ok((did, _)) = crate::push::root_did_from_credential_bytes(
                            member.credential.serialized_content(),
                        ) {
                            members.insert(super::normalize_account_did(&did)?);
                        }
                    }
                }
            }
            if members.len() == 2
                && members.contains(&self.normalized_did)
                && members.contains(normalized_peer)
            {
                verified_peer = true;
            }
        }

        Ok(verified_peer)
    }

    /// Create a workspace-bound MLS channel conversation on the live data plane.
    pub(crate) fn create_channel_conversation_live(
        &self,
        conversation_id: &str,
        sequencer_did: &str,
        member_dids: Vec<String>,
        title: Option<String>,
        description: Option<String>,
        workspace_binding: crate::metadata::WorkspaceBinding,
    ) -> Result<ConversationRow, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        crate::metadata::validate_workspace_binding(&workspace_binding)?;

        let mut peer_set = BTreeSet::new();
        for raw_did in member_dids {
            let trimmed = raw_did.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = super::normalize_account_did(trimmed)?;
            if norm != self.normalized_did {
                peer_set.insert(norm);
            }
        }
        let peers: Vec<String> = peer_set.into_iter().collect();

        let canonical_dev_id = self.live_device_id()?;
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        for peer in &peers {
            if let Err(e) = crate::chat_v2::ids::BareDid::parse(peer) {
                return Err(MLSError::invalid_input(format!(
                    "peer DID '{peer}' is not a valid bare DID: {e}"
                )));
            }
        }
        let canonical_convo_id = convo_uuid.hyphenated().to_string();
        if let Some(conversation) = self
            .db
            .read_tx(|tx| tx.get_conversation(&canonical_convo_id))?
        {
            return Ok(conversation);
        }
        if let Some(conversation) = self.resume_pending_group_creation(&canonical_convo_id)? {
            return Ok(conversation);
        }

        let mut accounts = vec![self.normalized_did.as_str()];
        accounts.extend(peers.iter().map(String::as_str));
        self.verify_admission_directories(&accounts)?;

        self.create_group_or_channel_conversation_live(
            &canonical_convo_id,
            &convo_uuid,
            sequencer_did,
            &canonical_dev_id,
            &peers,
            title,
            description,
            "channel",
            Some(workspace_binding),
        )
    }

    /// Untitled 1:1 creation (`C33`). The peer-keyed journal is created and advanced with CAS,
    /// so concurrent callers can only publish the one immutable bootstrap that won ownership.
    fn create_c33_direct_request_live(
        &self,
        canonical_dev_id: &str,
        peer_did: &str,
        new_request: Option<(&str, &str)>,
    ) -> Result<Option<ConversationRow>, MLSError> {
        let (signer, auth_generation) = self.load_enrolled_signer_and_auth_gen()?;
        let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public()));
        const MAX_DIRECT_REQUEST_JOURNAL_ATTEMPTS: usize = 4;
        for _ in 0..MAX_DIRECT_REQUEST_JOURNAL_ATTEMPTS {
            let journaled = self
                .db
                .read_tx(|tx| tx.get_pending_op(DIRECT_REQUEST_CREATION_OP, peer_did))?;
            let mut raw = if let Some(raw) = journaled {
                raw
            } else {
                let Some((canonical_convo_id, intro_text)) = new_request else {
                    return Ok(None);
                };
                let request_id = self.hooks.uuid_v4().to_string();
                let first_message_id = self.hooks.uuid_v4().to_string();
                let prepare_body = json!({
                    "$type": "blue.catbird.chat.defs#directRequestPreparationBody",
                    "signatureDomain": "CATBIRD-DIRECT-REQUEST-PREPARE\0",
                    "protocolVersion": "2",
                    "actorDid": self.normalized_did,
                    "actorDeviceId": canonical_dev_id,
                    "keyId": key_id,
                    "authGeneration": auth_generation,
                    "requestId": request_id,
                    "firstMessageId": first_message_id,
                    "conversationId": canonical_convo_id,
                    "recipientDid": peer_did,
                    "origin": { "$type": "blue.catbird.chat.defs#freshDirectOrigin" },
                    "profile": "encryptedIntroduction1",
                    "idempotencyKey": request_id,
                    "signedAt": self.hooks.now_rfc3339_millis(),
                });
                let candidate = PendingDirectRequestCreation {
                    version: DIRECT_REQUEST_CREATION_VERSION,
                    prepare_wrapper: chat_wire::sign_direct_request_wrapper(
                        DirectRequestKind::Prepare,
                        prepare_body,
                        &signer,
                    )?,
                    request_id,
                    first_message_id,
                    conversation_id: canonical_convo_id.to_string(),
                    intro_text: intro_text.to_string(),
                    retry_at_ms: 0,
                    retry_code: None,
                    publish: None,
                    cancel_wrapper: None,
                };
                let candidate_raw = serde_json::to_string(&candidate).map_err(|e| {
                    MLSError::Internal(format!("serialize pending direct request: {e}"))
                })?;
                self.db.write_tx(|tx| {
                    if tx.compare_exchange_pending_op(
                        DIRECT_REQUEST_CREATION_OP,
                        peer_did,
                        None,
                        &candidate_raw,
                        self.hooks.now_ms(),
                    )? {
                        return Ok(candidate_raw.clone());
                    }
                    tx.get_pending_op(DIRECT_REQUEST_CREATION_OP, peer_did)?
                        .ok_or_else(|| {
                            MLSError::Internal(
                                "C33 journal ownership changed during creation".into(),
                            )
                        })
                })?
            };
            let mut pending: PendingDirectRequestCreation = serde_json::from_str(&raw)
                .map_err(|e| MLSError::Internal(format!("parse pending direct request: {e}")))?;
            if pending.version != DIRECT_REQUEST_CREATION_VERSION {
                return Err(MLSError::Internal(format!(
                    "unsupported pending direct request version {}",
                    pending.version
                )));
            }
            if let Some((_, caller_intro)) = new_request {
                if pending.intro_text != caller_intro {
                    return Err(MLSError::DirectRequestPending {
                        peer_did: peer_did.to_string(),
                        conversation_id: pending.conversation_id.clone(),
                        retry_at_ms: pending.retry_at_ms,
                        last_error_code: pending
                            .retry_code
                            .clone()
                            .unwrap_or_else(|| "DirectRequestAlreadyPending".to_string()),
                    });
                }
            }
            let wait_ms = pending.retry_at_ms.saturating_sub(self.hooks.now_ms());
            if wait_ms > 0 && wait_ms <= MAX_RETRY_AFTER_SECS as i64 * 1_000 {
                return Err(MLSError::DirectRequestPending {
                    peer_did: peer_did.to_string(),
                    conversation_id: pending.conversation_id.clone(),
                    retry_at_ms: pending.retry_at_ms,
                    last_error_code: pending
                        .retry_code
                        .clone()
                        .unwrap_or_else(|| "RetryAfter".to_string()),
                });
            }
            let prepare = dr_transcript::verify_signed_request(
                DirectRequestKind::Prepare,
                &pending.prepare_wrapper,
                signer.public(),
            )
            .map_err(|e| MLSError::Cryptography(format!("verify self C33 prepare: {e}")))?;
            if pending.publish.is_none() {
                match self.prepare_c33_publication(
                    &mut pending,
                    &mut raw,
                    &prepare,
                    peer_did,
                    canonical_dev_id,
                    &signer,
                    &key_id,
                    auth_generation,
                )? {
                    PrepareC33Outcome::ReadyToPublish => {}
                    PrepareC33Outcome::ReloadJournal => continue,
                    PrepareC33Outcome::AdoptedExisting(row) => return Ok(Some(row)),
                }
            }
            return self
                .publish_c33_direct_request(
                    pending,
                    raw,
                    &prepare,
                    peer_did,
                    canonical_dev_id,
                    &signer,
                    &key_id,
                    auth_generation,
                )
                .map(Some);
        }
        Err(MLSError::InvalidState(
            "DirectRequestJournalContention".into(),
        ))
    }

    /// Prepare stage of [`Self::create_c33_direct_request_live`]: replay the journaled prepare,
    /// verify the preparation, build the MLS bootstrap as an unapplied overlay, sign its
    /// publication and journal all of it before anything is published.
    #[allow(clippy::too_many_arguments)]
    fn prepare_c33_publication(
        &self,
        pending: &mut PendingDirectRequestCreation,
        raw: &mut String,
        prepare: &dr_transcript::VerifiedDirectRequest,
        peer_did: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        key_id: &str,
        auth_generation: i64,
    ) -> Result<PrepareC33Outcome, MLSError> {
        // Verify PDS `blue.catbird.chat.device` keys (`I4`) for both accounts up front.
        let mut auth_keys_by_did: BTreeMap<String, Vec<AuthorizedPeerDeviceKey>> = BTreeMap::new();
        for did in [self.normalized_did.as_str(), peer_did] {
            auth_keys_by_did.insert(
                did.to_string(),
                self.fetch_and_cache_authorized_pds_device_keys(did)?,
            );
        }

        let prepare_url = format!(
            "{}/xrpc/blue.catbird.chat.prepareDirectRequest",
            self.ds_base()
        );
        let prepare_http =
            self.post_json_raw(&prepare_url, signed_request_body(&pending.prepare_wrapper))?;
        if prepare_http.status >= 400 {
            return Err(self.c33_refused(peer_did, pending, raw, &prepare_url, &prepare_http));
        }

        let prep_outer: Value = serde_json::from_slice(&prepare_http.body)
            .map_err(|e| MLSError::Internal(format!("parse prepareDirectRequest: {e}")))?;
        // P0-2: Reuse an existing immutable `(conversation_id, 0)` pin if present; otherwise
        // compute `min(own_home_ds, peer_home_ds)` at genesis ONLY and carry both DIDs through
        // publication into durable per-generation pinning.
        let (effective_sequencer, peer_ds) = match self
            .db
            .read_tx(|tx| tx.get_pair_coordinator_pin(&pending.conversation_id, 0))?
        {
            Some(pin) => (pin.coordinator_did, pin.peer_home_ds_did),
            None => {
                let peer_ds = self.resolve_peer_home_ds_did(peer_did)?.ok_or_else(|| {
                    MLSError::Cryptography("C33 peer home DS authority unavailable".into())
                })?;
                let effective_sequencer = dr_transcript::derive_deterministic_coordinator(
                    self.config.home_ds_did.trim(),
                    &peer_ds,
                )
                .map_err(|e| MLSError::Cryptography(format!("C33 coordinator: {e}")))?;
                (effective_sequencer, peer_ds)
            }
        };
        let authority_did = effective_sequencer.as_str();
        let authority_doc = self.resolve_did_document(authority_did)?.ok_or_else(|| {
            MLSError::Cryptography(format!(
                "C33: missing receipt authority DID document {authority_did}"
            ))
        })?;
        let receipt_key = |kid: &str| {
            dr_transcript::resolve_direct_request_receipt_key_for_authority(
                authority_did,
                &authority_doc,
                kid,
            )
            .map_err(|e| MLSError::Cryptography(format!("C33 receipt authority: {e}")))
        };
        let outcome = &prep_outer["outcome"];
        if outcome["$type"] == "blue.catbird.chat.defs#signedDirectRequestReceipt" {
            // A signed durable decision (e.g. the replayed lease expired) drops the attempt only
            // once it verifies like a publication outcome; anything else fails closed.
            let key = receipt_key(outcome["body"]["keyId"].as_str().unwrap_or_default())?;
            let receipt = chat_wire::verify_c33_outcome(outcome, authority_did, &key)?;
            let code = chat_wire::c33_terminal_receipt_code(&receipt, prepare, None)?
                .ok_or_else(|| MLSError::Cryptography("C33 outcome binding mismatch".into()))?;
            if code == "ExistingDirect" {
                let adopted = self.handle_c33_existing_direct_tie(
                    peer_did,
                    raw,
                    pending,
                    &receipt,
                    canonical_dev_id,
                    signer,
                )?;
                return Ok(PrepareC33Outcome::AdoptedExisting(adopted));
            }
            return Err(self.forget_c33_creation(peer_did, raw, MLSError::InvalidState(code)));
        }
        let preparation = prep_outer
            .pointer("/outcome/preparation")
            .or_else(|| prep_outer.get("preparation"))
            .or_else(|| prep_outer.get("outcome"))
            .unwrap_or(&prep_outer);
        let selected = preparation
            .get("selectedDevices")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                MLSError::Internal(format!(
                    "prepareDirectRequest did not return selectedDevices: {prep_outer}"
                ))
            })?;

        let mut packages: Vec<Vec<u8>> = Vec::with_capacity(selected.len());
        let mut refs: Vec<Vec<u8>> = Vec::with_capacity(selected.len());
        let mut min_deadline = u64::MAX;

        for dev in selected {
            let d_did = dev
                .get("actorDid")
                .and_then(|v| v.as_str())
                .ok_or_else(|| MLSError::invalid_input("selectedDevice missing actorDid"))?;
            let _d_dev_id = dev
                .get("actorDeviceId")
                .and_then(|v| v.as_str())
                .ok_or_else(|| MLSError::invalid_input("selectedDevice missing actorDeviceId"))?;
            let kp_bytes = chat_wire::json_bytes(&dev["keyPackage"]["bytes"])?;
            let kp_ref = chat_wire::json_bytes(&dev["keyPackage"]["keyPackageRef"])?;

            let MlsMessageBodyIn::KeyPackage(kp_in) =
                MlsMessageIn::tls_deserialize_exact(&kp_bytes)
                    .map_err(|e| MLSError::Cryptography(format!("deserialize selected KP: {e:?}")))?
                    .extract()
            else {
                return Err(MLSError::Cryptography(
                    "selectedDevice bytes is not a KeyPackage".to_string(),
                ));
            };

            // Enforce I4 (`ADR-009`) against PDS `blue.catbird.chat.device` BEFORE group creation!
            let authorized_for_did = auth_keys_by_did
                .get(d_did)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let unverified_cred = kp_in.unverified_credential();
            chat_wire::verify_leaf_slice_i4(
                unverified_cred.credential.serialized_content(),
                unverified_cred.signature_key.as_slice(),
                authorized_for_did,
            )?;

            let exp_str = dev["grant"]["body"]["expiresAt"]
                .as_str()
                .ok_or_else(|| MLSError::invalid_input("grant missing expiresAt"))?;
            let exp_secs = chrono::DateTime::parse_from_rfc3339(exp_str)
                .map_err(|e| MLSError::invalid_input(format!("invalid grant expiresAt: {e}")))?
                .timestamp()
                .max(0) as u64;
            min_deadline = min_deadline.min(exp_secs);
            packages.push(kp_bytes);
            refs.push(kp_ref);
        }

        if preparation["authorityDid"].as_str() != Some(authority_did) {
            return Err(MLSError::Cryptography(
                "C33 preparation authority mismatch".into(),
            ));
        }
        let receipt_kid = preparation
            .get("receiptKeyId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 preparation missing receiptKeyId".into()))?;
        let authority_key = receipt_key(receipt_kid)?;
        // The bootstrap input pins the sequencer's current receipt method; the published
        // opening receipt itself is verified under the method its own `kid` names.
        let sequencer_receipt_key = chat_wire::current_sequencer_receipt_key(
            &self
                .resolve_did_document(&effective_sequencer)?
                .ok_or_else(|| {
                    MLSError::Cryptography("C33: missing sequencer DID document".into())
                })?,
            &effective_sequencer,
        )?;

        if preparation["conversationId"].as_str() != Some(pending.conversation_id.as_str()) {
            return Err(MLSError::Cryptography(
                "C33 preparation conversation mismatch".into(),
            ));
        }
        let prep_digest_b64 =
            STANDARD.encode(chat_wire::json_bytes(&preparation["preparationDigest"])?);
        let context_val = json!({
            "protocolVersion": "2",
            "requestId": pending.request_id,
            "firstMessageId": pending.first_message_id,
            "conversationId": pending.conversation_id,
            "origin": prepare.body()["origin"],
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "actorKeyId": key_id,
            "recipientDid": peer_did,
            "preparationDigest": prep_digest_b64,
        });
        let context_json =
            serde_json::to_vec(&context_val).map_err(|e| MLSError::Internal(e.to_string()))?;

        let group_id_bytes = self.hooks.random_array::<32>().to_vec();
        let now_secs = self.hooks.now_secs();

        let (bootstrap, kv_batch) = self.db.read_tx(|tx| {
            let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
            let boot = {
                let storage = OpenMlsKvStorage::new(&overlay);
                let provider = self.hooks.openmls_provider(storage);
                let (_group, boot) = direct_request_bootstrap::prepare_with_provider(
                    &provider,
                    signer,
                    &DirectRequestBootstrapInput {
                        draft_id: pending.request_id.clone(),
                        context_json,
                        group_id: group_id_bytes.clone(),
                        generation: 0,
                        state_version: 1,
                        key_packages: packages,
                        expected_package_refs: refs,
                        authority_import_until: min_deadline,
                        preparation_request_digest: *prepare.request_digest(),
                        receipt_authority_key: authority_key.clone(),
                        sequencer_did: effective_sequencer.clone(),
                        sequencer_receipt_authority_key: sequencer_receipt_key,
                        text: pending.intro_text.clone(),
                        invitation: None,
                        metadata: GroupMetadataV1 {
                            version: 1,
                            title: String::new(),
                            description: String::new(),
                            avatar_blob_locator: None,
                            avatar_content_type: None,
                            workspace_binding: None,
                            extra: Default::default(),
                            space_avatar: None,
                        },
                    },
                    now_secs,
                )?;
                boot
            };
            Ok((boot, overlay.into_batch()))
        })?;

        let import_until_str = chat_wire::unix_secs_rfc3339_millis(bootstrap.import_until)?;
        let artifact = |data: &[u8], content_type: &str| {
            json!({
                "framing": "mlsMessage",
                "contentType": content_type,
                "bytes": STANDARD.encode(data),
                "sha256": STANDARD.encode(Sha256::digest(data)),
            })
        };
        let mut deliveries: Vec<Value> = Vec::with_capacity(selected.len());
        for d in selected {
            let kp_ref_b64 =
                STANDARD.encode(chat_wire::json_bytes(&d["keyPackage"]["keyPackageRef"])?);
            deliveries.push(json!({
                "recipientDid": d["actorDid"],
                "recipientDeviceId": d["actorDeviceId"],
                "provenance": {
                    "requestId": pending.request_id,
                    "preparationDigest": prep_digest_b64,
                    "contextHash": STANDARD.encode(bootstrap.context_hash),
                    "grantId": d["grant"]["body"]["grantId"],
                    "grantRevision": d["grant"]["body"]["grantRevision"],
                    "keyPackageRef": kp_ref_b64,
                    "importUntil": import_until_str,
                }
            }));
        }
        let author_proof = json!({
            "authorDid": self.normalized_did,
            "authorDeviceId": canonical_dev_id,
            "authorKeyId": key_id,
            "signaturePublicKey": STANDARD.encode(signer.public()),
            "authGenerationAtOrigin": auth_generation,
            "originTransitionId": pending.request_id,
            "originSeq": 1,
            "roleAtOrigin": "admin",
            "deviceStatusAtOrigin": "active",
        });

        let mut publish_body = prepare.body().clone();
        publish_body["$type"] = json!("blue.catbird.chat.defs#directRequestPublicationBody");
        publish_body["signatureDomain"] = json!("CATBIRD-DIRECT-REQUEST-PUBLISH\0");
        publish_body["signedAt"] = json!(self.hooks.now_rfc3339_millis());
        publish_body["preparationDigest"] = json!(prep_digest_b64);
        publish_body["preparationRequestDigest"] = json!(STANDARD.encode(prepare.request_digest()));
        publish_body["contextHash"] = json!(STANDARD.encode(bootstrap.context_hash));
        publish_body["next"] = bootstrap.coordinates.clone();
        publish_body["archiveCommitment"] = json!(STANDARD.encode(bootstrap.archive_commitment));
        publish_body["originalSenderAttestation"] = json!({
            "senderDid": bootstrap.original_sender_attestation.sender_did,
            "senderDeviceId": bootstrap.original_sender_attestation.sender_device_id,
            "senderTransportPubkey": STANDARD.encode(
                &bootstrap
                    .original_sender_attestation
                    .sender_transport_public_key
            ),
            "signature": STANDARD.encode(&bootstrap.original_sender_attestation.signature),
        });
        publish_body["importUntil"] = json!(import_until_str);
        publish_body["artifacts"] = json!({
            "genesisGroupInfo": artifact(&bootstrap.genesis_group_info, "groupInfo"),
            "addCommit": artifact(&bootstrap.add_commit, "publicMessageCommit"),
            "finalGroupInfo": artifact(&bootstrap.final_group_info, "groupInfo"),
            "welcome": {
                "opaqueWelcome": STANDARD.encode(&bootstrap.welcome),
                "sha256": STANDARD.encode(Sha256::digest(&bootstrap.welcome)),
                "deliveries": deliveries,
            },
            "initialCiphertext": STANDARD.encode(&bootstrap.initial_ciphertext),
            "metadataSnapshot": {
                "coordinate": direct_request_bootstrap::metadata_coordinate(&bootstrap.coordinates)?,
                "originTransitionId": pending.request_id,
                "metadataVersion": 1,
                "nonce": STANDARD.encode(&bootstrap.metadata_nonce),
                "ciphertext": STANDARD.encode(&bootstrap.metadata_ciphertext),
                "ciphertextSha256": STANDARD.encode(Sha256::digest(&bootstrap.metadata_ciphertext)),
                "ciphertextSize": bootstrap.metadata_ciphertext.len(),
                "authorProof": author_proof,
            }
        });

        let publish_wrapper = chat_wire::sign_direct_request_wrapper(
            DirectRequestKind::Publish,
            publish_body,
            signer,
        )?;
        pending.publish = Some(PendingDirectRequestPublication {
            group_id: group_id_bytes,
            sequencer_did: effective_sequencer,
            peer_home_ds_did: peer_ds,
            bootstrap,
            kv_batch,
            publish_wrapper,
        });
        // CAS before send: a concurrent builder that lost ownership reloads this exact winner
        // instead of publishing a second MLS bootstrap.
        if self.save_direct_request_creation(peer_did, pending, raw)? {
            Ok(PrepareC33Outcome::ReadyToPublish)
        } else {
            Ok(PrepareC33Outcome::ReloadJournal)
        }
    }

    /// Publish stage of [`Self::create_c33_direct_request_live`]: replay the journaled
    /// publication and commit its bootstrap only on the verified published receipt, in the
    /// same write that drops the journal.
    #[allow(clippy::too_many_arguments)]
    fn publish_c33_direct_request(
        &self,
        mut pending: PendingDirectRequestCreation,
        mut raw: String,
        prepare: &dr_transcript::VerifiedDirectRequest,
        peer_did: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        key_id: &str,
        auth_generation: i64,
    ) -> Result<ConversationRow, MLSError> {
        let publication = pending
            .publish
            .as_ref()
            .ok_or_else(|| MLSError::Internal("C33 creation journal has no publication".into()))?;
        let verified_publication = dr_transcript::verify_signed_request(
            DirectRequestKind::Publish,
            &publication.publish_wrapper,
            signer.public(),
        )
        .map_err(|e| MLSError::Cryptography(format!("C33 signed publication: {e}")))?;
        let publish_url = format!(
            "{}/xrpc/blue.catbird.chat.publishDirectRequest",
            self.ds_base()
        );
        if crate::planted::is_planted_bug_active(
            crate::planted::PlantedBug::P2PrematureMergeBeforeServerAccept,
        ) {
            self.db.write_tx(|tx| {
                self.evict_cached_group(&publication.group_id);
                Ok(publication.kv_batch.apply(&RusqliteKvBackend(tx.conn()))?)
            })?;
        }
        let published_http = self.post_json_raw(
            &publish_url,
            signed_request_body(&publication.publish_wrapper),
        )?;
        if published_http.status >= 400 {
            return Err(self.c33_refused(
                peer_did,
                &mut pending,
                &mut raw,
                &publish_url,
                &published_http,
            ));
        }
        let effective_sequencer = &publication.sequencer_did;

        let published: Value = serde_json::from_slice(&published_http.body)?;
        let outcome = published.get("outcome").ok_or_else(|| {
            MLSError::Cryptography("C33 publication response missing signed outcome".into())
        })?;
        let receipt_method = outcome
            .pointer("/body/keyId")
            .and_then(Value::as_str)
            .ok_or_else(|| MLSError::Cryptography("C33 outcome missing receipt keyId".into()))?;
        let authority_doc = self
            .resolve_did_document(effective_sequencer)?
            .ok_or_else(|| {
                MLSError::Cryptography("C33 publication authority document unavailable".into())
            })?;
        let authority_key = dr_transcript::resolve_direct_request_receipt_key_for_authority(
            effective_sequencer,
            &authority_doc,
            receipt_method,
        )
        .map_err(|e| MLSError::Cryptography(format!("C33 publication receipt key: {e}")))?;
        let publication_receipt =
            chat_wire::verify_c33_outcome(outcome, effective_sequencer, &authority_key)?;
        // A signed decision not to publish (e.g. the lease expired before this replay, or a
        // simultaneous 1:1 create race resolved to an existing direct conversation).
        if let Some(code) = chat_wire::c33_terminal_receipt_code(
            &publication_receipt,
            prepare,
            Some(&verified_publication),
        )? {
            if code == "ExistingDirect" {
                return self.handle_c33_existing_direct_tie(
                    peer_did,
                    &raw,
                    &pending,
                    &publication_receipt,
                    canonical_dev_id,
                    signer,
                );
            }
            return Err(self.forget_c33_creation(peer_did, &raw, MLSError::InvalidState(code)));
        }
        self.commit_c33_published_receipt(
            &pending,
            prepare,
            &verified_publication,
            peer_did,
            canonical_dev_id,
            key_id,
            auth_generation,
            &authority_doc,
            &publication_receipt,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_c33_published_receipt(
        &self,
        pending: &PendingDirectRequestCreation,
        prepare: &dr_transcript::VerifiedDirectRequest,
        verified_publication: &dr_transcript::VerifiedDirectRequest,
        peer_did: &str,
        canonical_dev_id: &str,
        key_id: &str,
        auth_generation: i64,
        authority_doc: &[u8],
        publication_receipt: &Value,
    ) -> Result<ConversationRow, MLSError> {
        let publication = pending
            .publish
            .as_ref()
            .ok_or_else(|| MLSError::Internal("C33 creation journal has no publication".into()))?;
        let PendingDirectRequestCreation {
            request_id,
            first_message_id,
            conversation_id: effective_convo_id,
            intro_text,
            ..
        } = pending;
        let PendingDirectRequestPublication {
            group_id: group_id_bytes,
            sequencer_did: effective_sequencer,
            peer_home_ds_did,
            bootstrap,
            kv_batch,
            ..
        } = publication;
        if publication_receipt["$type"] != "blue.catbird.chat.defs#directRequestPublishedReceipt"
            || publication_receipt["requestId"] != *request_id
            || publication_receipt["conversationId"] != *effective_convo_id
            || publication_receipt["firstMessageId"] != *first_message_id
            || publication_receipt["requestKind"] != "publish"
            || publication_receipt["actorDid"].as_str() != Some(self.normalized_did.as_str())
            || publication_receipt["actorDeviceId"].as_str() != Some(canonical_dev_id)
            || publication_receipt["actorKeyId"] != key_id
            || publication_receipt["authGeneration"].as_i64() != Some(auth_generation)
            || publication_receipt["requestDigest"].as_str()
                != Some(
                    STANDARD
                        .encode(verified_publication.request_digest())
                        .as_str(),
                )
            || publication_receipt["preparationRequestDigest"].as_str()
                != Some(STANDARD.encode(prepare.request_digest()).as_str())
            || publication_receipt["coordinates"] != bootstrap.coordinates
        {
            return Err(MLSError::Cryptography(
                "C33 publication outcome binding mismatch".into(),
            ));
        }
        let opening_receipt = &publication_receipt["sequencerReceipt"];
        let sequencer_receipt_key = chat_wire::decode_p256_sec1_from_did_doc(
            authority_doc,
            effective_sequencer,
            chat_wire::sequencer_receipt_kid(effective_sequencer, opening_receipt)?,
        )?;
        let (opening_seq, _, opening_receipt_json) =
            direct_request_bootstrap::verify_opening_receipt(
                bootstrap,
                opening_receipt,
                effective_sequencer,
                &sequencer_receipt_key,
            )?;
        let opening_seq = i64::try_from(opening_seq)
            .map_err(|_| MLSError::Cryptography("C33 sequence overflow".into()))?;
        let opening = bootstrap.opening.as_ref().ok_or_else(|| {
            MLSError::Cryptography("C33 sender missing authenticated opening frame".into())
        })?;
        let space_uri =
            super::live_sync::conversation_space_uri(effective_sequencer, effective_convo_id, 0);
        let now_ms = self.hooks.now_ms();
        let display_json = json!({ "text": intro_text }).to_string();
        let frame_json = String::from_utf8(opening.canonical_payload_bytes.clone())
            .map_err(|e| MLSError::Cryptography(format!("C33 opening frame: {e}")))?;
        let coords_str = serde_json::to_string(&bootstrap.coordinates)
            .map_err(|e| MLSError::Internal(e.to_string()))?;
        let metadata_snapshot_json = serde_json::to_string(
            verified_publication
                .body()
                .pointer("/artifacts/metadataSnapshot")
                .ok_or_else(|| {
                    MLSError::Cryptography(
                        "C33 signed publication missing metadata snapshot".into(),
                    )
                })?,
        )
        .map_err(|e| MLSError::Internal(format!("serialize C33 metadata snapshot: {e}")))?;

        if crate::buggify!("after_http_2xx_before_db_commit") {
            return Err(MLSError::Internal(
                "sim buggify: after_http_2xx_before_db_commit".to_string(),
            ));
        }

        let convo_row = self.db.write_tx(|tx| {
            let Some(current_raw) = tx.get_pending_op(DIRECT_REQUEST_CREATION_OP, peer_did)? else {
                return tx.get_conversation(effective_convo_id)?.ok_or_else(|| {
                    MLSError::Internal("C33 journal disappeared before publication commit".into())
                });
            };
            let current: PendingDirectRequestCreation = serde_json::from_str(&current_raw)
                .map_err(|e| MLSError::Internal(format!("parse current C33 journal: {e}")))?;
            if !same_direct_request_attempt(pending, &current)? {
                return Err(MLSError::InvalidState(
                    "DirectRequestOwnershipChanged".into(),
                ));
            }
            kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
            self.evict_cached_group(group_id_bytes);
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id_bytes))
                .map_err(|e| MLSError::Internal(format!("load C33 roster: {e:?}")))?
                .ok_or_else(|| MLSError::group_not_found(effective_convo_id))?;
            let expected_member_dids = active_member_dids(&group)?;
            let row = ConversationRow {
                conversation_id: effective_convo_id.clone(),
                group_id: group_id_bytes.clone(),
                generation: 0,
                epoch: 1,
                last_seq: opening_seq,
                sequencer_did: effective_sequencer.clone(),
                space_uri: Some(space_uri.clone()),
                title: None,
                unread_count: 0,
                updated_at_ms: now_ms,
            };
            tx.upsert_conversation(&row)?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: effective_convo_id.clone(),
                generation: 0,
                coordinator_did: effective_sequencer.clone(),
                peer_home_ds_did: peer_home_ds_did.clone(),
                peer_did: Some(peer_did.to_owned()),
                pinned_at_ms: now_ms,
            })?;
            tx.put_account_meta(
                &format!("conversation_kind:{effective_convo_id}"),
                "direct",
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("conversation_coords:{effective_convo_id}"),
                &coords_str,
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{effective_convo_id}"),
                &metadata_snapshot_json,
                now_ms,
            )?;
            tx.put_labyrinth_state(
                &super::live_sync::live_integrity::opening_receipt_key(
                    effective_convo_id,
                    first_message_id,
                ),
                opening_receipt_json.as_bytes(),
                now_ms,
            )?;
            tx.upsert_request(&RequestRow {
                request_id: request_id.clone(),
                conversation_id: effective_convo_id.clone(),
                sender_did: self.normalized_did.clone(),
                recipient_did: peer_did.to_string(),
                consent: "outgoingPending".to_string(),
                first_message_id: Some(first_message_id.clone()),
                first_message_archived: false,
                payload_json: display_json.clone(),
                expires_at_ms: (bootstrap.import_until as i64).saturating_mul(1000),
                updated_at_ms: now_ms,
            })?;
            tx.insert_message(&MessageRow {
                message_id: first_message_id.clone(),
                conversation_id: effective_convo_id.clone(),
                group_id: group_id_bytes.clone(),
                epoch: 1,
                seq: opening_seq,
                sender_did: self.normalized_did.clone(),
                sender_device_id: canonical_dev_id.to_string(),
                plaintext_json: display_json.clone(),
                created_at_ms: now_ms,
                is_own: true,
            })?;

            // Stage C33 opening message for conversation Space archival ONLY after recipient acceptance!
            let staged_opening = QueuedLabyrinthArchivePayload {
                version: 1,
                message_id: first_message_id.clone(),
                conversation_id: effective_convo_id.clone(),
                group_id_hex: hex::encode(group_id_bytes),
                epoch: 1,
                expected_member_dids,
                seq: opening_seq,
                sender_did: self.normalized_did.clone(),
                sender_device_id: canonical_dev_id.to_string(),
                sequencer_did: effective_sequencer.clone(),
                space_uri: Some(space_uri),
                plaintext_json: display_json,
                labyrinth_frame_json: frame_json,
                mls_ciphertext_b64: STANDARD.encode(&bootstrap.initial_ciphertext),
                frame_nonce_b64: Some(STANDARD.encode(opening.frame_nonce)),
                sequencer_receipt_json: Some(opening_receipt_json),
                original_sender_attestation_json: Some(
                    serde_json::to_string(&bootstrap.original_sender_attestation).map_err(
                        |error| {
                            MLSError::Internal(format!(
                                "serialize C33 original sender attestation: {error}"
                            ))
                        },
                    )?,
                ),
                created_at_ms: now_ms,
            };
            tx.put_labyrinth_state(
                &format!(
                    "native.message:{effective_convo_id}:{}",
                    staged_opening.message_id
                ),
                &serde_json::to_vec(&staged_opening)?,
                now_ms,
            )?;
            tx.put_labyrinth_state(
                &format!("push.verified_receipt:{effective_convo_id}:{first_message_id}"),
                b"1",
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("c33_pending_opening:{effective_convo_id}"),
                &serde_json::to_string(&staged_opening)
                    .map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms,
            )?;
            super::live_sync::live_integrity::reapply_opening_deletion(
                tx,
                effective_convo_id,
                &self.normalized_did,
            )?;
            // The attempt is resolved in the same write that applies its bootstrap.
            if !tx.delete_pending_op_if_payload(
                DIRECT_REQUEST_CREATION_OP,
                peer_did,
                &current_raw,
            )? {
                return Err(MLSError::InvalidState(
                    "DirectRequestOwnershipChanged".into(),
                ));
            }
            Ok(row)
        })?;

        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        self.notify_change(PlatformChangeEvent::RequestsUpdated);
        Ok(convo_row)
    }

    /// CAS `pending` in its own write transaction, never around HTTP (`I6`). Losing ownership
    /// leaves the winner untouched so the caller can reload its immutable publication.
    fn save_direct_request_creation(
        &self,
        peer_did: &str,
        pending: &PendingDirectRequestCreation,
        expected_raw: &mut String,
    ) -> Result<bool, MLSError> {
        let payload = serde_json::to_string(pending)
            .map_err(|e| MLSError::Internal(format!("serialize pending direct request: {e}")))?;
        let changed = self.db.write_tx(|tx| {
            tx.compare_exchange_pending_op(
                DIRECT_REQUEST_CREATION_OP,
                peer_did,
                Some(expected_raw.as_str()),
                &payload,
                self.hooks.now_ms(),
            )
        })?;
        if changed {
            *expected_raw = payload;
        }
        Ok(changed)
    }

    /// Drop the creation journal only if this caller still owns the exact bytes.
    fn forget_c33_creation(&self, peer_did: &str, expected_raw: &str, error: MLSError) -> MLSError {
        match self.db.write_tx(|tx| {
            tx.delete_pending_op_if_payload(DIRECT_REQUEST_CREATION_OP, peer_did, expected_raw)
        }) {
            Ok(true) => error,
            Ok(false) => MLSError::InvalidState("DirectRequestOwnershipChanged".into()),
            Err(db) => db,
        }
    }

    /// P1-4(c): Handle a verified `directRequestExistingDirectReceipt` (`ExistingDirect`) without
    /// silently dropping the caller's opening `intro_text`.
    ///
    /// Atomically retires the losing creation journal and durably queues `intro_text` for the
    /// winning `conversationId` in one `BEGIN IMMEDIATE` transaction, then adopts the winning
    /// conversation (importing and accepting an incoming request from `peer_did` if needed) and
    /// immediately re-encrypts/sends `intro_text` into it. If the winning conversation cannot be
    /// imported or sent yet, `intro_text` remains durably queued in [`EXISTING_DIRECT_INTRO_OP`]
    /// for [`Self::flush_pending_existing_direct_intros`] during `sync()`.
    fn handle_c33_existing_direct_tie(
        &self,
        peer_did: &str,
        expected_raw: &str,
        pending: &PendingDirectRequestCreation,
        receipt: &Value,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<ConversationRow, MLSError> {
        let winner_raw = receipt["conversationId"].as_str().ok_or_else(|| {
            MLSError::Cryptography("ExistingDirect receipt missing conversationId".into())
        })?;
        let winner_cid = uuid_v4(winner_raw, "conversationId")?
            .hyphenated()
            .to_string();
        let requires_acceptance = receipt["requiresAcceptance"].as_bool().unwrap_or(false);
        let now_ms = self.hooks.now_ms();
        let queued = (!pending.intro_text.trim().is_empty()).then(|| PendingExistingDirectIntro {
            conversation_id: winner_cid.clone(),
            message_id: pending.first_message_id.clone(),
            peer_did: peer_did.to_owned(),
            intro_text: pending.intro_text.clone(),
        });
        let queued_json = queued
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| MLSError::Internal(format!("serialize existing direct intro: {e}")))?;

        let owned = self.db.write_tx(|tx| {
            let deleted = tx.delete_pending_op_if_payload(
                DIRECT_REQUEST_CREATION_OP,
                peer_did,
                expected_raw,
            )?;
            if !deleted {
                return Ok(false);
            }
            if let Some(ref payload) = queued_json {
                if tx
                    .get_pending_op(EXISTING_DIRECT_INTRO_OP, &winner_cid)?
                    .is_none()
                {
                    tx.put_pending_op(EXISTING_DIRECT_INTRO_OP, &winner_cid, payload, now_ms)?;
                }
            }
            Ok(true)
        })?;
        if !owned {
            return Err(MLSError::InvalidState(
                "DirectRequestOwnershipChanged".into(),
            ));
        }

        // Adopt the winning conversation locally if it is not already present.
        if self
            .db
            .read_tx(|tx| tx.get_conversation(&winner_cid))?
            .is_none()
        {
            let _ = self.import_incoming_c33_direct_request(canonical_dev_id, signer, &winner_cid);
        }
        let Some(_) = self.db.read_tx(|tx| tx.get_conversation(&winner_cid))? else {
            return Err(MLSError::InvalidState("ExistingDirect".into()));
        };

        // If the winning conversation is an incoming pending request from the same peer,
        // accept it automatically (the user just explicitly initiated a 1:1 with `peer_did`).
        let incoming_req_id = self.db.read_tx(|tx| {
            let rows = tx.list_requests(None)?;
            Ok(rows
                .into_iter()
                .find(|r| {
                    r.conversation_id == winner_cid
                        && r.sender_did == peer_did
                        && r.recipient_did == self.normalized_did
                        && (r.consent == "incomingPending"
                            || (requires_acceptance && r.consent == "pending"))
                })
                .map(|r| r.request_id))
        })?;
        if let Some(req_id) = incoming_req_id {
            let _ = self.accept_direct_request_live_or_offline(&req_id);
        }

        let _ = self.try_flush_existing_direct_intro(&winner_cid);
        self.db
            .read_tx(|tx| tx.get_conversation(&winner_cid))?
            .ok_or_else(|| MLSError::InvalidState("ExistingDirect".into()))
    }

    /// Attempt to re-encrypt and send a preserved `ExistingDirect` opening `intro_text` into its
    /// winning conversation, deleting the durable queue row once sent.
    fn try_flush_existing_direct_intro(&self, winner_cid: &str) -> Result<bool, MLSError> {
        let Some(raw) = self
            .db
            .read_tx(|tx| tx.get_pending_op(EXISTING_DIRECT_INTRO_OP, winner_cid))?
        else {
            return Ok(false);
        };
        let queued: PendingExistingDirectIntro = serde_json::from_str(&raw)
            .map_err(|e| MLSError::Internal(format!("parse existing direct intro: {e}")))?;
        let Some(convo) = self.db.read_tx(|tx| tx.get_conversation(winner_cid))? else {
            return Ok(false);
        };
        if self.is_conversation_closed(winner_cid)? || self.is_retired(&convo)? {
            return Ok(false);
        }
        // If still an unaccepted incoming request from `queued.peer_did`, accept it first.
        let pending_incoming_req_id = self.db.read_tx(|tx| {
            let rows = tx.list_requests(None)?;
            Ok(rows
                .into_iter()
                .find(|r| {
                    r.conversation_id == winner_cid
                        && r.sender_did == queued.peer_did
                        && r.recipient_did == self.normalized_did
                        && matches!(r.consent.as_str(), "incomingPending" | "pending")
                })
                .map(|r| r.request_id))
        })?;
        if let Some(req_id) = pending_incoming_req_id {
            self.accept_direct_request_live_or_offline(&req_id)?;
        }
        // Refuse to send while an unrelated request for this conversation is still unaccepted.
        let still_unaccepted = self.db.read_tx(|tx| {
            let rows = tx.list_requests(None)?;
            Ok(rows.into_iter().any(|r| {
                r.conversation_id == winner_cid
                    && matches!(
                        r.consent.as_str(),
                        "incomingPending" | "outgoingPending" | "pending"
                    )
            }))
        })?;
        if still_unaccepted {
            return Ok(false);
        }
        self.send_message_live(
            &queued.conversation_id,
            &queued.message_id,
            &queued.intro_text,
        )?;
        self.db.write_tx(|tx| {
            tx.delete_pending_op(EXISTING_DIRECT_INTRO_OP, winner_cid)?;
            Ok(())
        })?;
        Ok(true)
    }

    /// Drain all preserved `ExistingDirect` opening messages whose winning conversations are now
    /// locally active and accepted (`P1-4c`).
    pub(super) fn flush_pending_existing_direct_intros(&self) -> Result<u32, MLSError> {
        let items = self
            .db
            .read_tx(|tx| tx.list_pending_ops_by_kind(EXISTING_DIRECT_INTRO_OP))?;
        let mut flushed = 0u32;
        for (winner_cid, _) in items {
            match self.try_flush_existing_direct_intro(&winner_cid) {
                Ok(true) => flushed = flushed.saturating_add(1),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(
                        cid = %winner_cid,
                        %error,
                        "deferred flush of preserved ExistingDirect intro_text"
                    );
                }
            }
        }
        Ok(flushed)
    }

    /// A refused prepare may resolve its pre-publication journal. Once publication bytes exist,
    /// no unsigned response proves nonpublication: every 4xx/5xx/auth failure retains them.
    fn c33_refused(
        &self,
        peer_did: &str,
        pending: &mut PendingDirectRequestCreation,
        expected_raw: &mut String,
        url: &str,
        resp: &PlatformHttpResponse,
    ) -> MLSError {
        let decoded = decode_chat_response_error(resp);
        let error = decoded.to_mls_error(format_args!("POST {url}"));
        let terminal = is_terminal_rejection(resp);
        if terminal && pending.publish.is_none() {
            return self.forget_c33_creation(peer_did, expected_raw, error);
        }
        let delay_ms = if terminal {
            0
        } else {
            decoded
                .retry_after_secs
                .or_else(|| retry_after_secs(resp.header("retry-after")))
                .unwrap_or(0)
                * 1_000
        };
        pending.retry_at_ms = self.hooks.now_ms().saturating_add(delay_ms as i64);
        pending.retry_code = decoded.protocol_code.clone();
        match self.save_direct_request_creation(peer_did, pending, expected_raw) {
            Ok(true) => error,
            Ok(false) => MLSError::InvalidState("DirectRequestOwnershipChanged".into()),
            Err(db) => db,
        }
    }

    /// Stages a genesis MLS group `group_id` of generation `generation`, this device its only
    /// leaf, in an overlay over `tx` (nothing is written): the group-creation config, its
    /// GroupInfo, GroupContext hash and confirmation tag, and its metadata snapshot (`title` and
    /// `description` at `metadata_version`, authored under `transition_id` at `origin_seq`) keyed
    /// by its epoch-0 exporter. Returns those and the staged writes.
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn stage_genesis_group(
        &self,
        tx: &crate::storage::SqlReadTx<'_>,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        canonical_dev_id: &str,
        convo_uuid: &uuid::Uuid,
        group_id: &[u8],
        generation: i64,
        transition_id: &str,
        metadata_version: u64,
        origin_seq: u64,
        title: &str,
        description: &str,
    ) -> Result<(Vec<u8>, [u8; 32], Vec<u8>, Value, KvWriteBatch), MLSError> {
        self.stage_genesis_group_with_binding(
            tx,
            signer,
            auth_generation,
            canonical_dev_id,
            convo_uuid,
            group_id,
            generation,
            transition_id,
            metadata_version,
            origin_seq,
            title,
            description,
            None,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn stage_genesis_group_with_binding(
        &self,
        tx: &crate::storage::SqlReadTx<'_>,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        canonical_dev_id: &str,
        convo_uuid: &uuid::Uuid,
        group_id: &[u8],
        generation: i64,
        transition_id: &str,
        metadata_version: u64,
        origin_seq: u64,
        title: &str,
        description: &str,
        workspace_binding: Option<crate::metadata::WorkspaceBinding>,
    ) -> Result<(Vec<u8>, [u8; 32], Vec<u8>, Value, KvWriteBatch), MLSError> {
        let now_secs = self.hooks.now_secs();
        let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
        let (ggi, gch, ctag, snap) = {
            let storage = OpenMlsKvStorage::new(&overlay);
            let provider = self.hooks.openmls_provider(storage);
            signer
                .store(provider.storage())
                .map_err(|e| MLSError::Internal(format!("store group signer: {e:?}")))?;

            let scoped_id = format!("{}#{}", self.normalized_did, canonical_dev_id);
            let own_partridge_ext = self.own_partridge_leaf_ext_for_emission(tx)?;
            let create_cfg =
                super::partridge_leaf_ext::apply_partridge_leaf_ext_to_group_config_builder(
                    MlsGroupCreateConfig::builder()
                        .ciphersuite(CIPHERSUITE)
                        .lifetime(Lifetime::init(
                            now_secs.saturating_sub(60),
                            now_secs + 29 * 86_400,
                        ))
                        .use_ratchet_tree_extension(true)
                        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                        .padding_size(crate::messaging::receive::LIVE_MLS_PADDING_SIZE)
                        .max_past_epochs(5)
                        .sender_ratchet_configuration(
                            crate::types::GroupConfig::default().sender_ratchet_configuration(),
                        ),
                    own_partridge_ext.as_ref(),
                )?
                .build();

            let mut group = MlsGroup::new_with_group_id(
                &provider,
                signer,
                &create_cfg,
                GroupId::from_slice(group_id),
                CredentialWithKey {
                    credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                    signature_key: signer.public().into(),
                },
            )
            .map_err(|e| MLSError::Cryptography(format!("create X-Wing group: {e:?}")))?;

            let ggi = group
                .export_group_info(provider.crypto(), signer, true)
                .map_err(|e| MLSError::Cryptography(format!("export_group_info: {e:?}")))?
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("serialize ggi: {e:?}")))?;
            let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
            let meta_key = derive_metadata_key_from_group(
                &mut group,
                provider.crypto(),
                provider.storage(),
                group_id,
                0,
            )
            .map_err(|e| MLSError::Cryptography(format!("derive metadata key: {e}")))?;
            let payload = GroupMetadataV1 {
                version: 1,
                title: title.to_string(),
                description: description.to_string(),
                avatar_blob_locator: None,
                avatar_content_type: None,
                workspace_binding,
                extra: Default::default(),
                space_avatar: None,
            };
            let snap = chat_wire::build_encrypted_metadata_snapshot_json_for_metadata(
                &meta_key,
                group_id,
                convo_uuid,
                generation,
                0,
                &gch,
                &ctag,
                transition_id,
                metadata_version,
                origin_seq,
                &self.normalized_did,
                canonical_dev_id,
                auth_generation,
                signer.public(),
                &payload,
                self.hooks.random_array::<12>(),
            )?;
            (ggi, gch, ctag, snap)
        };
        Ok((ggi, gch, ctag, snap, overlay.into_batch()))
    }

    #[allow(clippy::too_many_arguments)]
    fn create_group_conversation_live(
        &self,
        canonical_convo_id: &str,
        convo_uuid: &uuid::Uuid,
        sequencer_did: &str,
        canonical_dev_id: &str,
        peers: &[String],
        title: Option<String>,
        description: Option<String>,
    ) -> Result<ConversationRow, MLSError> {
        self.create_group_or_channel_conversation_live(
            canonical_convo_id,
            convo_uuid,
            sequencer_did,
            canonical_dev_id,
            peers,
            title,
            description,
            "group",
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_group_or_channel_conversation_live(
        &self,
        canonical_convo_id: &str,
        convo_uuid: &uuid::Uuid,
        sequencer_did: &str,
        canonical_dev_id: &str,
        peers: &[String],
        title: Option<String>,
        description: Option<String>,
        conversation_kind: &str,
        workspace_binding: Option<crate::metadata::WorkspaceBinding>,
    ) -> Result<ConversationRow, MLSError> {
        if sequencer_did.split('#').next() != self.config.home_ds_did.split('#').next() {
            return Err(MLSError::invalid_input(
                "sequencerDid must name the configured home DS for creation",
            ));
        }
        // Platform callers pass the service DID URL (`did:web:host#atproto_mls`). Everything
        // downstream (the journal, the conversation row, receipt checks) binds the bare DID.
        let sequencer_did = chat_wire::bare_sequencer_did(sequencer_did);
        let group_id_bytes = self.hooks.random_array::<32>().to_vec();
        let now_ms = self.hooks.now_ms();
        let transition_id = self.hooks.uuid_v4().to_string();
        let title_str = title.clone().unwrap_or_default();
        let desc_str = description.clone().unwrap_or_default();

        let (
            signer,
            new_signer_json,
            auth_generation,
            (ggi_bytes, gch, ctag, meta_snap_json, kv_batch),
        ) = self.db.read_tx(|tx| {
            let signer_json = tx.get_account_meta("enrolled_signer_json")?;
            let (signer, new_signer_str) = if let Some(raw) = signer_json {
                let s = serde_json::from_str::<SignatureKeyPair>(&raw)
                    .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))?;
                (s, None)
            } else {
                let s = self
                    .hooks
                    .signature_keypair(CIPHERSUITE.signature_algorithm())?;
                let serialized =
                    serde_json::to_string(&s).map_err(|e| MLSError::Internal(e.to_string()))?;
                (s, Some(serialized))
            };
            let auth_gen = tx
                .get_account_meta("auth_generation")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            let genesis = self.stage_genesis_group_with_binding(
                tx,
                &signer,
                auth_gen,
                canonical_dev_id,
                convo_uuid,
                &group_id_bytes,
                0,
                &transition_id,
                1,
                1,
                &title_str,
                &desc_str,
                workspace_binding.clone(),
            )?;
            Ok((signer, new_signer_str, auth_gen, genesis))
        })?;

        let mut participants = vec![json!({
            "userDid": self.normalized_did,
            "status": "active",
            "role": "admin"
        })];
        for peer in peers {
            participants.push(json!({
                "userDid": peer,
                "status": "pending",
                "role": "member",
                "invitationProvenance": {
                    "invitationTransitionId": transition_id,
                    "invitedByDid": self.normalized_did,
                    "invitedByDeviceId": canonical_dev_id,
                }
            }));
        }
        participants.sort_by(|a, b| {
            a["userDid"]
                .as_str()
                .unwrap_or("")
                .cmp(b["userDid"].as_str().unwrap_or(""))
        });

        let next_coords = json!({
            "conversationId": canonical_convo_id,
            "generation": 0,
            "stateVersion": 0,
            "groupId": { "$bytes": STANDARD.encode(&group_id_bytes) },
            "epoch": 0,
            "groupContextHash": { "$bytes": STANDARD.encode(gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
            "lifecycle": "active",
        });

        let mut create_body = json!({
            "$type": "blue.catbird.chat.defs#creationBody",
            "signatureDomain": "CATBIRD-CHAT-CREATE\0",
            "conversationId": canonical_convo_id,
            "conversationKind": conversation_kind,
            "transitionId": transition_id,
            "idempotencyKey": transition_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_generation,
            "absence": true,
            "next": next_coords,
            "manifest": {
                "participants": participants,
                "actorLeaf": {
                    "userDid": self.normalized_did,
                    "deviceId": canonical_dev_id,
                    "leafOrigin": "genesis",
                }
            },
            "genesisGroupInfo": {
                "framing": "mlsMessage",
                "contentType": "groupInfo",
                "bytes": { "$bytes": STANDARD.encode(&ggi_bytes) },
                "sha256": STANDARD.encode(Sha256::digest(&ggi_bytes)),
            },
            "metadataSnapshot": meta_snap_json,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });
        if conversation_kind == "channel" {
            if let Some(ref wb) = workspace_binding {
                if self.is_od1c_enforcement_enabled()? {
                    create_body["workspaceBinding"] =
                        crate::workspaces::workspace_binding_to_wire_json(wb)?;
                }
            }
        }
        if crate::planted::is_planted_bug_active(
            crate::planted::PlantedBug::P2PrematureMergeBeforeServerAccept,
        ) {
            self.db.write_tx(|tx| {
                self.evict_cached_group(&group_id_bytes);
                Ok(kv_batch.apply(&RusqliteKvBackend(tx.conn()))?)
            })?;
        }

        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.normalized_did,
            canonical_dev_id,
            Some(auth_generation),
            CanonicalOperation::CreateConversation,
            &create_body,
            &signer,
        )?;
        let request = prepared.body.unwrap_or_default();
        let request_value: Value = serde_json::from_slice(&request)?;
        let signed_at = request_value["signedRequest"]["body"]["signedAt"]
            .as_str()
            .ok_or_else(|| MLSError::Internal("creation signedAt missing".into()))?
            .to_string();
        let pending = chat_wire::PendingGroupCreation {
            version: chat_wire::GROUP_CREATION_JOURNAL_VERSION,
            conversation_id: canonical_convo_id.to_string(),
            journal_id: transition_id.clone(),
            sequencer_did: sequencer_did.to_string(),
            group_id: group_id_bytes,
            signer_public_key: signer.public().to_vec(),
            attempts: vec![chat_wire::PendingGroupCreationAttempt {
                operation_id: transition_id,
                signed_at,
                request,
                expired_confirmed: false,
            }],
            kv_batch,
            title,
            description,
            new_signer_json,
            created_at_ms: now_ms,
            retry_at_ms: 0,
            retry_count: 0,
            retry_code: None,
            rate_limited_until_ms: None,
            last_server_refusal: None,
            conversation_kind: (conversation_kind != "group").then(|| conversation_kind.to_owned()),
            workspace_binding,
        };
        let payload = serde_json::to_string(&pending)?;
        self.db.write_tx(|tx| {
            if group_creation_record(tx.conn(), canonical_convo_id)?.is_none() {
                tx.put_pending_op(GROUP_CREATION_OP, &pending.journal_id, &payload, now_ms)?;
            }
            Ok(())
        })?;
        self.resume_pending_group_creation(canonical_convo_id)?
            .ok_or_else(|| MLSError::Internal("group creation journal disappeared".into()))
    }

    fn pending_group_creation_endpoint(
        &self,
        pending: &chat_wire::PendingGroupCreation,
    ) -> Result<String, MLSError> {
        if pending.sequencer_did.split('#').next() != self.config.home_ds_did.split('#').next() {
            return Err(MLSError::Cryptography(
                "group creation journal sequencer identity changed".into(),
            ));
        }
        let endpoint = self.ds_base();
        if endpoint.trim().is_empty() {
            return Err(MLSError::InvalidState(
                "group creation sequencer endpoint is unavailable".into(),
            ));
        }
        Ok(endpoint)
    }

    fn verified_pending_group_creation(
        &self,
        pending: &chat_wire::PendingGroupCreation,
    ) -> Result<Vec<VerifiedGroupCreationAttempt>, MLSError> {
        if pending.attempts.is_empty() || pending.attempts[0].operation_id != pending.journal_id {
            return Err(MLSError::Cryptography(
                "group creation journal has no stable first attempt".into(),
            ));
        }
        if pending.attempts.len() > chat_wire::GROUP_CREATION_MAX_ATTEMPTS {
            return Err(MLSError::Cryptography(
                "group creation journal exceeds maximum attempts".into(),
            ));
        }
        let mut operation_ids = BTreeSet::new();
        let mut first_next = None;
        let mut first_group_info = None;
        let mut verified = Vec::with_capacity(pending.attempts.len());
        for attempt in &pending.attempts {
            if !operation_ids.insert(attempt.operation_id.as_str()) {
                return Err(MLSError::Cryptography(
                    "group creation journal repeats an operation id".into(),
                ));
            }
            let submitted: Value = serde_json::from_slice(&attempt.request)
                .map_err(|e| MLSError::Internal(format!("parse group creation request: {e}")))?;
            let signed = &submitted["signedRequest"];
            let (body, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                signed,
                SignedMutationKind::Creation,
                &pending.signer_public_key,
            )?;
            let signed_at = body["signedAt"].as_str().ok_or_else(|| {
                MLSError::Cryptography("creation attempt signedAt missing".into())
            })?;
            let next = chat_wire::canonicalize_wire_coordinate(&body["next"], None)?;
            let pending_provenance_matches = body
                .pointer("/manifest/participants")
                .and_then(Value::as_array)
                .is_some_and(|participants| {
                    participants.iter().all(|participant| {
                        participant["status"] != "pending"
                            || participant
                                .pointer("/invitationProvenance/invitationTransitionId")
                                .and_then(Value::as_str)
                                == Some(attempt.operation_id.as_str())
                    })
                });
            let mismatch = if body["conversationId"] != pending.conversation_id {
                Some("conversationId")
            } else if body["transitionId"] != attempt.operation_id {
                Some("transitionId")
            } else if body["idempotencyKey"] != attempt.operation_id {
                Some("idempotencyKey")
            } else if body["actorDid"] != self.normalized_did {
                Some("actorDid")
            } else if body["keyId"] != derive_key_id(&pending.signer_public_key) {
                Some("keyId")
            } else if signed_at != attempt.signed_at {
                Some("signedAt")
            } else if chat_wire::json_bytes(&next["groupId"])? != pending.group_id {
                Some("groupId")
            } else if body
                .pointer("/metadataSnapshot/originTransitionId")
                .and_then(Value::as_str)
                != Some(attempt.operation_id.as_str())
                || body
                    .pointer("/metadataSnapshot/authorProof/originTransitionId")
                    .and_then(Value::as_str)
                    != Some(attempt.operation_id.as_str())
            {
                Some("metadata provenance")
            } else if !pending_provenance_matches {
                Some("invitation provenance")
            } else if first_next
                .as_ref()
                .is_some_and(|baseline| baseline != &next)
            {
                Some("genesis coordinates")
            } else if first_group_info
                .as_ref()
                .is_some_and(|baseline| baseline != &body["genesisGroupInfo"])
            {
                Some("genesis GroupInfo")
            } else {
                None
            };
            if let Some(field) = mismatch {
                return Err(MLSError::Cryptography(format!(
                    "group creation journal signed {field} mismatch"
                )));
            }
            chat_wire::group_creation_attempt_signed_at_ms(attempt)?;
            first_next.get_or_insert_with(|| next.clone());
            first_group_info.get_or_insert_with(|| body["genesisGroupInfo"].clone());
            verified.push(VerifiedGroupCreationAttempt {
                submitted,
                body,
                digest,
            });
        }
        Ok(verified)
    }

    fn pending_group_creation_signer(
        &self,
        pending: &chat_wire::PendingGroupCreation,
    ) -> Result<SignatureKeyPair, MLSError> {
        let signer = if let Some(raw) = &pending.new_signer_json {
            serde_json::from_str(raw)
                .map_err(|e| MLSError::Internal(format!("deserialize pending signer: {e}")))?
        } else {
            self.load_enrolled_signer_and_auth_gen()?.0
        };
        if signer.public() != pending.signer_public_key {
            return Err(MLSError::Cryptography(
                "group creation journal signer changed".into(),
            ));
        }
        Ok(signer)
    }

    /// The signed state read uses the journaled sequencer identity and the currently resolved URL.
    /// Only exact `ConversationNotFound` is absence; every other refusal remains unverified.
    fn pending_group_creation_presence(
        &self,
        pending: &chat_wire::PendingGroupCreation,
        verified_body: &Value,
    ) -> Result<GroupCreationPresence, MLSError> {
        const NSID: &str = "blue.catbird.chat.getConversationState";
        let signer = self.pending_group_creation_signer(pending)?;
        let actor_device_id = verified_body["actorDeviceId"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("creation actorDeviceId missing".into()))?;
        let params = [
            ("conversationId", pending.conversation_id.as_str()),
            ("actorDeviceId", actor_device_id),
        ];
        let canonical_query = chat_wire::canonical_query_string(&params);
        let headers = chat_wire::build_chat_read_headers(
            NSID,
            &canonical_query,
            &self.normalized_did,
            actor_device_id,
            &signer,
            self.hooks.now_ms(),
        )?;
        let base = self.pending_group_creation_endpoint(pending)?;
        let url = format!(
            "{}/xrpc/{NSID}?{canonical_query}",
            base.trim_end_matches('/')
        );
        let response = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".into(),
            url: url.clone(),
            headers,
            body: None,
        })?;
        if response.status >= 400 {
            let code = serde_json::from_slice::<ChatProtocolFailure<'_>>(&response.body)
                .ok()
                .map(|failure| failure.error.into_owned());
            if response.status == 400 && code.as_deref() == Some("ConversationNotFound") {
                return Ok(GroupCreationPresence::Absent);
            }
            let error = chat_response_error(format_args!("GET {url}"), &response);
            self.mark_device_unregistered_if_applicable(&error);
            return Err(error);
        }
        if response.body.iter().all(|byte| byte.is_ascii_whitespace()) {
            return Err(MLSError::Internal(
                "empty group creation existence response".into(),
            ));
        }
        let answer: Value = serde_json::from_slice(&response.body)
            .map_err(|e| MLSError::Internal(format!("parse creation existence response: {e}")))?;
        let state = answer
            .get("state")
            .or_else(|| answer.pointer("/result/state"))
            .ok_or_else(|| {
                MLSError::Cryptography("creation existence answer missing state".into())
            })?;
        if state
            .pointer("/coordinates/conversationId")
            .and_then(Value::as_str)
            != Some(pending.conversation_id.as_str())
        {
            return Err(MLSError::Cryptography(
                "creation existence answer names another conversation".into(),
            ));
        }
        Ok(GroupCreationPresence::Exists)
    }

    /// Verify the receipted first entry. An exact journaled signed request is ours; otherwise the
    /// creator signature must verify under its current PDS device record before it is foreign proof.
    fn pending_group_creation_entry_proof(
        &self,
        pending: &chat_wire::PendingGroupCreation,
        attempts: &[VerifiedGroupCreationAttempt],
    ) -> Result<GroupCreationEntryProof, MLSError> {
        let actor_device_id = attempts[0].body["actorDeviceId"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("creation actorDeviceId missing".into()))?;
        let page = self.query_signed_chat_ds(
            "blue.catbird.chat.getEntries",
            &[
                ("actorDeviceId", actor_device_id),
                ("afterSeq", "0"),
                ("conversationId", pending.conversation_id.as_str()),
                ("limit", "1"),
            ],
            actor_device_id,
            &self.pending_group_creation_signer(pending)?,
        )?;
        let entry = page
            .get("entries")
            .and_then(Value::as_array)
            .and_then(|entries| entries.first())
            .ok_or_else(|| {
                MLSError::Cryptography("existing conversation has no creation entry".into())
            })?;
        if entry["$type"] != CREATION_ENTRY_KIND
            || entry["seq"].as_i64() != Some(1)
            || entry["conversationId"] != pending.conversation_id
        {
            return Err(MLSError::Cryptography(
                "first conversation entry is not its creation".into(),
            ));
        }
        let signed = entry
            .get("signedRequest")
            .ok_or_else(|| MLSError::Cryptography("creation entry missing signedRequest".into()))?;
        if let Some((index, attempt)) = attempts
            .iter()
            .enumerate()
            .find(|(_, attempt)| signed == &attempt.submitted["signedRequest"])
        {
            self.verify_control_entry_receipt(
                &pending.sequencer_did,
                &pending.conversation_id,
                entry,
                1,
                &attempt.body,
                &attempt.digest,
            )?;
            return Ok(GroupCreationEntryProof::Own(index));
        }

        let unverified_body = signed.get("body").ok_or_else(|| {
            MLSError::Cryptography("foreign creation signedRequest has no body".into())
        })?;
        let actor_did = unverified_body["actorDid"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("foreign creation actorDid missing".into()))?;
        let actor_device_id = unverified_body["actorDeviceId"].as_str().ok_or_else(|| {
            MLSError::Cryptography("foreign creation actorDeviceId missing".into())
        })?;
        let key_id = unverified_body["keyId"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("foreign creation keyId missing".into()))?;
        let authorized = self.fetch_and_cache_authorized_pds_device_keys(actor_did)?;
        let key = authorized
            .iter()
            .find(|candidate| {
                candidate.did == actor_did
                    && candidate.device_id == actor_device_id
                    && derive_key_id(&candidate.signature_public_key) == key_id
            })
            .ok_or_else(|| {
                MLSError::Cryptography("foreign creation signer is not PDS-authorized".into())
            })?;
        let (body, digest) = chat_wire::verify_signed_mutation_body_and_digest(
            signed,
            SignedMutationKind::Creation,
            &key.signature_public_key,
        )?;
        if body["conversationId"] != pending.conversation_id
            || body["transitionId"] != entry["entryId"]
            || body["idempotencyKey"] != body["transitionId"]
            || body["actorDid"] != actor_did
            || body["actorDeviceId"] != actor_device_id
            || body["keyId"] != key_id
        {
            return Err(MLSError::Cryptography(
                "foreign creation entry coordinates do not verify".into(),
            ));
        }
        self.verify_control_entry_receipt(
            &pending.sequencer_did,
            &pending.conversation_id,
            entry,
            1,
            &body,
            &digest,
        )?;
        Ok(GroupCreationEntryProof::Foreign)
    }

    fn resign_pending_group_creation(
        &self,
        journal_id: &str,
        expected_payload: &str,
        pending: &mut chat_wire::PendingGroupCreation,
        verified_body: &Value,
    ) -> Result<(), MLSError> {
        let signer = self.pending_group_creation_signer(pending)?;
        let convo_uuid = uuid::Uuid::parse_str(&pending.conversation_id)
            .map_err(|_| MLSError::Cryptography("journaled conversationId is not a UUID".into()))?;
        let actor_device_id = verified_body["actorDeviceId"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("creation actorDeviceId missing".into()))?;
        let auth_generation = verified_body["authGeneration"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("creation authGeneration missing".into()))?;
        let next = chat_wire::canonicalize_wire_coordinate(&verified_body["next"], None)?;
        let generation = next["generation"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("creation generation missing".into()))?;
        let epoch = next["epoch"]
            .as_u64()
            .ok_or_else(|| MLSError::Cryptography("creation epoch missing".into()))?;
        let group_context_hash = chat_wire::json_bytes(&next["groupContextHash"])?;
        let confirmation_tag = chat_wire::json_bytes(&next["confirmationTag"])?;
        let metadata_snapshot = &verified_body["metadataSnapshot"];
        let metadata_version = metadata_snapshot["metadataVersion"]
            .as_u64()
            .ok_or_else(|| MLSError::Cryptography("creation metadataVersion missing".into()))?;
        let origin_seq = metadata_snapshot
            .pointer("/authorProof/originSeq")
            .and_then(Value::as_u64)
            .ok_or_else(|| MLSError::Cryptography("creation metadata originSeq missing".into()))?;
        let metadata_key = self.db.read_tx(|tx| {
            let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
            pending.kv_batch.apply(&overlay)?;
            let storage = OpenMlsKvStorage::new(&overlay);
            let provider = self.hooks.openmls_provider(storage);
            let mut group =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&pending.group_id))
                    .map_err(|e| MLSError::Internal(format!("load staged genesis group: {e:?}")))?
                    .ok_or_else(|| MLSError::group_not_found(&pending.conversation_id))?;
            chat_wire::require_coordinate_names_group(&next, &group, &provider)?;
            derive_metadata_key_from_group(
                &mut group,
                provider.crypto(),
                provider.storage(),
                &pending.group_id,
                epoch,
            )
            .map_err(|e| MLSError::Cryptography(format!("derive staged metadata key: {e}")))
        })?;

        let fresh_operation_id = self.hooks.uuid_v4().to_string();
        let fresh_payload = GroupMetadataV1 {
            version: 1,
            title: pending.title.clone().unwrap_or_default(),
            description: pending.description.clone().unwrap_or_default(),
            avatar_blob_locator: None,
            avatar_content_type: None,
            workspace_binding: pending.workspace_binding.clone(),
            extra: Default::default(),
            space_avatar: None,
        };
        let fresh_metadata = chat_wire::build_encrypted_metadata_snapshot_json_for_metadata(
            &metadata_key,
            &pending.group_id,
            &convo_uuid,
            generation,
            epoch,
            &group_context_hash,
            &confirmation_tag,
            &fresh_operation_id,
            metadata_version,
            origin_seq,
            &self.normalized_did,
            actor_device_id,
            auth_generation,
            signer.public(),
            &fresh_payload,
            self.hooks.random_array::<12>(),
        )?;
        let signed_at = self.hooks.now_rfc3339_millis();
        let mut fresh_body = verified_body.clone();
        fresh_body["transitionId"] = json!(fresh_operation_id);
        fresh_body["idempotencyKey"] = json!(fresh_operation_id);
        fresh_body["signedAt"] = json!(signed_at);
        fresh_body["metadataSnapshot"] = fresh_metadata;
        if let Some(participants) = fresh_body
            .pointer_mut("/manifest/participants")
            .and_then(Value::as_array_mut)
        {
            for participant in participants {
                if let Some(invitation_transition_id) =
                    participant.pointer_mut("/invitationProvenance/invitationTransitionId")
                {
                    *invitation_transition_id = json!(fresh_operation_id);
                }
            }
        }
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.normalized_did,
            actor_device_id,
            Some(auth_generation),
            CanonicalOperation::CreateConversation,
            &fresh_body,
            &signer,
        )?;
        while pending.attempts.len() >= chat_wire::GROUP_CREATION_MAX_ATTEMPTS {
            pending.attempts.remove(1);
        }
        pending
            .attempts
            .push(chat_wire::PendingGroupCreationAttempt {
                operation_id: fresh_operation_id,
                signed_at,
                request: prepared.body.unwrap_or_default(),
                expired_confirmed: false,
            });
        let now_ms = self.hooks.now_ms();
        pending.retry_at_ms = now_ms;
        pending.retry_count = 0;
        pending.retry_code = Some("GroupCreationResigned".into());
        let updated = serde_json::to_string(pending)
            .map_err(|e| MLSError::Internal(format!("serialize resigned creation: {e}")))?;
        let changed = self.db.write_tx(|tx| {
            tx.compare_exchange_pending_op(
                GROUP_CREATION_OP,
                journal_id,
                Some(expected_payload),
                &updated,
                pending.created_at_ms,
            )
        })?;
        if !changed {
            return Err(MLSError::InvalidState(
                "GroupCreationOwnershipChanged".into(),
            ));
        }
        Ok(())
    }

    fn defer_pending_group_creation_retry(
        &self,
        journal_id: &str,
        expected_payload: &str,
        pending: &mut chat_wire::PendingGroupCreation,
        retry_code: String,
        retry_after: Option<&str>,
    ) -> Result<(), MLSError> {
        pending.retry_count = pending.retry_count.saturating_add(1);
        pending.retry_at_ms =
            self.hooks
                .now_ms()
                .saturating_add(chat_wire::group_creation_retry_delay_ms(
                    pending.retry_count,
                    retry_after_secs(retry_after),
                ));
        pending.retry_code = Some(retry_code);
        // The service answered without rate limiting this pass, so no rate-limit deadline holds.
        pending.rate_limited_until_ms = None;
        self.store_group_creation_deferral(journal_id, expected_payload, pending)
    }

    /// Defer after the delivery service's rate limiter refused a replay. The deadline is its
    /// `Retry-After`, floored at [`chat_wire::GROUP_CREATION_RATE_LIMIT_FLOOR_SECS`], and is kept
    /// apart from ordinary backoff so an explicit retry honors it too.
    fn defer_rate_limited_group_creation(
        &self,
        journal_id: &str,
        expected_payload: &str,
        pending: &mut chat_wire::PendingGroupCreation,
        retry_after: Option<&str>,
    ) -> Result<(), MLSError> {
        let delay_secs = retry_after_secs(retry_after)
            .unwrap_or(0)
            .max(chat_wire::GROUP_CREATION_RATE_LIMIT_FLOOR_SECS);
        pending.retry_count = pending.retry_count.saturating_add(1);
        pending.retry_at_ms =
            self.hooks
                .now_ms()
                .saturating_add(chat_wire::group_creation_retry_delay_ms(
                    pending.retry_count,
                    Some(delay_secs),
                ));
        pending.retry_code = Some(chat_wire::GROUP_CREATION_RATE_LIMITED_CODE.into());
        pending.rate_limited_until_ms = Some(pending.retry_at_ms);
        self.store_group_creation_deferral(journal_id, expected_payload, pending)
    }

    fn store_group_creation_deferral(
        &self,
        journal_id: &str,
        expected_payload: &str,
        pending: &chat_wire::PendingGroupCreation,
    ) -> Result<(), MLSError> {
        let updated = serde_json::to_string(pending)
            .map_err(|e| MLSError::Internal(format!("serialize group creation journal: {e}")))?;
        let changed = self.db.write_tx(|tx| {
            tx.compare_exchange_pending_op(
                GROUP_CREATION_OP,
                journal_id,
                Some(expected_payload),
                &updated,
                pending.created_at_ms,
            )
        })?;
        if !changed {
            return Err(MLSError::InvalidState(
                "GroupCreationOwnershipChanged".into(),
            ));
        }
        Ok(())
    }

    fn delete_pending_group_creation(
        &self,
        journal_id: &str,
        expected_payload: &str,
    ) -> Result<(), MLSError> {
        if !self.db.write_tx(|tx| {
            tx.delete_pending_op_if_payload(GROUP_CREATION_OP, journal_id, expected_payload)
        })? {
            return Err(MLSError::InvalidState(
                "GroupCreationOwnershipChanged".into(),
            ));
        }
        Ok(())
    }

    fn pending_group_creation_error(pending: &chat_wire::PendingGroupCreation) -> MLSError {
        MLSError::GroupCreationPending {
            conversation_id: pending.conversation_id.clone(),
            retry_at_ms: pending.retry_at_ms,
            last_error_code: pending
                .retry_code
                .clone()
                .unwrap_or_else(|| "GroupCreationRetryDeferred".into()),
        }
    }

    fn adopt_pending_group_creation(
        &self,
        journal_id: &str,
        payload: &str,
        pending: &chat_wire::PendingGroupCreation,
        attempt: &VerifiedGroupCreationAttempt,
        server_seq: i64,
    ) -> Result<ConversationRow, MLSError> {
        if crate::buggify!("after_http_2xx_before_db_commit") {
            return Err(MLSError::Internal(
                "sim buggify: after_http_2xx_before_db_commit".to_string(),
            ));
        }
        let conversation_id = pending.conversation_id.as_str();
        let next = chat_wire::canonicalize_wire_coordinate(&attempt.body["next"], None)?;
        let metadata_snapshot = &attempt.body["metadataSnapshot"];
        let roster =
            chat_wire::roster_from_participants(&attempt.body["manifest"]["participants"])?;
        let generation = next["generation"].as_i64().unwrap_or_default();
        let epoch = next["epoch"].as_i64().unwrap_or_default();
        let space_uri = super::live_sync::conversation_space_uri(
            &pending.sequencer_did,
            conversation_id,
            generation,
        );
        let coords = serde_json::to_string(&next)?;
        let snapshot = serde_json::to_string(metadata_snapshot)?;
        let title_str = pending.title.clone().unwrap_or_default();
        let description_str = pending.description.clone().unwrap_or_default();
        let now_ms = pending.created_at_ms;
        let row = self.db.write_tx(|tx| {
            if tx.get_pending_op(GROUP_CREATION_OP, journal_id)?.as_deref() != Some(payload) {
                if let Some(conversation) = tx.get_conversation(conversation_id)? {
                    return Ok(conversation);
                }
                return Err(MLSError::InvalidState(
                    "GroupCreationOwnershipChanged".into(),
                ));
            }
            pending.kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&pending.group_id))
                .map_err(|e| MLSError::Internal(format!("load journaled genesis group: {e:?}")))?
                .ok_or_else(|| MLSError::group_not_found(conversation_id))?;
            chat_wire::require_coordinate_names_group(&next, &group, &provider)?;
            if let Some(raw_signer) = &pending.new_signer_json {
                tx.put_account_meta("enrolled_signer_json", raw_signer, now_ms)?;
            }
            if pending.title.is_some()
                || pending.description.is_some()
                || pending.workspace_binding.is_some()
            {
                let metadata = GroupMetadataV1 {
                    version: 1,
                    title: title_str.clone(),
                    description: description_str.clone(),
                    avatar_blob_locator: None,
                    avatar_content_type: None,
                    workspace_binding: pending.workspace_binding.clone(),
                    extra: Default::default(),
                    space_avatar: None,
                };
                tx.upsert_group_metadata(&chat_wire::group_metadata_row_from_v1(
                    conversation_id,
                    1,
                    0,
                    &metadata,
                    now_ms,
                )?)?;
            }
            let effective_kind = pending
                .conversation_kind
                .as_deref()
                .or_else(|| attempt.body["conversationKind"].as_str())
                .unwrap_or("group");
            tx.put_account_meta(
                &format!("conversation_kind:{conversation_id}"),
                effective_kind,
                now_ms,
            )?;
            if effective_kind == "channel" || pending.workspace_binding.is_some() {
                #[cfg(feature = "labyrinth")]
                super::channel_archive::init_channel_genesis_era_tx(
                    tx,
                    &group,
                    &provider,
                    conversation_id,
                    generation.max(0) as u64,
                    pending.workspace_binding.as_ref().map(
                        crate::client::channel_archive::ChannelHistoryVisibilityDto::from_binding,
                    ),
                    &self.normalized_did,
                    now_ms,
                )?;
                super::live_sync::record_roster_roles_in_timeline(
                    tx,
                    conversation_id,
                    server_seq,
                    &roster,
                    now_ms,
                )?;
                if let Some(ref binding) = pending.workspace_binding {
                    super::live_sync::record_post_policy_in_timeline(
                        tx,
                        conversation_id,
                        server_seq,
                        binding.post_policy,
                        now_ms,
                    )?;
                    if attempt.body.get("workspaceBinding").is_some() {
                        if let Ok(binding_json) = serde_json::to_string(binding) {
                            tx.put_account_meta(
                                &crate::workspaces::channel_workspace_binding_meta_key(
                                    conversation_id,
                                ),
                                &binding_json,
                                now_ms,
                            )?;
                        }
                        tx.put_account_meta(
                            &crate::workspaces::channel_od1c_enabled_meta_key(conversation_id),
                            "true",
                            now_ms,
                        )?;
                    }
                }
            }
            let row = ConversationRow {
                conversation_id: conversation_id.to_string(),
                group_id: pending.group_id.clone(),
                generation,
                epoch,
                last_seq: server_seq,
                sequencer_did: pending.sequencer_did.clone(),
                space_uri: Some(space_uri),
                title: pending.title.clone(),
                unread_count: 0,
                updated_at_ms: now_ms,
            };
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(
                &format!("conversation_coords:{conversation_id}"),
                &coords,
                now_ms,
            )?;
            super::live_sync::store_roster(tx, conversation_id, &roster, now_ms)?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{conversation_id}"),
                &snapshot,
                now_ms,
            )?;
            if !tx.delete_pending_op_if_payload(GROUP_CREATION_OP, journal_id, payload)? {
                return Err(MLSError::InvalidState(
                    "GroupCreationOwnershipChanged".into(),
                ));
            }
            Ok(row)
        })?;
        self.evict_cached_group(&row.group_id);
        self.cache_title_if_present(conversation_id, &row.title);
        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        Ok(row)
    }

    /// One explicit state machine owns replay, retry, cancellation, and adoption:
    ///
    /// | Evidence after ordered exact replay | all attempts expired at authenticated server time | action |
    /// | --- | --- | --- |
    /// | verified completion for any attempt | either | adopt its coordinates; atomically delete |
    /// | no verified state/entry proof | either | retain with bounded retry |
    /// | verified existing, but not verified own/foreign | either | retain with bounded retry |
    /// | verified absent/foreign | no | retain; a delayed attempt may still commit |
    /// | verified foreign | yes | typed loss; atomically delete |
    /// | verified absent + permanent refusal | yes | typed rejection; atomically delete |
    /// | verified absent + retryable expiry | yes | append one attempt over the same genesis |
    /// | verified absent/foreign + cancel | yes | atomically delete as cancelled |
    /// | another resolver/POST is in flight | either | refuse/defer without journal mutation |
    fn resolve_pending_group_creation(
        &self,
        conversation_id: &str,
        mode: GroupCreationResolutionMode,
    ) -> Result<GroupCreationResolution, MLSError> {
        let Some((journal_id, payload)) = self
            .db
            .read_tx(|tx| group_creation_record(tx.conn(), conversation_id))?
        else {
            return Ok(GroupCreationResolution::Missing);
        };
        let mut pending: chat_wire::PendingGroupCreation = serde_json::from_str(&payload)
            .map_err(|e| MLSError::Internal(format!("parse group creation journal: {e}")))?;
        if pending.version != chat_wire::GROUP_CREATION_JOURNAL_VERSION
            || pending.conversation_id != conversation_id
            || pending.journal_id != journal_id
        {
            return Err(MLSError::InvalidState(
                "unsupported or mismatched group creation journal".into(),
            ));
        }
        let now_ms = self.hooks.now_ms();
        match mode {
            // Background resolution waits out every deferral, ordinary backoff included.
            GroupCreationResolutionMode::Retry if pending.retry_is_deferred_at(now_ms) => {
                return Err(Self::pending_group_creation_error(&pending));
            }
            // An explicit retry skips ordinary backoff but sends nothing before a rate-limit
            // deadline: the service would refuse it again and spend its per-minute quota. The
            // error carries the deadline so the app can say how long to wait.
            GroupCreationResolutionMode::ExplicitRetry => {
                if let Some(rate_limited_until_ms) = pending.rate_limited_until_at(now_ms) {
                    return Err(MLSError::GroupCreationPending {
                        conversation_id: conversation_id.to_string(),
                        retry_at_ms: rate_limited_until_ms,
                        last_error_code: chat_wire::GROUP_CREATION_RATE_LIMITED_CODE.into(),
                    });
                }
            }
            _ => {}
        }

        let endpoint = self.pending_group_creation_endpoint(&pending)?;
        let attempts = self.verified_pending_group_creation(&pending)?;
        let url = format!(
            "{}/xrpc/blue.catbird.chat.createConversation",
            endpoint.trim_end_matches('/')
        );
        let mut latest_code = "GroupCreationTransportUnavailable".to_string();
        let mut latest_retry_after = None;
        let mut latest_permanent = false;
        let mut saw_exists_evidence = false;
        let mut saw_unverifiable_success = false;
        let mut saw_transport_error = false;
        let mut rate_limited = false;
        for (index, attempt) in attempts.iter().enumerate() {
            if pending.attempts[index].expired_confirmed {
                // The service already answered SignedOperationExpired for this exact operation:
                // its terminal non-acceptance proof (no claim existed under the operation lock,
                // and an expired signature can never first-execute). Replaying it can only
                // repeat that answer while spending the per-account createConversation quota,
                // so record the known answer instead of posting it again.
                latest_code = "SignedOperationExpired".into();
                latest_retry_after = None;
                latest_permanent = false;
                continue;
            }
            let response = match self.post_json_raw(&url, pending.attempts[index].request.clone()) {
                Ok(response) => response,
                Err(_) => {
                    latest_code = "GroupCreationTransportUnavailable".into();
                    latest_retry_after = None;
                    latest_permanent = false;
                    saw_transport_error = true;
                    pending.last_server_refusal = Some("transport".into());
                    continue;
                }
            };
            if response.status >= 400 {
                let code = serde_json::from_slice::<ChatProtocolFailure<'_>>(&response.body)
                    .ok()
                    .map(|failure| failure.error.into_owned());
                pending.last_server_refusal = Some(group_creation_refusal_summary(
                    response.status,
                    code.as_deref(),
                ));
                tracing::warn!(
                    conversation_id,
                    status = response.status,
                    code = code.as_deref().unwrap_or("none"),
                    "delivery service refused a replayed group creation attempt"
                );
                if chat_wire::group_creation_refusal_is_expired(response.status, code.as_deref()) {
                    pending.attempts[index].expired_confirmed = true;
                }
                saw_exists_evidence |= chat_wire::group_creation_refusal_is_exists_evidence(
                    response.status,
                    code.as_deref(),
                );
                latest_permanent = chat_wire::group_creation_refusal_is_permanent(
                    response.status,
                    code.as_deref(),
                );
                latest_code = code.unwrap_or_else(|| "GroupCreationRefused".into());
                latest_retry_after = response.header("retry-after").map(str::to_owned);
                if latest_code == "PublicReadSpaceForbidden"
                    && pending.retry_count == 0
                    && attempts.len() == 1
                    && !saw_transport_error
                {
                    let channel_space_uri = pending
                        .workspace_binding
                        .as_ref()
                        .map(|b| b.channel_space_uri.clone())
                        .unwrap_or_default();
                    self.delete_pending_group_creation(&journal_id, &payload)?;
                    return Err(MLSError::PublicReadSpaceForbidden {
                        channel_space_uri,
                        reason:
                            "Channel Space has publicRead: true and cannot be bound under OD-1C"
                                .into(),
                    });
                }
                if chat_wire::group_creation_refusal_is_rate_limited(
                    response.status,
                    Some(latest_code.as_str()),
                ) {
                    // Every further replay and the presence probe would hit the same per-account
                    // and per-IP limits, and keep the inventory read limited too. Stop here.
                    rate_limited = true;
                    break;
                }
                continue;
            }

            let verified_answer =
                (|| -> Result<(i64, Option<chat_wire::VerifiedControlSeqReceipt>), MLSError> {
                    if response.body.iter().all(|byte| byte.is_ascii_whitespace()) {
                        return Err(MLSError::Internal(
                            "empty group creation response body".into(),
                        ));
                    }
                    let answer: Value = serde_json::from_slice(&response.body).map_err(|e| {
                        MLSError::Internal(format!("parse group creation response: {e}"))
                    })?;
                    let signed = &attempt.submitted["signedRequest"];
                    let server_seq =
                        verify_own_answer(&answer, signed, conversation_id, CREATION_ENTRY_KIND)?;
                    if server_seq != 1 {
                        return Err(MLSError::Cryptography(format!(
                            "own creation answer: seq {server_seq} is not the first entry"
                        )));
                    }
                    let result = answer.get("result").unwrap_or(&answer);
                    let entry = result.get("entry").ok_or_else(|| {
                        MLSError::Cryptography("creation answer missing entry".into())
                    })?;
                    let verified_ctrl = self.verify_control_entry_receipt(
                        &pending.sequencer_did,
                        conversation_id,
                        entry,
                        server_seq,
                        &attempt.body,
                        &attempt.digest,
                    )?;
                    Ok((server_seq, verified_ctrl))
                })();
            match verified_answer {
                Ok((server_seq, verified_ctrl)) => {
                    match self.adopt_pending_group_creation(
                        &journal_id,
                        &payload,
                        &pending,
                        attempt,
                        server_seq,
                    ) {
                        Ok(row) => {
                            self.enqueue_control_marker_standalone(
                                conversation_id,
                                verified_ctrl.as_ref(),
                            );
                            return Ok(GroupCreationResolution::Adopted(row));
                        }
                        Err(error) => {
                            self.defer_pending_group_creation_retry(
                                &journal_id,
                                &payload,
                                &mut pending,
                                "GroupCreationAdoptionDeferred".into(),
                                None,
                            )?;
                            return Err(error);
                        }
                    }
                }
                Err(_) => {
                    latest_code = "UnverifiableGroupCreationAnswer".into();
                    latest_retry_after = None;
                    latest_permanent = false;
                    saw_unverifiable_success = true;
                }
            }
        }

        if rate_limited {
            self.defer_rate_limited_group_creation(
                &journal_id,
                &payload,
                &mut pending,
                latest_retry_after.as_deref(),
            )?;
            if matches!(mode, GroupCreationResolutionMode::Cancel) {
                return Err(MLSError::GroupCreationCancellationUnproven {
                    conversation_id: conversation_id.to_string(),
                    reason: chat_wire::GROUP_CREATION_RATE_LIMITED_CODE.into(),
                });
            }
            return Err(Self::pending_group_creation_error(&pending));
        }

        let presence = match self.pending_group_creation_presence(&pending, &attempts[0].body) {
            Ok(presence) => presence,
            Err(error) => {
                let presence_device_code = device_auth_refusal_code(&error);
                if pending.retry_count == 0
                    && attempts.len() == 1
                    && !saw_transport_error
                    && presence_device_code.is_some()
                    && presence_device_code == Some(latest_code.as_str())
                {
                    self.delete_pending_group_creation(&journal_id, &payload)?;
                    return Err(error);
                }
                if matches!(mode, GroupCreationResolutionMode::Cancel)
                    && matches!(
                        presence_device_code,
                        Some("DeviceNotRegistered" | "DeviceRevoked")
                    )
                    && chat_wire::group_creation_attempts_expired_at(&pending, self.hooks.now_ms())?
                {
                    self.delete_pending_group_creation(&journal_id, &payload)?;
                    return Ok(GroupCreationResolution::Cancelled);
                }
                let retry_code = presence_device_code
                    .unwrap_or("CreationStateUnverified")
                    .to_string();
                self.defer_pending_group_creation_retry(
                    &journal_id,
                    &payload,
                    &mut pending,
                    retry_code,
                    latest_retry_after.as_deref(),
                )?;
                if matches!(mode, GroupCreationResolutionMode::Cancel) {
                    return Err(MLSError::GroupCreationCancellationUnproven {
                        conversation_id: conversation_id.to_string(),
                        reason: presence_device_code
                            .map(str::to_owned)
                            .unwrap_or_else(|| error.to_string()),
                    });
                }
                return Err(Self::pending_group_creation_error(&pending));
            }
        };

        let foreign = match presence {
            GroupCreationPresence::Absent => false,
            GroupCreationPresence::Exists => {
                match self.pending_group_creation_entry_proof(&pending, &attempts) {
                    Ok(GroupCreationEntryProof::Own(index)) => {
                        match self.adopt_pending_group_creation(
                            &journal_id,
                            &payload,
                            &pending,
                            &attempts[index],
                            1,
                        ) {
                            Ok(row) => return Ok(GroupCreationResolution::Adopted(row)),
                            Err(error) => {
                                self.defer_pending_group_creation_retry(
                                    &journal_id,
                                    &payload,
                                    &mut pending,
                                    "GroupCreationAdoptionDeferred".into(),
                                    None,
                                )?;
                                return Err(error);
                            }
                        }
                    }
                    Ok(GroupCreationEntryProof::Foreign) => true,
                    Err(error) => {
                        self.defer_pending_group_creation_retry(
                            &journal_id,
                            &payload,
                            &mut pending,
                            "CreationEntryUnverified".into(),
                            latest_retry_after.as_deref(),
                        )?;
                        if matches!(mode, GroupCreationResolutionMode::Cancel) {
                            return Err(MLSError::GroupCreationCancellationUnproven {
                                conversation_id: conversation_id.to_string(),
                                reason: error.to_string(),
                            });
                        }
                        return Err(Self::pending_group_creation_error(&pending));
                    }
                }
            }
        };

        let attempts_expired =
            chat_wire::group_creation_attempts_expired_at(&pending, self.hooks.now_ms())?;
        if !attempts_expired
            || (saw_exists_evidence
                && !foreign
                && !matches!(mode, GroupCreationResolutionMode::Cancel))
        {
            let code = if saw_exists_evidence {
                "ConversationExistsUnresolved"
            } else {
                "CreationAttemptsMayStillCommit"
            };
            self.defer_pending_group_creation_retry(
                &journal_id,
                &payload,
                &mut pending,
                code.into(),
                latest_retry_after.as_deref(),
            )?;
            if matches!(mode, GroupCreationResolutionMode::Cancel) {
                return Err(MLSError::GroupCreationCancellationUnproven {
                    conversation_id: conversation_id.to_string(),
                    reason: code.into(),
                });
            }
            return Err(Self::pending_group_creation_error(&pending));
        }

        if matches!(mode, GroupCreationResolutionMode::Cancel) {
            self.delete_pending_group_creation(&journal_id, &payload)?;
            return Ok(GroupCreationResolution::Cancelled);
        }
        if foreign {
            self.delete_pending_group_creation(&journal_id, &payload)?;
            return Err(MLSError::GroupCreationRejected {
                conversation_id: conversation_id.to_string(),
                code: "ForeignConversationCreation".into(),
            });
        }
        if latest_permanent {
            self.delete_pending_group_creation(&journal_id, &payload)?;
            return Err(MLSError::GroupCreationRejected {
                conversation_id: conversation_id.to_string(),
                code: latest_code,
            });
        }
        if saw_unverifiable_success {
            self.defer_pending_group_creation_retry(
                &journal_id,
                &payload,
                &mut pending,
                "UnverifiableGroupCreationAnswer".into(),
                None,
            )?;
            return Err(Self::pending_group_creation_error(&pending));
        }
        if !matches!(
            latest_code.as_str(),
            "SignedOperationExpired" | "InvalidSignature"
        ) {
            self.defer_pending_group_creation_retry(
                &journal_id,
                &payload,
                &mut pending,
                "CreationAttemptsMayStillCommit".into(),
                latest_retry_after.as_deref(),
            )?;
            return Err(Self::pending_group_creation_error(&pending));
        }

        self.resign_pending_group_creation(
            &journal_id,
            &payload,
            &mut pending,
            &attempts.last().expect("non-empty attempts").body,
        )?;
        Err(Self::pending_group_creation_error(&pending))
    }

    pub fn pending_group_creation_status(
        &self,
        conversation_id: &str,
    ) -> Result<Option<chat_wire::PendingGroupCreationStatus>, MLSError> {
        let canonical = uuid_v4(conversation_id, "conversationId")?
            .hyphenated()
            .to_string();
        let Some((journal_id, payload)) = self
            .db
            .read_tx(|tx| group_creation_record(tx.conn(), &canonical))?
        else {
            return Ok(None);
        };
        let pending: chat_wire::PendingGroupCreation = serde_json::from_str(&payload)
            .map_err(|e| MLSError::Internal(format!("parse group creation journal: {e}")))?;
        if pending.version != chat_wire::GROUP_CREATION_JOURNAL_VERSION
            || pending.conversation_id != canonical
            || pending.journal_id != journal_id
        {
            return Err(MLSError::InvalidState(
                "unsupported or mismatched group creation journal".into(),
            ));
        }
        self.pending_group_creation_endpoint(&pending)?;
        self.verified_pending_group_creation(&pending)?;
        let now_ms = self.hooks.now_ms();
        let mut status = pending.status_at(now_ms);
        if GroupCreationFlightGuard::is_active(
            &self.config.storage_root,
            &self.normalized_did,
            &canonical,
        ) {
            status.retry_at_ms = Some(now_ms.saturating_add(1_000));
            status.last_error_code = Some("CreationRequestInFlight".into());
        }
        Ok(Some(status))
    }

    /// Every durable group creation this account still holds, oldest first, so an app can show
    /// stuck creations and offer to cancel them. Reads only local state; sends nothing.
    pub fn pending_group_creations(
        &self,
    ) -> Result<Vec<chat_wire::PendingGroupCreationStatus>, MLSError> {
        let conversation_ids = self.db.read_tx(|tx| {
            let mut statement = tx
                .conn()
                .prepare(
                    "SELECT json_extract(payload_json, '$.conversation_id') FROM pending_ops \
                     WHERE op_kind = ?1 ORDER BY created_at_ms, op_key",
                )
                .map_err(|e| map_rusqlite_err("prepare list group creations", &e))?;
            let rows = statement
                .query_map([GROUP_CREATION_OP], |row| row.get::<_, String>(0))
                .map_err(|e| map_rusqlite_err("query group creations", &e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("read group creations", &e))
        })?;
        let mut statuses = Vec::with_capacity(conversation_ids.len());
        for conversation_id in conversation_ids {
            if let Some(status) = self.pending_group_creation_status(&conversation_id)? {
                statuses.push(status);
            }
        }
        Ok(statuses)
    }

    pub fn retry_pending_group_creation(
        &self,
        conversation_id: &str,
    ) -> Result<Option<ConversationRow>, MLSError> {
        let canonical = uuid_v4(conversation_id, "conversationId")?
            .hyphenated()
            .to_string();
        let Some(_guard) = GroupCreationFlightGuard::try_acquire(
            &self.config.storage_root,
            &self.normalized_did,
            &canonical,
        ) else {
            let now_ms = self.hooks.now_ms();
            return Err(MLSError::GroupCreationPending {
                conversation_id: canonical,
                retry_at_ms: now_ms.saturating_add(1_000),
                last_error_code: "CreationRequestInFlight".into(),
            });
        };
        match self.resolve_pending_group_creation(
            &canonical,
            GroupCreationResolutionMode::ExplicitRetry,
        )? {
            GroupCreationResolution::Missing => Ok(None),
            GroupCreationResolution::Adopted(row) => Ok(Some(row)),
            GroupCreationResolution::Cancelled => Err(MLSError::InvalidState(
                "explicit retry cancelled a creation".into(),
            )),
        }
    }

    pub fn cancel_pending_group_creation(&self, conversation_id: &str) -> Result<bool, MLSError> {
        let canonical = uuid_v4(conversation_id, "conversationId")?
            .hyphenated()
            .to_string();
        let Some(_guard) = GroupCreationFlightGuard::try_acquire(
            &self.config.storage_root,
            &self.normalized_did,
            &canonical,
        ) else {
            return Err(MLSError::GroupCreationCancellationUnproven {
                conversation_id: canonical,
                reason: "CreationRequestInFlight".into(),
            });
        };
        match self
            .resolve_pending_group_creation(&canonical, GroupCreationResolutionMode::Cancel)?
        {
            GroupCreationResolution::Missing => Ok(false),
            GroupCreationResolution::Cancelled => Ok(true),
            GroupCreationResolution::Adopted(_) => {
                Err(MLSError::GroupCreationCancellationUnproven {
                    conversation_id: canonical,
                    reason: "ConversationExists".into(),
                })
            }
        }
    }

    fn normalize_direct_request_peer_did(peer_did: &str) -> Result<String, MLSError> {
        let trimmed = peer_did.trim();
        if trimmed.is_empty() {
            return Err(MLSError::invalid_input("peer_did must not be empty"));
        }
        let normalized = super::normalize_account_did(trimmed)?;
        if let Err(e) = crate::chat_v2::ids::BareDid::parse(&normalized) {
            return Err(MLSError::invalid_input(format!(
                "peer DID '{normalized}' is not a valid bare DID: {e}"
            )));
        }
        Ok(normalized)
    }

    fn resolve_c33_authority_did(
        &self,
        peer_did: &str,
        pending: &PendingDirectRequestCreation,
    ) -> Result<String, MLSError> {
        if let Some(publication) = &pending.publish {
            return Ok(publication.sequencer_did.clone());
        }
        if let Some(pin) = self
            .db
            .read_tx(|tx| tx.get_pair_coordinator_pin(&pending.conversation_id, 0))?
        {
            return Ok(pin.coordinator_did);
        }
        let peer_ds = self.resolve_peer_home_ds_did(peer_did)?.ok_or_else(|| {
            MLSError::Cryptography("C33 peer home DS authority unavailable".into())
        })?;
        dr_transcript::derive_deterministic_coordinator(self.config.home_ds_did.trim(), &peer_ds)
            .map_err(|e| MLSError::Cryptography(format!("C33 coordinator: {e}")))
    }

    /// Inspect the local pending 1:1 direct-request journal for `peer_did` without network calls.
    pub fn pending_direct_request_status(
        &self,
        peer_did: &str,
    ) -> Result<Option<chat_wire::PendingDirectRequestStatus>, MLSError> {
        let normalized_peer = Self::normalize_direct_request_peer_did(peer_did)?;
        let Some(raw) = self
            .db
            .read_tx(|tx| tx.get_pending_op(DIRECT_REQUEST_CREATION_OP, &normalized_peer))?
        else {
            return Ok(None);
        };
        let pending: PendingDirectRequestCreation = serde_json::from_str(&raw)
            .map_err(|e| MLSError::Internal(format!("parse pending direct request: {e}")))?;
        if pending.version != DIRECT_REQUEST_CREATION_VERSION {
            return Err(MLSError::InvalidState(format!(
                "unsupported pending direct request version {}",
                pending.version
            )));
        }
        Ok(Some(pending.status(&normalized_peer)))
    }

    /// List every active `DIRECT_REQUEST_CREATION_OP` journal for this account, oldest first.
    /// Reads only local state; makes no network calls.
    pub fn pending_direct_requests(
        &self,
    ) -> Result<Vec<chat_wire::PendingDirectRequestStatus>, MLSError> {
        let rows = self.db.read_tx(|tx| {
            let mut statement = tx
                .conn()
                .prepare(
                    "SELECT op_key, payload_json FROM pending_ops \
                     WHERE op_kind = ?1 ORDER BY created_at_ms, op_key",
                )
                .map_err(|e| map_rusqlite_err("prepare list pending direct requests", &e))?;
            let mapped = statement
                .query_map([DIRECT_REQUEST_CREATION_OP], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|e| map_rusqlite_err("query pending direct requests", &e))?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("read pending direct requests", &e))
        })?;
        let mut statuses = Vec::with_capacity(rows.len());
        for (peer_did, payload) in rows {
            let pending: PendingDirectRequestCreation = serde_json::from_str(&payload)
                .map_err(|e| MLSError::Internal(format!("parse pending direct request: {e}")))?;
            if pending.version != DIRECT_REQUEST_CREATION_VERSION {
                return Err(MLSError::InvalidState(format!(
                    "unsupported pending direct request version {}",
                    pending.version
                )));
            }
            statuses.push(pending.status(&peer_did));
        }
        Ok(statuses)
    }

    /// Explicitly retry a pending 1:1 direct request for `peer_did`. Returns `Ok(None)` if no
    /// pending journal exists, `Ok(Some(row))` once published or adopted, or
    /// `Err(MLSError::DirectRequestPending { .. })` if still inside its `Retry-After` window.
    pub fn retry_pending_direct_request(
        &self,
        peer_did: &str,
    ) -> Result<Option<ConversationRow>, MLSError> {
        let normalized_peer = Self::normalize_direct_request_peer_did(peer_did)?;
        if self
            .db
            .read_tx(|tx| tx.get_pending_op(DIRECT_REQUEST_CREATION_OP, &normalized_peer))?
            .is_none()
        {
            return Ok(None);
        }
        let canonical_dev_id = self.live_device_id()?;
        self.create_c33_direct_request_live(&canonical_dev_id, &normalized_peer, None)
    }

    /// Cancel a pending 1:1 direct request for `peer_did` by posting a signed
    /// `DirectRequestKind::Cancel` request to `blue.catbird.chat.cancelDirectRequestPreparation`.
    /// Deletes the local journal only after verifying a signed `directRequestCancelledReceipt`.
    pub fn cancel_pending_direct_request(&self, peer_did: &str) -> Result<bool, MLSError> {
        let normalized_peer = Self::normalize_direct_request_peer_did(peer_did)?;
        let Some(mut raw) = self
            .db
            .read_tx(|tx| tx.get_pending_op(DIRECT_REQUEST_CREATION_OP, &normalized_peer))?
        else {
            return Ok(false);
        };
        let mut pending: PendingDirectRequestCreation = serde_json::from_str(&raw)
            .map_err(|e| MLSError::Internal(format!("parse pending direct request: {e}")))?;
        if pending.version != DIRECT_REQUEST_CREATION_VERSION {
            return Err(MLSError::InvalidState(format!(
                "unsupported pending direct request version {}",
                pending.version
            )));
        }
        let convo_id = pending.conversation_id.clone();
        let unproven = |reason: String| MLSError::DirectRequestCancellationUnproven {
            peer_did: normalized_peer.clone(),
            conversation_id: convo_id.clone(),
            reason,
        };
        let canonical_dev_id = self.live_device_id()?;
        let (signer, auth_generation) = self.load_enrolled_signer_and_auth_gen()?;
        let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public()));
        let prepare = dr_transcript::verify_signed_request(
            DirectRequestKind::Prepare,
            &pending.prepare_wrapper,
            signer.public(),
        )
        .map_err(|e| unproven(format!("verify self C33 prepare: {e}")))?;

        if pending.cancel_wrapper.is_none() {
            let p = prepare.body();
            let cancel_body = json!({
                "$type": "blue.catbird.chat.defs#directRequestCancellationBody",
                "signatureDomain": "CATBIRD-DIRECT-REQUEST-CANCEL\0",
                "protocolVersion": "2",
                "actorDid": self.normalized_did,
                "actorDeviceId": p["actorDeviceId"],
                "keyId": p["keyId"],
                "authGeneration": p["authGeneration"],
                "requestId": p["requestId"],
                "idempotencyKey": self.hooks.uuid_v4().to_string(),
                "recipientDid": p["recipientDid"],
                "preparationRequestDigest": STANDARD.encode(prepare.request_digest()),
                "signedAt": self.hooks.now_rfc3339_millis(),
            });
            pending.cancel_wrapper = Some(chat_wire::sign_direct_request_wrapper(
                DirectRequestKind::Cancel,
                cancel_body,
                &signer,
            )?);
            if !self.save_direct_request_creation(&normalized_peer, &pending, &mut raw)? {
                return Err(unproven("DirectRequestOwnershipChanged".into()));
            }
        }
        let cancel_wrapper = pending
            .cancel_wrapper
            .as_ref()
            .ok_or_else(|| unproven("missing cancel wrapper".into()))?;
        let verified_cancel = dr_transcript::verify_signed_request(
            DirectRequestKind::Cancel,
            cancel_wrapper,
            signer.public(),
        )
        .map_err(|e| unproven(format!("verify self C33 cancel: {e}")))?;

        let cancel_url = format!(
            "{}/xrpc/blue.catbird.chat.cancelDirectRequestPreparation",
            self.ds_base()
        );
        let cancel_http = self
            .post_json_raw(&cancel_url, signed_request_body(cancel_wrapper))
            .map_err(|e| unproven(e.to_string()))?;
        if cancel_http.status >= 400 {
            let err = chat_response_error(format_args!("POST {cancel_url}"), &cancel_http);
            return Err(unproven(err.to_string()));
        }

        let resp_json: Value = serde_json::from_slice(&cancel_http.body)
            .map_err(|e| unproven(format!("parse cancelDirectRequestPreparation: {e}")))?;
        let outcome = resp_json.get("outcome").ok_or_else(|| {
            unproven("cancelDirectRequestPreparation response missing signed outcome".into())
        })?;
        let authority_did = self
            .resolve_c33_authority_did(&normalized_peer, &pending)
            .map_err(|e| unproven(e.to_string()))?;
        let authority_doc = self
            .resolve_did_document(&authority_did)
            .map_err(|e| unproven(e.to_string()))?
            .ok_or_else(|| {
                unproven(format!(
                    "missing receipt authority DID document {authority_did}"
                ))
            })?;
        let receipt_method = outcome
            .pointer("/body/keyId")
            .and_then(Value::as_str)
            .ok_or_else(|| unproven("C33 cancel outcome missing receipt keyId".into()))?;
        let authority_key = dr_transcript::resolve_direct_request_receipt_key_for_authority(
            &authority_did,
            &authority_doc,
            receipt_method,
        )
        .map_err(|e| unproven(format!("C33 cancel receipt key: {e}")))?;
        let receipt = chat_wire::verify_c33_outcome(outcome, &authority_did, &authority_key)
            .map_err(|e| unproven(e.to_string()))?;

        match receipt["$type"].as_str() {
            Some("blue.catbird.chat.defs#directRequestCancelledReceipt") => {
                chat_wire::verify_c33_cancelled_receipt(&receipt, &prepare, &verified_cancel)
                    .map_err(|e| unproven(e.to_string()))?;
                let deleted = self.db.write_tx(|tx| {
                    tx.delete_pending_op_if_payload(
                        DIRECT_REQUEST_CREATION_OP,
                        &normalized_peer,
                        &raw,
                    )
                })?;
                if deleted {
                    Ok(true)
                } else {
                    Err(unproven("DirectRequestOwnershipChanged".into()))
                }
            }
            Some("blue.catbird.chat.defs#directRequestPublishedReceipt") => {
                let Some(publication) = pending.publish.as_ref() else {
                    return Err(unproven(
                        "DirectRequestAlreadyPublished: missing local publication state".into(),
                    ));
                };
                let verified_pub = dr_transcript::verify_signed_request(
                    DirectRequestKind::Publish,
                    &publication.publish_wrapper,
                    signer.public(),
                )
                .map_err(|e| {
                    unproven(format!(
                        "DirectRequestAlreadyPublished: verify self C33 publish failed: {e}"
                    ))
                })?;
                self.commit_c33_published_receipt(
                    &pending,
                    &prepare,
                    &verified_pub,
                    &normalized_peer,
                    &canonical_dev_id,
                    &key_id,
                    auth_generation,
                    &authority_doc,
                    &receipt,
                )
                .map_err(|e| {
                    unproven(format!(
                        "DirectRequestAlreadyPublished: failed to persist published receipt: {e}"
                    ))
                })?;
                Err(unproven("DirectRequestAlreadyPublished".into()))
            }
            Some("blue.catbird.chat.defs#directRequestExistingDirectReceipt") => {
                let verified_pub = pending.publish.as_ref().and_then(|p| {
                    dr_transcript::verify_signed_request(
                        DirectRequestKind::Publish,
                        &p.publish_wrapper,
                        signer.public(),
                    )
                    .ok()
                });
                chat_wire::c33_terminal_receipt_code(&receipt, &prepare, verified_pub.as_ref())
                    .map_err(|e| unproven(e.to_string()))?;
                self.handle_c33_existing_direct_tie(
                    &normalized_peer,
                    &raw,
                    &pending,
                    &receipt,
                    &canonical_dev_id,
                    &signer,
                )
                .map_err(|e| {
                    unproven(format!(
                        "ExistingDirect: failed to adopt winning conversation: {e}"
                    ))
                })?;
                Err(unproven("ExistingDirect".into()))
            }
            other => Err(unproven(format!(
                "unexpected direct request cancellation receipt: {}",
                other.unwrap_or("<missing>")
            ))),
        }
    }

    pub(crate) fn resume_pending_group_creation(
        &self,
        conversation_id: &str,
    ) -> Result<Option<ConversationRow>, MLSError> {
        let Some(_guard) = GroupCreationFlightGuard::try_acquire(
            &self.config.storage_root,
            &self.normalized_did,
            conversation_id,
        ) else {
            let now_ms = self.hooks.now_ms();
            return Err(MLSError::GroupCreationPending {
                conversation_id: conversation_id.to_string(),
                retry_at_ms: now_ms.saturating_add(1_000),
                last_error_code: "CreationRequestInFlight".into(),
            });
        };
        match self
            .resolve_pending_group_creation(conversation_id, GroupCreationResolutionMode::Retry)?
        {
            GroupCreationResolution::Missing => Ok(None),
            GroupCreationResolution::Adopted(row) => Ok(Some(row)),
            GroupCreationResolution::Cancelled => Err(MLSError::InvalidState(
                "retry resolver cancelled a creation".into(),
            )),
        }
    }
    /// Attempt each durable group creation once. A retained failure is isolated to its
    /// conversation and returned to `sync`; later conversations still reconcile.
    pub(crate) fn complete_pending_group_creations(
        &self,
    ) -> Result<(u32, BTreeSet<String>, Vec<(String, MLSError)>), MLSError> {
        let conversation_ids = self.db.read_tx(|tx| {
            let mut statement = tx
                .conn()
                .prepare(
                    "SELECT json_extract(payload_json, '$.conversation_id') FROM pending_ops \
                     WHERE op_kind = ?1 ORDER BY created_at_ms, op_key",
                )
                .map_err(|e| map_rusqlite_err("prepare list group creations", &e))?;
            let rows = statement
                .query_map([GROUP_CREATION_OP], |row| row.get::<_, String>(0))
                .map_err(|e| map_rusqlite_err("query group creations", &e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("read group creations", &e))
        })?;
        let mut completed = 0u32;
        let mut retained = BTreeSet::new();
        let mut failures = Vec::new();
        let mut rate_limited_until = None;
        for conversation_id in conversation_ids {
            if let Some(retry_at_ms) = rate_limited_until {
                // The service already rate-limited this pass. Leave the remaining journals
                // untouched and retained; the next pass after the deadline reaches them.
                retained.insert(conversation_id.clone());
                failures.push((
                    conversation_id.clone(),
                    MLSError::GroupCreationPending {
                        conversation_id,
                        retry_at_ms,
                        last_error_code: chat_wire::GROUP_CREATION_RATE_LIMITED_CODE.into(),
                    },
                ));
                continue;
            }
            match self.resume_pending_group_creation(&conversation_id) {
                Ok(Some(_)) => completed = completed.saturating_add(1),
                Ok(None) => {}
                Err(error) => {
                    if let MLSError::GroupCreationPending {
                        retry_at_ms,
                        last_error_code,
                        ..
                    } = &error
                    {
                        if last_error_code == chat_wire::GROUP_CREATION_RATE_LIMITED_CODE {
                            rate_limited_until = Some(*retry_at_ms);
                        }
                    }
                    if self
                        .db
                        .read_tx(|tx| group_creation_record(tx.conn(), &conversation_id))?
                        .is_some()
                    {
                        retained.insert(conversation_id.clone());
                    }
                    failures.push((conversation_id, error));
                }
            }
        }
        Ok((completed, retained, failures))
    }

    /// Invite or add `member_dids` to an existing group conversation (`#policyTransitionBody` + leaf-recovery fulfillment).
    pub fn add_group_members(
        &self,
        conversation_id: &str,
        member_dids: Vec<String>,
    ) -> Result<ConversationRow, MLSError> {
        let mut peer_set = BTreeSet::new();
        for raw_did in member_dids {
            let trimmed = raw_did.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = super::normalize_account_did(trimmed)?;
            if norm != self.normalized_did {
                peer_set.insert(norm);
            }
        }
        let peers: Vec<String> = peer_set.into_iter().collect();
        uuid_v4(conversation_id, "conversation_id")?;
        if peers.is_empty() {
            return Err(MLSError::invalid_input(
                "member_dids must name another account",
            ));
        }
        let canonical_dev_id = self.live_device_id()?;

        let existing = self
            .db
            .read_tx(|tx| tx.get_conversation(conversation_id))?
            .ok_or_else(|| MLSError::GroupNotFound {
                message: format!("conversation {conversation_id} not found"),
            })?;

        for peer in &peers {
            let _ = self.fetch_and_cache_authorized_pds_device_keys(peer)?;
        }

        let prior_coords = self.load_or_build_conversation_coords(conversation_id)?;
        let prior_sv = prior_coords
            .get("stateVersion")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let mut next_coords = prior_coords.clone();
        next_coords["stateVersion"] = json!(prior_sv + 1);

        let (signer, auth_generation) = self.load_enrolled_signer_and_auth_gen()?;
        let transition_id = self.hooks.uuid_v4().to_string();
        let changes: Vec<Value> = peers
            .iter()
            .map(|peer| {
                json!({
                    "$type": "blue.catbird.chat.defs#addParticipant",
                    "userDid": peer,
                    "role": "member",
                    "status": "pending",
                    "invitationProvenance": {
                        "invitationTransitionId": transition_id,
                        "invitedByDid": self.normalized_did,
                        "invitedByDeviceId": canonical_dev_id,
                    }
                })
            })
            .collect();

        let policy_body = json!({
            "$type": "blue.catbird.chat.defs#policyTransitionBody",
            "signatureDomain": "CATBIRD-CHAT-POLICY\0",
            "transitionId": transition_id,
            "idempotencyKey": transition_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_generation,
            "prior": prior_coords,
            "next": next_coords,
            "participantChanges": changes,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });

        let (resp_val, sent) = self.submit_own_control(
            &canonical_dev_id,
            auth_generation,
            CanonicalOperation::SubmitTransition,
            &policy_body,
            &signer,
        )?;
        // A foreign answer changes nothing, as a lost response; sync applies the own echo.
        let new_seq = verify_own_answer(&resp_val, &sent, conversation_id, POLICY_ENTRY_KIND)?;
        let now_ms = self.hooks.now_ms();
        let coords_str =
            serde_json::to_string(&next_coords).map_err(|e| MLSError::Internal(e.to_string()))?;

        if crate::buggify!("after_http_2xx_before_db_commit") {
            return Err(MLSError::Internal(
                "sim buggify: after_http_2xx_before_db_commit".to_string(),
            ));
        }

        let (updated, needs_gap_sync) = self.db.write_tx(|tx| {
            let mut row = tx.get_conversation(conversation_id)?.unwrap_or(existing);
            if new_seq <= row.last_seq {
                // A sync already applied this policy and may have moved past it.
                return Ok((row, false));
            }
            let mut gap = false;
            if new_seq == row.last_seq.saturating_add(1) {
                row.last_seq = new_seq;
            } else if new_seq > row.last_seq.saturating_add(1) {
                gap = true;
            }
            row.updated_at_ms = now_ms;
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(
                &format!("conversation_coords:{conversation_id}"),
                &coords_str,
                now_ms,
            )?;
            // The verified answer applies the policy: its echo then moves only the cursor.
            super::live_sync::apply_verified_roster_effects(
                tx,
                conversation_id,
                SignedMutationKind::PolicyTransition,
                &sent["body"],
                now_ms,
            )?;
            let removed_dids = chat_wire::removed_participants(
                SignedMutationKind::PolicyTransition,
                &sent["body"],
            );
            super::live_sync::record_invite_link_removals(
                tx,
                conversation_id,
                &removed_dids,
                new_seq,
                now_ms,
            )?;
            Ok((row, gap))
        })?;

        if needs_gap_sync {
            self.sync_conversation_entries(&canonical_dev_id, &signer, &updated)?;
        }

        self.fulfill_leaf_recovery(conversation_id, &canonical_dev_id, &signer, auth_generation)?;
        let refreshed = self
            .db
            .read_tx(|tx| tx.get_conversation(conversation_id))?
            .unwrap_or(updated);
        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        Ok(refreshed)
    }

    pub(crate) fn load_or_build_conversation_coords_in_tx(
        &self,
        tx: &crate::storage::SqlReadTx<'_>,
        conversation_id: &str,
    ) -> Result<Value, MLSError> {
        let cid = conversation_id.trim();
        if tx
            .get_account_meta(&format!("conversation_closed:{cid}"))?
            .is_some_and(|v| v == "true")
        {
            return Err(MLSError::InvalidState("conversation is closed".to_string()));
        }
        if let Some(raw) = tx.get_account_meta(&format!("conversation_coords:{conversation_id}"))? {
            let parsed: Value =
                serde_json::from_str(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            if parsed.get("lifecycle").and_then(Value::as_str) == Some("superseded") {
                return Err(MLSError::InvalidState("conversation is closed".to_string()));
            }
            return chat_wire::canonicalize_wire_coordinate(&parsed, Some(conversation_id));
        }
        let convo =
            tx.get_conversation(conversation_id)?
                .ok_or_else(|| MLSError::GroupNotFound {
                    message: format!("conversation {conversation_id} not found"),
                })?;
        let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
        let provider = self.hooks.openmls_provider(storage);
        let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            .ok_or_else(|| MLSError::GroupNotFound {
                message: format!("MlsGroup missing for {conversation_id}"),
            })?;
        let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
        Ok(json!({
            "conversationId": conversation_id,
            "generation": convo.generation,
            "stateVersion": 0,
            "groupId": { "$bytes": STANDARD.encode(&convo.group_id) },
            "epoch": group.epoch().as_u64(),
            "groupContextHash": { "$bytes": STANDARD.encode(gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
            "lifecycle": "active",
        }))
    }

    pub(crate) fn load_or_build_conversation_coords(
        &self,
        conversation_id: &str,
    ) -> Result<Value, MLSError> {
        self.db
            .read_tx(|tx| self.load_or_build_conversation_coords_in_tx(tx, conversation_id))
    }

    pub(crate) fn send_message_live(
        &self,
        conversation_id: &str,
        message_id: &str,
        text: &str,
    ) -> Result<MessageRow, MLSError> {
        let (canonical_json, _) = canonical_labyrinth_frame_for_text(text);
        self.send_canonical_frame_live(conversation_id, message_id, &canonical_json)
    }

    pub(crate) fn send_canonical_frame_live(
        &self,
        conversation_id: &str,
        message_id: &str,
        canonical_frame_json: &str,
    ) -> Result<MessageRow, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let display_json = canonical_frame_json;
        let frame_json = canonical_frame_json;
        // Validate before any MLS, DB or archive effect: a non-UUIDv4 send has no live path.
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        let msg_uuid = uuid_v4(message_id, "message_id")?;
        let canonical_dev_id = self.live_device_id()?;
        let canonical_convo_id = convo_uuid.hyphenated().to_string();
        // P1-4(a): Serialize concurrent sends for the same conversation across the entire
        // encrypt + HTTP submit + finish boundary so pipelined sends / retries cannot invert
        // per-sender MLS ratchet generations relative to server `seq`.
        let send_lock = self.conversation_send_lock(&canonical_convo_id)?;
        let send_guard = send_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("CatbirdMlsClient.conversation_send_lock"))?;
        // D3 leaves Commit/control pushes untouched. A durable NSE marker is the reason to
        // foreground-sync before reserving sender state; ordinary sends make no preflight request.
        // An existing send journal keeps its exact-ciphertext retry semantics until a definitive
        // stale-coordinate refusal.
        let catch_up_controls = || -> Result<(), MLSError> {
            let convo = self
                .db
                .read_tx(|tx| tx.get_conversation(&canonical_convo_id))?
                .ok_or_else(|| MLSError::group_not_found(&canonical_convo_id))?;
            let (sync_signer, _) = self.load_enrolled_signer_and_auth_gen()?;
            self.sync_conversation_entries(&canonical_dev_id, &sync_signer, &convo)?;
            if self.db.read_tx(|tx| {
                Ok(tx
                    .get_pending_op(NSE_DEFERRED_CONTROL_OP, &canonical_convo_id)?
                    .is_some())
            })? {
                return Err(MLSError::InvalidState(format!(
                    "NSE-deferred control for {canonical_convo_id} remains unapplied"
                )));
            }
            Ok(())
        };
        let reserve = |active_msg_uuid: uuid::Uuid, check_deferred_control: bool| {
            self.try_reserve_application_send(
                convo_uuid,
                active_msg_uuid,
                &canonical_dev_id,
                display_json,
                frame_json,
                check_deferred_control,
            )
        };
        // A definitive refusal retires these exact bytes. `StaleCoordinates` first catches up
        // verified controls and retries once from fresh MLS state. `StaleSend` proves that this
        // counter is at or below the sequencer's accepted watermark, so advances it first.
        let discard_refused = |pending: &PendingApplicationSend,
                               active_msg_id: &str,
                               stale_send: bool|
         -> Result<(), MLSError> {
            self.db.write_tx(|tx| {
                if stale_send {
                    let send_counter = pending.body["sendCounter"].as_u64().ok_or_else(|| {
                        MLSError::Internal("pending send missing valid sendCounter".into())
                    })?;
                    let counter_key = chat_wire::send_counter_key(&pending.archive.conversation_id);
                    let confirmed = chat_wire::confirmed_send_counter(
                        tx.get_account_meta(&counter_key)?.as_deref(),
                        send_counter,
                    )?;
                    tx.put_account_meta(&counter_key, &confirmed.to_string(), self.hooks.now_ms())?;
                }
                tx.delete_message_pending_op("application_send", &canonical_convo_id, active_msg_id)
                    .map(drop)
            })
        };
        // Strictly outside `write_tx` (`I6`); retries reuse the journal's exact signed body.
        // The boolean on an error says whether a semantic 4xx definitively refused these bytes.
        let od1c_ctx = self.load_channel_od1c_binding_context(&canonical_convo_id)?;
        let submit = |signer: &SignatureKeyPair,
                      auth_generation,
                      pending: &PendingApplicationSend|
         -> Result<Value, (MLSError, bool)> {
            let prepared = chat_wire::sign_clean_chat_mutation(
                &self.normalized_did,
                &canonical_dev_id,
                Some(auth_generation),
                CanonicalOperation::SendMessage,
                &pending.body,
                signer,
            )
            .map_err(|error| (error, false))?;
            let operation = prepared.operation;
            let url = format!("{}{}", self.ds_base(), prepared.path);
            let base_body = prepared.body.unwrap_or_default();
            let (mut req_body, attached_ack) =
                if let Some((ack_seq, ack_gen)) = pending.piggybacked_ack {
                    let ack_val = chat_wire::build_piggybacked_entry_ack_value(
                        &canonical_convo_id,
                        ack_gen,
                        &canonical_dev_id,
                        auth_generation,
                        ack_seq,
                        signer,
                        &self.hooks.now_rfc3339_millis(),
                    )
                    .map_err(|error| (error, false))?;
                    match serde_json::from_slice::<Value>(&base_body) {
                        Ok(Value::Object(mut obj)) => {
                            obj.insert("acknowledge".to_owned(), ack_val);
                            match serde_json::to_vec(&Value::Object(obj)) {
                                Ok(bytes) => (bytes, true),
                                Err(_) => (base_body.clone(), false),
                            }
                        }
                        _ => (base_body.clone(), false),
                    }
                } else {
                    (base_body.clone(), false)
                };
            let mut attached_token = false;
            let mut active_token: Option<String> = None;
            if let Some((ref binding, od1c_active)) = od1c_ctx {
                if let Some(tok) = self
                    .prepare_channel_delegation_token_for_send(binding, od1c_active, false)
                    .map_err(|error| (error, false))?
                {
                    req_body = crate::workspaces::inject_delegation_token_into_request_json(
                        &req_body, &tok,
                    )
                    .map_err(|error| (error, false))?;
                    attached_token = true;
                    active_token = Some(tok);
                }
            }
            let mut response = self
                .post_json_raw(&url, req_body.clone())
                .map_err(|error| (error, false))?;
            // Graceful fallback if talking to an older strict server that rejects unknown field `acknowledge`.
            let mut active_base_without_token = if attached_ack {
                base_body.clone()
            } else {
                req_body.clone()
            };
            if attached_ack
                && response.status == 400
                && serde_json::from_slice::<Value>(&response.body).is_ok_and(|body| {
                    body["error"] == "InvalidRequest"
                        && body["message"].as_str().is_some_and(|message| {
                            message
                                .split_once("unknown field ")
                                .is_some_and(|(_, field)| {
                                    field
                                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                        .find(|part| !part.is_empty())
                                        == Some("acknowledge")
                                })
                        })
                })
            {
                let fallback_body = if let Some(ref tok) = active_token {
                    crate::workspaces::inject_delegation_token_into_request_json(&base_body, tok)
                        .map_err(|error| (error, false))?
                } else {
                    base_body.clone()
                };
                active_base_without_token = base_body.clone();
                response = self
                    .post_json_raw(&url, fallback_body)
                    .map_err(|error| (error, false))?;
            } else if attached_ack {
                // Keep acknowledge if it wasn't rejected; rebuild clean envelope without old token on retry.
                active_base_without_token = if active_token.is_some() {
                    if let Ok(mut v) = serde_json::from_slice::<Value>(&req_body) {
                        if let Some(obj) = v.as_object_mut() {
                            obj.remove("delegationToken");
                        }
                        serde_json::to_vec(&v).unwrap_or_else(|_| base_body.clone())
                    } else {
                        base_body.clone()
                    }
                } else {
                    req_body.clone()
                };
            } else if active_token.is_some() {
                active_base_without_token = base_body.clone();
            }

            // Wave 4 OD-1C reactive single-retry on `ChannelAuthorizationRequired`.
            if response.status >= 400 {
                if let Some((ref binding, _)) = od1c_ctx {
                    if matches!(
                        crate::workspaces::classify_od1c_wire_error(&response),
                        Some(crate::workspaces::ChannelDelegationErrorKind::ChannelAuthorizationRequired)
                    ) {
                        let now_ms = self.hooks.now_ms();
                        let _ = self.db.write_tx(|tx| {
                            tx.invalidate_channel_delegation_lease(
                                &self.normalized_did,
                                &binding.channel_space_uri,
                                &binding.group_did,
                                now_ms,
                            )
                        });
                        let fresh_tok = self
                            .prepare_channel_delegation_token_for_send(binding, true, true)
                            .map_err(|error| (error, false))?;
                        if let Some(tok) = fresh_tok {
                            attached_token = true;
                            let retry_body =
                                crate::workspaces::inject_delegation_token_into_request_json(
                                    &active_base_without_token,
                                    &tok,
                                )
                                .map_err(|error| (error, false))?;
                            response = self
                                .post_json_raw(&url, retry_body)
                                .map_err(|error| (error, false))?;
                        }
                    }
                }
            }

            if response.status >= 400 {
                if let Some((ref binding, _)) = od1c_ctx {
                    let now_ms = self.hooks.now_ms();
                    if let Some(kind) = crate::workspaces::classify_od1c_wire_error(&response) {
                        match kind {
                            crate::workspaces::ChannelDelegationErrorKind::RateLimitExceeded {
                                retry_after_seconds,
                            } => {
                                let _ = self.db.write_tx(|tx| {
                                    tx.record_channel_auth_rate_limited(
                                        &self.normalized_did,
                                        &binding.channel_space_uri,
                                        &binding.group_did,
                                        now_ms,
                                        retry_after_seconds,
                                    )
                                });
                                return Err((
                                    chat_response_error_for_space(
                                        format_args!("POST {url}"),
                                        &response,
                                        Some(&binding.channel_space_uri),
                                    ),
                                    false,
                                ));
                            }
                            crate::workspaces::ChannelDelegationErrorKind::ChannelAccessDenied
                            | crate::workspaces::ChannelDelegationErrorKind::DelegationTokenRejected => {
                                let _ = self.db.write_tx(|tx| {
                                    tx.invalidate_channel_delegation_lease(
                                        &self.normalized_did,
                                        &binding.channel_space_uri,
                                        &binding.group_did,
                                        now_ms,
                                    )
                                });
                                return Err((
                                    chat_response_error_for_space(
                                        format_args!("POST {url}"),
                                        &response,
                                        Some(&binding.channel_space_uri),
                                    ),
                                    true,
                                ));
                            }
                            _ => {}
                        }
                    }
                }
                let terminal = is_terminal_rejection(&response);
                return Err((
                    chat_response_error_for_space(
                        format_args!("POST {url}"),
                        &response,
                        od1c_ctx.as_ref().map(|(b, _)| b.channel_space_uri.as_str()),
                    ),
                    terminal,
                ));
            }
            if response.body.iter().all(|byte| byte.is_ascii_whitespace()) {
                return Err((
                    MLSError::Internal(format!(
                        "empty HTTP {} response body for {operation:?}",
                        response.status
                    )),
                    false,
                ));
            }
            let resp_val: Value = serde_json::from_slice(&response.body).map_err(|error| {
                (
                    MLSError::Internal(format!("parse {operation:?} JSON response: {error}")),
                    false,
                )
            })?;
            if let Some((ref binding, _)) = od1c_ctx {
                let now_ms = self.hooks.now_ms();
                if crate::workspaces::parse_stale_allow_signal(&response.headers, Some(&resp_val)) {
                    let _ = self.db.write_tx(|tx| {
                        tx.record_channel_auth_stale_allow(
                            &self.normalized_did,
                            &binding.channel_space_uri,
                            &binding.group_did,
                            now_ms,
                            None,
                        )
                    });
                } else if attached_token {
                    let _ = self.db.write_tx(|tx| {
                        tx.record_delegation_lease(
                            &self.normalized_did,
                            &binding.channel_space_uri,
                            &binding.group_did,
                            now_ms,
                            Some(crate::workspaces::OD1C_PROACTIVE_LEASE_TTL_MS),
                        )
                    });
                } else {
                    let _ = self.db.write_tx(|tx| {
                        tx.clear_channel_auth_outage_if_active(
                            &self.normalized_did,
                            &binding.channel_space_uri,
                            now_ms,
                        )
                    });
                }
            }
            Ok(resp_val)
        };
        let mut active_msg_uuid = msg_uuid;
        let mut active_msg_id = active_msg_uuid.hyphenated().to_string();
        let mut check_deferred_control = true;
        let mut retried_refusal = false;
        let mut saw_stale_coordinates = false;
        let mut rotated_stale_id = false;
        let (signer, pending, send_retry, resp_val) = loop {
            let (signer, auth_generation, pending, send_retry) =
                match reserve(active_msg_uuid, check_deferred_control)? {
                    ApplicationSendReservation::CatchUpControls => {
                        catch_up_controls()?;
                        check_deferred_control = false;
                        continue;
                    }
                    ApplicationSendReservation::Confirmed(row, None) => return Ok(row),
                    ApplicationSendReservation::Confirmed(_, Some(convo)) => {
                        // A previous send can commit its receipt and then fail to close an earlier
                        // gap. Finish that sync without encrypting or submitting this message again.
                        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
                        self.sync_conversation_entries(&canonical_dev_id, &signer, &convo)?;
                        // The intervening sync could also have erased this row.
                        return self.db.read_tx(|tx| {
                            let row = self
                                .confirmed_application_send(
                                    tx,
                                    &canonical_convo_id,
                                    &active_msg_id,
                                    &canonical_dev_id,
                                    display_json,
                                )?
                                .ok_or_else(|| {
                                    MLSError::InvalidState(
                                        "accepted send no longer available".into(),
                                    )
                                })?;
                            let current = tx
                                .get_conversation(&canonical_convo_id)?
                                .ok_or_else(|| MLSError::group_not_found(&canonical_convo_id))?;
                            if current.last_seq < row.seq {
                                return Err(MLSError::InvalidState(
                                    "accepted send is still ahead of the synchronized conversation"
                                        .into(),
                                ));
                            }
                            Ok(row)
                        });
                    }
                    ApplicationSendReservation::Submit(reserved) => reserved,
                };
            match submit(&signer, auth_generation, &pending) {
                Ok(response) => break (signer, pending, send_retry, response),
                Err((error, terminal)) => {
                    let stale_send = chat_wire::is_stale_send(&error);
                    let stale_coordinates = error.is_stale_coordinates();
                    // P1-4(d): If the server tombstoned Attempt 1's `(conversation_id, message_id)`
                    // under `ApplicationSendDisposition::Stale` (`delivery.rs:379-382`), retrying
                    // at the caught-up epoch with the same `message_id` fails with
                    // `IdempotencyConflict`. Rotate once to a fresh UUIDv4 `message_id` and
                    // re-encrypt cleanly at the caught-up epoch.
                    let stale_idempotency_clash = saw_stale_coordinates
                        && !rotated_stale_id
                        && matches!(&error, MLSError::InvalidState(code) if code == "IdempotencyConflict");
                    if terminal
                        || stale_send
                        || (!retried_refusal && stale_coordinates)
                        || stale_idempotency_clash
                    {
                        discard_refused(&pending, &active_msg_id, stale_send)?;
                    }
                    if stale_idempotency_clash {
                        active_msg_uuid = self.hooks.uuid_v4();
                        active_msg_id = active_msg_uuid.hyphenated().to_string();
                        rotated_stale_id = true;
                        check_deferred_control = false;
                        continue;
                    }
                    if retried_refusal || !(stale_send || stale_coordinates) {
                        return Err(error);
                    }
                    if stale_coordinates {
                        saw_stale_coordinates = true;
                        catch_up_controls()?;
                    }
                    retried_refusal = true;
                    check_deferred_control = false;
                }
            }
        };

        // Mandatory `I13` ES256 `sequencerReceipt`, verified under the method its `kid` names.
        let receipt_val = resp_val
            .get("sequencerReceipt")
            .or_else(|| {
                resp_val
                    .get("entry")
                    .and_then(|e| e.get("sequencerReceipt"))
            })
            .filter(|v| !v.is_null())
            .ok_or_else(|| {
                MLSError::Cryptography(
                    "I13: sendMessage response missing non-null sequencerReceipt".to_string(),
                )
            })?;
        let expected_entry_id = resp_val
            .pointer("/entry/entryId")
            .and_then(|v| v.as_str())
            .unwrap_or(&active_msg_id);
        let acknowledged_seq = resp_val
            .get("acknowledgedSeq")
            .and_then(Value::as_i64)
            .filter(|s| *s >= 1);
        let (final_row, needs_gap_sync) = self.finish_application_send_with_ack(
            pending,
            receipt_val,
            expected_entry_id,
            None,
            send_retry,
            acknowledged_seq,
        )?;

        if needs_gap_sync {
            if let Some(convo_now) = self
                .db
                .read_tx(|tx| tx.get_conversation(&canonical_convo_id))?
            {
                self.sync_conversation_entries(&canonical_dev_id, &signer, &convo_now)?;
            }
        }

        let row = final_row.ok_or_else(|| MLSError::invalid_input("message was erased"))?;
        if needs_gap_sync
            && self.db.read_tx(|tx| {
                super::message_erase::is_frame_erased(
                    tx,
                    &canonical_convo_id,
                    &active_msg_id,
                    &self.normalized_did,
                    display_json,
                )
            })?
        {
            return Err(MLSError::invalid_input("message was erased"));
        }
        drop(send_guard);
        self.notify_change(PlatformChangeEvent::MessagesUpdated {
            conversation_id: canonical_convo_id,
        });
        Ok(row)
    }

    // Resolve an already accepted send in the same transaction that would reserve a new
    // sender counter. Sync may have finished the original send and retired its journal.
    fn confirmed_application_send(
        &self,
        tx: &crate::storage::SqlReadTx<'_>,
        cid: &str,
        mid: &str,
        device_id: &str,
        display_json: &str,
    ) -> Result<Option<MessageRow>, MLSError> {
        if super::message_erase::is_frame_erased(tx, cid, mid, &self.normalized_did, display_json)?
        {
            return Err(MLSError::invalid_input("message was erased"));
        }
        let Some(row) = tx.get_conversation_message(cid, mid)? else {
            return Ok(None);
        };
        if !row.is_own
            || row.sender_did != self.normalized_did
            || row.sender_device_id != device_id
            || !same_display_payload(&row.plaintext_json, display_json)
        {
            return Err(MLSError::invalid_input(
                "message_id already used for a different send",
            ));
        }
        // The visible row alone is insufficient: a push preview or an imported history row
        // can exist without local confirmation that the live sequencer accepted this send.
        if tx
            .get_labyrinth_state(&format!("push.verified_receipt:{cid}:{mid}"))?
            .as_deref()
            != Some(b"1".as_slice())
        {
            return Err(MLSError::InvalidState(
                "existing message lacks a verified live receipt".into(),
            ));
        }
        Ok(Some(row))
    }

    #[cfg(test)]
    fn reserve_application_send(
        &self,
        convo_uuid: uuid::Uuid,
        msg_uuid: uuid::Uuid,
        canonical_dev_id: &str,
        display_json: &str,
        frame_json: &str,
    ) -> Result<ReservedApplicationSend, MLSError> {
        match self.try_reserve_application_send(
            convo_uuid,
            msg_uuid,
            canonical_dev_id,
            display_json,
            frame_json,
            false,
        )? {
            ApplicationSendReservation::Submit(reserved) => Ok(reserved),
            _ => Err(MLSError::InvalidState("expected a pending send".into())),
        }
    }

    /// Resolve a confirmed send or reserve its immutable signed body before network I/O.
    /// A deferred control can require a foreground sync outside the transaction.
    fn try_reserve_application_send(
        &self,
        convo_uuid: uuid::Uuid,
        msg_uuid: uuid::Uuid,
        canonical_dev_id: &str,
        display_json: &str,
        frame_json: &str,
        check_deferred_control: bool,
    ) -> Result<ApplicationSendReservation, MLSError> {
        let frame_nonce = self.hooks.random_array::<32>();
        let now_ms = self.hooks.now_ms();

        let canonical_convo_id = convo_uuid.hyphenated().to_string();
        let canonical_msg_id = msg_uuid.hyphenated().to_string();

        self.db.write_tx(|tx| {
            let convo = tx
                .get_conversation(&canonical_convo_id)?
                .ok_or_else(|| MLSError::group_not_found(&canonical_convo_id))?;
            // A receipt and the removal of the corresponding journal are one atomic write.
            // Prefer an outstanding journal to any provisional local display row.
            if let Some(raw) = tx.get_message_pending_op(
                "application_send",
                &canonical_convo_id,
                &canonical_msg_id,
            )? {
                if super::message_erase::is_frame_erased(
                    tx,
                    &canonical_convo_id,
                    &canonical_msg_id,
                    &self.normalized_did,
                    display_json,
                )? {
                    return Err(MLSError::invalid_input("message was erased"));
                }
                let signer_json =
                    tx.get_account_meta("enrolled_signer_json")?
                        .ok_or_else(|| {
                            MLSError::InvalidState("device signer not initialized".to_string())
                        })?;
                let signer = self.parse_or_cache_enrolled_signer(&signer_json)?;
                let mut pending: PendingApplicationSend = serde_json::from_str(&raw)
                    .map_err(|e| MLSError::Internal(format!("parse pending send: {e}")))?;
                pending.piggybacked_ack = Self::compute_clamped_ack_watermark_conn(
                    tx.conn(),
                    &self.normalized_did,
                    &canonical_convo_id,
                    None,
                )?;
                if pending.archive.conversation_id != canonical_convo_id
                    || !same_display_payload(&pending.archive.plaintext_json, display_json)
                    || pending.archive.sender_device_id != canonical_dev_id
                {
                    return Err(MLSError::invalid_input(
                        "message_id already reserved for a different send",
                    ));
                }
                let auth_gen = pending.body["authGeneration"].as_i64().ok_or_else(|| {
                    MLSError::Internal("pending send missing authGeneration".into())
                })?;
                return Ok(ApplicationSendReservation::Submit((
                    signer, auth_gen, pending, true,
                )));
            }

            if let Some(row) = self.confirmed_application_send(
                tx,
                &canonical_convo_id,
                &canonical_msg_id,
                canonical_dev_id,
                display_json,
            )? {
                let gap = (row.seq > convo.last_seq).then_some(convo);
                return Ok(ApplicationSendReservation::Confirmed(row, gap));
            }
            let prior_coords =
                self.load_or_build_conversation_coords_in_tx(tx, &canonical_convo_id)?;
            if check_deferred_control {
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = self.hooks.openmls_provider(storage);
                self.with_cached_sender_group(
                    &convo.group_id,
                    || {
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                            .map_err(|error| MLSError::Internal(format!("load group: {error:?}")))
                    },
                    |group| require_send_coordinate(&convo, &prior_coords, group, &provider),
                )?
                .ok_or_else(|| MLSError::group_not_found(&canonical_convo_id))?;
                if tx
                    .get_pending_op(NSE_DEFERRED_CONTROL_OP, &canonical_convo_id)?
                    .is_some()
                {
                    return Ok(ApplicationSendReservation::CatchUpControls);
                }
            }

            let generation = prior_coords
                .get("generation")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let state_version = prior_coords
                .get("stateVersion")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let epoch_u64 = prior_coords
                .get("epoch")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
            let ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;

            let signer_json = tx
                .get_account_meta("enrolled_signer_json")?
                .ok_or_else(|| {
                    MLSError::InvalidState("device signer not initialized".to_string())
                })?;
            let signer = self.parse_or_cache_enrolled_signer(&signer_json)?;
            let auth_gen = tx
                .get_account_meta("auth_generation")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            // The candidate after this device's last confirmed send. An uncertain attempt keeps
            // this exact journal; reservation itself must not burn the accepted-send watermark.
            let counter_key = chat_wire::send_counter_key(&canonical_convo_id);
            let send_counter =
                chat_wire::next_send_counter(tx.get_account_meta(&counter_key)?.as_deref())?;

            let frame_json =
                super::archive_policy::stamp_outgoing(tx, &canonical_convo_id, frame_json)?;
            let archive_commitment = labyrinth_protocol::receipt::compute_archive_commitment(
                &frame_nonce,
                frame_json.as_bytes(),
            );

            let sender_pk: [u8; 32] = signer.public().try_into().map_err(|_| {
                MLSError::Cryptography("signer public key is not 32 bytes".to_string())
            })?;
            let attestation_transcript =
                labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
                    &self.normalized_did,
                    canonical_dev_id,
                    &sender_pk,
                    &canonical_convo_id,
                    &canonical_msg_id,
                    &archive_commitment,
                );
            let original_sender_attestation = OriginalSenderArchiveAttestationEnvelope {
                sender_did: self.normalized_did.clone(),
                sender_device_id: canonical_dev_id.to_owned(),
                sender_transport_public_key: signer.public().to_vec(),
                signature: signer.sign(&attestation_transcript).map_err(|error| {
                    MLSError::Cryptography(format!(
                        "sign original sender archive attestation: {error:?}"
                    ))
                })?,
            };
            let inner_plaintext = PrivateMessagePlaintextEnvelope {
                frame_nonce,
                canonical_payload_bytes: frame_json.as_bytes().to_vec(),
                original_sender_attestation: Some(original_sender_attestation.clone()),
            }
            .to_padded_bytes()?;
            let original_sender_attestation_json =
                serde_json::to_string(&original_sender_attestation).map_err(|error| {
                    MLSError::Internal(format!(
                        "serialize original sender archive attestation: {error}"
                    ))
                })?;

            let aad_prior = chat_wire::build_aad_prior_coordinate(
                &convo_uuid,
                &convo.group_id,
                generation,
                state_version,
                epoch_u64 as i64,
                &gch,
                &ctag,
            );
            let aad_val = json!({
                "protocolVersion": "1",
                "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                "generation": generation,
                "messageId": STANDARD.encode(msg_uuid.as_bytes()),
                "prior": aad_prior,
                "archiveCommitment": { "$bytes": STANDARD.encode(archive_commitment) },
                "originalSenderAttestation": original_sender_attestation.to_aad_json(),
            });
            let aad_bytes = canonical_application_aad_bytes(&aad_val).map_err(|e| {
                MLSError::Cryptography(format!("canonical_application_aad_bytes: {e}"))
            })?;

            let ciphertext = {
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = self.hooks.openmls_provider(storage);
                let (ct, active_epoch, expected_member_dids) = self
                    .with_cached_sender_group(
                        &convo.group_id,
                        || {
                            MlsGroup::load(
                                provider.storage(),
                                &GroupId::from_slice(&convo.group_id),
                            )
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))
                        },
                        |group| {
                            if !check_deferred_control {
                                require_send_coordinate(&convo, &prior_coords, group, &provider)?;
                            }
                            let expected_member_dids = active_member_dids(group)?;
                            group.set_aad(aad_bytes);
                            let mls_out = group
                                .create_message(&provider, &*signer, &inner_plaintext)
                                .map_err(|e| {
                                    MLSError::Cryptography(format!("create_message: {e:?}"))
                                });
                            group.set_aad(Vec::new());
                            let ct = mls_out?.tls_serialize_detached().map_err(|e| {
                                MLSError::Internal(format!("serialize message: {e:?}"))
                            })?;
                            Ok((ct, group.epoch().as_u64() as i64, expected_member_dids))
                        },
                    )?
                    .ok_or_else(|| MLSError::GroupNotFound {
                        message: format!("MlsGroup missing for {canonical_convo_id}"),
                    })?;
                (ct, active_epoch, expected_member_dids)
            };

            let body = json!({
                "$type": "blue.catbird.chat.defs#applicationSendBody",
                "signatureDomain": "CATBIRD-CHAT-MESSAGE\0",
                "messageId": canonical_msg_id,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "sendCounter": send_counter,
                "signedAt": self.hooks.now_rfc3339_millis(),
                "prior": prior_coords,
                "aad": aad_val,
                "applicationMessage": {
                    "framing": "mlsMessage",
                    "contentType": "privateMessageApplication",
                    "bytes": { "$bytes": STANDARD.encode(&ciphertext.0) },
                    "sha256": { "$bytes": STANDARD.encode(Sha256::digest(&ciphertext.0)) },
                },
                "blobBindings": [],
            });
            let pinned_sequencer_did = tx.effective_conversation_sequencer(
                &canonical_convo_id,
                convo.generation,
                &convo.sequencer_did,
            )?;
            let pending = PendingApplicationSend {
                body,
                archive: QueuedLabyrinthArchivePayload {
                    version: 1,
                    message_id: canonical_msg_id.clone(),
                    conversation_id: canonical_convo_id.clone(),
                    group_id_hex: hex::encode(&convo.group_id),
                    epoch: ciphertext.1,
                    expected_member_dids: ciphertext.2,
                    seq: 0,
                    sender_did: self.normalized_did.clone(),
                    sender_device_id: canonical_dev_id.to_owned(),
                    sequencer_did: pinned_sequencer_did,
                    space_uri: convo.space_uri,
                    plaintext_json: frame_json.clone(),
                    labyrinth_frame_json: frame_json,
                    mls_ciphertext_b64: STANDARD.encode(&ciphertext.0),
                    frame_nonce_b64: Some(STANDARD.encode(frame_nonce)),
                    sequencer_receipt_json: None,
                    original_sender_attestation_json: Some(original_sender_attestation_json),
                    created_at_ms: now_ms,
                },
                piggybacked_ack: Self::compute_clamped_ack_watermark_conn(
                    tx.conn(),
                    &self.normalized_did,
                    &canonical_convo_id,
                    None,
                )?,
            };
            let payload = serde_json::to_string(&pending)
                .map_err(|e| MLSError::Internal(format!("serialize pending send: {e}")))?;
            tx.put_pending_op("application_send", &canonical_msg_id, &payload, now_ms)?;
            Ok(ApplicationSendReservation::Submit((
                signer, auth_gen, pending, false,
            )))
        })
    }

    pub(crate) fn finish_application_send(
        &self,
        pending: PendingApplicationSend,
        receipt: &Value,
        entry_id: &str,
        ordered_seq: Option<i64>,
        send_retry: bool,
    ) -> Result<(Option<MessageRow>, bool), MLSError> {
        self.finish_application_send_with_ack(
            pending,
            receipt,
            entry_id,
            ordered_seq,
            send_retry,
            None,
        )
    }

    pub(crate) fn finish_application_send_with_ack(
        &self,
        pending: PendingApplicationSend,
        receipt: &Value,
        entry_id: &str,
        ordered_seq: Option<i64>,
        send_retry: bool,
        acknowledged_seq: Option<i64>,
    ) -> Result<(Option<MessageRow>, bool), MLSError> {
        let send_counter = pending.body["sendCounter"]
            .as_u64()
            .ok_or_else(|| MLSError::Internal("pending send missing valid sendCounter".into()))?;
        let piggybacked_ack_max = pending.piggybacked_ack.map(|(seq, _)| seq).unwrap_or(0);
        let mut queued = pending.archive;
        let group_id = hex::decode(&queued.group_id_hex)
            .map_err(|e| MLSError::Internal(format!("pending send group_id: {e}")))?;
        let nonce = STANDARD
            .decode(queued.frame_nonce_b64.as_deref().unwrap_or(""))
            .map_err(|e| MLSError::Internal(format!("pending send frame nonce: {e}")))?;
        let nonce: [u8; 32] = nonce
            .try_into()
            .map_err(|_| MLSError::Internal("pending send frame nonce must be 32 bytes".into()))?;
        let commitment = labyrinth_protocol::receipt::compute_archive_commitment(
            &nonce,
            queued.labyrinth_frame_json.as_bytes(),
        );
        let kid = chat_wire::sequencer_receipt_kid(&queued.sequencer_did, receipt)?;
        let sec1_key = self
            .resolve_sequencer_receipt_key(&queued.sequencer_did, kid)?
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "I13: unable to resolve `{}` receipt method {kid}",
                    queued.sequencer_did
                ))
            })?;
        let original_sender_attestation: OriginalSenderArchiveAttestationEnvelope =
            serde_json::from_str(
                queued
                    .original_sender_attestation_json
                    .as_deref()
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "pending send missing original sender archive attestation".into(),
                        )
                    })?,
            )
            .map_err(|error| {
                MLSError::Cryptography(format!(
                    "invalid original sender archive attestation: {error}"
                ))
            })?;
        let (seq, generation, archived_json) = chat_wire::parse_and_verify_i13_sequencer_receipt(
            receipt,
            &sec1_key,
            &queued.sequencer_did,
            &queued.conversation_id,
            &group_id,
            queued.epoch.max(0) as u64,
            entry_id,
            &queued.message_id,
            &commitment,
            Some(&original_sender_attestation),
        )?;
        let seq = i64::try_from(seq)
            .map_err(|_| MLSError::Cryptography("I13: receipt seq exceeds i64".into()))?;
        if ordered_seq.is_some_and(|expected| expected != seq)
            || receipt["senderDid"].as_str() != Some(queued.sender_did.as_str())
            || receipt["senderDeviceId"].as_str() != Some(queued.sender_device_id.as_str())
            || pending.body["prior"]["generation"].as_u64() != Some(generation)
        {
            return Err(MLSError::Cryptography(
                "I13: receipt seq, generation, or sender mismatch".into(),
            ));
        }
        if ordered_seq.is_none() && crate::buggify!("after_http_2xx_before_db_commit") {
            return Err(MLSError::Internal(
                "sim buggify: after_http_2xx_before_db_commit".to_string(),
            ));
        }
        queued.seq = seq;
        queued.sequencer_receipt_json = Some(archived_json);
        self.db.write_tx(|tx| {
            let row = MessageRow {
                message_id: queued.message_id.clone(),
                conversation_id: queued.conversation_id.clone(),
                group_id,
                epoch: queued.epoch,
                seq,
                sender_did: queued.sender_did.clone(),
                sender_device_id: queued.sender_device_id.clone(),
                plaintext_json: queued.plaintext_json.clone(),
                created_at_ms: queued.created_at_ms,
                is_own: true,
            };
            let counter_key = chat_wire::send_counter_key(&queued.conversation_id);
            let confirmed = chat_wire::confirmed_send_counter(
                tx.get_account_meta(&counter_key)?.as_deref(),
                send_counter,
            )?;
            tx.put_account_meta(&counter_key, &confirmed.to_string(), self.hooks.now_ms())?;
            super::send_counter::check_own_receipt_slot(
                tx,
                &queued.conversation_id,
                seq,
                &queued.message_id,
                self.hooks.now_ms(),
            )?;
            // The HTTP response may arrive after an own echo finalized the send and the
            // user erased it. The receipt still confirms its position, even with no display row.
            let erased = super::message_erase::is_frame_erased(
                tx,
                &queued.conversation_id,
                &queued.message_id,
                &queued.sender_did,
                &queued.plaintext_json,
            )?;
            let suppressed = erased
                || crate::client::deletion_authority::suppress_local_frame(
                    tx,
                    &queued.conversation_id,
                    &queued.sender_did,
                    &queued.sender_device_id,
                    seq,
                    receipt["issuedAtMs"].as_i64(),
                )?;
            if !suppressed {
                tx.insert_message(&row)?;
                if tx
                    .get_account_meta(&format!("conversation_kind:{}", queued.conversation_id))?
                    .as_deref()
                    == Some("channel")
                {
                    let sent_key =
                        channel_scaling::channel_own_sent_since_update_key(&queued.conversation_id);
                    let prev_sent = tx
                        .get_account_meta(&sent_key)?
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let next_sent = prev_sent.saturating_add(1);
                    let now = self.hooks.now_ms();
                    tx.put_account_meta(&sent_key, &next_sent.to_string(), now)?;
                    let path_key =
                        channel_scaling::channel_last_path_update_ms_key(&queued.conversation_id);
                    if tx.get_account_meta(&path_key)?.is_none() {
                        tx.put_account_meta(&path_key, &now.to_string(), now)?;
                    }
                    #[cfg(feature = "labyrinth")]
                    if let Some(convo_for_lookback) =
                        tx.get_conversation(&queued.conversation_id)?
                    {
                        let _ = super::channel_archive::evaluate_and_record_channel_witness_tx(
                            tx,
                            &self.normalized_did,
                            &queued.conversation_id,
                            convo_for_lookback.generation.max(0) as u64,
                            seq.max(0) as u64,
                            &self.normalized_did,
                            now,
                        )?;
                    }
                }
                tx.put_labyrinth_state(
                    &format!(
                        "native.message:{}:{}",
                        queued.conversation_id, queued.message_id
                    ),
                    &serde_json::to_vec(&queued)?,
                    self.hooks.now_ms(),
                )?;
                super::archive_policy::observe_frame(tx, &queued)?;
                tx.put_labyrinth_state(
                    &format!(
                        "push.verified_receipt:{}:{}",
                        queued.conversation_id, queued.message_id
                    ),
                    b"1",
                    self.hooks.now_ms(),
                )?;
            }
            let mut gap = false;
            if let Some(mut c) = tx.get_conversation(&queued.conversation_id)? {
                let prior_durable_seq = c.last_seq;
                if ordered_seq.is_some() || seq == c.last_seq.saturating_add(1) {
                    c.last_seq = c.last_seq.max(seq);
                } else if seq > c.last_seq.saturating_add(1) {
                    gap = true;
                }
                c.updated_at_ms = self.hooks.now_ms();
                tx.upsert_conversation(&c)?;
                if let Some(ack_seq) = acknowledged_seq {
                    let clamped_ack = ack_seq.min(piggybacked_ack_max).min(prior_durable_seq);
                    if clamped_ack >= 1 {
                        tx.conn()
                            .prepare_cached(
                                "UPDATE conversations SET acked_seq = MAX(acked_seq, ?1) \
                                 WHERE conversation_id = ?2;",
                            )
                            .and_then(|mut s| {
                                s.execute(rusqlite::params![clamped_ack, &queued.conversation_id])
                            })
                            .map_err(|e| map_rusqlite_err("update piggybacked acked_seq", &e))?;
                    }
                }
            }
            if !suppressed
                && !(send_retry
                    && crate::planted::is_planted_bug_active(
                        crate::planted::PlantedBug::P4SkipLabyrinthEnqueueAfterSendRetry,
                    ))
            {
                tx.dequeue_conversation_item(&queued.conversation_id, &queued.message_id)?;
                enqueue_labyrinth_archive(tx, &queued)?;
            }
            tx.delete_message_pending_op(
                "application_send",
                &queued.conversation_id,
                &queued.message_id,
            )?;
            Ok(((!erased).then_some(row), gap))
        })
    }

    pub(crate) fn remove_group_member_live(
        &self,
        actor_role: MemberRole,
        conversation_id: &str,
        target_did: &str,
    ) -> Result<(), MLSError> {
        self.require_personal_session_for_mls_ops()?;
        if target_did.trim().is_empty() {
            return Err(MLSError::invalid_input("target_did must not be empty"));
        }
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        let canonical_dev_id = self.live_device_id()?;
        let now_ms = self.hooks.now_ms();
        let (kind_meta, stored_roster) = self.db.read_tx(|tx| {
            tx.get_conversation(conversation_id)?
                .ok_or_else(|| MLSError::GroupNotFound {
                    message: format!("conversation {conversation_id} not found"),
                })?;
            let kind = tx.get_account_meta(&format!("conversation_kind:{conversation_id}"))?;
            let roster = super::live_sync::stored_roster(tx, conversation_id)?;
            Ok((kind, roster))
        })?;
        let target_role = chat_wire::active_roster_role(stored_roster.as_ref(), target_did);
        crate::groups::lifecycle::enforce_channel_removal_policy(
            kind_meta.as_deref(),
            &self.normalized_did,
            actor_role,
            target_did,
            target_role,
        )?;
        if let Some(ref roster) = stored_roster {
            chat_wire::require_active_admin_or_channel_moderator(
                Some(roster),
                kind_meta.as_deref(),
                &self.normalized_did,
                conversation_id,
            )?;
            if chat_wire::active_roster_role(Some(roster), &self.normalized_did)
                == Some(MemberRole::Moderator)
                && chat_wire::active_roster_role(Some(roster), target_did)
                    == Some(MemberRole::Admin)
            {
                return Err(MLSError::NotAuthorized {
                    reason: format!(
                        "ChannelModeratorCannotRemoveAdmin: moderator {} cannot remove admin {}",
                        self.normalized_did, target_did
                    ),
                });
            }
        }

        // Step 1 removes every target leaf; its journal carries the durable removal intent.
        let removal = GenericCommitOp::RemoveLeaves { target_did };
        if !self.commit_generic_transition(
            conversation_id,
            &canonical_dev_id,
            &convo_uuid,
            removal,
        )? {
            // A zero-leaf participant (e.g. a pending invitee) needs only the policy step.
            self.db.write_tx(|tx| {
                tx.put_pending_op(
                    PARTICIPANT_REMOVAL_OP,
                    &participant_removal_key(conversation_id, target_did),
                    &participant_removal_payload(conversation_id, target_did),
                    now_ms,
                )
            })?;
        }
        // Step 2 removes the zero-leaf participant by policy; `sync` resumes it after a lost
        // response or a Commit recovered from its journal.
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        if self.complete_participant_removals(conversation_id, &canonical_dev_id, &signer)? {
            if let Some(convo_now) = self.db.read_tx(|tx| tx.get_conversation(conversation_id))? {
                self.sync_conversation_entries(&canonical_dev_id, &signer, &convo_now)?;
            }
        }
        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        Ok(())
    }

    /// Proposal-free sender self-update Commit: fresh leaf and path secrets advance the epoch
    /// without any membership change (generic `#commitTransitionBody`, empty manifest).
    pub fn self_update(&self, conversation_id: &str) -> Result<(), MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let (canonical_dev_id, convo_uuid) = self
            .canonical_uuid_v4_device_id()
            .and_then(|dev_id| {
                let c_uuid = uuid::Uuid::parse_str(conversation_id.trim())
                    .ok()
                    .filter(|u| u.get_version_num() == 4)?;
                Some((dev_id, c_uuid))
            })
            .ok_or_else(|| {
                MLSError::InvalidState("self_update requires a live conversation".to_string())
            })?;
        if !self.commit_generic_transition(
            conversation_id,
            &canonical_dev_id,
            &convo_uuid,
            GenericCommitOp::SelfUpdate,
        )? {
            return Err(MLSError::InvalidState(
                "self_update requires an enrolled device signer".to_string(),
            ));
        }
        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        Ok(())
    }

    /// Author an explicit signed `eraRoll: true` self-update Commit on a `channel` (`Spec §7.1`).
    #[cfg(feature = "labyrinth")]
    pub(crate) fn commit_channel_explicit_era_roll(
        &self,
        conversation_id: &str,
    ) -> Result<bool, MLSError> {
        let canonical_dev_id = self.live_device_id()?;
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        let canonical_cid = convo_uuid.hyphenated().to_string();
        self.commit_generic_transition_with_era_roll(
            &canonical_cid,
            &canonical_dev_id,
            &convo_uuid,
            GenericCommitOp::SelfUpdate,
            true,
        )
    }

    /// Stage, journal, submit, and apply one generic `#commitTransitionBody` Commit.
    /// Returns `false` without any network call when there is nothing to commit (no target
    /// leaves, or no enrolled signer).
    #[cfg_attr(not(feature = "sim"), allow(clippy::never_loop))]
    pub(super) fn commit_generic_transition(
        &self,
        conversation_id: &str,
        canonical_dev_id: &str,
        convo_uuid: &uuid::Uuid,
        op: GenericCommitOp<'_>,
    ) -> Result<bool, MLSError> {
        self.commit_generic_transition_with_era_roll(
            conversation_id,
            canonical_dev_id,
            convo_uuid,
            op,
            false,
        )
    }

    #[cfg_attr(not(feature = "sim"), allow(clippy::never_loop))]
    fn commit_generic_transition_with_era_roll(
        &self,
        conversation_id: &str,
        canonical_dev_id: &str,
        convo_uuid: &uuid::Uuid,
        op: GenericCommitOp<'_>,
        explicit_era_roll: bool,
    ) -> Result<bool, MLSError> {
        let now_ms = self.hooks.now_ms();
        let convo = self
            .db
            .read_tx(|tx| tx.get_conversation(conversation_id))?
            .ok_or_else(|| MLSError::GroupNotFound {
                message: format!("conversation {conversation_id} not found"),
            })?;
        let prior_coords = self.load_or_build_conversation_coords(conversation_id)?;
        let prior_sv = prior_coords
            .get("stateVersion")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let prior_epoch = prior_coords
            .get("epoch")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let prior_gen = prior_coords
            .get("generation")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;
        // Only the sim-only P15 calibration retries; production submits each Commit once.
        #[cfg_attr(not(feature = "sim"), allow(unused_mut, unused_variables))]
        let mut first_attempt = true;
        loop {
            let transition_uuid = self.hooks.uuid_v4();
            let transition_id = transition_uuid.to_string();

            // Stage without changing `openmls_kv`; journal the merged batch before HTTP so
            // an accepted transition can be recovered even after a timeout or restart.
            let maybe_commit = self.db.read_tx(|tx| {
                let signer_json = tx.get_account_meta("enrolled_signer_json")?;
                let Some(signer_str) = signer_json else {
                    return Ok(None);
                };
                let signer: SignatureKeyPair = serde_json::from_str(&signer_str)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let auth_gen = tx
                    .get_account_meta("auth_generation")?
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(1)
                    .max(1);
                let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
                let built = {
                    let storage = OpenMlsKvStorage::new(&overlay);
                    let provider = self.hooks.openmls_provider(storage);
                    let mut group =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                            .ok_or_else(|| MLSError::GroupNotFound {
                                message: format!("MlsGroup missing for {conversation_id}"),
                            })?;

                    let mut target_leaves = Vec::new();
                    let mut removed_leaf_entries = Vec::new();
                    match op {
                        GenericCommitOp::RemoveLeaves { target_did } => {
                            let prefix = format!("{target_did}#");
                            for member in group.members() {
                                if let Ok(id_str) =
                                    std::str::from_utf8(member.credential.serialized_content())
                                {
                                    if let Some(dev_part) = id_str.strip_prefix(&prefix) {
                                        target_leaves.push(member.index);
                                        removed_leaf_entries.push(json!({
                                            "$type": "blue.catbird.chat.defs#removeLeaf",
                                            "userDid": target_did,
                                            "deviceId": dev_part,
                                        }));
                                    }
                                }
                            }
                            if target_leaves.is_empty() {
                                return Ok(None);
                            }
                        }
                        GenericCommitOp::RemoveSpecificDevice {
                            target_did,
                            target_device_id,
                            ..
                        } => {
                            let expected_scoped = format!("{target_did}#{target_device_id}");
                            for member in group.members() {
                                if let Ok(id_str) =
                                    std::str::from_utf8(member.credential.serialized_content())
                                {
                                    if id_str == expected_scoped {
                                        target_leaves.push(member.index);
                                        removed_leaf_entries.push(json!({
                                            "$type": "blue.catbird.chat.defs#removeLeaf",
                                            "userDid": target_did,
                                            "deviceId": target_device_id,
                                        }));
                                    }
                                }
                            }
                            if target_leaves.is_empty() {
                                return Ok(None);
                            }
                        }
                        GenericCommitOp::SelfUpdate => {}
                    }

                    let metadata_carry = self.metadata_snapshot_plaintext_for_carry_forward(
                        tx,
                        conversation_id,
                        &convo.group_id,
                        &mut group,
                        &provider,
                    )?;

                    let aad_prior = chat_wire::build_aad_prior_coordinate(
                        convo_uuid,
                        &convo.group_id,
                        prior_gen,
                        prior_sv,
                        prior_epoch as i64,
                        &prior_gch,
                        &prior_ctag,
                    );
                    let commit_aad_val = json!({
                        "protocolVersion": "1",
                        "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                        "generation": prior_gen,
                        "transitionId": STANDARD.encode(transition_uuid.as_bytes()),
                        "prior": aad_prior,
                    });
                    let commit_aad_bytes =
                        canonical_commit_aad_bytes(&commit_aad_val).map_err(|e| {
                            MLSError::Cryptography(format!("canonical_commit_aad_bytes: {e}"))
                        })?;
                    group.set_aad(commit_aad_bytes);
                    let (commit_bytes, emitted_partridge_floor) = match op {
                        GenericCommitOp::RemoveLeaves { .. }
                        | GenericCommitOp::RemoveSpecificDevice { .. } => (
                            group
                                .remove_members(&provider, &signer, &target_leaves)
                                .map_err(|e| {
                                    MLSError::Cryptography(format!("remove_members: {e:?}"))
                                })?
                                .0
                                .tls_serialize_detached()
                                .map_err(|e| {
                                    MLSError::Internal(format!("serialize commit: {e:?}"))
                                })?,
                            None,
                        ),
                        GenericCommitOp::SelfUpdate => {
                            let (leaf_params, emitted_floor) =
                                self.own_partridge_leaf_node_parameters(tx)?;
                            let bytes = group
                                .self_update(&provider, &signer, leaf_params)
                                .map_err(|e| MLSError::Cryptography(format!("self_update: {e:?}")))?
                                .commit()
                                .tls_serialize_detached()
                                .map_err(|e| {
                                    MLSError::Internal(format!("serialize commit: {e:?}"))
                                })?;
                            (bytes, emitted_floor)
                        }
                    };
                    let staged_pending_batch = overlay.clone_batch();
                    group.merge_pending_commit(&provider).map_err(|e| {
                        MLSError::Cryptography(format!("merge_pending_commit: {e:?}"))
                    })?;
                    group.set_aad(Vec::new());

                    let next_epoch = group.epoch().as_u64();
                    let (next_gch, next_ctag) =
                        chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
                    let carried_snap = self.reencrypt_metadata_snapshot_for_epoch(
                        metadata_carry,
                        &mut group,
                        &provider,
                        &convo.group_id,
                        convo_uuid,
                        prior_gen,
                        next_epoch,
                        &next_gch,
                        &next_ctag,
                    )?;
                    (
                        signer,
                        auth_gen,
                        commit_aad_val,
                        commit_bytes,
                        removed_leaf_entries,
                        next_epoch,
                        next_gch,
                        next_ctag,
                        carried_snap,
                        staged_pending_batch,
                        emitted_partridge_floor,
                    )
                };
                Ok(Some((built, overlay.into_batch())))
            })?;

            let Some((
                (
                    signer,
                    auth_gen,
                    commit_aad_val,
                    commit_bytes,
                    removed_leaves,
                    next_epoch,
                    next_gch,
                    next_ctag,
                    carried_snap,
                    staged_pending_batch,
                    emitted_partridge_floor,
                ),
                kv_batch,
            )) = maybe_commit
            else {
                return Ok(false);
            };
            let next_coords = json!({
                "conversationId": conversation_id,
                "generation": prior_gen,
                "stateVersion": prior_sv + 1,
                "groupId": { "$bytes": STANDARD.encode(&convo.group_id) },
                "epoch": next_epoch,
                "groupContextHash": { "$bytes": STANDARD.encode(next_gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(&next_ctag) },
                "lifecycle": "active",
            });
            let commit_sha256: [u8; 32] = Sha256::digest(&commit_bytes).into();
            let is_channel_commit = self
                .db
                .read_tx(|tx| tx.get_account_meta(&format!("conversation_kind:{conversation_id}")))?
                .as_deref()
                == Some("channel");
            let is_revoked_leaf_removal = matches!(
                op,
                GenericCommitOp::RemoveSpecificDevice {
                    is_revoked_device_leaf: true,
                    ..
                }
            );
            #[cfg(feature = "labyrinth")]
            let set_era_roll_flag = if is_channel_commit {
                explicit_era_roll
                    || matches!(op, GenericCommitOp::RemoveLeaves { .. })
                    || is_revoked_leaf_removal
                    || (matches!(op, GenericCommitOp::SelfUpdate)
                        && self.db.read_tx(|tx| {
                            super::channel_archive::committer_advisory_era_roll_read(
                                tx,
                                conversation_id,
                                prior_gen.max(0) as u64,
                                prior_epoch,
                                now_ms,
                            )
                        })?)
            } else {
                false
            };
            #[cfg(not(feature = "labyrinth"))]
            let set_era_roll_flag =
                is_channel_commit && (explicit_era_roll || is_revoked_leaf_removal);
            let mut body = json!({
                "$type": "blue.catbird.chat.defs#commitTransitionBody",
                "signatureDomain": "CATBIRD-CHAT-COMMIT\0",
                "transitionId": transition_id,
                "idempotencyKey": transition_id,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "signedAt": self.hooks.now_rfc3339_millis(),
                "prior": prior_coords,
                "next": next_coords,
                "aad": commit_aad_val,
                "manifest": {
                    "participantChanges": [],
                    "leafChanges": removed_leaves,
                },
                "commit": {
                    "framing": "mlsMessage",
                    "contentType": "publicMessageCommit",
                    "bytes": { "$bytes": STANDARD.encode(&commit_bytes) },
                    "sha256": STANDARD.encode(commit_sha256),
                },
                "metadataSnapshot": carried_snap,
            });
            if set_era_roll_flag {
                body["eraRoll"] = json!(true);
            }
            let removed_participant_did = match op {
                GenericCommitOp::RemoveLeaves { target_did } => Some(target_did.to_string()),
                GenericCommitOp::RemoveSpecificDevice { .. } | GenericCommitOp::SelfUpdate => None,
            };
            let kv_batch = self.persist_pending_commit_transition(PendingCommitTransition {
                conversation_id: conversation_id.to_string(),
                transition_id: transition_id.clone(),
                commit_sha256,
                prior: prior_coords.clone(),
                next: next_coords.clone(),
                kv_batch,
                removed_participant_did,
            })?;
            if crate::planted::is_planted_bug_active(
                crate::planted::PlantedBug::P2PrematureMergeBeforeServerAccept,
            ) {
                self.db.write_tx(|tx| {
                    self.evict_cached_group(&convo.group_id);
                    Ok(kv_batch.apply(&RusqliteKvBackend(tx.conn()))?)
                })?;
            }
            let (resp_val, sent) = match self.submit_own_control(
                canonical_dev_id,
                auth_gen,
                CanonicalOperation::SubmitTransition,
                &body,
                &signer,
            ) {
                Ok(val) => val,
                Err(err) => {
                    if err.is_stale_coordinates() {
                        self.db.write_tx(|tx| {
                            tx.delete_pending_op("commit_transition", &transition_id)?;
                            if crate::planted::is_planted_bug_active(
                                crate::planted::PlantedBug::P1KeepLoserStagedCommit,
                            ) {
                                staged_pending_batch.apply(&RusqliteKvBackend(tx.conn()))?;
                                self.evict_cached_group(&convo.group_id);
                            }
                            Ok(())
                        })?;
                        return Err(err);
                    }
                    #[cfg(feature = "sim")]
                    if first_attempt
                        && crate::planted::is_planted_bug_active(
                            crate::planted::PlantedBug::P15NonIdempotentCommitSubmitRetry,
                        )
                        && self
                            .db
                            .read_tx(|tx| tx.get_pending_op("commit_transition", &transition_id))?
                            .is_some()
                    {
                        first_attempt = false;
                        self.db.write_tx(|tx| {
                            tx.delete_pending_op("commit_transition", &transition_id)?;
                            Ok(())
                        })?;
                        continue;
                    }
                    return Err(err);
                }
            };
            // Only this device's own sequenced Commit moves anything. A foreign answer keeps
            // the journal unmerged, as a lost response does, for the own echo in sync.
            let auth_seq = verify_own_answer(&resp_val, &sent, conversation_id, COMMIT_ENTRY_KIND)?;
            let coords_str = serde_json::to_string(&next_coords)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let snap_str = serde_json::to_string(&carried_snap)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            if crate::buggify!("after_http_2xx_before_db_commit") {
                return Err(MLSError::Internal(
                    "sim buggify: after_http_2xx_before_db_commit".to_string(),
                ));
            }
            let needs_gap_sync = self.db.write_tx(|tx| {
                let current = tx.get_conversation(conversation_id)?;
                if let Some(c) = &current {
                    if auth_seq != c.last_seq.saturating_add(1) {
                        // Prior applications still need this epoch's roster for strict I4.
                        // Keep the journal and recover this Commit at its ordered entry. A sync
                        // that already applied it may have moved past it: change nothing.
                        return Ok(auth_seq > c.last_seq);
                    }
                }
                kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
                self.evict_cached_group(&convo.group_id);
                if let GenericCommitOp::RemoveLeaves { target_did } = op {
                    tx.put_account_meta(
                        &format!("last_removed_member:{conversation_id}"),
                        target_did,
                        now_ms,
                    )?;
                    tx.put_pending_op(
                        PARTICIPANT_REMOVAL_OP,
                        &participant_removal_key(conversation_id, target_did),
                        &participant_removal_payload(conversation_id, target_did),
                        now_ms,
                    )?;
                }
                if let Some(mut c) = current {
                    c.epoch = next_epoch as i64;
                    c.last_seq = auth_seq;
                    c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&c)?;
                }
                tx.put_account_meta(
                    &format!("conversation_coords:{conversation_id}"),
                    &coords_str,
                    now_ms,
                )?;
                tx.put_account_meta(
                    &format!("metadata_snapshot_json:{conversation_id}"),
                    &snap_str,
                    now_ms,
                )?;
                Self::prune_pending_commit_transitions(
                    tx,
                    conversation_id,
                    prior_gen,
                    next_epoch as i64,
                    false,
                )?;
                if matches!(op, GenericCommitOp::SelfUpdate) {
                    let refresh_key = super::partridge_leaf_ext::partridge_leaf_refresh_needed_key(
                        conversation_id,
                    );
                    if let Some(target_floor) = tx
                        .get_account_meta(&refresh_key)?
                        .and_then(|raw| raw.trim().parse::<u64>().ok())
                    {
                        if emitted_partridge_floor.is_some_and(|emitted| emitted >= target_floor) {
                            tx.delete_account_meta(&refresh_key)?;
                        }
                    }
                }
                if tx
                    .get_account_meta(&format!("conversation_kind:{conversation_id}"))?
                    .as_deref()
                    == Some("channel")
                {
                    tx.put_account_meta(
                        &channel_scaling::channel_own_sent_since_update_key(conversation_id),
                        "0",
                        now_ms,
                    )?;
                    tx.put_account_meta(
                        &channel_scaling::channel_last_path_update_ms_key(conversation_id),
                        &now_ms.to_string(),
                        now_ms,
                    )?;
                    tx.delete_account_meta(&channel_scaling::channel_join_self_update_due_key(
                        conversation_id,
                        prior_gen,
                    ))?;
                    #[cfg(feature = "labyrinth")]
                    {
                        let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                        let provider = self.hooks.openmls_provider(storage);
                        if let Some(group) = MlsGroup::load(
                            provider.storage(),
                            &GroupId::from_slice(&convo.group_id),
                        )
                        .map_err(|e| MLSError::Internal(format!("load channel group: {e:?}")))?
                        {
                            let mut factors = super::channel_archive::extract_commit_era_factors(
                                SignedMutationKind::CommitTransition,
                                &body,
                                is_revoked_leaf_removal,
                            );
                            if matches!(op, GenericCommitOp::RemoveLeaves { .. }) {
                                factors.has_remove_participant = true;
                            }
                            let _ = super::channel_archive::apply_channel_commit_era_tx(
                                tx,
                                &group,
                                &provider,
                                conversation_id,
                                prior_gen.max(0) as u64,
                                &factors,
                                &self.normalized_did,
                                now_ms,
                            )?;
                        }
                    }
                }
                Ok(false)
            })?;
            if needs_gap_sync {
                if let Some(convo_now) =
                    self.db.read_tx(|tx| tx.get_conversation(conversation_id))?
                {
                    self.sync_conversation_entries(canonical_dev_id, &signer, &convo_now)?;
                }
                if matches!(op, GenericCommitOp::SelfUpdate) {
                    if let Some(emitted) = emitted_partridge_floor {
                        let refresh_key =
                            super::partridge_leaf_ext::partridge_leaf_refresh_needed_key(
                                conversation_id,
                            );
                        let _ = self.db.write_tx(|tx| {
                            if let Some(target_floor) = tx
                                .get_account_meta(&refresh_key)?
                                .and_then(|raw| raw.trim().parse::<u64>().ok())
                            {
                                if emitted >= target_floor {
                                    tx.delete_account_meta(&refresh_key)?;
                                }
                            }
                            Ok(())
                        });
                    }
                }
            }
            return Ok(true);
        }
    }

    /// Remove zero-leaf participants whose leaf-removal Commit is applied, by a
    /// `#policyTransitionBody` at the server's current coordinate. Runs after a nominal
    /// removal and at the end of every conversation `sync`, so a Commit accepted without
    /// its response (and recovered from the journal) still completes. Returns whether an
    /// accepted policy entry left a cursor gap.
    pub(crate) fn complete_participant_removals(
        &self,
        conversation_id: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<bool, MLSError> {
        self.complete_participant_removals_with_state(
            conversation_id,
            canonical_dev_id,
            signer,
            None,
        )
    }

    pub(crate) fn complete_participant_removals_with_state(
        &self,
        conversation_id: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        prefetched_state: Option<&Value>,
    ) -> Result<bool, MLSError> {
        let intents: Vec<(String, String)> = self.db.read_tx(|tx| {
            let mut stmt = tx
                .conn()
                .prepare_cached(
                    "SELECT op_key, json_extract(payload_json, '$.target_did') FROM pending_ops \
                     WHERE op_kind = ?1 AND json_extract(payload_json, '$.conversation_id') = ?2 \
                     ORDER BY op_key",
                )
                .map_err(|e| map_rusqlite_err("participant removal intents.prepare", &e))?;
            let rows = stmt
                .query_map(
                    rusqlite::params![PARTICIPANT_REMOVAL_OP, conversation_id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .map_err(|e| map_rusqlite_err("participant removal intents.query", &e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("participant removal intents.row", &e))
        })?;
        if intents.is_empty() {
            return Ok(false);
        }
        let forget = |op_key: &str| {
            self.db.write_tx(|tx| {
                tx.delete_pending_op(PARTICIPANT_REMOVAL_OP, op_key)?;
                Ok(())
            })
        };
        if self.is_conversation_closed(conversation_id)? {
            for (op_key, _) in &intents {
                forget(op_key.as_str())?;
            }
            return Ok(false);
        }
        let (_, auth_generation) = self.load_enrolled_signer_and_auth_gen()?;
        let mut state: Option<Value> = prefetched_state.cloned();
        let mut gap = false;
        for (op_key, target_did) in intents {
            // Wait while the leaf-removal Commit is in flight; forget a rejected one.
            let local = self.db.read_tx(|tx| {
                let Some(convo) = tx.get_conversation(conversation_id)? else {
                    return Ok(None);
                };
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = self.hooks.openmls_provider(storage);
                let Some(group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                else {
                    return Ok(None);
                };
                let prefix = format!("{target_did}#");
                let has_leaf = group.members().any(|m| {
                    std::str::from_utf8(m.credential.serialized_content())
                        .is_ok_and(|id| id.starts_with(&prefix))
                });
                let journaled: i64 = tx
                    .conn()
                    .query_row(
                        "SELECT COUNT(*) FROM pending_ops WHERE op_kind = 'commit_transition' \
                         AND json_extract(payload_json, '$.conversation_id') = ?1",
                        [conversation_id],
                        |row| row.get(0),
                    )
                    .map_err(|e| map_rusqlite_err("participant removal journal count", &e))?;
                Ok(Some((has_leaf, journaled > 0)))
            })?;
            match local {
                Some((false, _)) => {}
                Some((true, true)) => continue,
                None | Some((true, false)) => {
                    forget(op_key.as_str())?;
                    continue;
                }
            }

            let current = match state.take() {
                Some(current) => current,
                None => match self.query_signed_chat_ds(
                    "blue.catbird.chat.getConversationState",
                    &[
                        ("actorDeviceId", canonical_dev_id),
                        ("conversationId", conversation_id),
                    ],
                    canonical_dev_id,
                    signer,
                ) {
                    Ok(current) => current,
                    Err(MLSError::InvalidState(code)) if code == "ConversationNotFound" => {
                        forget(op_key.as_str())?;
                        continue;
                    }
                    Err(err) => return Err(err),
                },
            };
            let participant = current
                .pointer("/state/participants")
                .and_then(Value::as_array)
                .and_then(|participants| {
                    participants
                        .iter()
                        .find(|p| p["userDid"].as_str() == Some(target_did.as_str()))
                });
            let Some(participant) = participant else {
                forget(op_key.as_str())?;
                state = Some(current);
                continue;
            };
            let Some(prior_raw) = current.pointer("/state/coordinates") else {
                state = Some(current);
                continue;
            };
            if participant["leafCount"].as_u64().unwrap_or(0) > 0 {
                // The server has not accepted the leaf removal yet.
                state = Some(current);
                continue;
            }
            let prior = chat_wire::canonicalize_wire_coordinate(prior_raw, Some(conversation_id))?;
            let mut next = prior.clone();
            next["stateVersion"] = json!(prior["stateVersion"].as_i64().unwrap_or(0) + 1);
            let transition_id = self.hooks.uuid_v4().to_string();
            let body = json!({
                "$type": "blue.catbird.chat.defs#policyTransitionBody",
                "signatureDomain": "CATBIRD-CHAT-POLICY\0",
                "transitionId": transition_id,
                "idempotencyKey": transition_id,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_generation,
                "prior": prior,
                "next": next,
                "participantChanges": [{
                    "$type": "blue.catbird.chat.defs#removeParticipant",
                    "userDid": target_did,
                }],
                "signedAt": self.hooks.now_rfc3339_millis(),
            });
            let prepared = chat_wire::sign_clean_chat_mutation(
                &self.normalized_did,
                canonical_dev_id,
                Some(auth_generation),
                CanonicalOperation::SubmitTransition,
                &body,
                signer,
            )?;
            let wire = prepared.body.unwrap_or_default();
            let sent: Value = serde_json::from_slice(&wire)?;
            let resp = self.post_json_raw(&format!("{}{}", self.ds_base(), prepared.path), wire)?;
            if resp.status >= 400 {
                if serde_json::from_slice::<ChatProtocolFailure<'_>>(&resp.body)
                    .is_ok_and(|failure| failure.error == "StaleCoordinates")
                {
                    // Another transition took this coordinate; a later sync retries.
                    continue;
                }
                if is_terminal_rejection(&resp) {
                    // Definitively refused (e.g. this device is no longer an admin).
                    forget(op_key.as_str())?;
                }
                return Err(chat_response_error("participant removal policy", &resp));
            }
            let resp_val: Value = serde_json::from_slice(&resp.body)
                .map_err(|e| MLSError::Internal(format!("parse policy response: {e}")))?;
            // A foreign answer keeps the intent, as a lost response; sync applies the own echo.
            let new_seq = verify_own_answer(
                &resp_val,
                &sent["signedRequest"],
                conversation_id,
                POLICY_ENTRY_KIND,
            )?;
            let entry = resp_val
                .get("result")
                .unwrap_or(&resp_val)
                .get("entry")
                .ok_or_else(|| MLSError::Cryptography("own policy answer missing entry".into()))?;
            let (verified_body, request_digest) =
                chat_wire::verify_signed_mutation_body_and_digest(
                    &entry["signedRequest"],
                    SignedMutationKind::PolicyTransition,
                    signer.public(),
                )?;
            let sequencer_did = self
                .db
                .read_tx(|tx| tx.get_conversation(conversation_id))?
                .map(|conversation| conversation.sequencer_did)
                .unwrap_or_else(|| self.config.home_ds_did.clone());
            let verified_ctrl = self.verify_control_entry_receipt(
                &sequencer_did,
                conversation_id,
                entry,
                new_seq,
                &verified_body,
                &request_digest,
            )?;
            let coords_str =
                serde_json::to_string(&next).map_err(|e| MLSError::Internal(e.to_string()))?;
            let now_ms = self.hooks.now_ms();
            gap |= self.db.write_tx(|tx| {
                tx.delete_pending_op(PARTICIPANT_REMOVAL_OP, &op_key)?;
                tx.put_account_meta(
                    &format!("last_removed_member:{conversation_id}"),
                    &target_did,
                    now_ms,
                )?;
                let Some(mut c) = tx.get_conversation(conversation_id)? else {
                    return Ok(false);
                };
                // Behind unseen entries, let `sync` apply them and this policy echo in order.
                if new_seq != c.last_seq.saturating_add(1) {
                    return Ok(new_seq > c.last_seq);
                }
                c.last_seq = new_seq;
                c.updated_at_ms = now_ms;
                tx.upsert_conversation(&c)?;
                tx.put_account_meta(
                    &format!("conversation_coords:{conversation_id}"),
                    &coords_str,
                    now_ms,
                )?;
                super::live_sync::apply_verified_roster_effects(
                    tx,
                    conversation_id,
                    SignedMutationKind::PolicyTransition,
                    &sent["signedRequest"]["body"],
                    now_ms,
                )?;
                let removed_dids = chat_wire::removed_participants(
                    SignedMutationKind::PolicyTransition,
                    &sent["signedRequest"]["body"],
                );
                super::live_sync::record_invite_link_removals(
                    tx,
                    conversation_id,
                    &removed_dids,
                    new_seq,
                    now_ms,
                )?;
                self.enqueue_control_marker_in_tx(
                    tx,
                    conversation_id,
                    verified_ctrl.as_ref(),
                    now_ms,
                );
                Ok(false)
            })?;
        }
        Ok(gap)
    }

    /// Decrypt the current, authenticated metadata snapshot before mutating the MLS group. The
    /// returned plaintext lives only for the surrounding Commit build and is never persisted.
    pub(crate) fn metadata_snapshot_plaintext_for_carry_forward<P: OpenMlsProvider>(
        &self,
        tx: &crate::storage::SqlReadTx<'_>,
        conversation_id: &str,
        group_id: &[u8],
        group: &mut MlsGroup,
        provider: &P,
    ) -> Result<MetadataCarryForward, MLSError> {
        let refused =
            |what: &str| MLSError::Cryptography(format!("metadata carry-forward: {what}"));
        let encoded = tx
            .get_account_meta(&format!("metadata_snapshot_json:{conversation_id}"))?
            .ok_or_else(|| MLSError::InvalidState("MetadataSnapshotUnavailable".into()))?;
        let snapshot: Value =
            serde_json::from_str(&encoded).map_err(|_| refused("invalid cached snapshot"))?;
        let coordinate = snapshot
            .get("coordinate")
            .and_then(Value::as_object)
            .ok_or_else(|| refused("missing coordinate"))?;
        let epoch = coordinate
            .get("epoch")
            .and_then(Value::as_u64)
            .ok_or_else(|| refused("missing epoch"))?;
        let snapshot_group_id = chat_wire::json_bytes(
            coordinate
                .get("groupId")
                .ok_or_else(|| refused("missing group id"))?,
        )?;
        if epoch != group.epoch().as_u64()
            || group.group_id().as_slice() != group_id
            || snapshot_group_id.as_slice() != group_id
        {
            return Err(MLSError::InvalidState("StaleMetadataSnapshot".into()));
        }
        let convo_uuid = uuid::Uuid::parse_str(conversation_id)
            .map_err(|_| refused("invalid conversation id"))?;
        let snapshot_conversation_id = chat_wire::json_bytes(
            coordinate
                .get("conversationId")
                .ok_or_else(|| refused("missing conversation id"))?,
        )?;
        if snapshot_conversation_id.as_slice() != convo_uuid.as_bytes() {
            return Err(refused("snapshot names another conversation"));
        }
        let metadata_version = snapshot
            .get("metadataVersion")
            .and_then(Value::as_u64)
            .ok_or_else(|| refused("missing metadata version"))?;
        let origin_transition_id = snapshot
            .get("originTransitionId")
            .and_then(Value::as_str)
            .ok_or_else(|| refused("missing authenticated origin"))?
            .to_string();
        if !snapshot.get("authorProof").is_some_and(Value::is_object) {
            return Err(refused("missing authenticated origin"));
        }
        let scheme = match tx.get_request(&origin_transition_id)? {
            Some(request) if request.conversation_id == conversation_id => {
                if metadata_version != 1 {
                    return Err(refused("canonical metadata version is not 1"));
                }
                MetadataCarryScheme::Canonical {
                    origin_transition_id,
                }
            }
            _ => MetadataCarryScheme::Legacy,
        };
        let nonce_vec = chat_wire::json_bytes(
            snapshot
                .get("nonce")
                .ok_or_else(|| refused("missing nonce"))?,
        )?;
        let nonce: [u8; 12] = nonce_vec.try_into().map_err(|_| refused("invalid nonce"))?;
        let ciphertext = chat_wire::json_bytes(
            snapshot
                .get("ciphertext")
                .ok_or_else(|| refused("missing ciphertext"))?,
        )?;
        let declared_size = snapshot
            .get("ciphertextSize")
            .and_then(Value::as_u64)
            .and_then(|size| usize::try_from(size).ok())
            .ok_or_else(|| refused("missing ciphertext size"))?;
        let declared_hash = chat_wire::json_bytes(
            snapshot
                .get("ciphertextSha256")
                .ok_or_else(|| refused("missing ciphertext digest"))?,
        )?;
        if declared_size != ciphertext.len()
            || declared_hash.as_slice() != &Sha256::digest(&ciphertext)[..]
        {
            return Err(refused("ciphertext binding mismatch"));
        }
        let plaintext = match &scheme {
            MetadataCarryScheme::Legacy => {
                let metadata_key = derive_metadata_key_from_group(
                    group,
                    provider.crypto(),
                    provider.storage(),
                    group_id,
                    epoch,
                )
                .map_err(|e| refused(&format!("derive prior key: {e}")))?;
                decrypt_metadata_snapshot_plaintext(
                    &metadata_key,
                    group_id,
                    epoch,
                    metadata_version,
                    &nonce,
                    &ciphertext,
                )
                .map_err(|e| refused(&format!("decrypt prior snapshot: {e}")))?
            }
            MetadataCarryScheme::Canonical {
                origin_transition_id,
            } => {
                let coordinates =
                    canonical_metadata_coordinates_from_wire(&snapshot["coordinate"])?;
                let metadata_key =
                    direct_request_bootstrap::request_metadata_key(group, provider, &coordinates)
                        .map_err(|e| refused(&format!("derive prior canonical key: {e}")))?;
                direct_request_bootstrap::open_request_metadata(
                    &metadata_key,
                    &coordinates,
                    origin_transition_id,
                    &nonce,
                    &ciphertext,
                )
                .map_err(|e| refused(&format!("decrypt prior canonical snapshot: {e}")))?
            }
        };
        validate_metadata_snapshot_size(&plaintext)?;
        Ok(MetadataCarryForward {
            snapshot,
            plaintext,
            nonce,
            ciphertext_len: ciphertext.len(),
            scheme,
        })
    }

    /// Re-encrypt exact prior metadata plaintext for a Commit's next epoch. Only the AEAD and
    /// coordinate bindings change; metadata version, origin, author proof, avatar binding, unknown
    /// envelope fields, and every plaintext byte remain untouched.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reencrypt_metadata_snapshot_for_epoch<P: OpenMlsProvider>(
        &self,
        carry: MetadataCarryForward,
        group: &mut MlsGroup,
        provider: &P,
        group_id: &[u8],
        convo_uuid: &uuid::Uuid,
        generation: i64,
        target_epoch: u64,
        next_gch: &[u8],
        next_ctag: &[u8],
    ) -> Result<Value, MLSError> {
        let refused =
            |what: &str| MLSError::Cryptography(format!("metadata carry-forward: {what}"));
        let MetadataCarryForward {
            mut snapshot,
            plaintext,
            nonce: previous_nonce,
            ciphertext_len: previous_len,
            scheme,
        } = carry;
        let metadata_version = snapshot
            .get("metadataVersion")
            .and_then(Value::as_u64)
            .ok_or_else(|| refused("missing metadata version"))?;
        let nonce = self.hooks.random_array::<12>();
        if previous_nonce == nonce {
            return Err(refused("nonce repeated across epochs"));
        }
        let ciphertext = match scheme {
            MetadataCarryScheme::Legacy => {
                let metadata_key = derive_metadata_key_from_group(
                    group,
                    provider.crypto(),
                    provider.storage(),
                    group_id,
                    target_epoch,
                )
                .map_err(|e| refused(&format!("derive next key: {e}")))?;
                encrypt_metadata_snapshot_plaintext_with_nonce(
                    &metadata_key,
                    group_id,
                    target_epoch,
                    metadata_version,
                    &nonce,
                    &plaintext,
                )
                .map_err(|e| refused(&format!("encrypt next snapshot: {e}")))?
            }
            MetadataCarryScheme::Canonical {
                origin_transition_id,
            } => {
                if metadata_version != 1 {
                    return Err(refused("canonical metadata version is not 1"));
                }
                let generation = u64::try_from(generation)
                    .map_err(|_| refused("negative canonical generation"))?;
                let coordinates = direct_request_bootstrap::canonical_metadata_coordinates(
                    &convo_uuid.to_string(),
                    group_id,
                    generation,
                    target_epoch,
                    next_gch,
                    next_ctag,
                );
                let metadata_key =
                    direct_request_bootstrap::request_metadata_key(group, provider, &coordinates)
                        .map_err(|e| refused(&format!("derive next canonical key: {e}")))?;
                direct_request_bootstrap::seal_request_metadata(
                    &metadata_key,
                    &coordinates,
                    &origin_transition_id,
                    &nonce,
                    &plaintext,
                )
                .map_err(|e| refused(&format!("encrypt next canonical snapshot: {e}")))?
            }
        };
        if ciphertext.len() != previous_len {
            return Err(refused("plaintext length changed"));
        }
        snapshot["ciphertext"] = json!({ "$bytes": STANDARD.encode(&ciphertext) });
        snapshot["ciphertextSha256"] = json!(STANDARD.encode(Sha256::digest(&ciphertext)));
        snapshot["ciphertextSize"] = json!(ciphertext.len());
        snapshot["nonce"] = json!({ "$bytes": STANDARD.encode(nonce) });
        let coordinate = snapshot
            .get_mut("coordinate")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| refused("missing coordinate"))?;
        coordinate.insert(
            "confirmationTag".into(),
            json!({ "$bytes": STANDARD.encode(next_ctag) }),
        );
        coordinate.insert(
            "conversationId".into(),
            json!(STANDARD.encode(convo_uuid.as_bytes())),
        );
        coordinate.insert("epoch".into(), json!(target_epoch));
        coordinate.insert("generation".into(), json!(generation));
        coordinate.insert(
            "groupContextHash".into(),
            json!({ "$bytes": STANDARD.encode(next_gch) }),
        );
        coordinate.insert(
            "groupId".into(),
            json!({ "$bytes": STANDARD.encode(group_id) }),
        );
        Ok(snapshot)
    }

    /// Authenticate a peer Commit's metadata as an exact epoch carry before storing it. A member
    /// knows the metadata key, so the server's ciphertext-shape checks alone cannot prove that a
    /// malicious committer preserved plaintext or the original authorship envelope.
    pub(crate) fn decrypt_verified_metadata_carry_for_epoch<P: OpenMlsProvider>(
        &self,
        carry: MetadataCarryForward,
        snapshot: &Value,
        group: &mut MlsGroup,
        provider: &P,
    ) -> Result<(i64, i64, GroupMetadataV1), MLSError> {
        let refused =
            |what: &str| MLSError::Cryptography(format!("metadata carry-forward: {what}"));
        let immutable_envelope = |value: &Value| -> Result<Value, MLSError> {
            let mut immutable = value.clone();
            let object = immutable
                .as_object_mut()
                .ok_or_else(|| refused("snapshot is not an object"))?;
            for field in [
                "coordinate",
                "ciphertext",
                "ciphertextSha256",
                "ciphertextSize",
                "nonce",
            ] {
                object
                    .remove(field)
                    .ok_or_else(|| refused(&format!("missing {field}")))?;
            }

            // Generated wire uses plain base64, while legacy persisted snapshots wrapped these
            // two schema byte fields in `{"$bytes": ...}`. Normalize only those known paths;
            // every other immutable and opaque field remains raw-Value-equal.
            let author_proof = object
                .get_mut("authorProof")
                .and_then(Value::as_object_mut)
                .ok_or_else(|| refused("missing author proof"))?;
            let public_key = chat_wire::json_bytes(
                author_proof
                    .get("signaturePublicKey")
                    .ok_or_else(|| refused("missing author signature key"))?,
            )?;
            if public_key.len() != 32 {
                return Err(refused("invalid author signature key"));
            }
            author_proof.insert(
                "signaturePublicKey".into(),
                json!(STANDARD.encode(public_key)),
            );

            if let Some(avatar_binding) = object.get_mut("avatarBinding") {
                let avatar_binding = avatar_binding
                    .as_object_mut()
                    .ok_or_else(|| refused("invalid avatar binding"))?;
                if let Some(hash_value) = avatar_binding.get("ciphertextSha256") {
                    let hash = chat_wire::json_bytes(hash_value)?;
                    if hash.len() != 32 {
                        return Err(refused("invalid avatar ciphertext digest"));
                    }
                    avatar_binding.insert("ciphertextSha256".into(), json!(STANDARD.encode(hash)));
                }
            }
            Ok(immutable)
        };
        let MetadataCarryForward {
            snapshot: prior_snapshot,
            plaintext: prior_plaintext,
            nonce: prior_nonce,
            ciphertext_len: prior_ciphertext_len,
            scheme,
        } = carry;
        let prior_coordinate = prior_snapshot
            .get("coordinate")
            .ok_or_else(|| refused("prior snapshot missing coordinate"))?;
        let coordinate = snapshot
            .get("coordinate")
            .ok_or_else(|| refused("missing coordinate"))?;
        if prior_coordinate["generation"] != coordinate["generation"]
            || chat_wire::json_bytes(&prior_coordinate["conversationId"])?
                != chat_wire::json_bytes(&coordinate["conversationId"])?
            || chat_wire::json_bytes(&prior_coordinate["groupId"])?
                != chat_wire::json_bytes(&coordinate["groupId"])?
        {
            return Err(refused("static coordinate binding changed"));
        }
        if immutable_envelope(&prior_snapshot)? != immutable_envelope(snapshot)? {
            return Err(refused("authenticated envelope changed"));
        }

        chat_wire::require_coordinate_names_group(coordinate, group, provider)?;
        let target_epoch = coordinate
            .get("epoch")
            .and_then(Value::as_u64)
            .ok_or_else(|| refused("missing epoch"))?;
        let metadata_version = snapshot
            .get("metadataVersion")
            .and_then(Value::as_u64)
            .ok_or_else(|| refused("missing metadata version"))?;
        let nonce_vec = chat_wire::json_bytes(
            snapshot
                .get("nonce")
                .ok_or_else(|| refused("missing nonce"))?,
        )?;
        let nonce: [u8; 12] = nonce_vec.try_into().map_err(|_| refused("invalid nonce"))?;
        if nonce == prior_nonce {
            return Err(refused("nonce repeated across epochs"));
        }
        let ciphertext = chat_wire::json_bytes(
            snapshot
                .get("ciphertext")
                .ok_or_else(|| refused("missing ciphertext"))?,
        )?;
        let declared_size = snapshot
            .get("ciphertextSize")
            .and_then(Value::as_u64)
            .and_then(|size| usize::try_from(size).ok())
            .ok_or_else(|| refused("missing ciphertext size"))?;
        let declared_hash = chat_wire::json_bytes(
            snapshot
                .get("ciphertextSha256")
                .ok_or_else(|| refused("missing ciphertext digest"))?,
        )?;
        if declared_size != ciphertext.len()
            || ciphertext.len() != prior_ciphertext_len
            || declared_hash.as_slice() != &Sha256::digest(&ciphertext)[..]
        {
            return Err(refused("ciphertext binding changed"));
        }
        let group_id = group.group_id().as_slice().to_vec();
        let plaintext = match &scheme {
            MetadataCarryScheme::Legacy => {
                let metadata_key = derive_metadata_key_from_group(
                    group,
                    provider.crypto(),
                    provider.storage(),
                    &group_id,
                    target_epoch,
                )
                .map_err(|e| refused(&format!("derive next key: {e}")))?;
                decrypt_metadata_snapshot_plaintext(
                    &metadata_key,
                    &group_id,
                    target_epoch,
                    metadata_version,
                    &nonce,
                    &ciphertext,
                )
                .map_err(|e| refused(&format!("decrypt next snapshot: {e}")))?
            }
            MetadataCarryScheme::Canonical {
                origin_transition_id,
            } => {
                if metadata_version != 1 {
                    return Err(refused("canonical metadata version is not 1"));
                }
                let coordinates = canonical_metadata_coordinates_from_wire(coordinate)?;
                let metadata_key =
                    direct_request_bootstrap::request_metadata_key(group, provider, &coordinates)
                        .map_err(|e| refused(&format!("derive next canonical key: {e}")))?;
                direct_request_bootstrap::open_request_metadata(
                    &metadata_key,
                    &coordinates,
                    origin_transition_id,
                    &nonce,
                    &ciphertext,
                )
                .map_err(|e| refused(&format!("decrypt next canonical snapshot: {e}")))?
            }
        };
        validate_metadata_snapshot_size(&plaintext)?;
        if plaintext != prior_plaintext {
            return Err(refused("plaintext changed"));
        }
        let metadata = match scheme {
            MetadataCarryScheme::Legacy => serde_json::from_slice(&plaintext)
                .map_err(|e| refused(&format!("invalid metadata plaintext: {e}")))?,
            MetadataCarryScheme::Canonical { .. } => {
                direct_request_bootstrap::decode_request_metadata(&plaintext)
                    .map_err(|e| refused(&format!("invalid canonical metadata plaintext: {e}")))?
            }
        };
        Ok((
            i64::try_from(target_epoch).map_err(|_| refused("epoch overflows storage"))?,
            i64::try_from(metadata_version)
                .map_err(|_| refused("metadata version overflows storage"))?,
            metadata,
        ))
    }

    /// The conversation's stored metadata with `title`, `description` and the avatar replaced:
    /// every other field the last applied snapshot carried, known or not, is kept. This is used
    /// only for an explicitly authorized metadata transition, never for Commit carry-forward.
    pub(crate) fn rebuilt_group_metadata(
        tx: &crate::storage::SqlReadTx<'_>,
        conversation_id: &str,
        title: &str,
        description: &str,
        space_avatar: Option<SpaceAvatarPointer>,
    ) -> Result<GroupMetadataV1, MLSError> {
        let mut meta = tx
            .get_group_metadata(conversation_id)?
            .as_ref()
            .map(chat_wire::group_metadata_v1_from_row)
            .unwrap_or_else(|| GroupMetadataV1::new("", ""));
        meta.version = 1;
        meta.title = title.to_string();
        meta.description = description.to_string();
        meta.avatar_blob_locator = None;
        meta.avatar_content_type = space_avatar.as_ref().and_then(|a| a.mime_type.clone());
        meta.space_avatar = space_avatar;
        super::archive_policy::stamp_current_metadata_policy(tx, conversation_id, &mut meta)?;
        Ok(meta)
    }

    pub(crate) fn update_group_metadata_live_or_offline(
        &self,
        conversation_id: &str,
        title: String,
        description: String,
        space_avatar: Option<SpaceAvatarPointer>,
    ) -> Result<GroupMetadataRow, MLSError> {
        self.update_group_metadata_inner(
            conversation_id,
            Some(title),
            Some(description),
            space_avatar,
            None,
        )
    }

    pub(crate) fn update_channel_workspace_binding_live_or_offline(
        &self,
        conversation_id: &str,
        binding: crate::metadata::WorkspaceBinding,
    ) -> Result<GroupMetadataRow, MLSError> {
        self.update_group_metadata_inner(conversation_id, None, None, None, Some(binding))
    }

    /// Submit an admin-signed `#setWorkspaceBindingBody` (`blue.catbird.chat.submitTransition`)
    /// registering or updating the server-side OD-1C `workspaceBinding` on `mls-ds`.
    ///
    /// Enforces admin authority and immutable `groupDid` locally before any network call, and
    /// surfaces [`MLSError::PublicReadSpaceForbidden`] without mutating local state if `mls-ds`
    /// rejects a `publicRead: true` Space.
    pub(crate) fn set_workspace_binding_live(
        &self,
        conversation_id: &str,
        binding: crate::metadata::WorkspaceBinding,
    ) -> Result<crate::workspaces::SetWorkspaceBindingResult, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        crate::metadata::validate_workspace_binding(&binding)?;
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        let cid = convo_uuid.hyphenated().to_string();
        let canonical_dev_id = self.live_device_id()?;

        let (signer, auth_generation, sequencer_did, prior, prior_sv, binding) =
            self.db.read_tx(|tx| {
                let convo = tx
                    .get_conversation(&cid)?
                    .ok_or_else(|| MLSError::group_not_found(&cid))?;
                let stored_roster = super::live_sync::stored_roster(tx, &cid)?;
                chat_wire::require_active_admin(
                    stored_roster.as_ref(),
                    &self.normalized_did,
                    &cid,
                )?;

                // Enforce immutable `groupDid` and history visibility against any existing binding
                // (server-registered or encrypted `GroupMetadataV1`) BEFORE sending any HTTP request.
                let prior_binding = chat_wire::merge_stored_workspace_binding(
                    tx.get_account_meta(&crate::workspaces::channel_workspace_binding_meta_key(
                        &cid,
                    ))?,
                    tx.get_group_metadata(&cid)?.as_ref(),
                );
                let binding = binding
                    .clone()
                    .with_rolling_days_from(prior_binding.as_ref());
                crate::metadata::validate_workspace_binding_transition(
                    prior_binding.as_ref(),
                    Some(&binding),
                    "admin",
                )?;

                let signer = Self::enrolled_signer_in(tx)?;
                let auth_gen = tx
                    .get_account_meta("auth_generation")?
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(1)
                    .max(1);
                let prior = super::live_sync::stored_coordinate(tx, &cid)?.ok_or_else(|| {
                    MLSError::InvalidState(format!("conversation {cid} missing local coordinates"))
                })?;
                let prior_sv = prior["stateVersion"].as_i64().ok_or_else(|| {
                    MLSError::Cryptography("prior coordinate missing stateVersion".into())
                })?;
                let seq_did = tx.effective_conversation_sequencer(
                    &cid,
                    convo.generation,
                    &convo.sequencer_did,
                )?;
                Ok((signer, auth_gen, seq_did, prior, prior_sv, binding))
            })?;

        let mut next = prior.clone();
        let next_sv = prior_sv + 1;
        next["stateVersion"] = json!(next_sv);
        let transition_id = self.hooks.uuid_v4().to_string();
        let signed_at = self.hooks.now_rfc3339_millis();
        let body = crate::workspaces::build_set_workspace_binding_body(
            &transition_id,
            &self.normalized_did,
            &canonical_dev_id,
            &derive_key_id(signer.public()),
            auth_generation,
            &prior,
            &next,
            &binding,
            &signed_at,
        )?;

        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.normalized_did,
            &canonical_dev_id,
            Some(auth_generation),
            CanonicalOperation::SubmitTransition,
            &body,
            &signer,
        )?;
        let sent_json: Value =
            serde_json::from_slice(prepared.body.as_deref().unwrap_or_default())?;
        let signed_request = &sent_json["signedRequest"];
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            signed_request,
            SignedMutationKind::SetWorkspaceBinding,
            signer.public(),
        )?;

        let url = format!("{}{}", self.ds_base(), prepared.path);
        // Attach OD-1C context using the target binding so `PublicReadSpaceForbidden` carries the
        // exact offending `channel_space_uri`.
        let od1c_active =
            self.is_od1c_enforcement_enabled()? || self.is_channel_od1c_enabled(&cid)?;
        let resp = self.execute_json_post_with_pending_commit_and_od1c(
            url,
            prepared.body.unwrap_or_default(),
            Some(&transition_id),
            Some((&binding, od1c_active)),
            false,
        )?;
        let answer: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse setWorkspaceBinding response: {e}")))?;

        let seq = verify_own_answer(
            &answer,
            signed_request,
            &cid,
            SET_WORKSPACE_BINDING_ENTRY_KIND,
        )?;
        let response_root = answer.get("result").unwrap_or(&answer);
        let entry = response_root.get("entry").ok_or_else(|| {
            MLSError::Cryptography("setWorkspaceBinding answer missing entry".into())
        })?;
        let verified_ctrl = self.verify_control_entry_receipt(
            &sequencer_did,
            &cid,
            entry,
            seq,
            &verified_body,
            &request_digest,
        )?;

        let next_str = serde_json::to_string(&next)?;
        let binding_str = serde_json::to_string(&binding)?;
        let now_ms = self.hooks.now_ms();
        let needs_gap_sync = self.db.write_tx(|tx| {
            let Some(mut c) = tx.get_conversation(&cid)? else {
                return Err(MLSError::group_not_found(&cid));
            };
            // Behind unseen entries, let `sync` apply them and this binding echo in order.
            if seq != c.last_seq.saturating_add(1) {
                return Ok(seq > c.last_seq);
            }
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, now_ms)?;
            tx.put_account_meta(
                &crate::workspaces::channel_workspace_binding_meta_key(&cid),
                &binding_str,
                now_ms,
            )?;
            tx.put_account_meta(
                &crate::workspaces::channel_od1c_enabled_meta_key(&cid),
                "true",
                now_ms,
            )?;
            super::live_sync::record_post_policy_in_timeline(
                tx,
                &cid,
                seq,
                binding.post_policy,
                now_ms,
            )?;
            c.last_seq = seq;
            c.updated_at_ms = now_ms;
            tx.upsert_conversation(&c)?;
            self.enqueue_control_marker_in_tx(tx, &cid, verified_ctrl.as_ref(), now_ms);
            Ok(false)
        })?;
        if needs_gap_sync {
            if let Some(convo_now) = self.db.read_tx(|tx| tx.get_conversation(&cid))? {
                self.sync_conversation_entries(&canonical_dev_id, &signer, &convo_now)?;
            }
        }
        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        Ok(crate::workspaces::SetWorkspaceBindingResult {
            conversation_id: cid,
            seq,
            state_version: next_sv,
            binding,
        })
    }

    fn update_group_metadata_inner(
        &self,
        conversation_id: &str,
        title_override: Option<String>,
        description_override: Option<String>,
        space_avatar: Option<SpaceAvatarPointer>,
        workspace_binding_override: Option<crate::metadata::WorkspaceBinding>,
    ) -> Result<GroupMetadataRow, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let now_ms = self.hooks.now_ms();
        let (staged_row, next_post_policy, maybe_live) = self.db.read_tx(|tx| {
            let convo =
                tx.get_conversation(conversation_id)?
                    .ok_or_else(|| MLSError::GroupNotFound {
                        message: format!("conversation {conversation_id} not found"),
                    })?;
            let stored_roster = super::live_sync::stored_roster(tx, conversation_id)?;
            chat_wire::require_active_admin(
                stored_roster.as_ref(),
                &self.normalized_did,
                conversation_id,
            )?;
            let existing_meta = tx.get_group_metadata(conversation_id)?;
            let existing_v1 = existing_meta
                .as_ref()
                .map(chat_wire::group_metadata_v1_from_row);
            let next_ver = existing_meta
                .as_ref()
                .map(|m| m.metadata_version.saturating_add(1))
                .unwrap_or(1);
            let title = title_override
                .clone()
                .or_else(|| existing_v1.as_ref().map(|m| m.title.clone()))
                .unwrap_or_default();
            let description = description_override
                .clone()
                .or_else(|| existing_v1.as_ref().map(|m| m.description.clone()))
                .unwrap_or_default();
            let effective_avatar = space_avatar.clone().or_else(|| {
                existing_meta
                    .as_ref()
                    .and_then(chat_wire::space_avatar_from_metadata_row)
            });

            let mut meta_v1 = Self::rebuilt_group_metadata(
                tx,
                conversation_id,
                &title,
                &description,
                effective_avatar,
            )?;
            if let Some(ref next_binding) = workspace_binding_override {
                let prior_binding = existing_v1
                    .as_ref()
                    .and_then(|m| m.workspace_binding.as_ref());
                crate::metadata::validate_workspace_binding_transition(
                    prior_binding,
                    Some(next_binding),
                    "admin",
                )?;
                meta_v1.workspace_binding = Some(next_binding.clone());
            }
            let next_post_policy = meta_v1.workspace_binding.as_ref().map(|b| b.post_policy);
            let serialized = serde_json::to_vec(&meta_v1)
                .map_err(|e| MLSError::Internal(format!("serialize GroupMetadataV1: {e}")))?;
            validate_metadata_snapshot_size(&serialized)?;

            let row = chat_wire::group_metadata_row_from_v1(
                conversation_id,
                next_ver,
                convo.epoch,
                &meta_v1,
                now_ms,
            )?;

            let live_bundle = if let (Some(dev_id), Ok(convo_uuid), Some(signer_str)) = (
                self.canonical_uuid_v4_device_id(),
                uuid::Uuid::parse_str(conversation_id.trim())
                    .ok()
                    .filter(|u| u.get_version_num() == 4)
                    .ok_or(()),
                tx.get_account_meta("enrolled_signer_json")?,
            ) {
                let signer: SignatureKeyPair = serde_json::from_str(&signer_str)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let auth_gen = tx
                    .get_account_meta("auth_generation")?
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(1)
                    .max(1);
                let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
                let snap_opt = {
                    let storage = OpenMlsKvStorage::new(&overlay);
                    let provider = self.hooks.openmls_provider(storage);
                    if let Some(mut group) =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    {
                        let epoch_u64 = group.epoch().as_u64();
                        let (gch, ctag) =
                            chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
                        let meta_key = derive_metadata_key_from_group(
                            &mut group,
                            provider.crypto(),
                            provider.storage(),
                            &convo.group_id,
                            epoch_u64,
                        )
                        .map_err(|e| MLSError::Cryptography(format!("derive metadata key: {e}")))?;
                        let tid = self.hooks.uuid_v4().to_string();
                        let nonce = self.hooks.random_array::<12>();
                        let ct = encrypt_metadata_snapshot_with_nonce(
                            &meta_key,
                            &convo.group_id,
                            epoch_u64,
                            next_ver as u64,
                            &nonce,
                            &meta_v1,
                        )?;
                        validate_metadata_snapshot_size(&ct)?;
                        let snap = json!({
                            "authorProof": {
                                "authGenerationAtOrigin": auth_gen,
                                "authorDeviceId": dev_id,
                                "authorDid": self.normalized_did,
                                "authorKeyId": derive_key_id(signer.public()),
                                "deviceStatusAtOrigin": "active",
                                "originSeq": convo.last_seq.saturating_add(1),
                                "originTransitionId": tid,
                                "roleAtOrigin": "admin",
                                "signaturePublicKey": STANDARD.encode(signer.public()),
                            },
                            "ciphertext": { "$bytes": STANDARD.encode(&ct) },
                            "ciphertextSha256": STANDARD.encode(Sha256::digest(&ct)),
                            "ciphertextSize": ct.len(),
                            "coordinate": {
                                "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
                                "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                                "epoch": epoch_u64,
                                "generation": convo.generation,
                                "groupContextHash": { "$bytes": STANDARD.encode(gch) },
                                "groupId": { "$bytes": STANDARD.encode(&convo.group_id) },
                            },
                            "metadataVersion": next_ver,
                            "nonce": { "$bytes": STANDARD.encode(nonce) },
                            "originTransitionId": tid,
                        });
                        Some((tid, snap))
                    } else {
                        None
                    }
                };
                snap_opt.map(|(tid, snap)| {
                    (
                        convo.group_id.clone(),
                        dev_id,
                        signer,
                        auth_gen,
                        tid,
                        snap,
                        overlay.into_batch(),
                    )
                })
            } else {
                None
            };
            Ok((row, next_post_policy, live_bundle))
        })?;

        if let Some((group_id, dev_id, signer, auth_gen, tid, snap, kv_batch)) = maybe_live {
            let prior_coords = self.load_or_build_conversation_coords(conversation_id)?;
            let prior_sv = prior_coords
                .get("stateVersion")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let mut next_coords = prior_coords.clone();
            next_coords["stateVersion"] = json!(prior_sv + 1);
            let body = json!({
                "$type": "blue.catbird.chat.defs#metadataTransitionBody",
                "signatureDomain": "CATBIRD-CHAT-METADATA\0",
                "transitionId": tid,
                "idempotencyKey": tid,
                "actorDid": self.normalized_did,
                "actorDeviceId": dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "prior": prior_coords,
                "next": next_coords,
                "metadataSnapshot": snap,
                "signedAt": self.hooks.now_rfc3339_millis(),
            });
            if crate::planted::is_planted_bug_active(
                crate::planted::PlantedBug::P2PrematureMergeBeforeServerAccept,
            ) {
                self.db.write_tx(|tx| {
                    self.evict_cached_group(&group_id);
                    Ok(kv_batch.apply(&RusqliteKvBackend(tx.conn()))?)
                })?;
            }
            let (resp_val, sent) = self.submit_own_control(
                &dev_id,
                auth_gen,
                CanonicalOperation::SubmitTransition,
                &body,
                &signer,
            )?;
            // A foreign answer changes nothing, as a lost response; sync applies the own echo.
            let auth_seq =
                verify_own_answer(&resp_val, &sent, conversation_id, METADATA_ENTRY_KIND)?;
            let coords_str = serde_json::to_string(&next_coords)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            // Cache the authenticated signed-body representation that peers replay, not the
            // pre-signing builder value: canonical request encoding may normalize byte fields.
            let authenticated_snap = sent
                .pointer("/body/metadataSnapshot")
                .ok_or_else(|| MLSError::Cryptography("signed metadata snapshot missing".into()))?;
            let snap_str = serde_json::to_string(authenticated_snap)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            if crate::buggify!("after_http_2xx_before_db_commit") {
                return Err(MLSError::Internal(
                    "sim buggify: after_http_2xx_before_db_commit".to_string(),
                ));
            }
            let needs_gap_sync = self.db.write_tx(|tx| {
                if tx
                    .get_conversation(conversation_id)?
                    .is_some_and(|c| auth_seq <= c.last_seq)
                {
                    // A sync already applied this change and may have moved past it.
                    return Ok(false);
                }
                kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
                self.evict_cached_group(&group_id);
                tx.upsert_group_metadata(&staged_row)?;
                let mut gap = false;
                if let Some(mut convo) = tx.get_conversation(conversation_id)? {
                    convo.title = staged_row.title.clone();
                    if auth_seq == convo.last_seq.saturating_add(1) {
                        convo.last_seq = auth_seq;
                    } else if auth_seq > convo.last_seq.saturating_add(1) {
                        gap = true;
                    }
                    convo.updated_at_ms = now_ms;
                    tx.upsert_conversation(&convo)?;
                }
                tx.put_account_meta(
                    &format!("conversation_coords:{conversation_id}"),
                    &coords_str,
                    now_ms,
                )?;
                tx.put_account_meta(
                    &format!("metadata_snapshot_json:{conversation_id}"),
                    &snap_str,
                    now_ms,
                )?;
                if let Some(policy) = next_post_policy {
                    super::live_sync::record_post_policy_in_timeline(
                        tx,
                        conversation_id,
                        auth_seq,
                        policy,
                        now_ms,
                    )?;
                }
                Ok(gap)
            })?;
            if needs_gap_sync {
                if let Some(convo) = self.db.read_tx(|tx| tx.get_conversation(conversation_id))? {
                    self.sync_conversation_entries(&dev_id, &signer, &convo)?;
                }
            }
        } else {
            self.db.write_tx(|tx| {
                tx.upsert_group_metadata(&staged_row)?;
                if let Some(mut convo) = tx.get_conversation(conversation_id)? {
                    convo.title = staged_row.title.clone();
                    convo.updated_at_ms = now_ms;
                    tx.upsert_conversation(&convo)?;
                    if let Some(policy) = next_post_policy {
                        super::live_sync::record_post_policy_in_timeline(
                            tx,
                            conversation_id,
                            convo.last_seq,
                            policy,
                            now_ms,
                        )?;
                    }
                }
                Ok(())
            })?;
        }

        self.notify_change(PlatformChangeEvent::GroupMetadataUpdated {
            conversation_id: conversation_id.to_string(),
        });
        Ok(staged_row)
    }

    pub(crate) fn accept_direct_request_live_or_offline(
        &self,
        request_id: &str,
    ) -> Result<(), MLSError> {
        let now_ms = self.hooks.now_ms();
        let req_opt = self.db.read_tx(|tx| {
            let rows = tx.list_requests(None)?;
            Ok(rows
                .into_iter()
                .find(|r| r.request_id == request_id || r.conversation_id == request_id))
        })?;
        if req_opt.as_ref().is_some_and(|r| r.consent == "accepted") {
            // Accepted here or by another of this account's devices: a freshly signed
            // acceptance could only be an `IdempotencyConflict`.
            return Ok(());
        }
        if req_opt.as_ref().is_some_and(|r| {
            r.consent == crate::orchestrator::direct_request_bootstrap::C33_OPENING_UNAVAILABLE
        }) {
            // No signed opening survives to accept against: terminal, never re-requested.
            return Err(MLSError::InvalidState("OpeningUnavailable".into()));
        }

        if let (Some(canonical_dev_id), Some(req)) =
            (self.canonical_uuid_v4_device_id(), req_opt.as_ref())
        {
            if let Some(pub_str) = self.db.read_tx(|tx| {
                tx.get_account_meta(&format!("c33_publication_json:{}", req.conversation_id))
            })? {
                let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
                let pub_val: Value = serde_json::from_str(&pub_str)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let p_body = pub_val.get("body").unwrap_or(&pub_val);
                // The DS keeps the first signed acceptance even when relaying it to a remote
                // coordinator fails, so every retry replays exactly those bytes.
                let journaled = self.db.read_tx(|tx| {
                    tx.get_pending_op(DIRECT_REQUEST_ACCEPTANCE_OP, &req.request_id)
                })?;
                let wrapper_bytes = if let Some(raw) = journaled {
                    let saved: Value = serde_json::from_str(&raw).map_err(|e| {
                        MLSError::Internal(format!("parse pending acceptance: {e}"))
                    })?;
                    STANDARD
                        .decode(saved["wrapper"].as_str().unwrap_or_default())
                        .map_err(|e| {
                            MLSError::Internal(format!("pending acceptance wrapper: {e}"))
                        })?
                } else {
                    let prior = p_body["next"].clone();
                    let prior_sv = prior["stateVersion"].as_u64().unwrap_or(1);
                    let mut next = prior.clone();
                    next["stateVersion"] = json!(prior_sv + 1);
                    let transition = self.hooks.uuid_v4().to_string();
                    let accept_body = json!({
                        "$type": "blue.catbird.chat.defs#directRequestAcceptanceBody",
                        "signatureDomain": "CATBIRD-DIRECT-REQUEST-ACCEPT\0",
                        "protocolVersion": "2",
                        "actorDid": self.normalized_did,
                        "actorDeviceId": canonical_dev_id,
                        "keyId": URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public())),
                        "authGeneration": auth_gen,
                        "requestId": p_body["requestId"],
                        "transitionId": transition,
                        "prior": prior,
                        "next": next,
                        "invitationProvenance": {
                            "invitationTransitionId": p_body["requestId"],
                            "invitedByDid": p_body["actorDid"],
                            "invitedByDeviceId": p_body["actorDeviceId"],
                        },
                        "idempotencyKey": transition,
                        "signedAt": self.hooks.now_rfc3339_millis(),
                    });
                    let wrapper_bytes = chat_wire::sign_direct_request_wrapper(
                        DirectRequestKind::Accept,
                        accept_body,
                        &signer,
                    )?;
                    let saved = json!({ "wrapper": STANDARD.encode(&wrapper_bytes), "next": next });
                    self.db.write_tx(|tx| {
                        tx.put_pending_op(
                            DIRECT_REQUEST_ACCEPTANCE_OP,
                            &req.request_id,
                            &saved.to_string(),
                            now_ms,
                        )
                    })?;
                    wrapper_bytes
                };
                let mut wire = b"{\"directRequest\":".to_vec();
                wire.extend_from_slice(&wrapper_bytes);
                wire.push(b'}');
                let accept_url = format!(
                    "{}/xrpc/blue.catbird.chat.acceptConversation",
                    self.ds_base()
                );
                let resp = self.post_json_raw(&accept_url, wire)?;
                if resp.status >= 400 {
                    if is_terminal_rejection(&resp) {
                        // The DS will never accept these bytes (a transient refusal such as
                        // `503 CapacityUnavailable` keeps them); a later attempt signs afresh.
                        self.db.write_tx(|tx| {
                            tx.delete_pending_op(DIRECT_REQUEST_ACCEPTANCE_OP, &req.request_id)?;
                            Ok(())
                        })?;
                    }
                    return Err(chat_response_error(
                        format_args!("POST {accept_url}"),
                        &resp,
                    ));
                }
                // The cursor moves only over the verified acceptance entry, and only when it is
                // the next one. An unverifiable answer keeps the journal for the exact replay.
                let (accepted_seq, next_coords) = self.verify_direct_request_acceptance(
                    &req.conversation_id,
                    &resp.body,
                    signer.public(),
                    p_body,
                )?;
                let coords_str = serde_json::to_string(&next_coords)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                if crate::buggify!("after_http_2xx_before_db_commit") {
                    return Err(MLSError::Internal(
                        "sim buggify: after_http_2xx_before_db_commit".to_string(),
                    ));
                }
                let needs_gap_sync = self.db.write_tx(|tx| {
                    let mut gap = false;
                    if let Some(mut c) = tx.get_conversation(&req.conversation_id)? {
                        if accepted_seq <= c.last_seq {
                            // A sync already applied this acceptance and may have moved past it.
                            return Ok(false);
                        }
                        if accepted_seq == c.last_seq.saturating_add(1) {
                            c.last_seq = accepted_seq;
                        } else if accepted_seq > c.last_seq.saturating_add(1) {
                            gap = true;
                        }
                        c.updated_at_ms = now_ms;
                        tx.upsert_conversation(&c)?;
                    }
                    tx.put_account_meta(
                        &format!("conversation_coords:{}", req.conversation_id),
                        &coords_str,
                        now_ms,
                    )?;
                    Ok(gap)
                })?;
                if needs_gap_sync {
                    if let Some(convo) = self
                        .db
                        .read_tx(|tx| tx.get_conversation(&req.conversation_id))?
                    {
                        self.sync_conversation_entries(&canonical_dev_id, &signer, &convo)?;
                    }
                }
                self.archive_accepted_opening_messages(&req.conversation_id)?;
            }
        }

        self.db.write_tx(|tx| {
            let mut rows = tx.list_requests(None)?;
            if let Some(req) = rows
                .iter_mut()
                .find(|r| r.request_id == request_id || r.conversation_id == request_id)
            {
                // Retries replay the journaled acceptance until consent is durable.
                tx.delete_pending_op(DIRECT_REQUEST_ACCEPTANCE_OP, &req.request_id)?;
                req.consent = "accepted".to_string();
                req.updated_at_ms = now_ms;
                tx.upsert_request(req)?;
            }
            Ok(())
        })?;
        self.notify_change(PlatformChangeEvent::RequestsUpdated);
        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        Ok(())
    }

    /// The `acceptConversation` answer's `acceptanceProof`, verified: the conversation
    /// coordinator's acceptance-commit receipt, under the method its `keyId` names, over the
    /// exact sequenced entry carrying this device's signed acceptance of `publication`'s
    /// request. Returns that entry's seq and the receipt's next coordinates.
    fn verify_direct_request_acceptance(
        &self,
        conversation_id: &str,
        response: &[u8],
        own_signature_key: &[u8],
        publication: &Value,
    ) -> Result<(i64, Value), MLSError> {
        let refused = |what: String| MLSError::Cryptography(format!("C33 acceptance: {what}"));
        let response: Value = serde_json::from_slice(response)?;
        let proof = response
            .get("acceptanceProof")
            .ok_or_else(|| refused("missing acceptanceProof".into()))?;
        let receipt_entry = proof
            .get("entry")
            .cloned()
            .ok_or_else(|| refused("missing acceptance entry".into()))?;
        if receipt_entry
            .get("sequencerReceipt")
            .filter(|receipt| receipt.is_object())
            .is_none()
        {
            return Err(refused("missing I13 sequencerReceipt".into()));
        }
        let mut legacy_proof = proof.clone();
        legacy_proof["entry"]
            .as_object_mut()
            .ok_or_else(|| refused("acceptance entry is not an object".into()))?
            .remove("sequencerReceipt");
        let authority = self.db.read_tx(|tx| {
            let convo = tx
                .get_conversation(conversation_id)?
                .ok_or_else(|| MLSError::group_not_found(conversation_id))?;
            tx.effective_conversation_sequencer(
                conversation_id,
                convo.generation,
                &convo.sequencer_did,
            )
        })?;
        let document = self
            .resolve_did_document(&authority)?
            .ok_or_else(|| refused("coordinator document unavailable".into()))?;
        let method = legacy_proof
            .pointer("/receipt/body/keyId")
            .and_then(Value::as_str)
            .ok_or_else(|| refused("receipt keyId".into()))?;
        let key = dr_transcript::resolve_direct_request_receipt_key_for_authority(
            &authority, &document, method,
        )
        .map_err(|e| refused(e.to_string()))?;
        let verified =
            dr_transcript::verify_received_direct_request_acceptance_proof_for_authority(
                &authority,
                &serde_json::to_vec(&legacy_proof)?,
                &key,
                own_signature_key,
            )
            .map_err(|e| refused(e.to_string()))?;
        let accepted = &verified["entry"]["signedRequest"]["body"];
        if accepted["requestId"] != publication["requestId"]
            || accepted["prior"] != publication["next"]
        {
            return Err(refused("proof is for another request".into()));
        }
        let seq = verified["entry"]["seq"]
            .as_i64()
            .ok_or_else(|| refused("entry seq".into()))?;
        let actor_transcript = dr_transcript::direct_request_signing_bytes(
            DirectRequestKind::Accept,
            &serde_json::to_vec(accepted)?,
        )
        .map_err(|e| refused(e.to_string()))?;
        let actor_digest: [u8; 32] = Sha256::digest(actor_transcript).into();
        self.verify_control_entry_receipt(
            &authority,
            conversation_id,
            &receipt_entry,
            seq,
            accepted,
            &actor_digest,
        )?;
        let next = chat_wire::canonicalize_wire_coordinate(
            &verified["receipt"]["body"]["next"],
            Some(conversation_id),
        )?;
        let actor_next =
            chat_wire::canonicalize_wire_coordinate(&accepted["next"], Some(conversation_id))?;
        if actor_next != next {
            return Err(refused(
                "legacy proof and I13 receipt name different successor coordinates".into(),
            ));
        }
        Ok((seq, next))
    }

    /// Enqueue and archive a staged `C33` opening message ONLY after `directRequestAcceptance` (`Spec §2 C33`).
    pub(crate) fn archive_accepted_opening_messages(
        &self,
        conversation_id: &str,
    ) -> Result<(), MLSError> {
        let now_ms = self.hooks.now_ms();
        let enqueued = self.db.write_tx(|tx| {
            let key = format!("c33_pending_opening:{conversation_id}");
            let Some(staged_str) = tx.get_account_meta(&key)? else {
                return Ok(false);
            };
            if staged_str.is_empty() || staged_str == "archived" {
                return Ok(false);
            }
            let staged: QueuedLabyrinthArchivePayload = serde_json::from_str(&staged_str)
                .map_err(|e| MLSError::Internal(format!("parse c33_pending_opening: {e}")))?;
            if staged.conversation_id != conversation_id {
                return Err(MLSError::InvalidState("MismatchedRequestOpening".into()));
            }
            // Deleted for me (or unsent) before acceptance: archive nothing, keep no text.
            if super::message_erase::is_frame_erased(
                tx,
                conversation_id,
                &staged.message_id,
                &staged.sender_did,
                &staged.plaintext_json,
            )? {
                tx.put_account_meta(&key, "", now_ms)?;
                return Ok(false);
            }
            super::live_sync::live_integrity::reapply_opening_deletion(
                tx,
                conversation_id,
                &staged.sender_did,
            )?;
            if tx.get_account_meta(&key)?.is_none() {
                return Ok(false);
            }
            enqueue_labyrinth_archive(tx, &staged)?;
            tx.put_account_meta(&key, "archived", now_ms)?;
            Ok(true)
        })?;
        let _ = enqueued;
        Ok(())
    }

    pub(crate) fn decline_direct_request_live_or_offline(
        &self,
        request_id: &str,
    ) -> Result<(), MLSError> {
        let now_ms = self.hooks.now_ms();
        let req_opt = self.db.read_tx(|tx| {
            let rows = tx.list_requests(None)?;
            Ok(rows
                .into_iter()
                .find(|r| r.request_id == request_id || r.conversation_id == request_id))
        })?;

        if let Some(req) = &req_opt {
            if uuid::Uuid::parse_str(&req.conversation_id)
                .ok()
                .filter(|u| u.get_version_num() == 4)
                .is_some()
                && self.canonical_uuid_v4_device_id().is_some()
                && self.load_enrolled_signer_and_auth_gen().is_ok()
                && self.db.read_tx(|tx| {
                    Ok(tx
                        .get_account_meta(&format!("conversation_coords:{}", req.conversation_id))?
                        .is_some()
                        || tx.get_conversation(&req.conversation_id)?.is_some())
                })?
            {
                self.close_conversation(&req.conversation_id)?;
            }
        }

        self.db.write_tx(|tx| {
            let mut rows = tx.list_requests(None)?;
            if let Some(req) = rows
                .iter_mut()
                .find(|r| r.request_id == request_id || r.conversation_id == request_id)
            {
                req.consent = "declined".to_string();
                req.updated_at_ms = now_ms;
                tx.upsert_request(req)?;
                tx.put_account_meta(
                    &format!("c33_pending_opening:{}", req.conversation_id),
                    "",
                    now_ms,
                )?;
            }
            Ok(())
        })?;
        self.notify_change(PlatformChangeEvent::RequestsUpdated);
        Ok(())
    }

    pub(crate) fn is_conversation_closed_tx(
        tx: &crate::storage::SqlReadTx<'_>,
        conversation_id: &str,
    ) -> Result<bool, MLSError> {
        let cid = conversation_id.trim();
        if tx
            .get_account_meta(&format!("conversation_closed:{cid}"))?
            .is_some_and(|v| v == "true")
        {
            return Ok(true);
        }
        if let Some(raw) = tx.get_account_meta(&format!("conversation_coords:{cid}"))? {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                if parsed.get("lifecycle").and_then(Value::as_str) == Some("superseded") {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(crate) fn is_conversation_closed(&self, conversation_id: &str) -> Result<bool, MLSError> {
        self.db
            .read_tx(|tx| Self::is_conversation_closed_tx(tx, conversation_id))
    }

    pub(crate) fn conversation_server_missing_key(conversation_id: &str) -> String {
        format!("conversation_server_missing:{}", conversation_id.trim())
    }

    pub(crate) fn is_conversation_server_missing_tx(
        tx: &crate::storage::SqlReadTx<'_>,
        conversation_id: &str,
    ) -> Result<bool, MLSError> {
        Ok(tx
            .get_account_meta(&Self::conversation_server_missing_key(conversation_id))?
            .is_some())
    }

    pub(crate) fn is_conversation_server_missing(
        &self,
        conversation_id: &str,
    ) -> Result<bool, MLSError> {
        self.db
            .read_tx(|tx| Self::is_conversation_server_missing_tx(tx, conversation_id))
    }

    pub(crate) fn mark_conversation_server_missing(
        &self,
        conversation_id: &str,
    ) -> Result<(), MLSError> {
        let key = Self::conversation_server_missing_key(conversation_id);
        let now_ms = self.hooks.now_ms();
        self.db
            .write_tx(|tx| tx.put_account_meta(&key, &now_ms.to_string(), now_ms))
    }

    pub(crate) fn clear_conversation_server_missing(
        &self,
        conversation_id: &str,
    ) -> Result<(), MLSError> {
        let key = Self::conversation_server_missing_key(conversation_id);
        let present = self
            .db
            .read_tx(|tx| Ok(tx.get_account_meta(&key)?.is_some()))?;
        if present {
            self.db.write_tx(|tx| tx.delete_account_meta(&key))?;
        }
        Ok(())
    }

    /// Erase terminal conversation secrets and plaintext mutation journals in the
    /// same transaction as the terminal marker. Receipt-bound archive evidence remains
    /// available for post-leave rescue and durable unsend reconciliation.
    pub(crate) fn apply_terminal_close(
        &self,
        cid: &str,
        retired: Option<&Value>,
        terminal_seq: Option<i64>,
    ) -> Result<(), MLSError> {
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            if let Some(mut convo) = tx.get_conversation(cid)? {
                self.evict_cached_group(&convo.group_id);
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = self.hooks.openmls_provider(storage);
                if let Some(mut group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load closing group: {e:?}")))?
                {
                    group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete closing group: {e:?}")))?;
                }
                tx.conn()
                    .execute(
                        "DELETE FROM epoch_secrets WHERE group_id_hex = ?1 OR group_id_hex = ?2",
                        rusqlite::params![hex::encode(&convo.group_id), cid],
                    )
                    .map_err(|e| map_rusqlite_err("erase closed epoch secrets", &e))?;
                if let Some(seq) = terminal_seq {
                    convo.last_seq = convo.last_seq.max(seq);
                }
                convo.updated_at_ms = now_ms;
                tx.upsert_conversation(&convo)?;
            }
            tx.conn()
                .execute(
                    "DELETE FROM pending_ops WHERE \
                 json_extract(payload_json, '$.conversation_id') = ?1 OR \
                 json_extract(payload_json, '$.archive.conversation_id') = ?1 OR \
                 json_extract(payload_json, '$.prior.conversationId') = ?1 OR \
                 json_extract(payload_json, '$.next.conversationId') = ?1 OR \
                 json_extract(payload_json, '$.body.prior.conversationId') = ?1 OR \
                 (op_kind = 'direct_request_acceptance' AND op_key IN \
                    (SELECT request_id FROM requests WHERE conversation_id = ?1))",
                    [cid],
                )
                .map_err(|e| map_rusqlite_err("erase closed pending journals", &e))?;
            tx.delete_account_meta(&format!("c33_pending_opening:{cid}"))?;
            tx.delete_account_meta(&super::invite_link::verified_invite_links_key(cid))?;
            tx.conn()
                .execute(
                    "DELETE FROM labyrinth_queue WHERE conversation_id = ?1",
                    [cid],
                )
                .map_err(|e| map_rusqlite_err("erase closed archive queue", &e))?;
            if let Some(retired) = retired {
                tx.put_account_meta(
                    &format!("conversation_coords:{cid}"),
                    &serde_json::to_string(retired)?,
                    now_ms,
                )?;
            }
            tx.put_account_meta(&format!("conversation_closed:{cid}"), "true", now_ms)
        })
    }

    /// Close a conversation on the authoritative `mls-ds` (`Spec §6.3`, `O7`, `I14`).
    ///
    /// Signs a canonical `CATBIRD-CHAT-CLOSE\0` `conversationCloseBody` and submits
    /// `blue.catbird.chat.closeConversation`, retiring the current coordinate to
    /// `lifecycle = "superseded"` while retaining local history unsendable. The signed close is
    /// journaled before HTTP and every later attempt replays exactly those bytes
    /// ([`Self::replay_journaled_close`]); it is never re-signed while journaled.
    pub fn close_conversation(&self, conversation_id: &str) -> Result<(), MLSError> {
        self.require_personal_session_for_mls_ops()?;
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let trimmed = conversation_id.trim();
        if trimmed.is_empty() {
            return Err(MLSError::invalid_input("conversation_id must not be empty"));
        }
        let is_direct = self.db.read_tx(|tx| {
            let rows = tx.list_requests(None)?;
            Ok(rows.iter().any(|r| r.conversation_id == trimmed))
        })?;

        let live_convo_uuid = uuid::Uuid::parse_str(trimmed)
            .ok()
            .filter(|u| u.get_version_num() == 4);
        let Some((canonical_dev_id, convo_uuid)) =
            self.canonical_uuid_v4_device_id().zip(live_convo_uuid)
        else {
            self.db.write_tx(|tx| {
                if tx.get_conversation(trimmed)?.is_none() && !is_direct {
                    return Err(MLSError::GroupNotFound {
                        message: format!("conversation {trimmed} not found"),
                    });
                }
                Ok(())
            })?;
            self.apply_terminal_close(trimmed, None, None)?;
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
            return Ok(());
        };

        let canonical_cid = convo_uuid.hyphenated().to_string();
        if self.is_conversation_closed(&canonical_cid)? {
            return self.apply_terminal_close(&canonical_cid, None, None);
        }
        let journaled = self
            .db
            .read_tx(|tx| tx.get_pending_op(CONVERSATION_CLOSE_OP, &canonical_cid))?;
        let raw = match journaled {
            Some(raw) => raw,
            None => {
                let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
                let prior_coords = self.load_or_build_conversation_coords(&canonical_cid)?;
                let prior_sv = prior_coords
                    .get("stateVersion")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let mut retired_coords = prior_coords.clone();
                retired_coords["stateVersion"] = json!(prior_sv + 1);
                retired_coords["lifecycle"] = json!("superseded");

                let (stored_kind, stored_roster) = self.db.read_tx(|tx| {
                    Ok((
                        tx.get_account_meta(&format!("conversation_kind:{canonical_cid}"))?,
                        super::live_sync::stored_roster(tx, &canonical_cid)?,
                    ))
                })?;
                let kind =
                    stored_kind
                        .as_deref()
                        .unwrap_or(if is_direct { "direct" } else { "group" });
                if matches!(kind, "group" | "channel") && stored_roster.is_some() {
                    chat_wire::require_active_admin(
                        stored_roster.as_ref(),
                        &self.normalized_did,
                        &canonical_cid,
                    )?;
                }
                let transition = self.hooks.uuid_v4().to_string();
                let close_body = json!({
                    "$type": "blue.catbird.chat.defs#conversationCloseBody",
                    "signatureDomain": "CATBIRD-CHAT-CLOSE\0",
                    "transitionId": transition,
                    "idempotencyKey": transition,
                    "actorDid": self.normalized_did,
                    "actorDeviceId": canonical_dev_id,
                    "keyId": derive_key_id(signer.public()),
                    "authGeneration": auth_gen,
                    "conversationKind": kind,
                    "prior": prior_coords,
                    "retired": retired_coords,
                    "signedAt": self.hooks.now_rfc3339_millis(),
                });
                let prepared = chat_wire::sign_clean_chat_mutation(
                    &self.normalized_did,
                    &canonical_dev_id,
                    Some(auth_gen),
                    CanonicalOperation::CloseConversation,
                    &close_body,
                    &signer,
                )?;
                let mut wire: Value =
                    serde_json::from_slice(prepared.body.as_deref().unwrap_or_default())?;
                let raw = wire["signedRequest"].take().to_string();
                self.db.write_tx(|tx| {
                    tx.put_pending_op(
                        CONVERSATION_CLOSE_OP,
                        &canonical_cid,
                        &raw,
                        self.hooks.now_ms(),
                    )
                })?;
                raw
            }
        };
        self.replay_journaled_close(&canonical_cid, &raw)?;
        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        Ok(())
    }

    /// Submit the journaled close `raw` (the exact `signedRequest` JSON) of `cid` and apply the
    /// terminal close once the answer verifies ([`verify_own_answer`]); that write erases the
    /// journal (`$.body.prior.conversationId`). A lost, transient or unverifiable answer keeps the
    /// journal for the identical replay, which mls-ds answers with its recorded result even after
    /// the close wipe. A semantic 4xx proves mls-ds never sequenced these bytes and never will
    /// (e.g. `StaleCoordinates`), so it drops the journal and the next close signs afresh.
    fn replay_journaled_close(&self, cid: &str, raw: &str) -> Result<(), MLSError> {
        let url = format!(
            "{}/xrpc/blue.catbird.chat.closeConversation",
            self.ds_base()
        );
        let resp = self.post_json_raw(&url, signed_request_body(raw.as_bytes()))?;
        if resp.status >= 400 {
            if is_terminal_rejection(&resp) {
                self.db.write_tx(|tx| {
                    tx.delete_pending_op_if_payload(CONVERSATION_CLOSE_OP, cid, raw)?;
                    Ok(())
                })?;
            }
            return Err(chat_response_error(format_args!("POST {url}"), &resp));
        }
        let answer: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse closeConversation answer: {e}")))?;
        let sent: Value = serde_json::from_str(raw)?;
        // Only this device's own sequenced close moves the cursor, and only onto the next entry.
        let close_seq = verify_own_answer(&answer, &sent, cid, CONVERSATION_CLOSE_ENTRY_KIND)?;
        let entry = answer
            .get("result")
            .unwrap_or(&answer)
            .get("entry")
            .ok_or_else(|| MLSError::Cryptography("own close answer missing entry".into()))?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &entry["signedRequest"],
            SignedMutationKind::ConversationClose,
            signer.public(),
        )?;
        let sequencer_did = self.db.read_tx(|tx| {
            let Some(conversation) = tx.get_conversation(cid)? else {
                return Ok(self.config.home_ds_did.clone());
            };
            tx.effective_conversation_sequencer(
                cid,
                conversation.generation,
                &conversation.sequencer_did,
            )
        })?;
        let verified_ctrl = self.verify_control_entry_receipt(
            &sequencer_did,
            cid,
            entry,
            close_seq,
            &verified_body,
            &request_digest,
        )?;
        let last_seq = self
            .db
            .read_tx(|tx| tx.get_conversation(cid))?
            .map(|c| c.last_seq);
        let terminal_seq =
            Some(close_seq).filter(|seq| last_seq.map(|last| last.saturating_add(1)) == Some(*seq));
        // The terminal coordinate is the one this device signed, not a mutable
        // response/tombstone presentation supplied by the DS.
        let retired_canon =
            chat_wire::canonicalize_wire_coordinate(&sent["body"]["retired"], None)?;

        if crate::buggify!("after_http_2xx_before_db_commit") {
            return Err(MLSError::Internal(
                "sim buggify: after_http_2xx_before_db_commit".to_string(),
            ));
        }

        let res = self.apply_terminal_close(cid, Some(&retired_canon), terminal_seq);
        if res.is_ok() {
            self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
        }
        res
    }

    /// `sync` replays every journaled close before any conversation's entries (a lost close
    /// answer never arrives as an echo: mls-ds wipes the conversation) and applies each verified
    /// answer. A failed replay keeps its journal and is returned as a conversation-scoped failure
    /// while the remaining closes continue.
    pub(crate) fn complete_pending_closes(
        &self,
    ) -> Result<(u32, Vec<(String, MLSError)>), MLSError> {
        let journaled: Vec<(String, String)> = self.db.read_tx(|tx| {
            let mut stmt = tx
                .conn()
                .prepare(
                    "SELECT op_key, payload_json FROM pending_ops WHERE op_kind = ?1 \
                     ORDER BY op_key",
                )
                .map_err(|e| map_rusqlite_err("pending closes.prepare", &e))?;
            let rows = stmt
                .query_map([CONVERSATION_CLOSE_OP], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .map_err(|e| map_rusqlite_err("pending closes.query", &e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_rusqlite_err("pending closes.row", &e))
        })?;
        let mut closed = 0;
        let mut failures = Vec::new();
        for (cid, raw) in journaled {
            match self.replay_journaled_close(&cid, &raw) {
                Ok(()) => closed += 1,
                Err(error) => failures.push((cid, error)),
            }
        }
        Ok((closed, failures))
    }

    /// Resets `conversation_id` to a successor generation this device activates (`CHAT_PROTOCOL`
    /// §6). Exported as `reset_conversation`. Only an active admin by this device's verified
    /// roster may ([`chat_wire::require_active_admin`]); anyone else requests nothing. mls-ds must
    /// hold the conversation exactly as this device verified it (its coordinate, and its roster's
    /// DIDs, roles and statuses). The ordinary sync path first verifies and contiguously applies
    /// the entry tail; only an own reset request recorded by that path may be reused.
    ///
    /// Requests the reset (`manualRecovery`) at that coordinate, verifies its exact own answer and
    /// I13 receipt, then runs the same ordered sync path before deriving the activation's tail.
    /// It stages the successor's genesis group (a fresh group ID, the creation config) with an
    /// empty metadata snapshot at the next metadata version, keyed by its
    /// epoch-0 exporter and authored at the seq the activation takes; and journals it
    /// ([`RESET_ACTIVATION_OP`]) before `activateReset`. Only an answer that verifies applies it
    /// ([`Self::apply_reset_activation`]): the entry carrying exactly the signed activation at
    /// that seq, with the signed retired and successor coordinates. The verified request and
    /// activation move the cursor through the activation; its echo is idempotent. A lost,
    /// transient or unverifiable activation answer keeps the journal for echo sync to apply; a
    /// semantic refusal (mls-ds never sequenced those bytes)
    /// drops it and returns its typed error. Returns the conversation as reset.
    pub fn reset_conversation(&self, conversation_id: &str) -> Result<ConversationRow, MLSError> {
        self.reset_conversation_inner(conversation_id, None, None)
    }

    /// Admin-signed `generation + 1` sequencer migration (`Workstream C P2-5a`, ZERO External
    /// Commits).
    ///
    /// Validates `new_sequencer_did` is a canonical bare DID differing from the conversation's
    /// current sequencer, computes `newSequencerTerm = max(local_term, server_term) + 1`, signs
    /// and submits `requestReset(newSequencerDid)` followed by
    /// `activateReset(newSequencerDid, newSequencerTerm)`, verifies the `I13` receipt strictly
    /// under `new_sequencer_did`, and atomically updates `conversations.sequencer_did`,
    /// `sequencer_term:{cid}`, and any 1:1 `PairCoordinatorPin` for `generation + 1`.
    /// Works on both active-leaf devices and wiped/zero-leaf active-admin devices (`P1-3`).
    pub fn migrate_conversation_sequencer(
        &self,
        conversation_id: &str,
        new_sequencer_did: &str,
        reason: Option<&str>,
    ) -> Result<ConversationRow, MLSError> {
        let validated_did = super::sequencer_migration::validate_bare_sequencer_did(
            new_sequencer_did,
            "new_sequencer_did",
        )?;
        let validated_reason = super::sequencer_migration::validate_reset_reason(reason)?;
        self.reset_conversation_inner(
            conversation_id,
            Some(&validated_did),
            Some(validated_reason),
        )
    }

    fn reset_conversation_inner(
        &self,
        conversation_id: &str,
        migration_target: Option<&str>,
        reason: Option<&str>,
    ) -> Result<ConversationRow, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let reset_reason = super::sequencer_migration::validate_reset_reason(reason)?;
        let canonical_dev_id = self.live_device_id()?;
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        let cid = convo_uuid.hyphenated().to_string();
        if self.is_conversation_closed(&cid)? {
            return Err(MLSError::InvalidState("conversation is closed".into()));
        }
        let local_convo = self.db.read_tx(|tx| tx.get_conversation(&cid))?;
        let has_active_local_group = match local_convo.as_ref() {
            Some(row) => !self.is_retired(row)?,
            None => false,
        };
        let (
            signer,
            auth_gen,
            state,
            prior,
            prior_roster,
            reset_request_id,
            origin_seq,
            sequencer_did,
        ) = if has_active_local_group {
            let mut convo = local_convo.ok_or_else(|| MLSError::group_not_found(&cid))?;
            let mut roster = self.db.read_tx(|tx| {
                super::live_sync::effective_verified_reset_roster(tx, &cid, Some(&convo))
            })?;
            chat_wire::require_active_admin(roster.as_ref(), &self.normalized_did, &cid)?;
            if let Some(target) = migration_target {
                let pre_sync_sequencer_did = self.db.read_tx(|tx| {
                    tx.effective_conversation_sequencer(
                        &cid,
                        convo.generation,
                        &convo.sequencer_did,
                    )
                })?;
                if super::sequencer_migration::canonical_sequencer_did(target)
                    == super::sequencer_migration::canonical_sequencer_did(&pre_sync_sequencer_did)
                {
                    return Err(MLSError::invalid_input(
                        "new_sequencer_did must differ from the conversation's current sequencer_did",
                    ));
                }
            }
            let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
            self.sync_conversation_entries(&canonical_dev_id, &signer, &convo)?;
            convo = self
                .db
                .read_tx(|tx| tx.get_conversation(&cid))?
                .ok_or_else(|| MLSError::group_not_found(&cid))?;
            if self.is_conversation_closed(&cid)? {
                return Err(MLSError::InvalidState("conversation is closed".into()));
            }
            roster = self.db.read_tx(|tx| {
                super::live_sync::effective_verified_reset_roster(tx, &cid, Some(&convo))
            })?;
            chat_wire::require_active_admin(roster.as_ref(), &self.normalized_did, &cid)?;
            let current_sequencer_did = self.db.read_tx(|tx| {
                tx.effective_conversation_sequencer(&cid, convo.generation, &convo.sequencer_did)
            })?;
            if let Some(target) = migration_target {
                if super::sequencer_migration::canonical_sequencer_did(target)
                    == super::sequencer_migration::canonical_sequencer_did(&current_sequencer_did)
                {
                    return Err(MLSError::invalid_input(
                        "new_sequencer_did must differ from the conversation's current sequencer_did",
                    ));
                }
            }
            let stale = || MLSError::InvalidState("StaleCoordinates".into());
            let prior = self.local_coordinates(&cid)?.ok_or_else(stale)?;

            let view = self.query_signed_chat_ds(
                "blue.catbird.chat.getConversationState",
                &[
                    ("actorDeviceId", &canonical_dev_id),
                    ("conversationId", &cid),
                ],
                &canonical_dev_id,
                &signer,
            )?;
            let mut state = view["state"].clone();
            if chat_wire::canonicalize_wire_coordinate(&state["coordinates"], Some(&cid))? != prior
            {
                return Err(stale());
            }
            let full_participants =
                self.state_participants_json_full(&cid, &canonical_dev_id, &signer, &state)?;
            state["participants"] = Value::Array(full_participants);
            if chat_wire::roster_from_participants(&state["participants"]).ok() != roster {
                return Err(MLSError::Cryptography(
                    "reset: mls-ds roster is not this device's verified roster".into(),
                ));
            }
            let prior_roster = roster.ok_or_else(|| MLSError::RosterUnverified {
                conversation_id: cid.clone(),
            })?;
            let verified_pending = || -> Result<Option<String>, MLSError> {
                let raw = self.db.read_tx(|tx| {
                    tx.get_account_meta(&chat_wire::verified_reset_request_key(&cid))
                })?;
                let Some(raw) = raw else {
                    return Ok(None);
                };
                let request: Value = serde_json::from_str(&raw)?;
                if request["actorDid"] != self.normalized_did.as_str()
                    || request["actorDeviceId"] != canonical_dev_id.as_str()
                    || request.get("newSequencerDid").and_then(Value::as_str) != migration_target
                    || chat_wire::canonicalize_wire_coordinate(&request["prior"], Some(&cid))?
                        != prior
                {
                    return Ok(None);
                }
                Ok(request["resetRequestId"].as_str().map(str::to_owned))
            };
            let reset_request_id = match verified_pending()? {
                Some(id) => id,
                None => {
                    let id = self.hooks.uuid_v4().to_string();
                    let mut body = json!({
                        "$type": "blue.catbird.chat.defs#resetRequestBody",
                        "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\0",
                        "resetRequestId": id,
                        "idempotencyKey": id,
                        "actorDid": self.normalized_did,
                        "actorDeviceId": canonical_dev_id,
                        "keyId": derive_key_id(signer.public()),
                        "authGeneration": auth_gen,
                        "prior": prior,
                        "reason": reset_reason,
                        "signedAt": self.hooks.now_rfc3339_millis(),
                    });
                    if let Some(target) = migration_target {
                        body["newSequencerDid"] = json!(target);
                    }
                    let (answer, sent) = self.submit_own_control(
                        &canonical_dev_id,
                        auth_gen,
                        CanonicalOperation::RequestReset,
                        &body,
                        &signer,
                    )?;
                    let request_seq = verify_own_answer(
                        &answer,
                        &sent,
                        &cid,
                        crate::chat_v2::wire::RESET_REQUEST_ENTRY_KIND,
                    )?;
                    let current = self
                        .db
                        .read_tx(|tx| tx.get_conversation(&cid))?
                        .ok_or_else(|| MLSError::group_not_found(&cid))?;
                    self.sync_conversation_entries(&canonical_dev_id, &signer, &current)?;
                    convo = self
                        .db
                        .read_tx(|tx| tx.get_conversation(&cid))?
                        .ok_or_else(|| MLSError::group_not_found(&cid))?;
                    if convo.last_seq < request_seq || verified_pending()?.as_deref() != Some(&id) {
                        return Err(MLSError::Cryptography(
                            "own reset request did not enter the verified contiguous tail".into(),
                        ));
                    }
                    id
                }
            };
            // The activation lands one past the normal sync path's authenticated contiguous tail.
            let origin_seq = convo
                .last_seq
                .checked_add(1)
                .ok_or_else(|| MLSError::Cryptography("reset: entry sequence exhausted".into()))?;
            let sequencer_did = self.db.read_tx(|tx| {
                tx.effective_conversation_sequencer(&cid, convo.generation, &convo.sequencer_did)
            })?;
            (
                signer,
                auth_gen,
                state,
                prior,
                prior_roster,
                reset_request_id,
                origin_seq,
                sequencer_did,
            )
        } else {
            // P1-3: Zero-leaf / wiped-device active admin recovery path (ZERO External Commits).
            // When this device has no active local MLS group (e.g., reinstalled phone or
            // simultaneous 1:1 amnesia), accept authoritative server-side coordinates, roster,
            // and active-admin status from `getConversationState`, authenticate `requestReset`
            // under the conversation's sequencer I13 receipt, and activate a fresh epoch-0
            // successor generation without requiring local OpenMLS state or local `last_seq`.
            if let Some(local_roster) = self.db.read_tx(|tx| {
                super::live_sync::effective_verified_reset_roster(tx, &cid, local_convo.as_ref())
            })? {
                chat_wire::require_active_admin(Some(&local_roster), &self.normalized_did, &cid)?;
            }
            let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
            let view = self.query_signed_chat_ds(
                "blue.catbird.chat.getConversationState",
                &[
                    ("actorDeviceId", &canonical_dev_id),
                    ("conversationId", &cid),
                ],
                &canonical_dev_id,
                &signer,
            )?;
            let mut state = view["state"].clone();
            if state["coordinates"]["lifecycle"].as_str() != Some("active") {
                return Err(MLSError::InvalidState("conversation is closed".into()));
            }
            let prior = chat_wire::canonicalize_wire_coordinate(&state["coordinates"], Some(&cid))?;
            let full_participants =
                self.state_participants_json_full(&cid, &canonical_dev_id, &signer, &state)?;
            state["participants"] = Value::Array(full_participants);
            let server_roster = chat_wire::roster_from_participants(&state["participants"])?;
            chat_wire::require_active_admin(Some(&server_roster), &self.normalized_did, &cid)?;
            let prior_gen = prior["generation"]
                .as_i64()
                .ok_or_else(|| MLSError::Cryptography("reset: prior generation".into()))?;
            let sequencer_did = self.db.read_tx(|tx| {
                if let Some(pin) = tx.get_pair_coordinator_pin(&cid, prior_gen)? {
                    return Ok(pin.coordinator_did);
                }
                if let Some(local) = local_convo.as_ref() {
                    if !local.sequencer_did.is_empty() {
                        return Ok(local.sequencer_did.clone());
                    }
                }
                if let Some(state_seq) = state
                    .get("sequencerDid")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Ok(state_seq.to_owned());
                }
                Ok(self.config.home_ds_did.clone())
            })?;
            if let Some(target) = migration_target {
                if super::sequencer_migration::canonical_sequencer_did(target)
                    == super::sequencer_migration::canonical_sequencer_did(&sequencer_did)
                {
                    return Err(MLSError::invalid_input(
                        "new_sequencer_did must differ from the conversation's current sequencer_did",
                    ));
                }
            }
            let find_pending_in_view = |v: &Value| -> Option<(String, Option<i64>)> {
                let pending = v.get("pendingResetRequests").and_then(Value::as_array)?;
                for item in pending {
                    let status = item
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("pending");
                    if status != "pending" {
                        continue;
                    }
                    if item.get("newSequencerDid").and_then(Value::as_str) != migration_target {
                        continue;
                    }
                    let Ok(item_prior) =
                        chat_wire::canonicalize_wire_coordinate(&item["prior"], Some(&cid))
                    else {
                        continue;
                    };
                    if item_prior != prior {
                        continue;
                    }
                    if let Some(rid) = item
                        .get("resetRequestId")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        let snap_seq = v.pointer("/state/snapshotSeq").and_then(Value::as_i64);
                        return Some((rid.to_owned(), snap_seq));
                    }
                }
                None
            };
            let (reset_request_id, origin_seq) = match find_pending_in_view(&view) {
                Some((existing_id, Some(snap_seq))) if snap_seq >= 1 => (
                    existing_id,
                    snap_seq.checked_add(1).ok_or_else(|| {
                        MLSError::Cryptography("reset: entry sequence exhausted".into())
                    })?,
                ),
                _ => {
                    let id = self.hooks.uuid_v4().to_string();
                    let mut body = json!({
                        "$type": "blue.catbird.chat.defs#resetRequestBody",
                        "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\0",
                        "resetRequestId": id,
                        "idempotencyKey": id,
                        "actorDid": self.normalized_did,
                        "actorDeviceId": canonical_dev_id,
                        "keyId": derive_key_id(signer.public()),
                        "authGeneration": auth_gen,
                        "prior": prior,
                        "reason": reset_reason,
                        "signedAt": self.hooks.now_rfc3339_millis(),
                    });
                    if let Some(target) = migration_target {
                        body["newSequencerDid"] = json!(target);
                    }
                    match self.submit_own_control_for_authority(
                        &canonical_dev_id,
                        auth_gen,
                        CanonicalOperation::RequestReset,
                        &body,
                        &signer,
                        Some(&sequencer_did),
                    ) {
                        Ok((answer, sent)) => {
                            let request_seq = verify_own_answer(
                                &answer,
                                &sent,
                                &cid,
                                crate::chat_v2::wire::RESET_REQUEST_ENTRY_KIND,
                            )?;
                            let snapshot_seq = state
                                .get("snapshotSeq")
                                .and_then(Value::as_i64)
                                .unwrap_or(0);
                            let tail_seq = request_seq.max(snapshot_seq);
                            let origin_seq = tail_seq.checked_add(1).ok_or_else(|| {
                                MLSError::Cryptography("reset: entry sequence exhausted".into())
                            })?;
                            (id, origin_seq)
                        }
                        Err(MLSError::InvalidState(code)) if code == "ResetAlreadyPending" => {
                            let refreshed = self.query_signed_chat_ds(
                                "blue.catbird.chat.getConversationState",
                                &[
                                    ("actorDeviceId", &canonical_dev_id),
                                    ("conversationId", &cid),
                                ],
                                &canonical_dev_id,
                                &signer,
                            )?;
                            let (existing_id, snap_seq) = find_pending_in_view(&refreshed)
                                .and_then(|(rid, seq)| seq.filter(|s| *s >= 1).map(|s| (rid, s)))
                                .ok_or_else(|| {
                                    MLSError::InvalidState("ResetAlreadyPending".into())
                                })?;
                            let origin_seq = snap_seq.checked_add(1).ok_or_else(|| {
                                MLSError::Cryptography("reset: entry sequence exhausted".into())
                            })?;
                            (existing_id, origin_seq)
                        }
                        Err(err) => return Err(err),
                    }
                }
            };
            (
                signer,
                auth_gen,
                state,
                prior,
                server_roster,
                reset_request_id,
                origin_seq,
                sequencer_did,
            )
        };

        let migration_plan: Option<(String, i64)> = match migration_target {
            Some(target) => {
                let local_term = self
                    .db
                    .read_tx(|tx| super::sequencer_migration::read_sequencer_term(tx, &cid))?;
                let server_term = state
                    .get("sequencerTerm")
                    .and_then(Value::as_i64)
                    .filter(|term| *term >= 0)
                    .unwrap_or(0);
                let current_term = local_term.max(server_term);
                let new_term = current_term
                    .checked_add(1)
                    .filter(|term| *term <= crate::chat_v2::ids::MAX_SAFE_INTEGER)
                    .ok_or_else(|| {
                        MLSError::Cryptography("reset: sequencer_term overflow".into())
                    })?;
                Some((target.to_owned(), new_term))
            }
            None => None,
        };

        // The manifest echoes mls-ds's participant rows exactly: order, role, status, provenance.
        let participants: Vec<Value> = state["participants"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                let mut participant = json!({
                    "userDid": row["userDid"],
                    "role": row["role"],
                    "status": row["status"],
                });
                if let Some(provenance) = row.get("invitationProvenance") {
                    participant["invitationProvenance"] = provenance.clone();
                }
                participant
            })
            .collect();
        let metadata_version = state["metadataSnapshot"]["metadataVersion"]
            .as_u64()
            .and_then(|version| version.checked_add(1))
            .ok_or_else(|| MLSError::InvalidState("reset: no metadata version".into()))?;

        let generation = prior["generation"]
            .as_i64()
            .and_then(|generation| generation.checked_add(1))
            .ok_or_else(|| MLSError::Cryptography("reset: generation".into()))?;
        let transition_id = self.hooks.uuid_v4().to_string();
        let group_id = self.hooks.random_array::<32>().to_vec();
        let (group_info, gch, ctag, snapshot, kv_batch) = self.db.read_tx(|tx| {
            let preserved_binding = tx
                .get_group_metadata(&cid)?
                .as_ref()
                .map(chat_wire::group_metadata_v1_from_row)
                .and_then(|m| m.workspace_binding);
            self.stage_genesis_group_with_binding(
                tx,
                &signer,
                auth_gen,
                &canonical_dev_id,
                &convo_uuid,
                &group_id,
                generation,
                &transition_id,
                metadata_version,
                origin_seq as u64,
                "",
                "",
                preserved_binding,
            )
        })?;
        let successor = chat_wire::canonicalize_wire_coordinate(
            &json!({
                "conversationId": cid,
                "generation": generation,
                "stateVersion": 0,
                "groupId": { "$bytes": STANDARD.encode(&group_id) },
                "epoch": 0,
                "groupContextHash": { "$bytes": STANDARD.encode(gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
                "lifecycle": "active",
            }),
            None,
        )?;
        let mut retired = prior.clone();
        retired["stateVersion"] = json!(prior["stateVersion"]
            .as_i64()
            .and_then(|version| version.checked_add(1))
            .ok_or_else(|| MLSError::Cryptography("reset: stateVersion".into()))?);
        retired["lifecycle"] = json!("superseded");
        let mut body = json!({
            "$type": "blue.catbird.chat.defs#resetActivationBody",
            "signatureDomain": "CATBIRD-CHAT-RESET-ACTIVATE\0",
            "resetRequestId": reset_request_id,
            "transitionId": transition_id,
            "idempotencyKey": transition_id,
            "conversationKind": state["conversationKind"],
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "prior": prior,
            "retired": retired,
            "successor": successor,
            "manifest": {
                "participants": participants,
                "actorLeaf": {
                    "userDid": self.normalized_did,
                    "deviceId": canonical_dev_id,
                    "leafOrigin": "genesis",
                },
            },
            "genesisGroupInfo": {
                "framing": "mlsMessage",
                "contentType": "groupInfo",
                "bytes": { "$bytes": STANDARD.encode(&group_info) },
                "sha256": STANDARD.encode(Sha256::digest(&group_info)),
            },
            "metadataSnapshot": snapshot,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });
        if let Some((ref target_did, new_term)) = migration_plan {
            body["newSequencerDid"] = json!(target_did);
            body["newSequencerTerm"] = json!(new_term);
        }
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.normalized_did,
            &canonical_dev_id,
            Some(auth_gen),
            CanonicalOperation::ActivateReset,
            &body,
            &signer,
        )?;
        let url = format!("{}{}", self.ds_base(), prepared.path);
        let wire = prepared.body.unwrap_or_default();
        let mut wire_json: Value = serde_json::from_slice(&wire)?;
        let sent = wire_json["signedRequest"].take();
        let journal = PendingResetActivation {
            conversation_id: cid.clone(),
            successor: successor.clone(),
            kv_batch,
            new_sequencer_did: migration_plan.as_ref().map(|(did, _)| did.clone()),
            new_sequencer_term: migration_plan.as_ref().map(|(_, term)| *term),
        };
        let payload = serde_json::to_string(&journal)?;
        self.db.write_tx(|tx| {
            tx.put_pending_op(
                RESET_ACTIVATION_OP,
                &transition_id,
                &payload,
                self.hooks.now_ms(),
            )
        })?;
        let resp = self.post_json_raw(&url, wire)?;
        if resp.status >= 400 {
            if is_terminal_rejection(&resp) {
                self.db.write_tx(|tx| {
                    tx.delete_pending_op(RESET_ACTIVATION_OP, &transition_id)?;
                    Ok(())
                })?;
            }
            return Err(chat_response_error(format_args!("POST {url}"), &resp));
        }
        let answer: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse activateReset answer: {e}")))?;
        let seq = verify_own_answer(&answer, &sent, &cid, RESET_ACTIVATION_ENTRY_KIND)?;
        let entry = answer
            .get("result")
            .unwrap_or(&answer)
            .get("entry")
            .ok_or_else(|| MLSError::Cryptography("own reset answer missing entry".into()))?;
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &entry["signedRequest"],
            SignedMutationKind::ResetActivation,
            signer.public(),
        )?;
        let receipt_authority = migration_plan
            .as_ref()
            .map(|(did, _)| did.clone())
            .unwrap_or_else(|| sequencer_did.clone());
        let verified_ctrl = self.verify_control_entry_receipt(
            &receipt_authority,
            &cid,
            entry,
            seq,
            &verified_body,
            &request_digest,
        )?;
        if seq != origin_seq
            || chat_wire::canonicalize_wire_coordinate(&answer["retiredCoordinates"], None)?
                != retired
            || chat_wire::canonicalize_wire_coordinate(&answer["successorCoordinates"], None)?
                != successor
        {
            return Err(MLSError::Cryptography(
                "own resetActivationEntry answer: not the signed activation at its seq".into(),
            ));
        }
        let roster = chat_wire::roster_from_participants(&body["manifest"]["participants"])?;
        let last_seq = self
            .db
            .read_tx(|tx| tx.get_conversation(&cid))?
            .map(|c| c.last_seq);
        let cursor = if has_active_local_group {
            Some(seq).filter(|seq| last_seq.map(|last| last.saturating_add(1)) == Some(*seq))
        } else {
            Some(seq)
        };
        let bootstrap_meta = (!has_active_local_group).then_some((
            receipt_authority.as_str(),
            state["conversationKind"].as_str(),
        ));
        let applied_migration = migration_plan.map(|(target_did, new_term)| {
            super::live_sync::AppliedSequencerMigration {
                new_sequencer_did: target_did,
                new_sequencer_term: new_term,
                prior_coordinate: prior.clone(),
                prior_roster,
                supersede_pair_pin: false,
                alert: None,
                replace_cursor: false,
            }
        });
        self.apply_reset_activation_with_options(
            &cid,
            &successor,
            &roster,
            cursor,
            Some((&journal.kv_batch, &snapshot)),
            bootstrap_meta,
            applied_migration,
        )?;
        self.enqueue_control_marker_standalone(&cid, verified_ctrl.as_ref());
        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        self.db
            .read_tx(|tx| tx.get_conversation(&cid))?
            .ok_or_else(|| MLSError::group_not_found(&cid))
    }

    pub fn list_members(&self, conversation_id: &str) -> Result<Vec<String>, MLSError> {
        self.db.read_tx(|tx| {
            let Some(convo) = tx.get_conversation(conversation_id)? else {
                return Err(MLSError::group_not_found(conversation_id));
            };
            let Some(roster) = self.load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
            else {
                return Err(MLSError::group_not_found(conversation_id));
            };
            if roster.active_dids.is_empty() {
                return Err(MLSError::Cryptography(
                    "MLS group has no authenticated members".into(),
                ));
            }
            Ok(roster.active_dids)
        })
    }

    /// List conversation participants joined with their verified role and status from
    /// `account_meta["conversation_roster:{cid}"]`, defaulting unrostered active MLS leaves
    /// to `MemberRole::Member` / `"active"`.
    pub fn list_members_with_roles(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<ConversationMemberInfo>, MLSError> {
        self.db.read_tx(|tx| {
            let Some(convo) = tx.get_conversation(conversation_id)? else {
                return Err(MLSError::group_not_found(conversation_id));
            };
            let Some(roster) = self.load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
            else {
                return Err(MLSError::group_not_found(conversation_id));
            };
            if roster.active_dids.is_empty() {
                return Err(MLSError::Cryptography(
                    "MLS group has no authenticated members".into(),
                ));
            }
            let stored_roster = super::live_sync::stored_roster(tx, conversation_id)?;
            let mut members: BTreeMap<String, ConversationMemberInfo> = BTreeMap::new();
            if let Some(roster_obj) = stored_roster.as_ref().and_then(Value::as_object) {
                for (did, row) in roster_obj {
                    let role = match row.get("role").and_then(Value::as_str) {
                        Some("admin") => MemberRole::Admin,
                        Some("moderator") => MemberRole::Moderator,
                        _ => MemberRole::Member,
                    };
                    let status = row
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("active")
                        .to_string();
                    members.insert(
                        did.clone(),
                        ConversationMemberInfo {
                            did: did.clone(),
                            role,
                            status,
                        },
                    );
                }
            }
            for did in roster.active_dids {
                members
                    .entry(did.clone())
                    .or_insert_with(|| ConversationMemberInfo {
                        did,
                        role: MemberRole::Member,
                        status: "active".to_string(),
                    });
            }
            Ok(members.into_values().collect())
        })
    }

    /// Publish an ephemeral signed typing indicator (`blue.catbird.chat.publishTyping`) for
    /// `conversation_id`, minting a fresh UUIDv4 `typingId` on every call.
    pub fn publish_typing(&self, conversation_id: &str, is_typing: bool) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        let cid = convo_uuid.hyphenated().to_string();
        if self.is_conversation_closed(&cid)? {
            return Err(MLSError::InvalidState("conversation is closed".into()));
        }
        let canonical_dev_id = self.live_device_id()?;
        let (signer, auth_generation) = self.load_enrolled_signer_and_auth_gen()?;
        let coords = self.load_or_build_conversation_coords(&cid)?;
        let typing_id = self.hooks.uuid_v4().to_string();
        let body = json!({
            "$type": "blue.catbird.chat.defs#typingBody",
            "signatureDomain": "CATBIRD-CHAT-TYPING\0",
            "typingId": typing_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_generation,
            "coordinates": coords,
            "isTyping": is_typing,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.normalized_did,
            &canonical_dev_id,
            Some(auth_generation),
            CanonicalOperation::PublishTyping,
            &body,
            &signer,
        )?;
        let wire = prepared.body.unwrap_or_default();
        let resp = self.post_json_raw(&format!("{}{}", self.ds_base(), prepared.path), wire)?;
        if resp.status >= 400 {
            return Err(chat_response_error("publish typing", &resp));
        }
        Ok(())
    }

    /// Promote or demote an active group participant (`blue.catbird.chat.defs#changeParticipantRole`)
    /// via a signed `#policyTransitionBody` (`CATBIRD-CHAT-POLICY\0`). Enforces group-only,
    /// active-admin caller, active target participant, and last-active-admin retention locally
    /// before any HTTP call.
    pub fn change_participant_role(
        &self,
        conversation_id: &str,
        target_did: &str,
        role: MemberRole,
    ) -> Result<(), MLSError> {
        self.require_personal_session_for_mls_ops()?;
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        let cid = convo_uuid.hyphenated().to_string();
        let trimmed_target = target_did.trim();
        if trimmed_target.is_empty() {
            return Err(MLSError::invalid_input("target_did must not be empty"));
        }
        let target_did = super::normalize_account_did(trimmed_target)?;
        let canonical_dev_id = self.live_device_id()?;

        let (kind_meta, stored_roster) = self.db.read_tx(|tx| {
            tx.get_conversation(&cid)?
                .ok_or_else(|| MLSError::group_not_found(&cid))?;
            let kind = tx.get_account_meta(&format!("conversation_kind:{cid}"))?;
            let roster = super::live_sync::stored_roster(tx, &cid)?;
            Ok((kind, roster))
        })?;
        if self.is_conversation_closed(&cid)? {
            return Err(MLSError::InvalidState("conversation is closed".into()));
        }
        if kind_meta.as_deref() == Some("direct") {
            return Err(MLSError::InvalidState(
                "DirectParticipantMutationForbidden".into(),
            ));
        }
        if role == MemberRole::Moderator && kind_meta.as_deref() != Some("channel") {
            return Err(MLSError::InvalidState(
                "ModeratorRoleChannelOnly: moderator role is valid only on channel conversations"
                    .into(),
            ));
        }
        chat_wire::require_active_admin(stored_roster.as_ref(), &self.normalized_did, &cid)?;
        let roster_obj = stored_roster
            .as_ref()
            .and_then(Value::as_object)
            .ok_or_else(|| MLSError::RosterUnverified {
                conversation_id: cid.clone(),
            })?;
        let target_row = roster_obj.get(&target_did).ok_or_else(|| {
            MLSError::InvalidState(format!("NotParticipant: {target_did} is not in {cid}"))
        })?;
        if target_row["status"].as_str() != Some("active") {
            return Err(MLSError::InvalidState(format!(
                "LastAdminRequired: target participant {target_did} is not active in {cid}"
            )));
        }
        if role != MemberRole::Admin && target_row["role"].as_str() == Some("admin") {
            let active_admin_count = roster_obj
                .values()
                .filter(|row| {
                    row["status"].as_str() == Some("active")
                        && row["role"].as_str() == Some("admin")
                })
                .count();
            if active_admin_count <= 1 {
                return Err(MLSError::InvalidState(
                    "LastAdminRequired: cannot demote the last active admin".into(),
                ));
            }
        }

        let prior = self.load_or_build_conversation_coords(&cid)?;
        let mut next = prior.clone();
        next["stateVersion"] = json!(prior["stateVersion"].as_i64().unwrap_or(0) + 1);
        let (signer, auth_generation) = self.load_enrolled_signer_and_auth_gen()?;
        let transition_id = self.hooks.uuid_v4().to_string();
        let role_str = role.as_wire_str();
        let body = json!({
            "$type": "blue.catbird.chat.defs#policyTransitionBody",
            "signatureDomain": "CATBIRD-CHAT-POLICY\0",
            "transitionId": transition_id,
            "idempotencyKey": transition_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_generation,
            "prior": prior,
            "next": next,
            "participantChanges": [{
                "$type": "blue.catbird.chat.defs#changeParticipantRole",
                "userDid": target_did,
                "role": role_str,
            }],
            "signedAt": self.hooks.now_rfc3339_millis(),
        });
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.normalized_did,
            &canonical_dev_id,
            Some(auth_generation),
            CanonicalOperation::SubmitTransition,
            &body,
            &signer,
        )?;
        let wire = prepared.body.unwrap_or_default();
        let sent: Value = serde_json::from_slice(&wire)?;
        let resp = self.post_json_raw(&format!("{}{}", self.ds_base(), prepared.path), wire)?;
        if resp.status >= 400 {
            if serde_json::from_slice::<ChatProtocolFailure<'_>>(&resp.body)
                .is_ok_and(|failure| failure.error == "StaleCoordinates")
            {
                return Err(MLSError::InvalidState("StaleCoordinates".into()));
            }
            return Err(chat_response_error("change participant role", &resp));
        }
        let resp_val: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse role policy response: {e}")))?;
        let new_seq =
            verify_own_answer(&resp_val, &sent["signedRequest"], &cid, POLICY_ENTRY_KIND)?;
        let entry = resp_val
            .get("result")
            .unwrap_or(&resp_val)
            .get("entry")
            .ok_or_else(|| MLSError::Cryptography("own policy answer missing entry".into()))?;
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &entry["signedRequest"],
            SignedMutationKind::PolicyTransition,
            signer.public(),
        )?;
        let sequencer_did = self
            .db
            .read_tx(|tx| tx.get_conversation(&cid))?
            .map(|conversation| conversation.sequencer_did)
            .unwrap_or_else(|| self.config.home_ds_did.clone());
        let verified_ctrl = self.verify_control_entry_receipt(
            &sequencer_did,
            &cid,
            entry,
            new_seq,
            &verified_body,
            &request_digest,
        )?;
        let coords_str =
            serde_json::to_string(&next).map_err(|e| MLSError::Internal(e.to_string()))?;
        let now_ms = self.hooks.now_ms();
        let needs_gap_sync = self.db.write_tx(|tx| {
            let Some(mut c) = tx.get_conversation(&cid)? else {
                return Ok(false);
            };
            // Behind unseen entries, let `sync` apply them and this policy echo in order.
            if new_seq != c.last_seq.saturating_add(1) {
                return Ok(new_seq > c.last_seq);
            }
            c.last_seq = new_seq;
            c.updated_at_ms = now_ms;
            tx.upsert_conversation(&c)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &coords_str, now_ms)?;
            super::live_sync::apply_verified_roster_effects(
                tx,
                &cid,
                SignedMutationKind::PolicyTransition,
                &sent["signedRequest"]["body"],
                now_ms,
            )?;
            super::live_sync::record_role_change_in_timeline(
                tx,
                &cid,
                new_seq,
                &target_did,
                role,
                now_ms,
            )?;
            self.enqueue_control_marker_in_tx(tx, &cid, verified_ctrl.as_ref(), now_ms);
            Ok(false)
        })?;
        if needs_gap_sync {
            if let Some(convo_now) = self.db.read_tx(|tx| tx.get_conversation(&cid))? {
                self.sync_conversation_entries(&canonical_dev_id, &signer, &convo_now)?;
            }
        }
        self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        Ok(())
    }

    /// Remove a specific sibling device leaf (`{own_did}#{target_device_id}`) from every active
    /// local MLS group without removing the account participant (`revoke_device` unified flow).
    #[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
    pub(super) fn remove_specific_device_from_active_groups(
        &self,
        target_device_id: &str,
    ) -> Result<u32, MLSError> {
        let Some(canonical_dev_id) = self.canonical_uuid_v4_device_id() else {
            return Ok(0);
        };
        if canonical_dev_id == target_device_id {
            return Err(MLSError::invalid_input(
                "cannot remove current device leaf via remove_specific_device_from_active_groups",
            ));
        }
        let convos = self.db.read_tx(|tx| tx.list_conversations(None, 200))?;
        let mut removed = 0u32;
        for convo in convos {
            let cid = convo.conversation_id.as_str();
            if self.is_conversation_closed(cid)? {
                continue;
            }
            let Some(convo_uuid) = uuid::Uuid::parse_str(cid)
                .ok()
                .filter(|u| u.get_version_num() == 4)
            else {
                continue;
            };
            match self.commit_generic_transition(
                cid,
                &canonical_dev_id,
                &convo_uuid,
                GenericCommitOp::RemoveSpecificDevice {
                    target_did: &self.normalized_did,
                    target_device_id,
                    is_revoked_device_leaf: true,
                },
            ) {
                Ok(true) => removed = removed.saturating_add(1),
                Ok(false) => {}
                Err(err) if err.is_stale_coordinates() => {}
                Err(err) => return Err(err),
            }
        }
        if removed > 0 {
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        }
        Ok(removed)
    }

    /// Leave a conversation cleanly (`FC-07` lifted onto `CatbirdMlsClient`):
    /// - Re-archives local conversation history to `OwnerMailbox` before exiting;
    /// - Closes `direct` 1:1 conversations or solo 1-member groups (`CATBIRD-CHAT-CLOSE\0`);
    /// - Refuses if this account is the last active admin of a multi-member group;
    /// - Submits a zero-leaf leave (`CATBIRD-CHAT-LEAVE-ZERO-LEAF\0`) when the account holds `0` leaves;
    /// - Submits a durable leave request (`CATBIRD-CHAT-LEAVE-REQUEST\0`) when the account holds `> 0`
    ///   leaves in a multi-member group, keeping local state until another member fulfills it.
    pub fn leave_conversation(
        &self,
        conversation_id: &str,
    ) -> Result<LeaveConversationOutcome, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let convo_uuid = uuid_v4(conversation_id, "conversation_id")?;
        let canonical_cid = convo_uuid.hyphenated().to_string();
        let canonical_dev_id = self.live_device_id()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;

        #[cfg(feature = "labyrinth")]
        let rearchived_messages = self
            .rescue_conversation_on_kick(&canonical_cid)
            .unwrap_or(0);
        #[cfg(not(feature = "labyrinth"))]
        let rearchived_messages = 0u32;

        let resp = self.query_signed_chat_ds(
            "blue.catbird.chat.getConversationState",
            &[
                ("actorDeviceId", &canonical_dev_id),
                ("conversationId", &canonical_cid),
            ],
            &canonical_dev_id,
            &signer,
        )?;
        let state = resp.get("state").unwrap_or(&resp);
        let prior =
            chat_wire::canonicalize_wire_coordinate(&state["coordinates"], Some(&canonical_cid))?;
        if prior["lifecycle"].as_str() != Some("active") {
            self.apply_terminal_close(&canonical_cid, Some(&prior), None)?;
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
            return Ok(LeaveConversationOutcome {
                left_immediately: true,
                leave_request_id: None,
                rearchived_messages,
            });
        }
        let kind = state
            .get("conversationKind")
            .or_else(|| state.get("kind"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MLSError::Cryptography("getConversationState missing conversationKind".into())
            })?;
        if !matches!(kind, "direct" | "group" | "channel") {
            return Err(MLSError::Cryptography(format!(
                "unsupported conversationKind `{kind}`"
            )));
        }
        let participants =
            self.state_participants_json_full(&canonical_cid, &canonical_dev_id, &signer, state)?;
        let Some(own) = participants
            .iter()
            .find(|p| p["userDid"].as_str() == Some(self.normalized_did.as_str()))
        else {
            self.apply_terminal_close(&canonical_cid, None, None)?;
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
            return Ok(LeaveConversationOutcome {
                left_immediately: true,
                leave_request_id: None,
                rearchived_messages,
            });
        };
        let active_admin =
            own["status"].as_str() == Some("active") && own["role"].as_str() == Some("admin");
        let active_participant_count = participants
            .iter()
            .filter(|p| matches!(p["status"].as_str(), Some("active" | "pending")))
            .count();
        let reported_member_count = state
            .get("memberCount")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let effective_participant_count = active_participant_count.max(reported_member_count);
        let close = kind == "direct" || (effective_participant_count <= 1 && active_admin);
        if matches!(kind, "group" | "channel") && !close && active_admin {
            let another_active_admin = participants.iter().any(|p| {
                p["userDid"].as_str() != Some(self.normalized_did.as_str())
                    && p["status"].as_str() == Some("active")
                    && p["role"].as_str() == Some("admin")
            });
            if !another_active_admin {
                return Err(MLSError::InvalidState("LastAdminCannotLeave".into()));
            }
        }

        let prior_sv = prior["stateVersion"].as_i64().unwrap_or(0);
        let request_id = self.hooks.uuid_v4().to_string();
        let key_id = derive_key_id(signer.public());

        if close {
            let mut retired = prior.clone();
            retired["stateVersion"] = json!(prior_sv + 1);
            retired["lifecycle"] = json!("superseded");
            let close_body = json!({
                "$type": "blue.catbird.chat.defs#conversationCloseBody",
                "signatureDomain": "CATBIRD-CHAT-CLOSE\0",
                "transitionId": request_id,
                "idempotencyKey": request_id,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": key_id,
                "authGeneration": auth_gen,
                "conversationKind": kind,
                "prior": prior,
                "retired": retired,
                "signedAt": self.hooks.now_rfc3339_millis(),
            });
            let (answer, sent) = self.submit_own_control(
                &canonical_dev_id,
                auth_gen,
                CanonicalOperation::CloseConversation,
                &close_body,
                &signer,
            )?;
            let close_seq = verify_own_answer(
                &answer,
                &sent,
                &canonical_cid,
                CONVERSATION_CLOSE_ENTRY_KIND,
            )?;
            self.apply_terminal_close(&canonical_cid, Some(&retired), Some(close_seq))?;
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
            return Ok(LeaveConversationOutcome {
                left_immediately: true,
                leave_request_id: None,
                rearchived_messages,
            });
        }

        let leaf_count = own
            .get("leafCount")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                state
                    .get("leaves")
                    .and_then(Value::as_array)
                    .map(|leaves| {
                        leaves
                            .iter()
                            .filter(|l| l["userDid"].as_str() == Some(self.normalized_did.as_str()))
                            .count() as u64
                    })
                    .unwrap_or(0)
            });

        if leaf_count == 0 {
            let mut next = prior.clone();
            next["stateVersion"] = json!(prior_sv + 1);
            let zero_body = json!({
                "$type": "blue.catbird.chat.defs#zeroLeafLeaveBody",
                "signatureDomain": "CATBIRD-CHAT-LEAVE-ZERO-LEAF\0",
                "transitionId": request_id,
                "idempotencyKey": request_id,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": key_id,
                "authGeneration": auth_gen,
                "prior": prior,
                "next": next,
                "signedAt": self.hooks.now_rfc3339_millis(),
            });
            let (answer, sent) = self.submit_own_control(
                &canonical_dev_id,
                auth_gen,
                CanonicalOperation::RequestLeave,
                &zero_body,
                &signer,
            )?;
            let seq =
                verify_own_answer(&answer, &sent, &canonical_cid, ZERO_LEAF_LEAVE_ENTRY_KIND)?;
            self.apply_terminal_close(&canonical_cid, None, Some(seq))?;
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
            return Ok(LeaveConversationOutcome {
                left_immediately: true,
                leave_request_id: None,
                rearchived_messages,
            });
        }

        if let Some(existing_id) = resp
            .get("pendingLeaveRequests")
            .and_then(Value::as_array)
            .and_then(|reqs| {
                reqs.iter().find_map(|req| {
                    let is_mine =
                        req["requesterDid"].as_str() == Some(self.normalized_did.as_str());
                    let is_pending = req["status"].as_str() == Some("pending");
                    let same_coord = chat_wire::canonicalize_wire_coordinate(
                        &req["prior"],
                        Some(&canonical_cid),
                    )
                    .ok()
                    .as_ref()
                        == Some(&prior);
                    (is_mine && is_pending && same_coord)
                        .then(|| req["leaveRequestId"].as_str().map(str::to_owned))
                        .flatten()
                })
            })
        {
            return Ok(LeaveConversationOutcome {
                left_immediately: false,
                leave_request_id: Some(existing_id),
                rearchived_messages,
            });
        }

        let leave_body = json!({
            "$type": "blue.catbird.chat.defs#leaveRequestBody",
            "signatureDomain": "CATBIRD-CHAT-LEAVE-REQUEST\0",
            "leaveRequestId": request_id,
            "idempotencyKey": request_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": key_id,
            "authGeneration": auth_gen,
            "prior": prior,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });
        let answer = self.submit_signed_chat_op(
            &canonical_dev_id,
            Some(auth_gen),
            CanonicalOperation::RequestLeave,
            &leave_body,
            &signer,
        )?;
        let res = answer.get("result").unwrap_or(&answer);
        if res
            .get("$type")
            .and_then(Value::as_str)
            .is_some_and(|t| t != "blue.catbird.chat.defs#durableLeaveRequestResult")
        {
            return Err(MLSError::Cryptography(
                "unexpected RequestLeave response variant".into(),
            ));
        }
        Ok(LeaveConversationOutcome {
            left_immediately: false,
            leave_request_id: Some(request_id),
            rearchived_messages,
        })
    }

    /// Fulfill at most one pending group leave request per active conversation (`FC-07`).
    pub fn fulfill_pending_group_leaves(&self) -> Result<u32, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let convos = self.db.read_tx(|tx| tx.list_conversations(None, 200))?;
        let mut fulfilled = 0u32;
        for convo in convos {
            if self.is_conversation_closed(&convo.conversation_id)? {
                continue;
            }
            match self.fulfill_pending_group_leave_for_conversation(&convo.conversation_id) {
                Ok(true) => fulfilled = fulfilled.saturating_add(1),
                Ok(false) => {}
                Err(err) if err.is_stale_coordinates() => {}
                Err(err) => return Err(err),
            }
        }
        if fulfilled > 0 {
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        }
        Ok(fulfilled)
    }

    pub(crate) fn fulfill_pending_group_leave_for_conversation(
        &self,
        conversation_id: &str,
    ) -> Result<bool, MLSError> {
        let Some(canonical_dev_id) = self.canonical_uuid_v4_device_id() else {
            return Ok(false);
        };
        let Some(convo_uuid) = uuid::Uuid::parse_str(conversation_id.trim())
            .ok()
            .filter(|u| u.get_version_num() == 4)
        else {
            return Ok(false);
        };
        let canonical_cid = convo_uuid.hyphenated().to_string();
        if self.is_conversation_closed(&canonical_cid)? {
            return Ok(false);
        }
        let Ok((signer, auth_gen)) = self.load_enrolled_signer_and_auth_gen() else {
            return Ok(false);
        };
        let resp = match self.query_signed_chat_ds(
            "blue.catbird.chat.getConversationState",
            &[
                ("actorDeviceId", &canonical_dev_id),
                ("conversationId", &canonical_cid),
            ],
            &canonical_dev_id,
            &signer,
        ) {
            Ok(resp) => resp,
            Err(MLSError::InvalidState(code))
                if matches!(
                    code.as_str(),
                    "ConversationNotFound" | "NotEntitled" | "AccessOutsideMembershipInterval"
                ) =>
            {
                return Ok(false)
            }
            Err(err) => return Err(err),
        };
        self.fulfill_pending_group_leave_from_state(
            &canonical_cid,
            &canonical_dev_id,
            &convo_uuid,
            &signer,
            auth_gen,
            &resp,
        )
    }

    pub(crate) fn fulfill_pending_group_leave_from_state(
        &self,
        conversation_id: &str,
        canonical_dev_id: &str,
        convo_uuid: &uuid::Uuid,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        resp: &Value,
    ) -> Result<bool, MLSError> {
        let Some(requests) = resp
            .get("pendingLeaveRequests")
            .and_then(Value::as_array)
            .filter(|r| !r.is_empty())
        else {
            return Ok(false);
        };
        let state = resp.get("state").unwrap_or(resp);
        let conv_kind = state
            .get("conversationKind")
            .or_else(|| state.get("kind"))
            .and_then(Value::as_str);
        if !matches!(conv_kind, Some("group" | "channel")) {
            return Ok(false);
        }
        let is_channel = conv_kind == Some("channel");
        let prior =
            chat_wire::canonicalize_wire_coordinate(&state["coordinates"], Some(conversation_id))?;
        if prior["lifecycle"].as_str() != Some("active") {
            return Ok(false);
        }
        let Some(local_coords) = self.local_coordinates(conversation_id)? else {
            return Ok(false);
        };
        if local_coords != prior {
            return Ok(false);
        }
        let participants =
            self.state_participants_json_full(conversation_id, canonical_dev_id, signer, state)?;
        let now_ms = self.hooks.now_ms();

        let mut sorted_reqs: Vec<&Value> = requests.iter().collect();
        sorted_reqs.sort_by_key(|r| r["requestedAt"].as_str());

        let chosen = sorted_reqs.into_iter().find_map(|req| {
            if req["status"].as_str() != Some("pending") {
                return None;
            }
            let requester_did = req["requesterDid"].as_str()?;
            if requester_did == self.normalized_did {
                return None;
            }
            if let Some(exp_str) = req["expiresAt"].as_str() {
                if let Ok(exp_dt) = chrono::DateTime::parse_from_rfc3339(exp_str) {
                    if exp_dt.timestamp_millis() <= now_ms {
                        return None;
                    }
                }
            }
            let req_prior =
                chat_wire::canonicalize_wire_coordinate(&req["prior"], Some(conversation_id))
                    .ok()?;
            let coord_ok = if is_channel {
                req_prior["generation"] == prior["generation"]
                    && req_prior["groupId"] == prior["groupId"]
                    && req_prior["lifecycle"] == "active"
                    && req_prior["stateVersion"]
                        .as_i64()
                        .zip(prior["stateVersion"].as_i64())
                        .is_some_and(|(a, b)| a <= b)
                    && req_prior["epoch"]
                        .as_i64()
                        .zip(prior["epoch"].as_i64())
                        .is_some_and(|(a, b)| a <= b)
            } else {
                req_prior == prior
            };
            if !coord_ok {
                return None;
            }
            let req_p = participants
                .iter()
                .find(|p| p["userDid"].as_str() == Some(requester_did))?;
            if req_p["status"].as_str() != Some("active") {
                return None;
            }
            if req_p["role"].as_str() == Some("admin") {
                let other_admin = participants.iter().any(|p| {
                    p["userDid"].as_str() != Some(requester_did)
                        && p["status"].as_str() == Some("active")
                        && p["role"].as_str() == Some("admin")
                });
                if !other_admin {
                    return None;
                }
            }
            let leave_request_id = req["leaveRequestId"].as_str()?.to_owned();
            Some((leave_request_id, requester_did.to_owned()))
        });
        let Some((leave_request_id, requester_did)) = chosen else {
            return Ok(false);
        };

        let convo = self
            .db
            .read_tx(|tx| tx.get_conversation(conversation_id))?
            .ok_or_else(|| MLSError::group_not_found(conversation_id))?;
        let prior_sv = prior["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior["epoch"].as_u64().unwrap_or(0);
        let prior_gen = prior["generation"].as_i64().unwrap_or(0);
        let prior_gch = chat_wire::json_bytes(&prior["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior["confirmationTag"])?;

        let transition_uuid = self.hooks.uuid_v4();
        let transition_id = transition_uuid.to_string();

        let maybe_built = self.db.read_tx(|tx| {
            let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
            let built = {
                let storage = OpenMlsKvStorage::new(&overlay);
                let provider = self.hooks.openmls_provider(storage);
                let mut group =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                        .ok_or_else(|| MLSError::group_not_found(conversation_id))?;
                let own_scoped = format!("{}#{canonical_dev_id}", self.normalized_did);
                if !group.members().any(|m| {
                    std::str::from_utf8(m.credential.serialized_content())
                        == Ok(own_scoped.as_str())
                }) {
                    return Ok(None);
                }
                let prefix = format!("{requester_did}#");
                let mut target_leaves = Vec::new();
                let mut removed_leaf_entries = Vec::new();
                for member in group.members() {
                    if let Ok(id_str) = std::str::from_utf8(member.credential.serialized_content())
                    {
                        if let Some(dev_part) = id_str.strip_prefix(&prefix) {
                            target_leaves.push(member.index);
                            removed_leaf_entries.push(json!({
                                "$type": "blue.catbird.chat.defs#removeLeaf",
                                "userDid": requester_did,
                                "deviceId": dev_part,
                            }));
                        }
                    }
                }
                if target_leaves.is_empty() {
                    return Ok(None);
                }
                let metadata_carry = self.metadata_snapshot_plaintext_for_carry_forward(
                    tx,
                    conversation_id,
                    &convo.group_id,
                    &mut group,
                    &provider,
                )?;

                let aad_prior = chat_wire::build_aad_prior_coordinate(
                    convo_uuid,
                    &convo.group_id,
                    prior_gen,
                    prior_sv,
                    prior_epoch as i64,
                    &prior_gch,
                    &prior_ctag,
                );
                let commit_aad_val = json!({
                    "protocolVersion": "1",
                    "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                    "generation": prior_gen,
                    "transitionId": STANDARD.encode(transition_uuid.as_bytes()),
                    "prior": aad_prior,
                });
                let commit_aad_bytes =
                    canonical_commit_aad_bytes(&commit_aad_val).map_err(|e| {
                        MLSError::Cryptography(format!("canonical_commit_aad_bytes: {e}"))
                    })?;
                group.set_aad(commit_aad_bytes);
                let commit_bytes = group
                    .remove_members(&provider, signer, &target_leaves)
                    .map_err(|e| MLSError::Cryptography(format!("remove_members: {e:?}")))?
                    .0
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize commit: {e:?}")))?;
                group
                    .merge_pending_commit(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("merge_pending_commit: {e:?}")))?;
                group.set_aad(Vec::new());

                let next_epoch = group.epoch().as_u64();
                let (next_gch, next_ctag) =
                    chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
                let carried_snap = self.reencrypt_metadata_snapshot_for_epoch(
                    metadata_carry,
                    &mut group,
                    &provider,
                    &convo.group_id,
                    convo_uuid,
                    prior_gen,
                    next_epoch,
                    &next_gch,
                    &next_ctag,
                )?;
                (
                    commit_aad_val,
                    commit_bytes,
                    removed_leaf_entries,
                    next_epoch,
                    next_gch,
                    next_ctag,
                    carried_snap,
                )
            };
            Ok(Some((built, overlay.into_batch())))
        })?;
        let Some((
            (
                commit_aad_val,
                commit_bytes,
                removed_leaves,
                next_epoch,
                next_gch,
                next_ctag,
                carried_snap,
            ),
            kv_batch,
        )) = maybe_built
        else {
            return Ok(false);
        };

        let next_coords = json!({
            "conversationId": conversation_id,
            "generation": prior_gen,
            "stateVersion": prior_sv + 1,
            "groupId": { "$bytes": STANDARD.encode(&convo.group_id) },
            "epoch": next_epoch,
            "groupContextHash": { "$bytes": STANDARD.encode(next_gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(&next_ctag) },
            "lifecycle": "active",
        });
        let commit_sha256: [u8; 32] = Sha256::digest(&commit_bytes).into();
        let body = json!({
            "$type": "blue.catbird.chat.defs#leaveCommitFulfillmentBody",
            "signatureDomain": "CATBIRD-CHAT-LEAVE-FULFILL-COMMIT\0",
            "transitionId": transition_id,
            "idempotencyKey": transition_id,
            "leaveRequestId": leave_request_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "signedAt": self.hooks.now_rfc3339_millis(),
            "prior": prior,
            "next": next_coords,
            "aad": commit_aad_val,
            "manifest": {
                "participantChanges": [{
                    "$type": "blue.catbird.chat.defs#removeParticipant",
                    "userDid": requester_did,
                }],
                "leafChanges": removed_leaves,
            },
            "commit": {
                "framing": "mlsMessage",
                "contentType": "publicMessageCommit",
                "bytes": { "$bytes": STANDARD.encode(&commit_bytes) },
                "sha256": STANDARD.encode(commit_sha256),
            },
            "metadataSnapshot": carried_snap,
        });
        let kv_batch = self.persist_pending_commit_transition(PendingCommitTransition {
            conversation_id: conversation_id.to_string(),
            transition_id: transition_id.clone(),
            commit_sha256,
            prior: prior.clone(),
            next: next_coords.clone(),
            kv_batch,
            removed_participant_did: Some(requester_did.clone()),
        })?;

        let (resp_val, sent) = match self.submit_own_control(
            canonical_dev_id,
            auth_gen,
            CanonicalOperation::SubmitTransition,
            &body,
            signer,
        ) {
            Ok(val) => val,
            Err(err) => {
                if err.is_stale_coordinates() {
                    self.db.write_tx(|tx| {
                        tx.delete_pending_op("commit_transition", &transition_id)?;
                        Ok(())
                    })?;
                }
                return Err(err);
            }
        };
        let auth_seq = verify_own_answer(
            &resp_val,
            &sent,
            conversation_id,
            LEAVE_COMMIT_FULFILLMENT_ENTRY_KIND,
        )?;
        let coords_str =
            serde_json::to_string(&next_coords).map_err(|e| MLSError::Internal(e.to_string()))?;
        let snap_str =
            serde_json::to_string(&carried_snap).map_err(|e| MLSError::Internal(e.to_string()))?;
        let needs_gap_sync = self.db.write_tx(|tx| {
            let current = tx.get_conversation(conversation_id)?;
            if let Some(c) = &current {
                // Behind unseen entries, or already applied by a sync: change nothing here.
                if auth_seq != c.last_seq.saturating_add(1) {
                    return Ok(auth_seq > c.last_seq);
                }
            }
            kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
            self.evict_cached_group(&convo.group_id);
            tx.put_account_meta(
                &format!("last_removed_member:{conversation_id}"),
                &requester_did,
                now_ms,
            )?;
            if let Some(mut c) = current {
                c.epoch = next_epoch as i64;
                c.last_seq = auth_seq;
                c.updated_at_ms = now_ms;
                tx.upsert_conversation(&c)?;
            }
            tx.put_account_meta(
                &format!("conversation_coords:{conversation_id}"),
                &coords_str,
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{conversation_id}"),
                &snap_str,
                now_ms,
            )?;
            super::live_sync::apply_verified_roster_effects(
                tx,
                conversation_id,
                SignedMutationKind::LeaveCommitFulfillment,
                &body,
                now_ms,
            )?;
            let removed_dids =
                chat_wire::removed_participants(SignedMutationKind::LeaveCommitFulfillment, &body);
            super::live_sync::purge_pending_join_adds_for_dids(
                tx,
                conversation_id,
                &removed_dids,
                now_ms,
            )?;
            Self::prune_pending_commit_transitions(
                tx,
                conversation_id,
                prior_gen,
                next_epoch as i64,
                false,
            )?;
            #[cfg(feature = "labyrinth")]
            if is_channel {
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = self.hooks.openmls_provider(storage);
                if let Some(group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load channel group: {e:?}")))?
                {
                    let factors = super::channel_archive::extract_commit_era_factors(
                        SignedMutationKind::LeaveCommitFulfillment,
                        &body,
                        false,
                    );
                    let _ = super::channel_archive::apply_channel_commit_era_tx(
                        tx,
                        &group,
                        &provider,
                        conversation_id,
                        prior_gen.max(0) as u64,
                        &factors,
                        &self.normalized_did,
                        now_ms,
                    )?;
                }
            }
            Ok(false)
        })?;
        if needs_gap_sync {
            if let Some(convo_now) = self.db.read_tx(|tx| tx.get_conversation(conversation_id))? {
                self.sync_conversation_entries(canonical_dev_id, signer, &convo_now)?;
            }
        }
        Ok(true)
    }

    /// Inspect durable OpenMLS group state directly from `openmls_kv` for simulation oracles.
    #[cfg(feature = "sim")]
    pub fn inspect_sim_group(
        &self,
        conversation_id: &str,
    ) -> Result<Option<crate::planted::SimGroupState>, MLSError> {
        self.db.read_tx(|tx| {
            let Some(convo) = tx.get_conversation(conversation_id)? else {
                return Ok(None);
            };
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let Some(group) =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            else {
                return Ok(None);
            };
            let group_key = serde_json::to_vec(group.group_id())?;
            let message_secrets = crate::storage::KvBackend::kv_get(
                &RusqliteKvBackend(tx.conn()),
                openmls_traits::storage::CURRENT_VERSION,
                crate::storage::SCOPE_MESSAGE_SECRETS,
                &group_key,
            )
            .map_err(|error| {
                MLSError::Internal(format!("inspect MessageSecrets storage: {error}"))
            })?
            .ok_or_else(|| MLSError::Internal("inspect MessageSecrets missing".into()))?;
            let mut message_secrets: Value =
                crate::storage::openmls_kv::decode_kv_value(&message_secrets).map_err(|error| {
                    MLSError::Internal(format!("inspect MessageSecrets decode: {error}"))
                })?;
            let secret_tree = message_secrets
                .pointer_mut("/message_secrets/secret_tree")
                .and_then(Value::as_object_mut)
                .ok_or_else(|| MLSError::Internal("inspect SecretTree missing".into()))?;
            let own_index = secret_tree
                .get("own_index")
                .and_then(Value::as_u64)
                .and_then(|index| usize::try_from(index).ok())
                .ok_or_else(|| MLSError::Internal("inspect own leaf index missing".into()))?;
            let peer_ratchets = secret_tree
                .get_mut("application_sender_ratchets")
                .and_then(Value::as_array_mut)
                .ok_or_else(|| {
                    MLSError::Internal("inspect application sender ratchets missing".into())
                })?;
            *peer_ratchets
                .get_mut(own_index)
                .ok_or_else(|| MLSError::Internal("inspect own ratchet out of bounds".into()))? =
                Value::Null;
            let peer_application_ratchets_hash =
                Sha256::digest(serde_json::to_vec(peer_ratchets)?).to_vec();
            let mut members: Vec<String> = group
                .members()
                .filter_map(|m| {
                    std::str::from_utf8(m.credential.serialized_content())
                        .ok()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .collect();
            members.sort();
            members.dedup();
            Ok(Some(crate::planted::SimGroupState {
                group_id: group.group_id().as_slice().to_vec(),
                epoch: group.epoch().as_u64(),
                tree_hash: group.public_group().group_context().tree_hash().to_vec(),
                peer_application_ratchets_hash,
                members,
                has_pending_commit: group.pending_commit().is_some(),
            }))
        })
    }

    // -----------------------------------------------------------------------
    // Phase 2 Scalable MLS Channels: Paginated Roster, Push Modes, Dormant
    // Leaf Cleanup & Invite-Link Denial Auto-Rotation (`Task W2-3`)
    // -----------------------------------------------------------------------

    /// Fetch one snapshot-committed page from `blue.catbird.chat.getConversationRoster`
    /// (`Spec §6.4 #1`).
    pub fn get_conversation_roster_page(
        &self,
        conversation_id: &str,
        cursor: Option<&str>,
        limit: Option<u32>,
        roster_version: Option<i64>,
    ) -> Result<PaginatedRosterPage, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let canonical_dev_id = self.live_device_id()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        self.get_conversation_roster_page_with_signer(
            &cid,
            cursor,
            limit,
            roster_version,
            &canonical_dev_id,
            &signer,
        )
    }

    pub(crate) fn get_conversation_roster_page_with_signer(
        &self,
        cid: &str,
        cursor: Option<&str>,
        limit: Option<u32>,
        roster_version: Option<i64>,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<PaginatedRosterPage, MLSError> {
        let mut owned_params: Vec<(&str, String)> = vec![
            ("actorDeviceId", canonical_dev_id.to_owned()),
            ("conversationId", cid.to_owned()),
        ];
        if let Some(c) = cursor.filter(|s| !s.trim().is_empty()) {
            owned_params.push(("cursor", c.to_owned()));
        }
        if let Some(lim) = limit {
            owned_params.push(("limit", lim.clamp(1, 100).to_string()));
        }
        if let Some(ver) = roster_version {
            owned_params.push(("rosterVersion", ver.to_string()));
        }
        let param_refs: Vec<(&str, &str)> =
            owned_params.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = self.query_signed_chat_ds(
            "blue.catbird.chat.getConversationRoster",
            &param_refs,
            canonical_dev_id,
            signer,
        )?;

        let resp_cid = resp["conversationId"].as_str().unwrap_or(cid).to_owned();
        if resp_cid != cid {
            return Err(MLSError::Cryptography(format!(
                "getConversationRoster conversationId mismatch: expected {cid}, got {resp_cid}"
            )));
        }
        let rv = resp["rosterVersion"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("getConversationRoster missing rosterVersion".into())
        })?;
        let roster_hash = chat_wire::json_bytes(resp.get("rosterHash").ok_or_else(|| {
            MLSError::Cryptography("getConversationRoster missing rosterHash".into())
        })?)?;
        if roster_hash.len() != 32 {
            return Err(MLSError::Cryptography(format!(
                "getConversationRoster rosterHash must be 32 bytes (got {})",
                roster_hash.len()
            )));
        }
        let member_count = resp["memberCount"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let leaf_count = resp["leafCount"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);

        let mut participants = Vec::new();
        for p in resp["participants"].as_array().into_iter().flatten() {
            let user_did = p["userDid"].as_str().ok_or_else(|| {
                MLSError::Cryptography("getConversationRoster participant missing userDid".into())
            })?;
            let role = p["role"].as_str().unwrap_or("member");
            let status = p["status"].as_str().unwrap_or("active");
            let p_leaf_count = p["leafCount"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let prov = p.get("invitationProvenance").filter(|v| v.is_object());
            participants.push(ChannelRosterParticipant {
                user_did: user_did.to_owned(),
                role: role.to_owned(),
                status: status.to_owned(),
                leaf_count: p_leaf_count,
                invitation_transition_id: prov
                    .and_then(|pr| pr["invitationTransitionId"].as_str())
                    .map(str::to_owned),
                invited_by_did: prov
                    .and_then(|pr| pr["invitedByDid"].as_str())
                    .map(str::to_owned),
                invited_by_device_id: prov
                    .and_then(|pr| pr["invitedByDeviceId"].as_str())
                    .map(str::to_owned),
            });
        }

        let mut leaves = Vec::new();
        for leaf in resp["leaves"].as_array().into_iter().flatten() {
            let Some(user_did) = leaf["userDid"].as_str() else {
                continue;
            };
            let Some(device_id) = leaf["deviceId"].as_str() else {
                continue;
            };
            let device_status = leaf
                .get("deviceStatus")
                .or_else(|| leaf.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("active");
            let is_dormant = device_status.eq_ignore_ascii_case("dormant")
                || leaf
                    .get("dormant")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            leaves.push(ChannelRosterLeaf {
                user_did: user_did.to_owned(),
                device_id: device_id.to_owned(),
                leaf_origin: leaf["leafOrigin"].as_str().unwrap_or("member").to_owned(),
                key_id: leaf["keyId"].as_str().unwrap_or_default().to_owned(),
                device_status: device_status.to_owned(),
                is_dormant,
            });
        }

        let next_cursor = resp
            .get("cursor")
            .or_else(|| resp.get("nextCursor"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let now_ms = self.hooks.now_ms();
        let _ = self.db.write_tx(|tx| {
            if member_count > 0 {
                tx.put_account_meta(
                    &channel_scaling::channel_member_count_key(cid),
                    &member_count.to_string(),
                    now_ms,
                )?;
            }
            if leaf_count > 0 {
                tx.put_account_meta(
                    &channel_scaling::channel_leaf_count_key(cid),
                    &leaf_count.to_string(),
                    now_ms,
                )?;
            }
            Ok(())
        });

        Ok(PaginatedRosterPage {
            conversation_id: cid.to_owned(),
            roster_version: rv,
            roster_hash,
            member_count,
            leaf_count,
            participants,
            leaves,
            next_cursor,
        })
    }

    /// Return `true` when `getConversationState`'s `state` payload carries a truncated roster
    /// (`rosterTruncated: true` or `memberCount > participants.len()`), as `mls-ds` emits on
    /// channels with >100 members or >100 active leaves (`Spec §6.4 #1`).
    pub(crate) fn state_roster_is_truncated(state: &Value) -> bool {
        if state.get("rosterTruncated").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        let shown = state
            .get("participants")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        state
            .get("memberCount")
            .and_then(Value::as_u64)
            .is_some_and(|mc| (mc as usize) > shown)
    }

    /// Resolve the full participant list for a `getConversationState` `state` object.
    ///
    /// When `state` is not truncated, returns `state["participants"]` directly. When
    /// `rosterTruncated: true` (channels with >100 members or >100 leaves), paginates
    /// `blue.catbird.chat.getConversationRoster` to completion with `rosterHash` verification so
    /// callers (`leave_conversation`, `fulfill_pending_group_leave_from_state`,
    /// `reset_conversation`) never act on a 1-element `[own]` slice.
    pub(crate) fn state_participants_json_full(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        state: &Value,
    ) -> Result<Vec<Value>, MLSError> {
        if !Self::state_roster_is_truncated(state) {
            return state
                .get("participants")
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| {
                    MLSError::Cryptography("getConversationState missing participants".into())
                });
        }
        let full =
            self.fetch_complete_conversation_roster_with_signer(cid, canonical_dev_id, signer)?;
        let mut participants = full.participants;
        participants.sort_by(|a, b| a.user_did.as_bytes().cmp(b.user_did.as_bytes()));
        participants.dedup_by(|a, b| a.user_did == b.user_did);
        Ok(participants
            .into_iter()
            .map(|p| {
                let mut row = json!({
                    "userDid": p.user_did,
                    "role": p.role,
                    "status": p.status,
                    "leafCount": p.leaf_count,
                });
                if p.status == "pending" {
                    if let (Some(tid), Some(by_did), Some(by_dev)) = (
                        p.invitation_transition_id.as_deref(),
                        p.invited_by_did.as_deref(),
                        p.invited_by_device_id.as_deref(),
                    ) {
                        row["invitationProvenance"] = json!({
                            "invitationTransitionId": tid,
                            "invitedByDid": by_did,
                            "invitedByDeviceId": by_dev,
                        });
                    }
                }
                row
            })
            .collect())
    }

    /// Paginate `blue.catbird.chat.getConversationRoster` to completion with automatic
    /// `409 SnapshotChanged` restart and canonical 32-byte `rosterHash` verification (`Spec §6.4 #1`).
    pub fn fetch_complete_conversation_roster(
        &self,
        conversation_id: &str,
    ) -> Result<PaginatedRosterPage, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let canonical_dev_id = self.live_device_id()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        self.fetch_complete_conversation_roster_with_signer(&cid, &canonical_dev_id, &signer)
    }

    pub(crate) fn fetch_complete_conversation_roster_with_signer(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<PaginatedRosterPage, MLSError> {
        use subtle::ConstantTimeEq as _;

        for _restart in 0..channel_scaling::MAX_ROSTER_SNAPSHOT_RESTARTS {
            let mut cursor: Option<String> = None;
            let mut pinned_version: Option<i64> = None;
            let mut expected_hash: Option<Vec<u8>> = None;
            let mut member_count: u32 = 0;
            let mut leaf_count: u32 = 0;
            let mut all_participants = Vec::new();
            let mut all_leaves = Vec::new();
            let mut restarted = false;

            for _page_idx in 0..channel_scaling::MAX_ROSTER_PAGES {
                let page = match self.get_conversation_roster_page_with_signer(
                    cid,
                    cursor.as_deref(),
                    Some(100),
                    pinned_version,
                    canonical_dev_id,
                    signer,
                ) {
                    Ok(p) => p,
                    Err(MLSError::InvalidState(code)) if code == "SnapshotChanged" => {
                        restarted = true;
                        break;
                    }
                    Err(e) => return Err(e),
                };

                if let Some(prev_ver) = pinned_version {
                    if page.roster_version != prev_ver {
                        return Err(MLSError::Cryptography(format!(
                            "getConversationRoster changed rosterVersion mid-pagination ({prev_ver} -> {}) without 409 SnapshotChanged",
                            page.roster_version
                        )));
                    }
                } else {
                    pinned_version = Some(page.roster_version);
                }
                if let Some(ref prev_hash) = expected_hash {
                    if prev_hash.as_slice().ct_eq(&page.roster_hash).unwrap_u8() != 1 {
                        return Err(MLSError::Cryptography(
                            "getConversationRoster rosterHash changed mid-pagination".into(),
                        ));
                    }
                } else {
                    expected_hash = Some(page.roster_hash.clone());
                }

                member_count = member_count.max(page.member_count);
                leaf_count = leaf_count.max(page.leaf_count);
                all_participants.extend(page.participants);
                all_leaves.extend(page.leaves);

                match page.next_cursor {
                    Some(next) => {
                        if cursor.as_deref() == Some(next.as_str()) {
                            return Err(MLSError::Cryptography(
                                "getConversationRoster pagination cursor did not advance".into(),
                            ));
                        }
                        cursor = Some(next);
                    }
                    None => {
                        let expected_hash_bytes = expected_hash.ok_or_else(|| {
                            MLSError::Cryptography("getConversationRoster missing hash".into())
                        })?;
                        let computed =
                            channel_scaling::compute_canonical_roster_hash(&all_participants)?;
                        if expected_hash_bytes.as_slice().ct_eq(&computed).unwrap_u8() != 1 {
                            return Err(MLSError::Cryptography(
                                "O8: getConversationRoster pages do not match declared rosterHash"
                                    .into(),
                            ));
                        }
                        return Ok(PaginatedRosterPage {
                            conversation_id: cid.to_owned(),
                            roster_version: pinned_version.unwrap_or(0),
                            roster_hash: expected_hash_bytes,
                            member_count: member_count.max(all_participants.len() as u32),
                            leaf_count: leaf_count.max(all_leaves.len() as u32),
                            participants: all_participants,
                            leaves: all_leaves,
                            next_cursor: None,
                        });
                    }
                }
            }

            if !restarted {
                return Err(MLSError::Cryptography(
                    "getConversationRoster exceeded maximum page cap".into(),
                ));
            }
        }

        Err(MLSError::InvalidState(
            "SnapshotChanged: roster kept changing across maximum restarts".into(),
        ))
    }

    /// Mint a service-auth JWT from this account's PDS targeting `home_ds_did` for `lxm`.
    pub(crate) fn mint_ds_service_auth_jwt(&self, lxm: &str) -> Result<String, MLSError> {
        let aud = chat_wire::bare_sequencer_did(&self.config.home_ds_did);
        let url = format!(
            "{}/xrpc/com.atproto.server.getServiceAuth?aud={}&lxm={}",
            self.pds_base(),
            chat_wire::urlencode_form_component(aud),
            chat_wire::urlencode_form_component(lxm),
        );
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".to_owned(),
            url: url.clone(),
            headers: vec![PlatformHttpHeader {
                name: "accept".to_owned(),
                value: "application/json".to_owned(),
            }],
            body: None,
        })?;
        if resp.status >= 400 {
            return Err(chat_response_error(format_args!("GET {url}"), &resp));
        }
        let parsed: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse getServiceAuth JSON: {e}")))?;
        parsed["token"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| MLSError::Internal("getServiceAuth response missing token".into()))
    }

    /// Return the effective per-channel push notification mode (`all | mentions | muted`),
    /// defaulting to `mentions` when the channel has `> 50` members (`Spec §6.5`, `OQ-7`).
    pub fn get_channel_notification_mode(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelNotificationMode, MLSError> {
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        self.db.read_tx(|tx| {
            if let Some(raw) =
                tx.get_account_meta(&channel_scaling::channel_notification_mode_key(&cid))?
            {
                return ChannelNotificationMode::from_wire_str(&raw);
            }
            let member_count = tx
                .get_account_meta(&channel_scaling::channel_member_count_key(&cid))?
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or_else(|| {
                    tx.get_account_meta(&chat_wire::conversation_roster_key(&cid))
                        .ok()
                        .flatten()
                        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                        .and_then(|v| v.as_object().map(|m| m.len() as u32))
                        .unwrap_or(0)
                });
            Ok(ChannelNotificationMode::default_for_channel_member_count(
                member_count,
            ))
        })
    }

    /// Update this device's push notification mode for a channel (`all | mentions | muted`),
    /// persisting locally and calling `POST /xrpc/blue.catbird.chat.setConversationPushLevel`
    /// when this device is enrolled (`Spec §6.5`, `7A`).
    pub fn set_channel_notification_mode(
        &self,
        conversation_id: &str,
        mode: ChannelNotificationMode,
    ) -> Result<ChannelNotificationMode, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let is_enrolled = self
            .db
            .read_tx(|tx| Ok(tx.get_account_meta("enrolled_signer_json")?.is_some()))?;
        if is_enrolled {
            const NSID: &str = "blue.catbird.chat.setConversationPushLevel";
            let device_id = self.live_device_id()?;
            let jwt = self.mint_ds_service_auth_jwt(NSID)?;
            let url = format!("{}/xrpc/{NSID}", self.ds_base());
            let body = serde_json::to_vec(&json!({
                "conversationId": cid,
                "deviceId": device_id,
                "level": mode.as_wire_str(),
            }))
            .map_err(|e| MLSError::Internal(format!("encode setConversationPushLevel: {e}")))?;
            let resp = self.transport.execute_http(PlatformHttpRequest {
                method: "POST".to_owned(),
                url: url.clone(),
                headers: vec![
                    PlatformHttpHeader {
                        name: "authorization".to_owned(),
                        value: format!("Bearer {jwt}"),
                    },
                    PlatformHttpHeader {
                        name: "content-type".to_owned(),
                        value: "application/json".to_owned(),
                    },
                ],
                body: Some(body),
            })?;
            if resp.status >= 400 {
                return Err(chat_response_error(format_args!("POST {url}"), &resp));
            }
        }
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            tx.put_account_meta(
                &channel_scaling::channel_notification_mode_key(&cid),
                mode.as_wire_str(),
                now_ms,
            )
        })?;
        Ok(mode)
    }

    /// Fetch this device's push notification mode from `GET /xrpc/blue.catbird.chat.getConversationPushLevel`
    /// and cache it locally (`Spec §6.5`).
    pub fn fetch_channel_notification_mode(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelNotificationMode, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        const NSID: &str = "blue.catbird.chat.getConversationPushLevel";
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let device_id = self.live_device_id()?;
        let jwt = self.mint_ds_service_auth_jwt(NSID)?;
        let url = format!(
            "{}/xrpc/{NSID}?conversationId={}&deviceId={}",
            self.ds_base(),
            chat_wire::urlencode_form_component(&cid),
            chat_wire::urlencode_form_component(&device_id),
        );
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".to_owned(),
            url: url.clone(),
            headers: vec![
                PlatformHttpHeader {
                    name: "authorization".to_owned(),
                    value: format!("Bearer {jwt}"),
                },
                PlatformHttpHeader {
                    name: "accept".to_owned(),
                    value: "application/json".to_owned(),
                },
            ],
            body: None,
        })?;
        if resp.status >= 400 {
            return Err(chat_response_error(format_args!("GET {url}"), &resp));
        }
        let parsed: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse getConversationPushLevel: {e}")))?;
        let mode = parsed["level"]
            .as_str()
            .ok_or_else(|| MLSError::Internal("getConversationPushLevel missing level".into()))
            .and_then(ChannelNotificationMode::from_wire_str)?;
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            tx.put_account_meta(
                &channel_scaling::channel_notification_mode_key(&cid),
                mode.as_wire_str(),
                now_ms,
            )
        })?;
        Ok(mode)
    }

    /// Return all server-marked 60-day dormant leaves (`deviceStatus == "dormant"`) in a channel
    /// from paginated `getConversationRoster` (`Spec §6.4 #2`, `OQ-6`).
    pub fn list_dormant_channel_leaves(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<ChannelRosterLeaf>, MLSError> {
        let roster = self.fetch_complete_conversation_roster(conversation_id)?;
        Ok(roster
            .leaves
            .into_iter()
            .filter(|l| l.is_dormant || l.device_status.eq_ignore_ascii_case("dormant"))
            .collect())
    }

    /// Remove up to `max_removals` (clamped `1..=64`) 60-day dormant leaves from a channel in one
    /// `signedBatchMembershipFulfillment` Commit without removing any logical participant (`Spec §6.4 #2`).
    pub fn cleanup_dormant_channel_leaves(
        &self,
        conversation_id: &str,
        max_removals: u32,
    ) -> Result<u32, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let canonical_dev_id = self.live_device_id()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let roster =
            self.fetch_complete_conversation_roster_with_signer(&cid, &canonical_dev_id, &signer)?;
        let targets = channel_scaling::select_dormant_leaves_for_batch_cleanup(
            &roster.leaves,
            &self.normalized_did,
            &canonical_dev_id,
            max_removals as usize,
        );
        if targets.is_empty() {
            return Ok(0);
        }
        self.submit_batch_leaf_removals_only(&cid, &canonical_dev_id, &signer, auth_gen, &targets)
    }

    /// Submit a `signedBatchMembershipFulfillment` Commit removing specific device leaves only
    /// (`participantChanges: []`, zero Adds, no `welcomeBundle`), used by 60-day dormant-leaf cleanup.
    pub(crate) fn submit_batch_leaf_removals_only(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        targets: &[(String, String)],
    ) -> Result<u32, MLSError> {
        if targets.is_empty() {
            return Ok(0);
        }
        let convo_uuid = uuid_v4(cid, "conversation_id")?;
        let convo = self
            .db
            .read_tx(|tx| tx.get_conversation(cid))?
            .ok_or_else(|| MLSError::group_not_found(cid))?;
        let prior_coords = self.load_or_build_conversation_coords(cid)?;
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior_coords["epoch"].as_u64().unwrap_or(0);
        let prior_gen = prior_coords["generation"].as_i64().unwrap_or(0);
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;

        let target_set: BTreeSet<(String, String)> = targets.iter().cloned().collect();
        let transition_uuid = self.hooks.uuid_v4();
        let transition_id = transition_uuid.to_string();
        let now_ms = self.hooks.now_ms();

        let built = self.db.read_tx(|tx| {
            let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
            let out = {
                let storage = OpenMlsKvStorage::new(&overlay);
                let provider = self.hooks.openmls_provider(storage);
                let mut group =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                        .ok_or_else(|| MLSError::group_not_found(cid))?;
                let mut matched: Vec<(String, String, LeafNodeIndex)> = Vec::new();
                for member in group.members() {
                    if let Ok((did, dev)) = chat_wire::parse_scoped_credential_did_device(
                        member.credential.serialized_content(),
                    ) {
                        if (did != self.normalized_did || dev != canonical_dev_id)
                            && target_set.contains(&(did.clone(), dev.clone()))
                        {
                            matched.push((did, dev, member.index));
                        }
                    }
                }
                if matched.is_empty() {
                    return Ok(None);
                }
                matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                let target_indices: Vec<LeafNodeIndex> = matched.iter().map(|m| m.2).collect();
                let removed_leaf_entries: Vec<Value> = matched
                    .iter()
                    .map(|(did, dev, _)| {
                        json!({
                            "$type": "blue.catbird.chat.defs#removeLeaf",
                            "userDid": did,
                            "deviceId": dev,
                        })
                    })
                    .collect();
                let metadata_carry = self.metadata_snapshot_plaintext_for_carry_forward(
                    tx,
                    cid,
                    &convo.group_id,
                    &mut group,
                    &provider,
                )?;
                let aad_prior = chat_wire::build_aad_prior_coordinate(
                    &convo_uuid,
                    &convo.group_id,
                    prior_gen,
                    prior_sv,
                    prior_epoch as i64,
                    &prior_gch,
                    &prior_ctag,
                );
                let commit_aad_val = json!({
                    "protocolVersion": "1",
                    "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                    "generation": prior_gen,
                    "transitionId": STANDARD.encode(transition_uuid.as_bytes()),
                    "prior": aad_prior,
                });
                let commit_aad_bytes =
                    canonical_commit_aad_bytes(&commit_aad_val).map_err(|e| {
                        MLSError::Cryptography(format!("canonical_commit_aad_bytes: {e}"))
                    })?;
                group.set_aad(commit_aad_bytes);
                let commit_bytes = group
                    .remove_members(&provider, signer, &target_indices)
                    .map_err(|e| MLSError::Cryptography(format!("batch remove_members: {e:?}")))?
                    .0
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize commit: {e:?}")))?;
                group
                    .merge_pending_commit(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("merge_pending_commit: {e:?}")))?;
                group.set_aad(Vec::new());
                let next_epoch = group.epoch().as_u64();
                let (next_gch, next_ctag) =
                    chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
                let carried_snap = self.reencrypt_metadata_snapshot_for_epoch(
                    metadata_carry,
                    &mut group,
                    &provider,
                    &convo.group_id,
                    &convo_uuid,
                    prior_gen,
                    next_epoch,
                    &next_gch,
                    &next_ctag,
                )?;
                (
                    commit_aad_val,
                    commit_bytes,
                    removed_leaf_entries,
                    matched.len() as u32,
                    next_epoch,
                    next_gch,
                    next_ctag,
                    carried_snap,
                )
            };
            Ok(Some((out, overlay.into_batch())))
        })?;

        let Some((
            (
                commit_aad_val,
                commit_bytes,
                removed_leaves,
                removed_count,
                next_epoch,
                next_gch,
                next_ctag,
                carried_snap,
            ),
            kv_batch,
        )) = built
        else {
            return Ok(0);
        };

        let next_coords = json!({
            "conversationId": cid,
            "generation": prior_gen,
            "stateVersion": prior_sv + 1,
            "groupId": { "$bytes": STANDARD.encode(&convo.group_id) },
            "epoch": next_epoch,
            "groupContextHash": { "$bytes": STANDARD.encode(next_gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(&next_ctag) },
            "lifecycle": "active",
        });
        let commit_sha256: [u8; 32] = Sha256::digest(&commit_bytes).into();
        let removed_any_revoked = {
            let removed_dids: BTreeSet<&str> = removed_leaves
                .iter()
                .filter_map(|l| l["userDid"].as_str())
                .collect();
            // An unreadable device log must not read as "nobody was revoked": that would leave a
            // revoked device's era key in use. Nothing is persisted yet, so the add is retried.
            let retired = self.retired_device_keys(removed_dids)?;
            removed_leaves.iter().any(|l| {
                l["userDid"]
                    .as_str()
                    .zip(l["deviceId"].as_str())
                    .is_some_and(|(u, d)| retired.holds(u, d))
            })
        };
        let mut body = json!({
            "$type": "blue.catbird.chat.defs#batchMembershipFulfillmentBody",
            "signatureDomain": "CATBIRD-CHAT-BATCH-MEMBERSHIP-FULFILL\0",
            "transitionId": transition_id,
            "idempotencyKey": transition_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "signedAt": self.hooks.now_rfc3339_millis(),
            "prior": prior_coords,
            "next": next_coords,
            "aad": commit_aad_val,
            "manifest": {
                "participantChanges": [],
                "leafChanges": removed_leaves,
            },
            "commit": {
                "framing": "mlsMessage",
                "contentType": "publicMessageCommit",
                "bytes": { "$bytes": STANDARD.encode(&commit_bytes) },
                "sha256": STANDARD.encode(commit_sha256),
            },
            "metadataSnapshot": carried_snap,
        });
        if removed_any_revoked {
            body["eraRoll"] = json!(true);
        }
        let kv_batch = self.persist_pending_commit_transition(PendingCommitTransition {
            conversation_id: cid.to_owned(),
            transition_id: transition_id.clone(),
            commit_sha256,
            prior: prior_coords.clone(),
            next: next_coords.clone(),
            kv_batch,
            removed_participant_did: None,
        })?;
        let (resp_val, sent) = match self.submit_own_control(
            canonical_dev_id,
            auth_gen,
            CanonicalOperation::SubmitTransition,
            &body,
            signer,
        ) {
            Ok(answered) => answered,
            Err(e) if e.is_stale_coordinates() => {
                self.db
                    .write_tx(|tx| tx.delete_pending_op("commit_transition", &transition_id))?;
                return Ok(0);
            }
            Err(e) => return Err(e),
        };
        let auth_seq = verify_own_answer(
            &resp_val,
            &sent,
            cid,
            BATCH_MEMBERSHIP_FULFILLMENT_ENTRY_KIND,
        )?;
        let coords_str = serde_json::to_string(&next_coords)?;
        let snap_str = serde_json::to_string(&carried_snap)?;
        self.db.write_tx(|tx| {
            let current = tx.get_conversation(cid)?;
            if let Some(c) = &current {
                // Behind unseen entries, or already applied by a sync: change nothing here.
                if auth_seq != c.last_seq.saturating_add(1) {
                    return Ok(());
                }
            }
            kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
            self.evict_cached_group(&convo.group_id);
            if let Some(mut c) = current {
                if (next_epoch as i64) > c.epoch {
                    let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                    let provider = self.hooks.openmls_provider(storage);
                    if let Some(group) =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    {
                        super::send_counter::advance_send_counter_epoch_chain(
                            tx,
                            cid,
                            c.generation,
                            c.epoch,
                            next_epoch as i64,
                            &super::send_counter::group_leaf_devices(&group),
                            now_ms,
                        )?;
                        let live_leaves: Vec<(String, String, Vec<u8>)> = group
                            .members()
                            .filter_map(|m| {
                                crate::push::root_did_from_credential_bytes(
                                    m.credential.serialized_content(),
                                )
                                .ok()
                                .map(|(d, dev)| (d, dev, m.signature_key))
                            })
                            .collect();
                        let d1_key = channel_scaling::channel_d1_state_key(cid);
                        let mut d1_state: channel_scaling::ChannelD1VerificationState = tx
                            .get_account_meta(&d1_key)?
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or_default();
                        d1_state.sync_with_live_leaves(&live_leaves, now_ms);
                        tx.put_account_meta(&d1_key, &serde_json::to_string(&d1_state)?, now_ms)?;
                        #[cfg(feature = "labyrinth")]
                        if tx
                            .get_account_meta(&format!("conversation_kind:{cid}"))?
                            .as_deref()
                            == Some("channel")
                        {
                            let factors = super::channel_archive::extract_commit_era_factors(
                                SignedMutationKind::BatchMembershipFulfillment,
                                &body,
                                false,
                            );
                            let _ = super::channel_archive::apply_channel_commit_era_tx(
                                tx,
                                &group,
                                &provider,
                                cid,
                                c.generation.max(0) as u64,
                                &factors,
                                &self.normalized_did,
                                now_ms,
                            )?;
                        }
                        tx.put_account_meta(
                            &channel_scaling::channel_leaf_count_key(cid),
                            &live_leaves.len().to_string(),
                            now_ms,
                        )?;
                    }
                }
                c.epoch = next_epoch as i64;
                c.last_seq = auth_seq;
                c.updated_at_ms = now_ms;
                tx.upsert_conversation(&c)?;
            }
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &coords_str, now_ms)?;
            tx.put_account_meta(&format!("metadata_snapshot_json:{cid}"), &snap_str, now_ms)?;
            Self::prune_pending_commit_transitions(tx, cid, prior_gen, next_epoch as i64, false)?;
            tx.put_account_meta(
                &channel_scaling::channel_own_sent_since_update_key(cid),
                "0",
                now_ms,
            )?;
            tx.put_account_meta(
                &channel_scaling::channel_last_path_update_ms_key(cid),
                &now_ms.to_string(),
                now_ms,
            )?;
            tx.delete_account_meta(&channel_scaling::channel_join_self_update_due_key(
                cid, prior_gen,
            ))?;
            tx.delete_account_meta(&channel_scaling::channel_committer_spread_ready_key(
                cid,
                prior_epoch,
            ))?;
            Ok(())
        })?;
        Ok(removed_count)
    }

    /// Auto-rotate any active channel invite link whose `denied_did_hashes_after_created_seq`
    /// list has reached `>= 100` entries (`Spec §6.2 #2`).
    pub fn auto_rotate_channel_invite_links_if_needed(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<InviteLinkInfo>, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let links_to_rotate = self.db.read_tx(|tx| {
            if tx
                .get_account_meta(&format!("conversation_kind:{cid}"))?
                .as_deref()
                != Some("channel")
            {
                return Ok(Vec::new());
            }
            let table = super::live_sync::stored_invite_links(tx, &cid)?;
            Ok(table.links_needing_denial_auto_rotation())
        })?;
        let mut rotated = Vec::with_capacity(links_to_rotate.len());
        for link in links_to_rotate {
            let replacement = self.create_invite_link(CreateInviteLinkInput {
                conversation_id: cid.clone(),
                mode: link.mode.into(),
                allowed_dids: link.allowed_dids,
                max_uses: link.max_uses.and_then(|v| u32::try_from(v).ok()),
                expires_at: link.expires_at,
                replace_invite_link_id: Some(link.invite_link_id),
                preview_title: None,
                preview_description: None,
                inviter_handle: None,
            })?;
            rotated.push(replacement);
        }
        Ok(rotated)
    }
}

#[cfg(test)]
mod verification_boundary_tests {
    use super::*;
    use crate::client::{CatbirdMlsClientConfig, PlatformKeyStore, PlatformTransport};
    use openmls_traits::types::SignatureScheme;
    use std::sync::Arc;

    #[test]
    fn verify_own_answer_rejects_kind_conversation_and_request_mismatches_independently() {
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("ed25519 signer");
        let cid = "00000000-0000-4000-8000-00000000c401";
        let dev = "00000000-0000-4000-8000-00000000d401";
        let op_id = "00000000-0000-4000-8000-00000000e401";
        let did = "did:plc:abcdefghijklmnopqrstuvwx";
        let key_id = derive_key_id(signer.public());
        let next = json!({
            "conversationId": cid,
            "generation": 0,
            "stateVersion": 0,
            "groupId": { "$bytes": STANDARD.encode([0x11u8; 32]) },
            "epoch": 0,
            "groupContextHash": { "$bytes": STANDARD.encode([0x22u8; 32]) },
            "confirmationTag": { "$bytes": STANDARD.encode([0x33u8; 32]) },
            "lifecycle": "active",
        });
        let body = json!({
            "$type": "blue.catbird.chat.defs#creationBody",
            "signatureDomain": "CATBIRD-CHAT-CREATE\0",
            "conversationId": cid,
            "transitionId": op_id,
            "conversationKind": "group",
            "absence": true,
            "actorDid": did,
            "actorDeviceId": dev,
            "authGeneration": 1,
            "idempotencyKey": op_id,
            "keyId": key_id,
            "signedAt": "2026-11-13T00:00:00.000Z",
            "next": next,
            "manifest": {
                "actorLeaf": {
                    "userDid": did,
                    "deviceId": dev,
                    "leafOrigin": "genesis",
                },
                "participants": [{
                    "userDid": did,
                    "status": "active",
                    "role": "admin",
                }],
            },
            "genesisGroupInfo": {
                "framing": "mlsMessage",
                "contentType": "groupInfo",
                "bytes": { "$bytes": STANDARD.encode([0x44u8; 16]) },
                "sha256": STANDARD.encode(Sha256::digest([0x44u8; 16])),
            },
            "metadataSnapshot": {
                "coordinate": {
                    "conversationId": { "$bytes": STANDARD.encode(uuid::Uuid::parse_str(cid).unwrap().as_bytes()) },
                    "generation": 0,
                    "groupId": { "$bytes": STANDARD.encode([0x11u8; 32]) },
                    "epoch": 0,
                    "groupContextHash": { "$bytes": STANDARD.encode([0x22u8; 32]) },
                    "confirmationTag": { "$bytes": STANDARD.encode([0x33u8; 32]) },
                },
                "originTransitionId": op_id,
                "metadataVersion": 1,
                "nonce": { "$bytes": STANDARD.encode([0x55u8; 12]) },
                "ciphertext": { "$bytes": STANDARD.encode([0x66u8; 32]) },
                "ciphertextSha256": STANDARD.encode(Sha256::digest([0x66u8; 32])),
                "ciphertextSize": 32,
                "authorProof": {
                    "authorDid": did,
                    "authorDeviceId": dev,
                    "authorKeyId": key_id,
                    "signaturePublicKey": { "$bytes": STANDARD.encode(signer.public()) },
                    "authGenerationAtOrigin": 1,
                    "originTransitionId": op_id,
                    "originSeq": 1,
                    "roleAtOrigin": "admin",
                    "deviceStatusAtOrigin": "active",
                },
            },
        });
        let prepared = chat_wire::sign_clean_chat_mutation(
            did,
            dev,
            Some(1),
            CanonicalOperation::CreateConversation,
            &body,
            &signer,
        )
        .expect("sign creation");
        let submitted: Value =
            serde_json::from_slice(&prepared.body.expect("request bytes")).expect("json");
        let signed = &submitted["signedRequest"];
        let valid_answer = json!({
            "result": {
                "coordinates": next,
                "entry": {
                    "$type": CREATION_ENTRY_KIND,
                    "conversationId": cid,
                    "seq": 1,
                    "signedRequest": signed,
                }
            }
        });
        assert_eq!(
            verify_own_answer(&valid_answer, signed, cid, CREATION_ENTRY_KIND).expect("exact"),
            1
        );

        let mut wrong_kind = valid_answer.clone();
        wrong_kind["result"]["entry"]["$type"] =
            json!("blue.catbird.chat.defs#participantAcceptanceEntry");
        assert!(
            verify_own_answer(&wrong_kind, signed, cid, CREATION_ENTRY_KIND).is_err(),
            "mismatched entry $type alone must fail verify_own_answer"
        );

        let mut wrong_convo = valid_answer.clone();
        wrong_convo["result"]["entry"]["conversationId"] =
            json!("00000000-0000-4000-8000-00000000c499");
        assert!(
            verify_own_answer(&wrong_convo, signed, cid, CREATION_ENTRY_KIND).is_err(),
            "mismatched entry conversationId alone must fail verify_own_answer"
        );

        let mut other_body = body.clone();
        other_body["signedAt"] = json!("2026-11-13T00:00:01.000Z");
        let other_prepared = chat_wire::sign_clean_chat_mutation(
            did,
            dev,
            Some(1),
            CanonicalOperation::CreateConversation,
            &other_body,
            &signer,
        )
        .expect("sign other creation");
        let other_submitted: Value =
            serde_json::from_slice(&other_prepared.body.expect("other bytes")).expect("json");
        let mut wrong_request = valid_answer;
        wrong_request["result"]["entry"]["signedRequest"] =
            other_submitted["signedRequest"].clone();
        assert!(
            verify_own_answer(&wrong_request, signed, cid, CREATION_ENTRY_KIND).is_err(),
            "mismatched signedRequest alone must fail verify_own_answer"
        );
    }

    #[test]
    fn did_web_url_refuses_loopback_and_plc_resolution_uses_plc_directory_authority() {
        use std::sync::Mutex;

        // 1. The shared builder refuses loopback, IP literals and lookalike local names, and
        //    never downgrades to plaintext HTTP.
        use crate::client::did_url::did_document_url;
        for loopback in [
            "did:web:localhost%3A8080",
            "did:web:127.0.0.1%3A9000",
            "did:web:localhost",
            "did:web:127.0.0.1",
        ] {
            assert!(did_document_url(loopback).is_err(), "{loopback}");
        }
        assert_eq!(
            did_document_url("did:web:127.0.0.1.attacker.example").as_deref(),
            Ok("https://127.0.0.1.attacker.example/.well-known/did.json")
        );
        assert!(did_document_url("did:web:localhost.attacker.example").is_err());
        assert!(did_document_url("did:plc:short").is_err());

        // 2. `resolve_did_document` for `did:plc:*` queries `https://plc.directory/{did}` directly
        //    and ignores any forged response from own PDS `resolveDid`.
        struct MockKeyStore;
        impl PlatformKeyStore for MockKeyStore {
            fn load_or_create_db_key(&self, _: String) -> Result<Vec<u8>, MLSError> {
                Ok(vec![0x33u8; 32])
            }
            fn store_signature_keypair(&self, _: String, _: Vec<u8>) -> Result<(), MLSError> {
                Ok(())
            }
            fn load_signature_keypair(&self, _: String) -> Result<Option<Vec<u8>>, MLSError> {
                Ok(None)
            }
            fn delete_account_keys(&self, _: String) -> Result<(), MLSError> {
                Ok(())
            }
            fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
                Ok(None)
            }
            fn store_cached_chat_dpop_token(
                &self,
                _: String,
                _: String,
                _: i64,
            ) -> Result<(), MLSError> {
                Ok(())
            }
        }
        struct RecordingTransport {
            urls: Mutex<Vec<String>>,
            mismatched_id: bool,
        }
        impl PlatformTransport for RecordingTransport {
            fn execute_http(
                &self,
                request: PlatformHttpRequest,
            ) -> Result<PlatformHttpResponse, MLSError> {
                self.urls.lock().unwrap().push(request.url.clone());
                if request
                    .url
                    .contains("/xrpc/com.atproto.identity.resolveDid")
                {
                    // Poisoned own-PDS answer that must never be trusted for `did:plc:*`.
                    return Ok(PlatformHttpResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: serde_json::to_vec(&json!({
                            "didDoc": {
                                "id": "did:plc:targetpeer22222222222222",
                                "service": [{
                                    "id": "#atproto_pds",
                                    "type": "AtprotoPersonalDataServer",
                                    "serviceEndpoint": "https://forged.attacker.example"
                                }]
                            }
                        }))
                        .unwrap(),
                    });
                }
                if let Some(did) = request.url.strip_prefix("https://plc.directory/") {
                    let doc_id = if self.mismatched_id {
                        "did:plc:wrongidentity33333333333"
                    } else {
                        did
                    };
                    return Ok(PlatformHttpResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: serde_json::to_vec(&json!({
                            "id": doc_id,
                            "service": [{
                                "id": "#atproto_pds",
                                "type": "AtprotoPersonalDataServer",
                                "serviceEndpoint": "https://authoritative.pds.example"
                            }]
                        }))
                        .unwrap(),
                    });
                }
                Ok(PlatformHttpResponse {
                    status: 404,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                })
            }
            fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let transport = Arc::new(RecordingTransport {
            urls: Mutex::new(Vec::new()),
            mismatched_id: false,
        });
        let client = CatbirdMlsClient::open(
            CatbirdMlsClientConfig {
                storage_root: dir.path().to_string_lossy().into_owned(),
                account_did: "did:plc:ownaccount22222222222222".to_string(),
                device_id: "00000000-0000-4000-8000-00000000d777".to_string(),
                home_ds_did: "did:web:ds.catbird.test".to_string(),
                home_ds_endpoint: "https://ds.catbird.test".to_string(),
                pds_endpoint: "https://own.pds.example".to_string(),
            },
            Arc::new(MockKeyStore),
            transport.clone(),
            None,
        )
        .unwrap();

        let target = "did:plc:targetpeer22222222222222";
        let doc_bytes = client
            .resolve_did_document(target)
            .unwrap()
            .expect("plc doc");
        let ep = chat_wire::extract_pds_endpoint_from_did_doc(&doc_bytes, target).unwrap();
        assert_eq!(ep, "https://authoritative.pds.example");
        let urls = transport.urls.lock().unwrap().clone();
        assert_eq!(urls, vec![format!("https://plc.directory/{target}")]);

        // Mismatched DID document `id` fails closed with `Cryptography`.
        let dir2 = tempfile::tempdir().unwrap();
        let bad_client = CatbirdMlsClient::open(
            CatbirdMlsClientConfig {
                storage_root: dir2.path().to_string_lossy().into_owned(),
                account_did: "did:plc:ownaccount22222222222222".to_string(),
                device_id: "00000000-0000-4000-8000-00000000d778".to_string(),
                home_ds_did: "did:web:ds.catbird.test".to_string(),
                home_ds_endpoint: "https://ds.catbird.test".to_string(),
                pds_endpoint: "https://own.pds.example".to_string(),
            },
            Arc::new(MockKeyStore),
            Arc::new(RecordingTransport {
                urls: Mutex::new(Vec::new()),
                mismatched_id: true,
            }),
            None,
        )
        .unwrap();
        assert!(matches!(
            bad_client.resolve_did_document(target),
            Err(MLSError::Cryptography(_))
        ));
    }
}

#[cfg(test)]
#[path = "live_plane_unit_tests.rs"]
mod live_plane_unit_tests;
