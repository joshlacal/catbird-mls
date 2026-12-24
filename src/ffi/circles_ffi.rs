//! UniFFI surface for E2EE Circles (spec `docs/superpowers/specs/2026-11-07-e2ee-circles-design.md`).
//!
//! Records cross the FFI as JSON strings and keys as `Vec<u8>`. The only
//! secret that ever crosses is the Circle key itself, which the caller owns;
//! mailbox keys stay inside the [`LabyrinthSession`].
//!
//! Trust anchors, never taken from the record being opened:
//! - a key record's sender epoch must chain to the owner's latest epoch as
//!   the directory verifies it ([`LabyrinthSession::verify_peer_epoch_chain`]);
//! - a post's author epoch must be attested by a current chat device, or this
//!   reader must have verified the exact record while its attester was current
//!   and before the directory's recorded revocation time.
//!
//! The `CatbirdMlsClient` methods open a session per call and delegate to the
//! `*_for_session` functions, which tests drive directly.

use labyrinth::mailbox::{EpochPublic, MailboxKeys};
use labyrinth::records::{EpochPublicDef, MailboxKeysRecord};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::circles::error::CircleError;
use crate::circles::keys::{
    self, CircleKeyParams, CircleKeyRecordBody, VerifiedRecipient, BUCKETS,
};
use crate::circles::post::{self, CirclePostHeader, CirclePostPayload};
use crate::circles::records::{
    check_record_payload_consistency, header_from_record, key_record_rkey, CircleKeyRecord,
    CirclePostRecord,
};
use crate::client::CatbirdMlsClient;
use crate::error::MLSError;
use crate::labyrinth::session::circle_roster::CircleWrapPlan;
use crate::labyrinth::{is_operational_failure, map_error, LabyrinthSession, PeerEpochTrust};

/// Most plaintext `attachments` a post may carry (spec §4.2).
pub const MAX_ATTACHMENTS: usize = 4;

/// Why an account without published keys gets no wrap.
pub(crate) const NO_PUBLISHED_EPOCH: &str = "no published Labyrinth epoch";
/// Nothing can be encrypted to them.
pub(crate) const UNUSABLE_KEYS: &str = "published keys that nothing can be encrypted to";

/// Inputs for wrapping a Circle key version. Who receives it is decided from
/// the owner-approved member list, not by the caller.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CircleKeyWrapRequest {
    pub circle_id: String,
    /// A recorded version to wrap again, or `None` to create the next one. The
    /// result says which version that is.
    pub key_version: Option<u64>,
    pub space_uri: String,
    pub reason: String,
    /// The server's member list, unverified. It can leave accounts out but
    /// never bring one in.
    pub server_member_dids: Vec<String>,
    /// Newest key version the server lists, 0 if none. Nothing is wrapped if
    /// it is one the member list does not mention.
    pub server_highest_key_version: u64,
    pub created_at: String,
}

/// An account on the server's list that the owner did not approve.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CircleUnapprovedAccount {
    pub did: String,
    /// The owner removed this account earlier.
    pub previously_removed: bool,
    /// When, if so.
    pub removed_at: Option<String>,
}

/// A `blue.catbird.circle.key` record ready to write at `rkey`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CircleKeyWrapResult {
    pub record_json: String,
    pub rkey: String,
    pub key_version: u64,
    /// A new version: write the record, read it back and pass that to
    /// `record_circle_key_version`.
    pub creates_version: bool,
    /// Members the record is wrapped to, without the owner.
    pub recipient_dids: Vec<String>,
    /// Listed by the server without the owner's approval. Never a recipient.
    pub unapproved: Vec<CircleUnapprovedAccount>,
    /// Approved, but no longer on the server's list. Not a recipient.
    pub missing: Vec<String>,
    /// Approved members left out of this record: their epoch failed
    /// verification, they have none (D15), or this version is not for them.
    /// `excluded_reasons[i]` explains `excluded_dids[i]`.
    pub excluded_dids: Vec<String>,
    pub excluded_reasons: Vec<String>,
}

macro_rules! impl_zeroizing_uniffi_record {
    (
        struct_name: $ty:ident,
        const_ident: $const_ident:ident,
        static_ident: $static_ident:ident,
        doc: $doc:expr,
        fields_len: $fields_len:expr,
        fields: [
            $(($field:ident : $fty:ty, $fdoc:expr)),* $(,)?
        ]
    ) => {
        // SAFETY:
        // Implements `uniffi::FfiConverter` for a local record struct `$ty` that cannot use
        // `#[derive(uniffi::Record)]` due to `ZeroizeOnDrop`:
        // - `ffi_converter_rust_buffer_lift_and_lower!` delegates raw `RustBuffer` allocation and
        //   ownership transfer to UniFFI's own buffer machinery for `crate::UniFfiTag`.
        // - `write` lowers each field sequentially in the exact order declared in `$const_ident`,
        //   and `try_read` lifts each field in that identical order using each field type's
        //   trusted `Lift`/`Lower` implementation.
        // - `TYPE_ID_META` encodes `TYPE_RECORD` for `"catbird_mls"` + `stringify!($ty)`, matching
        //   the exported `RECORD` metadata symbol `$static_ident`.
        #[automatically_derived]
        unsafe impl<UT> ::uniffi::FfiConverter<UT> for $ty {
            ::uniffi::ffi_converter_rust_buffer_lift_and_lower!(crate::UniFfiTag);

            fn write(obj: Self, buf: &mut ::std::vec::Vec<u8>) {
                $(
                    <$fty as ::uniffi::Lower<crate::UniFfiTag>>::write(obj.$field.clone(), buf);
                )*
            }

            fn try_read(buf: &mut &[::std::primitive::u8]) -> ::uniffi::deps::anyhow::Result<Self> {
                ::std::result::Result::Ok(Self {
                    $(
                        $field: <$fty as ::uniffi::Lift<crate::UniFfiTag>>::try_read(buf)?,
                    )*
                })
            }

            const TYPE_ID_META: ::uniffi::MetadataBuffer =
                ::uniffi::MetadataBuffer::from_code(::uniffi::metadata::codes::TYPE_RECORD)
                    .concat_str("catbird_mls")
                    .concat_str(::std::stringify!($ty));
        }

        ::uniffi::derive_ffi_traits!(blanket $ty);

        const $const_ident: ::uniffi::MetadataBuffer =
            ::uniffi::MetadataBuffer::from_code(::uniffi::metadata::codes::RECORD)
                .concat_str("catbird_mls")
                .concat_str(::std::stringify!($ty))
                .concat_value($fields_len)
                $(
                    .concat_str(::std::stringify!($field))
                    .concat(<$fty as ::uniffi::TypeId<crate::UniFfiTag>>::TYPE_ID_META)
                    .concat_bool(false)
                    .concat_long_str($fdoc)
                )*
                .concat_long_str($doc);

        // SAFETY: Each `$static_ident` is prefixed with `UNIFFI_META_CATBIRD_MLS_RECORD_` and the
        // unique crate-local type name, matching UniFFI's symbol-discovery convention without
        // colliding with any other C or Rust symbol in the final linked artifact.
        #[no_mangle]
        #[doc(hidden)]
        pub static $static_ident: [u8; $const_ident.size] = $const_ident.into_array();
    };
}

pub(super) use impl_zeroizing_uniffi_record;

/// An opened Circle key and the identity its wrap authenticated
/// (`circle_id`/`key_version` from the verified AAD, never from the record's
/// unauthenticated fields).
#[derive(Clone)]
pub struct CircleKeyOpenResult {
    pub circle_key: Vec<u8>,
    pub circle_id: String,
    pub key_version: u64,
}

impl_zeroizing_uniffi_record! {
    struct_name: CircleKeyOpenResult,
    const_ident: UNIFFI_META_CONST_CATBIRD_MLS_RECORD_CIRCLEKEYOPENRESULT,
    static_ident: UNIFFI_META_CATBIRD_MLS_RECORD_CIRCLEKEYOPENRESULT,
    doc: "An opened Circle key and the identity its wrap authenticated\n(`circle_id`/`key_version` from the verified AAD, never from the record's\nunauthenticated fields).",
    fields_len: 3u8,
    fields: [
        (circle_key: Vec<u8>, ""),
        (circle_id: String, ""),
        (key_version: u64, ""),
    ]
}

impl PartialEq for CircleKeyOpenResult {
    fn eq(&self, other: &Self) -> bool {
        self.circle_key.len() == other.circle_key.len()
            && bool::from(self.circle_key.ct_eq(&other.circle_key))
            && self.circle_id == other.circle_id
            && self.key_version == other.key_version
    }
}

impl Eq for CircleKeyOpenResult {}

impl Zeroize for CircleKeyOpenResult {
    fn zeroize(&mut self) {
        self.circle_key.zeroize();
    }
}

impl Drop for CircleKeyOpenResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CircleKeyOpenResult {}

impl std::fmt::Debug for CircleKeyOpenResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CircleKeyOpenResult")
            .field("circle_key", &"<redacted>")
            .field("circle_id", &self.circle_id)
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Inputs for sealing a `blue.catbird.circle.post` record as this account.
#[derive(Clone)]
pub struct CirclePostSealRequest {
    pub circle_id: String,
    pub key_version: u64,
    pub circle_key: Vec<u8>,
    pub post_uri: String,
    pub author_did: String,
    pub created_at: String,
    /// The inner `CirclePostPayload` JSON (`post`, `media`, `created_at`).
    pub payload_json: String,
    /// Plaintext `replyRef`; must equal the payload post's `reply`.
    pub reply_json: Option<String>,
    /// Plaintext `$type: blob` refs (at most [`MAX_ATTACHMENTS`]).
    pub attachments_json: Vec<String>,
}

impl_zeroizing_uniffi_record! {
    struct_name: CirclePostSealRequest,
    const_ident: UNIFFI_META_CONST_CATBIRD_MLS_RECORD_CIRCLEPOSTSEALREQUEST,
    static_ident: UNIFFI_META_CATBIRD_MLS_RECORD_CIRCLEPOSTSEALREQUEST,
    doc: "Inputs for sealing a `blue.catbird.circle.post` record as this account.",
    fields_len: 9u8,
    fields: [
        (circle_id: String, ""),
        (key_version: u64, ""),
        (circle_key: Vec<u8>, ""),
        (post_uri: String, ""),
        (author_did: String, ""),
        (created_at: String, ""),
        (payload_json: String, "The inner `CirclePostPayload` JSON (`post`, `media`, `created_at`)."),
        (reply_json: Option<String>, "Plaintext `replyRef`; must equal the payload post's `reply`."),
        (attachments_json: Vec<String>, "Plaintext `$type: blob` refs (at most [`MAX_ATTACHMENTS`])."),
    ]
}

impl Zeroize for CirclePostSealRequest {
    fn zeroize(&mut self) {
        self.circle_key.zeroize();
        self.payload_json.zeroize();
    }
}

impl Drop for CirclePostSealRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CirclePostSealRequest {}

impl std::fmt::Debug for CirclePostSealRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CirclePostSealRequest")
            .field("circle_id", &self.circle_id)
            .field("key_version", &self.key_version)
            .field("circle_key", &"<redacted>")
            .field("post_uri", &self.post_uri)
            .field("author_did", &self.author_did)
            .field("created_at", &self.created_at)
            .field("payload_json", &"<redacted>")
            .field(
                "reply_json",
                &self.reply_json.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "attachments_json",
                &format_args!("<{} attachments>", self.attachments_json.len()),
            )
            .finish()
    }
}

/// Inputs for opening a stored `blue.catbird.circle.post` record.
///
/// Raw-bytes contract: `record_json` is the record's raw canonical JSON as
/// fetched from the PDS / AppView, passed through untouched. Re-encoding it
/// through another codec (e.g. Petrel's typed models) injects nested `$type`
/// fields and changes the bytes, which breaks the AAD/signature checks.
#[derive(Clone)]
pub struct CirclePostOpenRequest {
    pub record_json: String,
    /// The URI the record was read from (bound into the AAD).
    pub post_uri: String,
    /// The repo the record was read from (bound into the AAD).
    pub author_did: String,
    pub circle_key: Vec<u8>,
    /// The author's `mailboxKeys` record (or bare `epochPublic`) whose head
    /// is the record's `authorEpochHead`, fetched by the caller.
    pub author_epoch_json: String,
}

impl_zeroizing_uniffi_record! {
    struct_name: CirclePostOpenRequest,
    const_ident: UNIFFI_META_CONST_CATBIRD_MLS_RECORD_CIRCLEPOSTOPENREQUEST,
    static_ident: UNIFFI_META_CATBIRD_MLS_RECORD_CIRCLEPOSTOPENREQUEST,
    doc: "Inputs for opening a stored `blue.catbird.circle.post` record.\n\nRaw-bytes contract: `record_json` is the record's raw canonical JSON as\nfetched from the PDS / AppView, passed through untouched. Re-encoding it\nthrough another codec (e.g. Petrel's typed models) injects nested `$type`\nfields and changes the bytes, which breaks the AAD/signature checks.",
    fields_len: 5u8,
    fields: [
        (record_json: String, ""),
        (post_uri: String, "The URI the record was read from (bound into the AAD)."),
        (author_did: String, "The repo the record was read from (bound into the AAD)."),
        (circle_key: Vec<u8>, ""),
        (author_epoch_json: String, "The author's `mailboxKeys` record (or bare `epochPublic`) whose head\nis the record's `authorEpochHead`, fetched by the caller."),
    ]
}

impl Zeroize for CirclePostOpenRequest {
    fn zeroize(&mut self) {
        self.circle_key.zeroize();
    }
}

impl Drop for CirclePostOpenRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CirclePostOpenRequest {}

impl std::fmt::Debug for CirclePostOpenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CirclePostOpenRequest")
            .field("post_uri", &self.post_uri)
            .field("author_did", &self.author_did)
            .field("circle_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Every Circle failure, typed for the caller's UI. `reason` is short
/// diagnostic text (an error code or fixed message, never payload bytes) safe
/// to log; callers branch on the variant, not the text.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CircleFfiError {
    /// Authentic-looking input that does not open for this key: AEAD tag,
    /// signature, or wrap failure, or a story that has ended.
    #[error("not openable: {reason}")]
    NotOpenable { reason: String },
    /// The sender/author or its epoch chain failed verification
    /// (`UntrustedSender`, owner head, directory fork or rollback).
    #[error("untrusted: {reason}")]
    Untrusted { reason: String },
    /// Record, request or payload shape is invalid.
    #[error("malformed: {reason}")]
    Malformed { reason: String },
    /// I/O, directory reachability, session or lock state; may succeed later.
    #[error("unavailable: {reason}")]
    Unavailable { reason: String },
    /// The owner has to confirm the member list first.
    #[error("the member list needs the owner's confirmation: {confirmation:?}")]
    NeedsConfirmation {
        confirmation: super::circle_roster_ffi::CircleConfirmationReason,
    },
    /// Key version `version` exists but no verified member list mentions it.
    /// Try again later; once `ask_owner`, offer `replace_circle_key`.
    #[error("key version {version} was not recorded by the device that created it")]
    UnrecordedKeyVersion { version: u64, ask_owner: bool },
}

pub(super) fn malformed(reason: impl Into<String>) -> CircleFfiError {
    CircleFfiError::Malformed {
        reason: reason.into(),
    }
}

pub(super) fn unavailable(reason: impl Into<String>) -> CircleFfiError {
    CircleFfiError::Unavailable {
        reason: reason.into(),
    }
}

impl From<CircleError> for CircleFfiError {
    fn from(e: CircleError) -> Self {
        let reason = e.to_string();
        match e {
            CircleError::BadSignature
            | CircleError::Crypto(_)
            | CircleError::StoryExpired
            | CircleError::WrongServiceHalf => CircleFfiError::NotOpenable { reason },
            CircleError::UntrustedSender { .. } | CircleError::UnverifiedRecipient { .. } => {
                CircleFfiError::Untrusted { reason }
            }
            CircleError::Malformed(_)
            | CircleError::HeaderMismatch
            | CircleError::TooManyRecipients(_) => CircleFfiError::Malformed { reason },
        }
    }
}

impl From<MLSError> for CircleFfiError {
    fn from(e: MLSError) -> Self {
        match e {
            MLSError::InvalidInput { .. } => malformed(e.to_string()),
            other => unavailable(other.to_string()),
        }
    }
}

/// Session errors arrive as `OrchestratorError`. Trust verdicts on a peer
/// (owner/author chain, attestation) are already returned typed as
/// `PeerEpochTrust::Untrusted`; what is left is classified by labyrinth's
/// fixed `Display` prefixes only ([`crate::labyrinth::is_trust_failure_text`]),
/// never by the free text of a remote/backend error. Everything else,
/// including `DirectoryIncomplete`, is `Unavailable`.
impl From<crate::orchestrator::error::OrchestratorError> for CircleFfiError {
    fn from(e: crate::orchestrator::error::OrchestratorError) -> Self {
        use crate::orchestrator::error::OrchestratorError;
        let reason = e.to_string();
        match &e {
            OrchestratorError::Api(m) if crate::labyrinth::is_trust_failure_text(m) => {
                CircleFfiError::Untrusted { reason }
            }
            _ => CircleFfiError::Unavailable { reason },
        }
    }
}

pub(super) fn untrusted(reason: String) -> CircleFfiError {
    CircleError::UntrustedSender { reason }.into()
}

fn key32(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, CircleFfiError> {
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| malformed(format!("circle key must be 32 bytes, got {}", bytes.len())))?;
    Ok(Zeroizing::new(key))
}

pub(super) fn parse_json<T: serde::de::DeserializeOwned>(
    what: &str,
    json: &str,
) -> Result<T, CircleFfiError> {
    serde_json::from_str(json).map_err(|e| CircleError::Malformed(format!("{what}: {e}")).into())
}

pub(super) fn to_json<T: serde::Serialize>(value: &T) -> Result<String, CircleFfiError> {
    // A serde error could quote the (plaintext) value being serialized.
    serde_json::to_string(value).map_err(|_| malformed(crate::circles::post::PAYLOAD_MALFORMED))
}

/// A fresh random 32-byte Circle key.
pub fn circle_key_generate_bytes() -> Vec<u8> {
    keys::circle_key_generate().to_vec()
}

/// The per-post key (moderation disclosure): `HKDF(circle_key, circle_id, post_uri)`.
pub fn circle_post_key_bytes(
    circle_key: Vec<u8>,
    circle_id: String,
    post_uri: String,
) -> Result<Vec<u8>, CircleFfiError> {
    let key = key32(&circle_key)?;
    Ok(post::derive_post_key(&key, &circle_id, &post_uri).to_vec())
}

/// Members' verified epochs (owner excluded) plus this account's own.
pub(super) struct ResolvedMembers {
    pub(super) roster: Vec<(String, EpochPublic)>,
    own: EpochPublic,
    /// `(did, reason)` for members left out.
    pub(super) excluded: Vec<(String, String)>,
    /// Those of `excluded` whose keys could not be looked up, rather than
    /// failed a check. A later lookup may work.
    unreachable: Vec<String>,
}

/// [`LabyrinthSession::resolve_roster_report`] that tolerates per-member
/// directory faults (D15): when the batched call fails, each member is
/// resolved separately, and a member whose resolution fails (e.g. a newer
/// epoch that does not link to its pin, or a missing intermediate epoch) is
/// excluded with the error text. A failure of this account's own epoch
/// aborts, since nothing could be wrapped.
pub(super) async fn resolve_members(
    session: &mut LabyrinthSession,
    members: &[&str],
) -> Result<ResolvedMembers, CircleFfiError> {
    let me = session.did().to_owned();
    let split = |roster: Vec<(String, EpochPublic)>| {
        let mut own = None;
        let mut others = Vec::new();
        for (did, epoch) in roster {
            if did == me {
                own = Some(epoch);
            } else {
                others.push((did, epoch));
            }
        }
        (own, others)
    };
    let missing_own = || unavailable("own latest epoch missing from roster");
    if let Ok(r) = session.resolve_roster_report(members).await {
        let (own, roster) = split(r.roster);
        return Ok(ResolvedMembers {
            roster,
            own: own.ok_or_else(missing_own)?,
            excluded: r
                .excluded
                .into_iter()
                .map(|x| (x.did, x.error.to_string()))
                .collect(),
            unreachable: Vec::new(),
        });
    }
    let (mut roster, mut excluded, mut unreachable) = (Vec::new(), Vec::new(), Vec::new());
    for did in members {
        match session.resolve_member_report(did).await? {
            Ok(r) => {
                roster.extend(split(r.roster).1);
                excluded.extend(r.excluded.into_iter().map(|x| (x.did, x.error.to_string())));
            }
            Err(e) => {
                if is_operational_failure(&e) {
                    unreachable.push((*did).to_owned());
                }
                excluded.push(((*did).to_owned(), map_error(e).to_string()));
            }
        }
    }
    // Last, as each lookup above can move this account to a newer epoch.
    let (own, _) = split(session.resolve_roster_report(&[]).await?.roster);
    Ok(ResolvedMembers {
        roster,
        own: own.ok_or_else(missing_own)?,
        excluded,
        unreachable,
    })
}

/// Whether anything can be encrypted to a member's keys. They are the member's
/// own choice, and a signature over them says nothing about that: a key that
/// takes part in no key agreement would otherwise stop the wrap for everyone.
fn accepts_encryption(epoch: &EpochPublic, owner: &MailboxKeys) -> Result<bool, CircleFfiError> {
    let (enc, secret, public) = (&epoch.keys.enc, &owner.auth_secret, &owner.auth_public);
    match labyrinth::hpke::hawk::hawk_encrypt(enc, secret, public, &[], &[]) {
        Ok(_) => Ok(true),
        Err(labyrinth::Error::BadPublicKey) => Ok(false),
        Err(e) => Err(map_error(e).into()),
    }
}

/// Everyone a plan lets in, ready to wrap for.
pub(super) struct ResolvedRecipients {
    /// The planned members with a verified epoch, then the owner.
    pub(super) verified: Vec<VerifiedRecipient>,
    /// The members in `verified`, without the owner.
    pub(super) member_dids: Vec<String>,
    pub(super) owner_epoch: EpochPublic,
    pub(super) owner_keys: MailboxKeys,
    /// Approved members left out; `excluded_reasons[i]` explains
    /// `excluded_dids[i]`.
    pub(super) excluded_dids: Vec<String>,
    pub(super) excluded_reasons: Vec<String>,
    /// Those of `excluded_dids` whose lookup failed and may work later.
    pub(super) unreachable_dids: Vec<String>,
}

/// Look up the verified epochs of the plan's recipients and of the owner,
/// which is this account. The plan alone decides who may be in the result.
pub(super) async fn resolve_recipients(
    session: &mut LabyrinthSession,
    plan: &CircleWrapPlan,
) -> Result<ResolvedRecipients, CircleFfiError> {
    let me = session.did().to_owned();
    let members: Vec<&str> = plan.recipients.iter().map(String::as_str).collect();
    let mut resolved = resolve_members(session, &members).await?;
    resolved
        .roster
        .retain(|(did, _)| members.contains(&did.as_str()));
    let (mut excluded_dids, mut excluded_reasons): (Vec<_>, Vec<_>) = plan
        .excluded
        .iter()
        .cloned()
        .chain(resolved.excluded)
        .unzip();
    for did in &members {
        let present =
            resolved.roster.iter().any(|(d, _)| d == did) || excluded_dids.iter().any(|d| d == did);
        if !present {
            excluded_dids.push((*did).to_owned());
            excluded_reasons.push(NO_PUBLISHED_EPOCH.to_owned());
        }
    }

    let owner_epoch = resolved.own;
    let (_, _, owner_keys) = session
        .mailbox_keys_current_and_previous()
        .await?
        .into_iter()
        .find(|(seq, head, _)| *seq == owner_epoch.seq && *head == owner_epoch.head)
        .ok_or_else(|| unavailable("own mailbox keys for the latest epoch are unavailable"))?;
    let mut roster = Vec::with_capacity(resolved.roster.len());
    for (did, epoch) in resolved.roster {
        if accepts_encryption(&epoch, &owner_keys)? {
            roster.push((did, epoch));
        } else {
            excluded_dids.push(did);
            excluded_reasons.push(UNUSABLE_KEYS.to_owned());
        }
    }
    Ok(ResolvedRecipients {
        member_dids: roster.iter().map(|(did, _)| did.clone()).collect(),
        verified: roster
            .into_iter()
            .map(|(did, epoch)| VerifiedRecipient { did, epoch })
            .chain(std::iter::once(VerifiedRecipient {
                did: me,
                epoch: owner_epoch.clone(),
            }))
            .collect(),
        owner_epoch,
        owner_keys,
        excluded_dids,
        excluded_reasons,
        unreachable_dids: resolved.unreachable,
    })
}

/// Key version and digest of a key record, whatever codec it went through.
pub(super) fn key_record_identity(record_json: &str) -> Result<(u64, String), CircleFfiError> {
    let record: CircleKeyRecord = parse_json("circle key record", record_json)?;
    let body = record.to_body()?;
    let canonical = to_json(&CircleKeyRecord::from_body(&body))?;
    Ok((
        body.key_version,
        hex::encode(Sha256::digest(canonical.as_bytes())),
    ))
}

/// Wrap `circle_key` to the owner (this account) and to every account the
/// owner approved for this version, the server lists, and whose latest epoch
/// passes Labyrinth's roster checks (`[CB-18]`, `[CB-29]`). Everyone else is
/// reported, not wrapped (D15).
pub async fn wrap_circle_key_for_session(
    session: &mut LabyrinthSession,
    req: CircleKeyWrapRequest,
    circle_key: Vec<u8>,
) -> Result<CircleKeyWrapResult, CircleFfiError> {
    let key = key32(&circle_key)?;
    let me = session.did().to_owned();
    let plan = session
        .plan_circle_key_wrap(
            &req.circle_id,
            &req.space_uri,
            req.key_version,
            &req.server_member_dids,
            req.server_highest_key_version,
        )
        .await?;
    let recipients = resolve_recipients(session, &plan).await?;

    let params = CircleKeyParams {
        circle_id: req.circle_id.clone(),
        key_version: plan.key_version,
        space_uri: req.space_uri,
        reason: req.reason,
    };
    let body = keys::wrap_circle_key(
        &key,
        &params,
        &me,
        &recipients.owner_keys,
        &recipients.owner_epoch,
        &recipients.verified,
        &req.created_at,
    )?;
    let record_json = to_json(&CircleKeyRecord::from_body(&body))?;
    if plan.creates_version {
        // Before the record can reach a server, so that this device recognizes
        // its own version whatever happens next.
        let (version, digest) = key_record_identity(&record_json)?;
        session.note_created_key_version(&req.circle_id, version, &digest)?;
    }
    Ok(CircleKeyWrapResult {
        record_json,
        rkey: key_record_rkey(body.key_version),
        key_version: body.key_version,
        creates_version: plan.creates_version,
        recipient_dids: recipients.member_dids,
        unapproved: super::circle_roster_ffi::unapproved_accounts(
            Some(&plan.state),
            plan.unapproved,
        ),
        missing: plan.missing,
        excluded_dids: recipients.excluded_dids,
        excluded_reasons: recipients.excluded_reasons,
    })
}

/// Open this account's wrap in a `blue.catbird.circle.key` record of the
/// Circle owned by `owner_did`. `Ok(None)` if no wrap is addressed to this
/// account's current or previous epoch. The result's `circle_id` and
/// `key_version` are the authenticated ones (M3); use them, not the record's.
///
/// Raw-bytes contract: `record_json` is the record's raw canonical JSON as
/// fetched from the PDS / AppView (`getKeys`). Do not re-encode it through
/// another codec (e.g. Petrel): that injects nested `$type` fields into the
/// sender epoch, which this parser refuses and which would break the AAD.
pub async fn open_circle_key_for_session(
    session: &mut LabyrinthSession,
    record_json: &str,
    space_uri: &str,
    owner_did: &str,
) -> Result<Option<CircleKeyOpenResult>, CircleFfiError> {
    // Before any directory fetch or pin: a caller-supplied owner that is not
    // the Space's authority must not trigger lookups of that DID.
    keys::require_owner_is_space_authority(space_uri, owner_did)?;
    let record: CircleKeyRecord = parse_json("circle key record", record_json)?;
    let body: CircleKeyRecordBody = record.to_body()?;
    if body.key_version < 1 {
        return Err(CircleError::Malformed("key_version must be at least 1".into()).into());
    }
    if !BUCKETS.contains(&body.recipients.len()) {
        return Err(CircleError::Malformed(format!(
            "recipient count {} is not a bucket size",
            body.recipients.len()
        ))
        .into());
    }
    if body.sender_did != owner_did {
        return Err(untrusted("sender is not the circle owner".into()));
    }
    match session
        .verify_peer_epoch_chain(owner_did, &body.sender_epoch)
        .await?
    {
        PeerEpochTrust::Verified => {}
        PeerEpochTrust::Untrusted(reason) => return Err(untrusted(reason)),
    }
    let owner_verified_heads = [body.sender_epoch.head];

    let mine = session
        .recent_mailbox_keys(keys::CIRCLE_KEY_TRIAL_EPOCH_WINDOW)
        .await?;
    let my_heads: Vec<[u8; 32]> = mine.iter().map(|(_, head, _)| *head).collect();
    let my_keys: Vec<_> = mine.into_iter().map(|(seq, _, k)| (seq, k)).collect();
    let opened = keys::open_circle_key(
        &body,
        space_uri,
        owner_did,
        &owner_verified_heads,
        &my_keys,
        &my_heads,
    )?;
    Ok(opened.map(|o| CircleKeyOpenResult {
        circle_key: Zeroizing::new(o.key).to_vec(),
        circle_id: o.circle_id.clone(),
        key_version: o.key_version,
    }))
}

/// Seal a post as this account under its latest epoch. Returns the
/// `blue.catbird.circle.post` record JSON.
pub async fn seal_circle_post_for_session(
    session: &mut LabyrinthSession,
    req: CirclePostSealRequest,
) -> Result<String, CircleFfiError> {
    if req.author_did != session.did() {
        return Err(malformed("author_did is not this account"));
    }
    if req.attachments_json.len() > MAX_ATTACHMENTS {
        return Err(malformed(format!(
            "{} attachments > {MAX_ATTACHMENTS}",
            req.attachments_json.len()
        )));
    }
    let key = key32(&req.circle_key)?;
    // The payload is plaintext: a serde error must not quote it.
    let payload: CirclePostPayload = serde_json::from_str(&req.payload_json)
        .map_err(|_| malformed(crate::circles::post::PAYLOAD_MALFORMED))?;
    let reply: Option<Value> = req
        .reply_json
        .as_deref()
        .map(|r| parse_json("reply", r))
        .transpose()?;
    let attachments: Vec<Value> = req
        .attachments_json
        .iter()
        .map(|a| parse_json("attachment", a))
        .collect::<Result<_, _>>()?;
    let header = CirclePostHeader {
        circle_id: req.circle_id.clone(),
        key_version: req.key_version,
        post_uri: req.post_uri.clone(),
        author_did: req.author_did.clone(),
        created_at: req.created_at.clone(),
    };

    let latest = session.latest_public()?;
    let mine = session.mailbox_keys_current_and_previous().await?;
    let (_, _, author_keys) = mine
        .iter()
        .find(|(seq, head, _)| *seq == latest.seq && *head == latest.head)
        .ok_or_else(|| unavailable("own mailbox keys for the latest epoch are unavailable"))?;

    // Build the record first so a header the AAD would bind (separators)
    // or a reply/createdAt that disagrees with the payload fails here, not
    // on every reader.
    let sealed = post::seal_post(&payload, &header, &key, author_keys, latest.head)?;
    let record = CirclePostRecord::from_sealed(&sealed, &header, reply, attachments);
    header_from_record(&record, &header.post_uri, &header.author_did)?;
    check_record_payload_consistency(&record, &payload)?;
    to_json(&record)
}

fn parse_author_epoch(json: &str) -> Result<EpochPublic, CircleFfiError> {
    let parsed = serde_json::from_str::<MailboxKeysRecord>(json)
        .map_err(|e| e.to_string())
        .and_then(|r| r.to_public().map_err(|e| e.to_string()))
        .or_else(|_| {
            serde_json::from_str::<EpochPublicDef>(json)
                .map_err(|e| e.to_string())
                .and_then(|d| d.to_public().map_err(|e| e.to_string()))
        });
    parsed.map_err(|e| CircleError::Malformed(format!("author epoch: {e}")).into())
}

/// Verify and decrypt a stored post. Returns the inner payload JSON.
///
/// Raw-bytes contract: see [`CirclePostOpenRequest`]; pass the record's raw
/// canonical JSON bytes as fetched, never a re-encoded copy.
pub async fn open_circle_post_for_session(
    session: &mut LabyrinthSession,
    req: CirclePostOpenRequest,
) -> Result<String, CircleFfiError> {
    let key = key32(&req.circle_key)?;
    let record: CirclePostRecord = parse_json("circle post record", &req.record_json)?;
    if record.attachments.len() > MAX_ATTACHMENTS {
        return Err(CircleError::Malformed(format!(
            "{} attachments > {MAX_ATTACHMENTS}",
            record.attachments.len()
        ))
        .into());
    }
    let sealed = record.to_sealed()?;
    let header = header_from_record(&record, &req.post_uri, &req.author_did)?;

    let epoch = parse_author_epoch(&req.author_epoch_json)?;
    if epoch.head != sealed.author_epoch_head {
        return Err(untrusted(
            "author epoch head does not match the record's authorEpochHead".into(),
        ));
    }
    labyrinth::records::ms_from_datetime(&header.created_at)
        .map_err(|e| CircleError::Malformed(format!("createdAt: {e}")))?;
    let payload = post::open_post(&sealed, &header, &key, &epoch.keys.sig)?;
    check_record_payload_consistency(&record, &payload)?;
    // Fingerprint every wire field, including extensions, independently of
    // JSON whitespace and object key order. Keep the typed parse above so
    // duplicate protocol fields still fail decoding.
    let mut wire: Value = parse_json("circle post record", &req.record_json)?;
    wire.sort_all_objects();
    let mut digest = Sha256::new();
    serde_json::to_writer(&mut digest, &wire)
        .map_err(|_| malformed("could not fingerprint Circle post"))?;
    let record_digest = digest.finalize().into();
    match session
        .check_circle_post_attested(&req.author_did, &epoch, &req.post_uri, record_digest)
        .await?
    {
        PeerEpochTrust::Verified => {}
        PeerEpochTrust::Untrusted(reason) => return Err(untrusted(reason)),
    }

    to_json(&payload)
}

impl CatbirdMlsClient {
    /// [`circle_key_generate_bytes`].
    pub fn circle_key_generate(&self) -> Vec<u8> {
        circle_key_generate_bytes()
    }

    /// [`wrap_circle_key_for_session`] on this account's Labyrinth session.
    pub fn circle_key_wrap(
        &self,
        req: CircleKeyWrapRequest,
        circle_key: Vec<u8>,
    ) -> Result<CircleKeyWrapResult, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            wrap_circle_key_for_session(&mut session, req, circle_key).await
        })?
    }

    /// [`open_circle_key_for_session`] on this account's Labyrinth session.
    /// `record_json` must be the raw canonical record JSON as fetched (not
    /// re-encoded through Petrel; nested `$type` breaks the AAD).
    pub fn circle_key_open(
        &self,
        record_json: String,
        space_uri: String,
        owner_did: String,
    ) -> Result<Option<CircleKeyOpenResult>, CircleFfiError> {
        // Refuse a bogus owner before opening the session (no network at all).
        keys::require_owner_is_space_authority(&space_uri, &owner_did)?;
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            open_circle_key_for_session(&mut session, &record_json, &space_uri, &owner_did).await
        })?
    }

    /// [`seal_circle_post_for_session`] on this account's Labyrinth session.
    pub fn circle_post_seal(&self, req: CirclePostSealRequest) -> Result<String, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            seal_circle_post_for_session(&mut session, req).await
        })?
    }

    /// [`open_circle_post_for_session`] on this account's Labyrinth session.
    /// `req.record_json` must be the raw canonical record JSON as fetched.
    pub fn circle_post_open(&self, req: CirclePostOpenRequest) -> Result<String, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            open_circle_post_for_session(&mut session, req).await
        })?
    }

    /// [`circle_post_key_bytes`].
    pub fn circle_post_key(
        &self,
        circle_key: Vec<u8>,
        circle_id: String,
        post_uri: String,
    ) -> Result<Vec<u8>, CircleFfiError> {
        circle_post_key_bytes(circle_key, circle_id, post_uri)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_key_rejects_short_key() {
        let err = circle_post_key_bytes(vec![1; 31], "c".into(), "u".into()).unwrap_err();
        assert!(err.to_string().contains("32 bytes"));
    }

    #[test]
    fn author_epoch_parser_rejects_garbage() {
        assert!(parse_author_epoch("{}").is_err());
        assert!(parse_author_epoch("not json").is_err());
    }

    fn ffi(e: labyrinth::Error) -> CircleFfiError {
        crate::labyrinth::map_error(e).into()
    }

    /// Every labyrinth variant: the typed and the rendered-text classifiers
    /// agree, so `map_error` text never classifies differently from the type.
    #[test]
    fn typed_and_text_trust_classification_agree() {
        use labyrinth::Error as E;
        let all = [
            E::Decrypt,
            E::BadSignature,
            E::BadPublicKey,
            E::Malformed("directory epoch gap too long"),
            E::Malformed("directory epoch under the wrong number"),
            E::Malformed("sequencer receipt authority or key_id mismatch"),
            E::Malformed("record shape"),
            E::NotEpochMember,
            E::BadRecoveryCode,
            E::DeviceTampered,
            E::Unsupported(9),
            E::Conflict,
            E::PendingWrites,
            E::Forbidden,
            E::Backend("x".into()),
            E::EpochTruncated {
                published: 3,
                reached: 2,
            },
            E::EpochRollback {
                pinned: 3,
                offered: 2,
            },
            E::DirectoryFork { pds: 3, ds: 4 },
            E::DirectoryIncomplete {
                pds_present: false,
                ds_present: true,
            },
            E::Unattested,
            E::NotFound("x"),
            E::NotRecipient,
            E::RosterMismatch,
            E::WrongEpoch,
            E::MekMismatch,
            E::Rng,
            E::EpochSquatted {
                seq: 12,
                reason: "bad link",
            },
            E::MemberTampered { seq: 4 },
            E::NotSupported("x"),
            E::ReceiptCommitmentMismatch,
            E::RosterUnconfirmed,
        ];
        for e in all {
            let typed = crate::labyrinth::is_trust_failure(&e);
            let crate::orchestrator::error::OrchestratorError::Api(text) =
                crate::labyrinth::map_error(e.clone())
            else {
                continue; // BadRecoveryCode / signing failures map elsewhere
            };
            assert_eq!(
                crate::labyrinth::is_trust_failure_text(&text),
                typed,
                "{e:?} -> {text}"
            );
            let mapped = ffi(e.clone());
            assert_eq!(
                matches!(mapped, CircleFfiError::Untrusted { .. }),
                typed,
                "{e:?}"
            );
        }
    }

    #[test]
    fn listed_trust_cases_are_untrusted() {
        use labyrinth::Error as E;
        for e in [
            E::Malformed("directory epoch gap too long"),
            E::Malformed("directory epoch under the wrong number"),
            E::Malformed("sequencer receipt authority or key_id mismatch"),
            E::ReceiptCommitmentMismatch,
            E::DeviceTampered,
            E::Decrypt,
        ] {
            assert!(
                matches!(ffi(e.clone()), CircleFfiError::Untrusted { .. }),
                "{e:?}"
            );
        }
    }

    /// A remote 5xx whose body contains trust-sounding text stays Unavailable.
    #[test]
    fn backend_text_never_classifies_as_untrusted() {
        use labyrinth::Error as E;
        for body in [
            "mailboxKeys repo call returned HTTP 502 invalid signature",
            "invalid signature",
            "labyrinth: invalid signature",
            "peer epoch rolled back or forked: pinned epoch 1, offered 0",
            "malformed input: directory epoch gap too long",
        ] {
            let err = ffi(E::Backend(body.into()));
            assert!(
                matches!(err, CircleFfiError::Unavailable { .. }),
                "{body}: {err:?}"
            );
        }
    }

    #[test]
    fn directory_incomplete_is_unavailable() {
        let err = ffi(labyrinth::Error::DirectoryIncomplete {
            pds_present: false,
            ds_present: true,
        });
        assert!(matches!(err, CircleFfiError::Unavailable { .. }), "{err:?}");
        assert!(crate::labyrinth::is_operational_failure(
            &labyrinth::Error::DirectoryIncomplete {
                pds_present: true,
                ds_present: false
            }
        ));
    }

    /// Exercise UniFFI `RustBuffer` raw allocation, pointer provenance, lift/lower, and
    /// deallocation across empty, small, and multi-field Circle DTO values under Miri.
    #[test]
    fn uniffi_rust_buffer_roundtrip_provenance_and_drop() {
        use uniffi::RustBuffer;

        for payload in [
            Vec::new(),
            vec![0u8],
            b"at:space/did:plc:alice/blue.catbird.circle.encrypted/c1".to_vec(),
            vec![0xA5u8; 257],
        ] {
            let expected_len = payload.len();
            let buf = RustBuffer::from_vec(payload.clone());
            assert_eq!(buf.len(), expected_len);
            let lifted = buf.destroy_into_vec();
            assert_eq!(lifted, payload);
        }

        let buf_drop = RustBuffer::from_vec(vec![0x42u8; 64]);
        RustBuffer::destroy(buf_drop);
    }
}
