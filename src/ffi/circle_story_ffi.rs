//! UniFFI surface for Circle stories ([`crate::circles::story`]).
//!
//! Only the owner posts stories, and only to the members they approved: the
//! seal request takes the server's member list, which can leave accounts out
//! but never bring one in. A reader accepts a story only from the owner's
//! latest verified epoch, looked up for every story that is opened.
//!
//! Two secrets cross here: the picture's key, and the half that the Circle
//! service holds until the story ends. Keep both in memory only. The copies
//! made here are wiped after use, those that UniFFI makes on the way are not.

use labyrinth::records::{Bytes, EpochPublicDef};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::circle_roster_ffi::unapproved_accounts;
use super::circles_ffi::{
    impl_zeroizing_uniffi_record, malformed, parse_json, resolve_recipients, to_json, unavailable,
    untrusted, CircleFfiError, CircleUnapprovedAccount,
};
use crate::circles::error::CircleError;
use crate::circles::keys;
use crate::circles::post::CircleMediaKey;
use crate::circles::story::{self, SealedStory, ServiceHalf, StoryHeader, StoryPayload};
use crate::client::CatbirdMlsClient;
use crate::labyrinth::LabyrinthSession;

/// AES-256-GCM, which encrypts the picture.
const PICTURE_KEY_LEN: usize = 32;
const PICTURE_IV_LEN: usize = 12;

/// The key and details of a story's one encrypted picture.
#[derive(Clone, PartialEq)]
pub struct CircleStoryPicture {
    pub cid: String,
    /// AES-256-GCM: 32 bytes.
    pub key: Vec<u8>,
    /// 12 bytes.
    pub iv: Vec<u8>,
    /// As in a Circle post's media key.
    pub sha256: String,
    pub mime_type: String,
    pub alt: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

impl_zeroizing_uniffi_record! {
    struct_name: CircleStoryPicture,
    const_ident: UNIFFI_META_CONST_CATBIRD_MLS_RECORD_CIRCLESTORYPICTURE,
    static_ident: UNIFFI_META_CATBIRD_MLS_RECORD_CIRCLESTORYPICTURE,
    doc: "The key and details of a story's one encrypted picture.",
    fields_len: 8u8,
    fields: [
        (cid: String, ""),
        (key: Vec<u8>, "AES-256-GCM: 32 bytes."),
        (iv: Vec<u8>, "12 bytes."),
        (sha256: String, "As in a Circle post's media key."),
        (mime_type: String, ""),
        (alt: Option<String>, ""),
        (width: Option<u32>, ""),
        (height: Option<u32>, ""),
    ]
}

impl Zeroize for CircleStoryPicture {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
        self.alt.zeroize();
    }
}

impl Drop for CircleStoryPicture {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CircleStoryPicture {}

impl std::fmt::Debug for CircleStoryPicture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CircleStoryPicture(<redacted>)")
    }
}

impl CircleStoryPicture {
    fn check(self) -> Result<Self, CircleFfiError> {
        if self.key.len() != PICTURE_KEY_LEN || self.iv.len() != PICTURE_IV_LEN {
            return Err(malformed("the picture's key or IV has the wrong length"));
        }
        Ok(self)
    }

    fn to_media_key(&self) -> CircleMediaKey {
        CircleMediaKey {
            cid: self.cid.clone(),
            key: self.key.clone(),
            iv: self.iv.clone(),
            sha256: self.sha256.clone(),
            mime_type: self.mime_type.clone(),
            alt: self.alt.clone(),
            width: self.width,
            height: self.height,
        }
    }

    fn from_media_key(key: &CircleMediaKey) -> Self {
        Self {
            cid: key.cid.clone(),
            key: key.key.clone(),
            iv: key.iv.clone(),
            sha256: key.sha256.clone(),
            mime_type: key.mime_type.clone(),
            alt: key.alt.clone(),
            width: key.width,
            height: key.height,
        }
    }
}

/// Inputs for sealing a story as this account, which must own the Circle. Who
/// can open it is decided from the owner-approved member list, not by the
/// caller.
///
/// The record has to be published with exactly these strings: they are part of
/// what is signed.
#[derive(Clone, Debug, uniffi::Record)]
pub struct CircleStorySealRequest {
    pub circle_id: String,
    /// In the `at:space/` form. The older `at://` form is refused.
    pub space_uri: String,
    /// Where the story will be published. Use a new record key every time.
    pub story_uri: String,
    /// UTC with milliseconds, as `2026-12-24T12:00:00.000Z`. Take it from the
    /// server's time.
    pub created_at: String,
    /// Same form, at most 24 hours later.
    pub expires_at: String,
    pub picture: CircleStoryPicture,
    /// The server's member list, unverified. It can leave accounts out but
    /// never bring one in.
    pub server_member_dids: Vec<String>,
    /// Newest key version the server lists, 0 if none. Nothing is sealed if
    /// it is one the member list does not mention.
    pub server_highest_key_version: u64,
    /// The server's time in Unix milliseconds. A story that has ended by then,
    /// or that readers would refuse as starting in the future, isn't sealed.
    pub now_ms: u64,
}

// `picture` holds the only secrets, and wipes itself.
impl ZeroizeOnDrop for CircleStorySealRequest {}

/// A sealed story and who can open it.
///
/// Send `service_half` to the Circle service first, along with the commitment
/// and the epoch head, and publish `sealed_json` once the service has stored
/// it. After a failure, seal again under a new `story_uri`.
///
/// Nobody can be added later, so tell the owner who is in `excluded_dids` and
/// `missing` before sending anything.
#[derive(Clone)]
pub struct CircleStorySealResult {
    /// The public part. It opens for nobody without the service's half. The
    /// record also has to carry `created_at` and `expires_at`.
    pub sealed_json: String,
    /// The secret for the service alone: 32 bytes. Don't store or log it.
    pub service_half: Vec<u8>,
    /// Public. The service checks the half against it: 32 bytes.
    pub service_half_commitment: Vec<u8>,
    /// Public. The service needs it for the same check: 32 bytes.
    pub author_epoch_head: Vec<u8>,
    /// Members who can open the story, without the owner.
    pub recipient_dids: Vec<String>,
    /// Listed by the server but not approved; the owner decides about them.
    pub unapproved: Vec<CircleUnapprovedAccount>,
    /// Approved but no longer listed by the server, so left out.
    pub missing: Vec<String>,
    /// Approved members left out; `excluded_reasons[i]` explains
    /// `excluded_dids[i]`.
    pub excluded_dids: Vec<String>,
    pub excluded_reasons: Vec<String>,
    /// Those of `excluded_dids` whose keys could not be looked up just now.
    /// Sealing again may include them.
    pub unreachable_dids: Vec<String>,
}

impl_zeroizing_uniffi_record! {
    struct_name: CircleStorySealResult,
    const_ident: UNIFFI_META_CONST_CATBIRD_MLS_RECORD_CIRCLESTORYSEALRESULT,
    static_ident: UNIFFI_META_CATBIRD_MLS_RECORD_CIRCLESTORYSEALRESULT,
    doc: "A sealed story and who can open it.\n\nSend `service_half` to the Circle service first, along with the commitment\nand the epoch head, and publish `sealed_json` once the service has stored\nit. After a failure, seal again under a new `story_uri`.\n\nNobody can be added later, so tell the owner who is in `excluded_dids` and\n`missing` before sending anything.",
    fields_len: 10u8,
    fields: [
        (sealed_json: String, "The public part. It opens for nobody without the service's half. The\nrecord also has to carry `created_at` and `expires_at`."),
        (service_half: Vec<u8>, "The secret for the service alone: 32 bytes. Don't store or log it."),
        (service_half_commitment: Vec<u8>, "Public. The service checks the half against it: 32 bytes."),
        (author_epoch_head: Vec<u8>, "Public. The service needs it for the same check: 32 bytes."),
        (recipient_dids: Vec<String>, "Members who can open the story, without the owner."),
        (unapproved: Vec<CircleUnapprovedAccount>, "Listed by the server but not approved; the owner decides about them."),
        (missing: Vec<String>, "Approved but no longer listed by the server, so left out."),
        (excluded_dids: Vec<String>, "Approved members left out; `excluded_reasons[i]` explains\n`excluded_dids[i]`."),
        (excluded_reasons: Vec<String>, ""),
        (unreachable_dids: Vec<String>, "Those of `excluded_dids` whose keys could not be looked up just now.\nSealing again may include them."),
    ]
}

impl Zeroize for CircleStorySealResult {
    fn zeroize(&mut self) {
        self.service_half.zeroize();
    }
}

impl Drop for CircleStorySealResult {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CircleStorySealResult {}

impl std::fmt::Debug for CircleStorySealResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CircleStorySealResult")
            .field("service_half", &"<redacted>")
            .field("recipient_dids", &self.recipient_dids)
            .field("unapproved", &self.unapproved)
            .field("missing", &self.missing)
            .field("excluded_dids", &self.excluded_dids)
            .field("excluded_reasons", &self.excluded_reasons)
            .field("unreachable_dids", &self.unreachable_dids)
            .finish_non_exhaustive()
    }
}

/// Inputs for opening a story. Pass every string exactly as it was read.
#[derive(Clone)]
pub struct CircleStoryOpenRequest {
    /// The object that `sealed_json` was published as, without the record's
    /// other fields. Cut it out of the record's raw bytes: a model type can add
    /// a `$type` field when it encodes again, and then the story does not open.
    pub sealed_json: String,
    pub circle_id: String,
    /// In the `at:space/` form. The older `at://` form is refused.
    pub space_uri: String,
    /// Where the story was read from.
    pub story_uri: String,
    /// The repo the story was read from. It must be the Circle's owner.
    pub author_did: String,
    /// From the record, as it stands there.
    pub created_at: String,
    /// From the record, as it stands there.
    pub expires_at: String,
    /// The service's half: 32 bytes.
    pub service_half: Vec<u8>,
    /// The server's time in Unix milliseconds. The user can change the
    /// device's own clock.
    pub now_ms: u64,
}

impl_zeroizing_uniffi_record! {
    struct_name: CircleStoryOpenRequest,
    const_ident: UNIFFI_META_CONST_CATBIRD_MLS_RECORD_CIRCLESTORYOPENREQUEST,
    static_ident: UNIFFI_META_CATBIRD_MLS_RECORD_CIRCLESTORYOPENREQUEST,
    doc: "Inputs for opening a story. Pass every string exactly as it was read.",
    fields_len: 9u8,
    fields: [
        (sealed_json: String, "The object that `sealed_json` was published as, without the record's\nother fields. Cut it out of the record's raw bytes: a model type can add\na `$type` field when it encodes again, and then the story does not open."),
        (circle_id: String, ""),
        (space_uri: String, "In the `at:space/` form. The older `at://` form is refused."),
        (story_uri: String, "Where the story was read from."),
        (author_did: String, "The repo the story was read from. It must be the Circle's owner."),
        (created_at: String, "From the record, as it stands there."),
        (expires_at: String, "From the record, as it stands there."),
        (service_half: Vec<u8>, "The service's half: 32 bytes."),
        (now_ms: u64, "The server's time in Unix milliseconds. The user can change the\ndevice's own clock."),
    ]
}

impl Zeroize for CircleStoryOpenRequest {
    fn zeroize(&mut self) {
        self.service_half.zeroize();
    }
}

impl Drop for CircleStoryOpenRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CircleStoryOpenRequest {}

impl std::fmt::Debug for CircleStoryOpenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CircleStoryOpenRequest")
            .field("circle_id", &self.circle_id)
            .field("space_uri", &self.space_uri)
            .field("story_uri", &self.story_uri)
            .field("author_did", &self.author_did)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("service_half", &"<redacted>")
            .field("now_ms", &self.now_ms)
            .finish_non_exhaustive()
    }
}

/// JSON form of a [`SealedStory`]. Byte fields use the atproto `$bytes` form.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SealedStoryJson {
    author_epoch: EpochPublicDef,
    service_half_commitment: Bytes,
    recipients: Vec<Bytes>,
    ciphertext: Bytes,
    sig: Bytes,
}

impl SealedStoryJson {
    fn from_sealed(sealed: &SealedStory) -> Self {
        Self {
            author_epoch: EpochPublicDef::from_public(&sealed.author_epoch),
            service_half_commitment: Bytes::from_slice(&sealed.service_half_commitment),
            recipients: sealed
                .recipients
                .iter()
                .map(|wrap| Bytes::from_slice(wrap))
                .collect(),
            ciphertext: Bytes::from_slice(&sealed.ciphertext),
            sig: Bytes::from_slice(&sealed.sig),
        }
    }

    /// Checks the encoding only. [`story::open_story`] checks the rest.
    fn into_sealed(self) -> Result<SealedStory, CircleFfiError> {
        let bad = |e: labyrinth::Error| malformed(format!("sealed story: {e}"));
        Ok(SealedStory {
            author_epoch: self.author_epoch.to_public().map_err(bad)?,
            service_half_commitment: self
                .service_half_commitment
                .array("serviceHalfCommitment length")
                .map_err(bad)?,
            recipients: self.recipients.into_iter().map(|wrap| wrap.0).collect(),
            ciphertext: self.ciphertext.0,
            sig: self.sig.array("sig length").map_err(bad)?,
        })
    }
}

fn removal_unfinished() -> CircleFfiError {
    unavailable("a device is still being removed from this account")
}

/// Seal a story as this account for the members its owner approved.
///
/// Refused while this device is still removing another one. A removal that was
/// interrupted on some other device of the account can't be seen from here;
/// until that is finished, the removed device keeps the account's mailbox keys.
pub async fn seal_circle_story_for_session(
    session: &mut LabyrinthSession,
    req: CircleStorySealRequest,
) -> Result<CircleStorySealResult, CircleFfiError> {
    let author_did = session.did().to_owned();
    keys::require_owner_is_space_authority(&req.space_uri, &author_did)?;
    // The owner's own copy would still open on the device being removed.
    if session.has_pending_removals() {
        return Err(removal_unfinished());
    }
    let payload = StoryPayload {
        picture: req.picture.check()?.to_media_key(),
    };
    let header = StoryHeader {
        circle_id: req.circle_id,
        space_uri: req.space_uri,
        story_uri: req.story_uri,
        author_did,
        created_at: req.created_at,
        expires_at: req.expires_at,
    };
    story::check_times(&header, req.now_ms).map_err(|e| match e {
        CircleError::StoryExpired => malformed("the story has already ended"),
        e => e.into(),
    })?;
    // A fresh, verified read of the approved list. Asking for the next key
    // version selects everyone who is approved now, and creates nothing.
    let plan = session
        .plan_circle_key_wrap(
            &header.circle_id,
            &header.space_uri,
            None,
            &req.server_member_dids,
            req.server_highest_key_version,
        )
        .await?;
    let recipients = resolve_recipients(session, &plan).await?;
    // Unlike a Circle key, a story can't be wrapped again for those left out.
    // One member's broken server must not stop the owner, but a story that no
    // member can open is of no use.
    if recipients.member_dids.is_empty() {
        if !recipients.unreachable_dids.is_empty() {
            return Err(unavailable("no member's keys could be looked up"));
        }
        if !recipients.excluded_dids.is_empty() {
            return Err(unavailable("no approved member has usable keys yet"));
        }
        if !plan.missing.is_empty() {
            return Err(unavailable("the server lists none of the approved members"));
        }
    }
    // Readers accept only the epoch that the directory shows as the latest.
    if session.pending_directory_epoch().is_some() {
        return Err(unavailable(
            "this account's newest keys aren't published yet",
        ));
    }
    let (sealed, service_half) = story::seal_story(
        &payload,
        &header,
        &recipients.owner_keys,
        &recipients.owner_epoch,
        &recipients.verified,
    )?;
    Ok(CircleStorySealResult {
        sealed_json: to_json(&SealedStoryJson::from_sealed(&sealed))?,
        service_half: service_half.expose().to_vec(),
        service_half_commitment: sealed.service_half_commitment.to_vec(),
        author_epoch_head: sealed.author_epoch.head.to_vec(),
        recipient_dids: recipients.member_dids,
        unapproved: unapproved_accounts(Some(&plan.state), plan.unapproved),
        missing: plan.missing,
        excluded_dids: recipients.excluded_dids,
        excluded_reasons: recipients.excluded_reasons,
        unreachable_dids: recipients.unreachable_dids,
    })
}

/// What can be refused without going to the network. In particular, a server
/// can't make this device look up an account of its choosing.
fn header_to_open(req: &CircleStoryOpenRequest) -> Result<StoryHeader, CircleFfiError> {
    keys::require_owner_is_space_authority(&req.space_uri, &req.author_did)?;
    let header = StoryHeader {
        circle_id: req.circle_id.clone(),
        space_uri: req.space_uri.clone(),
        story_uri: req.story_uri.clone(),
        author_did: req.author_did.clone(),
        created_at: req.created_at.clone(),
        expires_at: req.expires_at.clone(),
    };
    story::check_times(&header, req.now_ms)?;
    Ok(header)
}

/// Verify and open a story. `Ok(None)` if this account can't open it, for
/// example because it joined the Circle later.
pub async fn open_circle_story_for_session(
    session: &mut LabyrinthSession,
    req: CircleStoryOpenRequest,
) -> Result<Option<CircleStoryPicture>, CircleFfiError> {
    let header = header_to_open(&req)?;
    let service_half = ServiceHalf::from_bytes(
        req.service_half
            .as_slice()
            .try_into()
            .map_err(|_| malformed("the service's half must be 32 bytes"))?,
    );
    let sealed = parse_json::<SealedStoryJson>("sealed story", &req.sealed_json)?.into_sealed()?;
    // The latest epoch only. An older one can belong to a device that the
    // owner removed because it was lost or stolen.
    let owner_epoch = session
        .latest_peer_epoch(&req.author_did)
        .await?
        .map_err(untrusted)?;
    let mine = session
        .recent_mailbox_keys(keys::CIRCLE_KEY_TRIAL_EPOCH_WINDOW)
        .await?;
    let my_heads: Vec<[u8; 32]> = mine.iter().map(|(_, head, _)| *head).collect();
    let my_keys: Vec<_> = mine.into_iter().map(|(seq, _, k)| (seq, k)).collect();
    let opened = story::open_story(
        &sealed,
        &header,
        &service_half,
        &story::StoryReader {
            owner_current_head: &owner_epoch.head,
            my_keys: &my_keys,
            my_heads: &my_heads,
        },
        req.now_ms,
    )?;
    opened
        .map(|payload| CircleStoryPicture::from_media_key(&payload.picture).check())
        .transpose()
}

impl CatbirdMlsClient {
    /// [`seal_circle_story_for_session`].
    pub fn circle_story_seal(
        &self,
        req: CircleStorySealRequest,
    ) -> Result<CircleStorySealResult, CircleFfiError> {
        self.circles_run(async {
            self.check_no_device_removal()?;
            let mut session = self.open_archive_session().await?;
            let sealed = seal_circle_story_for_session(&mut session, req).await?;
            // One may have begun in the meantime.
            self.check_no_device_removal()?;
            Ok(sealed)
        })?
    }

    /// A removal can also stop before the session knows about it.
    fn check_no_device_removal(&self) -> Result<(), CircleFfiError> {
        if self.unfinished_device_removals()?.is_empty() {
            Ok(())
        } else {
            Err(removal_unfinished())
        }
    }

    /// [`open_circle_story_for_session`].
    pub fn circle_story_open(
        &self,
        req: CircleStoryOpenRequest,
    ) -> Result<Option<CircleStoryPicture>, CircleFfiError> {
        // Before opening the session, as that already goes to the network.
        header_to_open(&req)?;
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            open_circle_story_for_session(&mut session, req).await
        })?
    }
}
