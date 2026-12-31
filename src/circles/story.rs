//! Circle stories: one picture that nobody can open after a day.
//!
//! A post is encrypted under the Circle key, so every device that keeps the
//! key can read it for good. A story gets its own random key instead, made
//! from two halves that never meet on a server:
//!
//! - the *member half* is wrapped to the approved members' mailbox keys, with
//!   the same anonymous list as a Circle key;
//! - the *service half* goes to the Circle service, which hands it to current
//!   members and destroys it when the story ends.
//!
//! The service can't open a story, because it never sees a member half. Once
//! the service half is gone, neither can anyone who recovers an old mailbox
//! key, a backup of the wrap list or the encrypted picture. The owner signs a
//! commitment to the service half, so the service can't swap it unnoticed.
//!
//! This only holds when the parties do their part. The service must keep its
//! half out of backups and really destroy it. Clients must keep halves, story
//! keys and pictures in memory, and must not wrap a story again for members
//! who join later. A member who can see a story can always photograph it.
//!
//! Readers accept only the owner's current mailbox epoch. When the owner's keys
//! change, stories that are still running stop opening, and the owner can post
//! them again. That way a thief with an old key can't post in the owner's name.

use ::labyrinth::aead::{decrypt_suite, encrypt, Suite};
use ::labyrinth::encoding::{kdf32, random};
use ::labyrinth::mailbox::{EpochPublic, MailboxKeys};
use ::labyrinth::padding::{pad, unpad};
use ::labyrinth::records::{datetime_from_ms, ms_from_datetime};
use petrel_spaces::{Nsid, SpaceRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::error::CircleError;
use super::keys::{
    open_from_recipients, require_owner_epoch, wrap_to_recipients, VerifiedRecipient, BUCKETS,
};
use super::post::{is_record_key, CircleMediaKey, PAYLOAD_MALFORMED};

/// The longest a story may last: 24 hours.
pub const MAX_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;

/// How far a story's start may lie ahead of the reader's clock.
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

/// Largest accepted story ciphertext. It holds a key and a description, not
/// the picture itself.
pub const MAX_CIPHERTEXT: usize = 16 * 1024;

/// Type of the Space that holds a Circle.
const CIRCLE_SPACE_TYPE: &str = "blue.catbird.circle.encrypted";

/// Longest accepted Circle ID. The parsers bound the other header fields.
const MAX_CIRCLE_ID: usize = 512;

/// Exact size of one wrap of a 32-byte half: version, X25519 key, ML-KEM-768
/// ciphertext, half and tag.
const WRAP_LEN: usize = 1 + 32 + 1088 + 32 + 16;

const TOO_LARGE: &str = "story is too large";

const CONTEXT_LABEL: &[u8] = b"catbird.circle.story.context.v1";
const COMMITMENT_LABEL: &[u8] = b"catbird.circle.story.service-half.v1";
const WRAP_LABEL: &[u8] = b"catbird.circle.story.wrap.v1";
const PAYLOAD_LABEL: &[u8] = b"catbird.circle.story.payload.v1";
const RECIPIENTS_LABEL: &[u8] = b"catbird.circle.story.recipients.v1";
const SIGNATURE_LABEL: &[u8] = b"catbird.circle.story.sig.v1";
const KEY_INFO: &[u8] = b"catbird.circle.story.key.v1";

/// The cleartext facts of a story. All of them are bound into its key, its
/// wraps and its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoryHeader {
    pub circle_id: String,
    pub space_uri: String,
    /// Where the story's record lives: `at://<author_did>/<collection>/<rkey>`.
    pub story_uri: String,
    /// Only the Circle's owner can post a story.
    pub author_did: String,
    /// UTC with milliseconds, as `2026-12-24T12:00:00.000Z`. No other spelling
    /// is accepted.
    pub created_at: String,
    /// Same form, at most [`MAX_LIFETIME_MS`] after `created_at`.
    pub expires_at: String,
}

/// What a story reveals: the key and details of its one encrypted picture.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoryPayload {
    pub picture: CircleMediaKey,
}

impl std::fmt::Debug for StoryPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoryPayload(<redacted>)")
    }
}

/// The half that the Circle service holds until the story ends.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ServiceHalf([u8; 32]);

impl ServiceHalf {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes to send to the service. Send them only there, and don't
    /// store them.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for ServiceHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServiceHalf(<redacted>)")
    }
}

/// The public part of a story. Without the service half it opens for nobody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedStory {
    /// The owner's epoch that wrapped and signed the story. The signature
    /// covers its head, which fixes the keys, the DID and the sequence number.
    /// Its `prev_sig` and attestation aren't covered, so don't rely on them.
    pub author_epoch: EpochPublic,
    pub service_half_commitment: [u8; 32],
    /// Anonymous wraps of the member half, padded and shuffled.
    pub recipients: Vec<Vec<u8>>,
    /// `suite (0x02) || nonce (24) || ct || tag (16) || key commitment (32)`.
    pub ciphertext: Vec<u8>,
    pub sig: [u8; 64],
}

/// Everything the opener knows about itself and the owner. The rules for each
/// field are those of [`super::keys::open_circle_key`].
#[derive(Clone, Copy)]
pub struct StoryReader<'a> {
    /// The head of the owner's current epoch, verified through the directory.
    /// Never take it from the story, and never pass a retired head.
    pub owner_current_head: &'a [u8; 32],
    pub my_keys: &'a [(u64, MailboxKeys)],
    pub my_heads: &'a [[u8; 32]],
}

/// Hashes fields with their lengths, so no two field lists hash alike.
fn hash_fields<'a>(label: &'a [u8], fields: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut hash = Sha256::new();
    for field in std::iter::once(label).chain(fields) {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

/// The bytes that [`hash_fields`] would hash.
fn frame_fields(label: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in std::iter::once(&label).chain(fields) {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn malformed(what: &str) -> CircleError {
    CircleError::Malformed(what.into())
}

fn crypto(e: ::labyrinth::Error) -> CircleError {
    CircleError::Crypto(e.to_string())
}

/// One moment has one spelling. That also refuses dates that don't exist,
/// which the parser alone would move to a later day.
fn milliseconds(datetime: &str) -> Result<u64, CircleError> {
    ms_from_datetime(datetime)
        .ok()
        .filter(|ms| datetime_from_ms(*ms) == datetime)
        .ok_or_else(|| malformed("story time is not UTC with milliseconds"))
}

/// Checks the header alone and returns when the story starts and ends.
fn validate_header(h: &StoryHeader) -> Result<(u64, u64), CircleError> {
    if !(1..=MAX_CIRCLE_ID).contains(&h.circle_id.len()) {
        return Err(malformed("story circle id is empty or too long"));
    }
    let space =
        SpaceRef::parse(&h.space_uri).map_err(|_| malformed("story space uri is invalid"))?;
    if space.space_type().as_str() != CIRCLE_SPACE_TYPE {
        return Err(malformed("story is not in a circle"));
    }
    if space.space_did().as_str() != h.author_did {
        return Err(CircleError::UntrustedSender {
            reason: "author is not the space authority".into(),
        });
    }
    let (collection, rkey) = h
        .story_uri
        .strip_prefix("at://")
        .and_then(|rest| rest.strip_prefix(h.author_did.as_str()))
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.split_once('/'))
        .ok_or_else(|| malformed("story uri is not in the author's repo"))?;
    if Nsid::parse(collection).is_err() || !is_record_key(rkey) {
        return Err(malformed("story uri does not name one record"));
    }
    let (starts, ends) = (milliseconds(&h.created_at)?, milliseconds(&h.expires_at)?);
    match ends.checked_sub(starts) {
        Some(1..=MAX_LIFETIME_MS) => Ok((starts, ends)),
        _ => Err(malformed("story must end within a day of its start")),
    }
}

/// One value that stands for the header and the owner's epoch.
fn story_context(h: &StoryHeader, author_epoch_head: &[u8; 32]) -> [u8; 32] {
    hash_fields(
        CONTEXT_LABEL,
        [
            h.circle_id.as_bytes(),
            h.space_uri.as_bytes(),
            h.story_uri.as_bytes(),
            h.author_did.as_bytes(),
            h.created_at.as_bytes(),
            h.expires_at.as_bytes(),
            author_epoch_head.as_slice(),
        ],
    )
}

/// The value the owner signs in place of the service half. The half is random,
/// so its hash gives nothing away.
fn commit_to_service_half(context: &[u8; 32], half: &ServiceHalf) -> [u8; 32] {
    hash_fields(COMMITMENT_LABEL, [context.as_slice(), &half.0])
}

/// Refuses a half other than the one the owner signed for.
fn require_service_half(
    context: &[u8; 32],
    commitment: &[u8; 32],
    half: &ServiceHalf,
) -> Result<(), CircleError> {
    if commit_to_service_half(context, half)
        .ct_eq(commitment)
        .into()
    {
        Ok(())
    } else {
        Err(CircleError::WrongServiceHalf)
    }
}

/// `HKDF-SHA256(member half || service half, salt = context)`. Each half is 32
/// random bytes, so the key is out of reach without both.
fn derive_story_key(
    context: &[u8; 32],
    member_half: &[u8; 32],
    service_half: &ServiceHalf,
) -> Zeroizing<[u8; 32]> {
    let mut halves = Zeroizing::new([0u8; 64]);
    halves[..32].copy_from_slice(member_half);
    halves[32..].copy_from_slice(&service_half.0);
    Zeroizing::new(kdf32(halves.as_slice(), Some(context), KEY_INFO))
}

fn wrap_aad(context: &[u8; 32], commitment: &[u8; 32], recipient_head: &[u8; 32]) -> Vec<u8> {
    frame_fields(WRAP_LABEL, &[context, commitment, recipient_head])
}

fn payload_aad(context: &[u8; 32], commitment: &[u8; 32]) -> Vec<u8> {
    frame_fields(PAYLOAD_LABEL, &[context, commitment])
}

/// The signature covers the wrap list too. Otherwise a server could swap in a
/// list that shuts a member out, and it would look like the owner did it.
fn signature_message(
    context: &[u8; 32],
    commitment: &[u8; 32],
    recipients: &[Vec<u8>],
    ciphertext: &[u8],
) -> Vec<u8> {
    let list_hash = hash_fields(RECIPIENTS_LABEL, recipients.iter().map(Vec::as_slice));
    let ciphertext_hash: [u8; 32] = Sha256::digest(ciphertext).into();
    frame_fields(
        SIGNATURE_LABEL,
        &[context, commitment, &list_hash, &ciphertext_hash],
    )
}

/// The payload as padded JSON. It's written into one fixed buffer, because a
/// buffer that grows leaves copies of the picture's key behind.
fn encode_payload(payload: &StoryPayload) -> Result<Zeroizing<Vec<u8>>, CircleError> {
    let mut buffer = Zeroizing::new(vec![0u8; MAX_CIPHERTEXT]);
    let mut rest = buffer.as_mut_slice();
    serde_json::to_writer(&mut rest, payload).map_err(|_| malformed(TOO_LARGE))?;
    let length = MAX_CIPHERTEXT - rest.len();
    Ok(Zeroizing::new(pad(&buffer[..length])))
}

/// Checks sizes before anything is hashed or decrypted, so that a stranger
/// can't make a reader or the service work on a huge record.
fn validate_shape(sealed: &SealedStory) -> Result<(), CircleError> {
    if !BUCKETS.contains(&sealed.recipients.len())
        || sealed.recipients.iter().any(|wrap| wrap.len() != WRAP_LEN)
    {
        return Err(malformed("story recipient list has the wrong size"));
    }
    if sealed.ciphertext.len() > MAX_CIPHERTEXT {
        return Err(malformed(TOO_LARGE));
    }
    if sealed.ciphertext.first() != Some(&(Suite::DndkGcm as u8)) {
        return Err(malformed("ciphertext suite is not DNDK-GCM"));
    }
    Ok(())
}

/// Seal a story with a fresh key for `recipients`, which must be exactly the
/// members the owner approved and must include the owner.
///
/// Returns the public part and the service half. Send the half to the service
/// before publishing the story. There is no way to seal the same story again:
/// after a failure, start over and get new halves.
pub fn seal_story(
    payload: &StoryPayload,
    h: &StoryHeader,
    owner: &MailboxKeys,
    owner_epoch: &EpochPublic,
    recipients: &[VerifiedRecipient],
) -> Result<(SealedStory, ServiceHalf), CircleError> {
    validate_header(h)?;
    if owner.sig_public != owner_epoch.keys.sig {
        return Err(malformed("owner keys do not match owner epoch"));
    }
    let mut member_half = Zeroizing::new([0u8; 32]);
    let mut service_half = ServiceHalf([0u8; 32]);
    random(member_half.as_mut_slice()).map_err(crypto)?;
    random(&mut service_half.0).map_err(crypto)?;
    let context = story_context(h, &owner_epoch.head);
    let commitment = commit_to_service_half(&context, &service_half);

    let recipients = wrap_to_recipients(
        &member_half,
        &h.author_did,
        owner,
        owner_epoch,
        recipients,
        |recipient_head| wrap_aad(&context, &commitment, recipient_head),
    )?;

    let key = derive_story_key(&context, &member_half, &service_half);
    let ciphertext = encrypt(
        Suite::DndkGcm,
        &key,
        &payload_aad(&context, &commitment),
        &encode_payload(payload)?,
    )
    .map_err(crypto)?;
    let sig = owner
        .sig_secret
        .sign(&signature_message(
            &context,
            &commitment,
            &recipients,
            &ciphertext,
        ))
        .map_err(crypto)?;

    let sealed = SealedStory {
        author_epoch: owner_epoch.clone(),
        service_half_commitment: commitment,
        recipients,
        ciphertext,
        sig,
    };
    // Never hand out a story that every reader would refuse for its size.
    validate_shape(&sealed)?;
    Ok((sealed, service_half))
}

/// Check that a story's header is well-formed, and that the story has started
/// and not ended. Returns when it ends, in Unix milliseconds. `now_ms` is as
/// for [`verify_story`], which runs this too.
pub fn check_times(h: &StoryHeader, now_ms: u64) -> Result<u64, CircleError> {
    let (starts, ends) = validate_header(h)?;
    if now_ms >= ends {
        return Err(CircleError::StoryExpired);
    }
    if starts > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(malformed("story starts in the future"));
    }
    Ok(ends)
}

/// Check a story without opening it: that it has started and not ended, that
/// its sizes are right, and that the Circle's owner signed it with their
/// current epoch. Returns when it ends, in Unix milliseconds.
///
/// [`open_story`] runs this too; run it earlier to avoid asking the service
/// for a half that can't be used. `now_ms` must be server
/// time, because a member controls the clock of their own device. An owner can
/// date a story up to [`MAX_CLOCK_SKEW_MS`] ahead, and it ends that much later.
/// See [`StoryReader`] for `owner_current_head`.
pub fn verify_story(
    sealed: &SealedStory,
    h: &StoryHeader,
    owner_current_head: &[u8; 32],
    now_ms: u64,
) -> Result<u64, CircleError> {
    let ends = check_times(h, now_ms)?;
    validate_shape(sealed)?;
    let author_epoch = &sealed.author_epoch;
    // The owner is the authority of the Space, which validate_header checked.
    require_owner_epoch(
        &h.author_did,
        author_epoch,
        &h.author_did,
        std::slice::from_ref(owner_current_head),
    )?;
    let context = story_context(h, &author_epoch.head);
    author_epoch
        .keys
        .sig
        .verify(
            &signature_message(
                &context,
                &sealed.service_half_commitment,
                &sealed.recipients,
                &sealed.ciphertext,
            ),
            &sealed.sig,
        )
        .map_err(|_| CircleError::BadSignature)?;
    Ok(ends)
}

/// [`verify_story`], and also that `half` is the one the owner signed for.
///
/// Returns when the half must be destroyed, in Unix milliseconds. Every reader
/// runs this check, because the Circle service can't: it gets the half before
/// the story is published, so it sees no signature. The owner sends the Circle ID,
/// Space URI, story URI, times, epoch head and commitment along, and with those
/// the service can only check that the half matches the commitment. Apart from
/// that, the service must:
/// - take halves only from the signed-in owner of the Space, for a story in the
///   owner's own repo;
/// - check the times as [`check_times`] does: the story hasn't ended, doesn't
///   start in the future and lasts a day at most;
/// - destroy the half earlier if the owner deletes the story;
/// - remember a story URI as used until the story ends, also after an early
///   deletion. Otherwise a member who kept the half could send it back and
///   revive the story, since everything about it is still validly signed.
pub fn accept_service_half(
    sealed: &SealedStory,
    h: &StoryHeader,
    half: &ServiceHalf,
    owner_current_head: &[u8; 32],
    now_ms: u64,
) -> Result<u64, CircleError> {
    let ends = verify_story(sealed, h, owner_current_head, now_ms)?;
    let context = story_context(h, &sealed.author_epoch.head);
    require_service_half(&context, &sealed.service_half_commitment, half)?;
    Ok(ends)
}

/// Verify and open a story with both halves.
///
/// Returns `Ok(None)` when no wrap is for this reader, which is what a member
/// sees who joined after the story was posted. Keep the result in memory only,
/// and drop it when the story ends.
pub fn open_story(
    sealed: &SealedStory,
    h: &StoryHeader,
    service_half: &ServiceHalf,
    reader: &StoryReader<'_>,
    now_ms: u64,
) -> Result<Option<StoryPayload>, CircleError> {
    accept_service_half(sealed, h, service_half, reader.owner_current_head, now_ms)?;
    let context = story_context(h, &sealed.author_epoch.head);
    let commitment = &sealed.service_half_commitment;
    let Some(member_half) = open_from_recipients(
        &sealed.recipients,
        &sealed.author_epoch,
        reader.my_keys,
        reader.my_heads,
        |recipient_head| wrap_aad(&context, commitment, recipient_head),
    )?
    else {
        return Ok(None);
    };
    let key = derive_story_key(&context, &member_half, service_half);
    let padded = Zeroizing::new(
        decrypt_suite(
            Suite::DndkGcm,
            &key,
            &payload_aad(&context, commitment),
            &sealed.ciphertext,
        )
        .map_err(crypto)?,
    );
    let json = Zeroizing::new(unpad(&padded).map_err(|_| malformed(PAYLOAD_MALFORMED))?);
    // Serde errors can quote what they choked on, so they never leave here.
    // Serde's own growing buffers aren't wiped, so freed memory can hold parts
    // of the picture's key for a while.
    serde_json::from_slice(&json)
        .map(Some)
        .map_err(|_| malformed(PAYLOAD_MALFORMED))
}

#[cfg(test)]
#[path = "story_tests.rs"]
mod tests;
