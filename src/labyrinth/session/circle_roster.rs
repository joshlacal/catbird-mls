//! The owner-approved member lists of this account's own Circles.
//!
//! Labyrinth decides what a list says and who a key version may go to. This
//! module adds what one device knows besides: the newest copy it has verified,
//! whether it was restored from a recovery method, which key version it created
//! last, and which Circles still have to be saved again after a device was
//! revoked. All of it lives in the per-account encrypted store.
//!
//! Nothing here widens access. A cached copy is only for display and for
//! detecting older copies; every wrap and every change starts with a fresh read.

use std::collections::{BTreeMap, BTreeSet};

use labyrinth::client::{
    ApprovalPlan, CircleOwnerState, ResealOutcome, RosterConfirmation, RosterStanding,
    VerifiedOwnerState, WrapDecision,
};
use serde::{Deserialize, Serialize};

use super::{map_error, mark_epoch_sync, LabyrinthSession, OrchestratorError};
use crate::labyrinth::StateVault;

/// How long another device of the owner may take to record a key version it
/// created before the owner is asked to replace that version.
pub const UNRECORDED_VERSION_WAIT_MS: u64 = 10 * 60 * 1000;

/// Attempts to store the cache against concurrent sessions of this account.
const CACHE_CAS_ATTEMPTS: usize = 8;

/// Why the owner has to confirm a Circle's member list before any key is
/// wrapped or any change is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationReason {
    /// No member list was ever confirmed for this Circle.
    NoList,
    /// This device was restored from a recovery method, and nothing it holds
    /// can tell whether the list it was offered is the newest one.
    Restored,
    /// A device that has since been removed could have written this list.
    RemovedDevice,
    /// The list lacks changes this device has already seen.
    MissingChanges,
}

#[derive(Debug)]
pub enum CircleRosterError {
    NeedsConfirmation(ConfirmationReason),
    /// Key version `version` exists but no verified list mentions it.
    /// `ask_owner` once the wait for another device to record it is over.
    UnrecordedKeyVersion {
        version: u64,
        ask_owner: bool,
    },
    InvalidInput(String),
    Session(OrchestratorError),
}

impl From<OrchestratorError> for CircleRosterError {
    fn from(error: OrchestratorError) -> Self {
        Self::Session(error)
    }
}

type RosterResult<T> = Result<T, CircleRosterError>;

/// One Circle as this device sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircleRosterView {
    /// `None` if this account has no saved state for the Circle.
    pub state: Option<CircleOwnerState>,
    pub needs_confirmation: Option<ConfirmationReason>,
    /// A key version this device created but has not recorded yet.
    pub uncommitted_key_version: Option<u64>,
    /// `(version, ask_owner)`; see [`CircleRosterError::UnrecordedKeyVersion`].
    pub unrecorded_key_version: Option<(u64, bool)>,
}

/// Who gets one key version, decided before any key is touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircleWrapPlan {
    /// The verified list the decision was made from.
    pub state: CircleOwnerState,
    pub key_version: u64,
    pub creates_version: bool,
    /// Approved accounts to wrap to. The owner is always added by the wrap.
    pub recipients: Vec<String>,
    /// Listed by the server but not approved; the flag says the owner removed
    /// the account earlier.
    pub unapproved: Vec<(String, bool)>,
    /// Approved but no longer listed by the server.
    pub missing: Vec<String>,
    /// Approved, but this version is not for them.
    pub excluded: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AcceptedRoster {
    state: CircleOwnerState,
    cid: Option<String>,
    cas_version: u64,
    epoch: u64,
}

impl From<&VerifiedOwnerState> for AcceptedRoster {
    fn from(v: &VerifiedOwnerState) -> Self {
        Self {
            state: v.state.clone(),
            cid: v.cid.clone(),
            cas_version: v.cas_version,
            epoch: v.epoch,
        }
    }
}

impl AcceptedRoster {
    fn verified(&self) -> VerifiedOwnerState {
        VerifiedOwnerState {
            state: self.state.clone(),
            cid: self.cid.clone(),
            cas_version: self.cas_version,
            epoch: self.epoch,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreatedVersion {
    version: u64,
    record_digest: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UnrecordedVersion {
    version: u64,
    first_seen_ms: u64,
}

/// Work left over from a rotation that took access away from a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AfterRotation {
    reseal: bool,
    replace_key: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct CachedCircle {
    accepted: Option<AcceptedRoster>,
    created: Option<CreatedVersion>,
    unrecorded: Option<UnrecordedVersion>,
    after_rotation: Option<AfterRotation>,
}

impl CachedCircle {
    fn accept(&mut self, read: &VerifiedOwnerState) {
        let newer = self
            .accepted
            .as_ref()
            .is_none_or(|a| read.cas_version >= a.cas_version);
        if newer {
            self.accepted = Some(read.into());
        }
        let current = self
            .accepted
            .as_ref()
            .map_or(0, |a| a.state.current_key_version);
        self.created.take_if(|c| c.version <= current);
        self.unrecorded.take_if(|u| u.version <= current);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct RosterCache {
    /// Set when this device was restored from a recovery method. A Circle then
    /// needs the owner's confirmation until this device has accepted a list.
    restored: bool,
    circles: BTreeMap<String, CachedCircle>,
}

fn cache_key(did: &str) -> String {
    format!("circle_rosters:{did}")
}

fn storage(message: String) -> OrchestratorError {
    OrchestratorError::Storage(message)
}

/// An unreadable cache counts as a restored device: the owner is asked again
/// instead of the device trusting whatever it is offered.
fn decode_cache(raw: Option<&[u8]>) -> RosterCache {
    let Some(raw) = raw else {
        return RosterCache::default();
    };
    serde_json::from_slice(raw).unwrap_or_else(|_| {
        tracing::warn!("Circle member list cache is unreadable; asking for confirmation again");
        RosterCache {
            restored: true,
            ..RosterCache::default()
        }
    })
}

fn update_cache<T>(
    vault: &dyn StateVault,
    did: &str,
    apply: impl Fn(&mut RosterCache) -> T,
) -> Result<T, OrchestratorError> {
    let key = cache_key(did);
    for _ in 0..CACHE_CAS_ATTEMPTS {
        let raw = vault.load(&key).map_err(OrchestratorError::Mls)?;
        let mut cache = decode_cache(raw.as_deref());
        let out = apply(&mut cache);
        let next = serde_json::to_vec(&cache)
            .map_err(|e| storage(format!("circle member list cache: {e}")))?;
        if raw.as_deref() == Some(next.as_slice()) {
            return Ok(out);
        }
        if vault
            .compare_exchange(&key, raw.as_deref(), &next)
            .map_err(OrchestratorError::Mls)?
        {
            return Ok(out);
        }
    }
    Err(storage(
        "circle member list cache changed concurrently".into(),
    ))
}

/// Forget every list this device accepted, because the mailbox they were in is
/// gone or this device leaves the account.
pub(in crate::labyrinth) fn clear_cache(
    vault: &dyn StateVault,
    did: &str,
) -> Result<(), OrchestratorError> {
    vault
        .delete(&cache_key(did))
        .map_err(OrchestratorError::Mls)
}

/// The newest list this device verified, without any network access. For
/// display only.
pub(crate) fn cached_state(
    vault: &dyn StateVault,
    did: &str,
    circle_id: &str,
) -> Result<Option<CircleOwnerState>, OrchestratorError> {
    let raw = vault
        .load(&cache_key(did))
        .map_err(OrchestratorError::Mls)?;
    Ok(decode_cache(raw.as_deref())
        .circles
        .remove(circle_id)
        .and_then(|c| c.accepted)
        .map(|a| a.state))
}

/// Must be stored before the restored session is.
pub(super) fn mark_restored(vault: &dyn StateVault, did: &str) -> Result<(), OrchestratorError> {
    update_cache(vault, did, |cache| {
        *cache = RosterCache {
            restored: true,
            ..RosterCache::default()
        };
    })
}

/// Old-form and current Space URIs of the same Space compare equal.
fn same_space(a: &str, b: &str) -> bool {
    let normal = |uri: &str| {
        labyrinth::client::owner_state::from_legacy_space_uri(uri).unwrap_or(uri.into())
    };
    normal(a) == normal(b)
}

fn confirmation_reason(standing: RosterStanding) -> Option<ConfirmationReason> {
    match standing {
        RosterStanding::Current => None,
        RosterStanding::NoRoster => Some(ConfirmationReason::NoList),
        RosterStanding::RetiredSecret => Some(ConfirmationReason::RemovedDevice),
        RosterStanding::Diverged => Some(ConfirmationReason::MissingChanges),
    }
}

/// Apply the wrap rule to every account the server or the list names.
pub(crate) fn plan_recipients(
    state: &CircleOwnerState,
    owner: &str,
    key_version: u64,
    server_member_dids: &[String],
) -> CircleWrapPlan {
    let listed: BTreeSet<&str> = server_member_dids.iter().map(String::as_str).collect();
    let everyone: BTreeSet<&str> = listed
        .iter()
        .copied()
        .chain(state.roster.keys().map(String::as_str))
        .filter(|did| *did != owner)
        .collect();
    let mut plan = CircleWrapPlan {
        key_version,
        creates_version: key_version > state.current_key_version,
        state: state.clone(),
        recipients: Vec::new(),
        unapproved: Vec::new(),
        missing: Vec::new(),
        excluded: Vec::new(),
    };
    for did in everyone {
        let owned = did.to_owned();
        match state.wrap_decision(did, key_version, listed.contains(did)) {
            WrapDecision::Include => plan.recipients.push(owned),
            WrapDecision::Unapproved { previously_removed } => {
                plan.unapproved.push((owned, previously_removed));
            }
            WrapDecision::Missing => plan.missing.push(owned),
            WrapDecision::LaterVersionOnly => plan.excluded.push((
                owned,
                "added without access to posts under this key version".into(),
            )),
            WrapDecision::GrantInFlight => plan.excluded.push((
                owned,
                "not yet on the server's member list; earlier versions follow once it is".into(),
            )),
            WrapDecision::Absent => {}
        }
    }
    plan
}

impl LabyrinthSession {
    fn cached_circle(&self, circle_id: &str) -> Result<(bool, CachedCircle), OrchestratorError> {
        let raw = self
            .placements
            .load(&cache_key(&self.did))
            .map_err(OrchestratorError::Mls)?;
        let mut cache = decode_cache(raw.as_deref());
        Ok((
            cache.restored,
            cache.circles.remove(circle_id).unwrap_or_default(),
        ))
    }

    fn update_circle<T>(
        &self,
        circle_id: &str,
        apply: impl Fn(&mut CachedCircle) -> T,
    ) -> Result<T, OrchestratorError> {
        update_cache(&*self.placements, &self.did, |cache| {
            apply(cache.circles.entry(circle_id.to_owned()).or_default())
        })
    }

    fn finish_roster<T>(
        &mut self,
        out: labyrinth::Result<T>,
    ) -> Result<Option<T>, OrchestratorError> {
        match self.try_finish(out)? {
            Ok(value) => Ok(Some(value)),
            Err(labyrinth::Error::RosterUnconfirmed) => Ok(None),
            Err(error) => {
                // The next open catches up with the mailbox first.
                mark_epoch_sync(&self.epoch_sync_mark, false);
                Err(map_error(error))
            }
        }
    }

    /// A fresh, verified read and whether it may be acted on.
    async fn read_roster(
        &mut self,
        circle_id: &str,
    ) -> RosterResult<(Option<VerifiedOwnerState>, Option<ConfirmationReason>)> {
        self.finish_rotation_work(circle_id).await?;
        let (restored, cached) = self.cached_circle(circle_id)?;
        let accepted = cached.accepted.map(|a| a.state);
        let restored = restored && accepted.is_none();
        let out = self
            .lab
            .read_circle_roster(circle_id, accepted.as_ref())
            .await;
        let Some((read, standing)) = self.finish(out)? else {
            return Ok((None, Some(ConfirmationReason::NoList)));
        };
        let reason = match confirmation_reason(standing) {
            None if restored => Some(ConfirmationReason::Restored),
            reason => reason,
        };
        if reason.is_none() {
            self.update_circle(circle_id, |c| c.accept(&read))?;
        }
        Ok((Some(read), reason))
    }

    /// The accepted copy a change starts from. Labyrinth reads and judges the
    /// stored one again; only what it cannot know is checked here.
    async fn begin_roster_change(
        &mut self,
        circle_id: &str,
    ) -> RosterResult<Option<CircleOwnerState>> {
        self.finish_rotation_work(circle_id).await?;
        let (restored, cached) = self.cached_circle(circle_id)?;
        if restored && cached.accepted.is_none() {
            return Err(CircleRosterError::NeedsConfirmation(
                ConfirmationReason::Restored,
            ));
        }
        Ok(cached.accepted.map(|a| a.state))
    }

    async fn end_roster_change<T>(
        &mut self,
        circle_id: &str,
        out: labyrinth::Result<(VerifiedOwnerState, T)>,
    ) -> RosterResult<(CircleOwnerState, T)> {
        let Some((read, value)) = self.finish_roster(out)? else {
            let (_, reason) = self.read_roster(circle_id).await?;
            return Err(CircleRosterError::NeedsConfirmation(
                reason.unwrap_or(ConfirmationReason::NoList),
            ));
        };
        self.update_circle(circle_id, |c| c.accept(&read))?;
        Ok((read.state, value))
    }

    /// Track a key version the server holds and the verified list does not
    /// mention. Returns whether the wait for another device is over.
    fn note_unrecorded_version(
        &self,
        circle_id: &str,
        version: u64,
    ) -> Result<bool, OrchestratorError> {
        let now = self.transport.now_ms();
        self.update_circle(circle_id, |c| {
            // The wait starts once and does not restart when the claimed
            // version changes. A start in the future means the clock moved.
            let first_seen_ms = c
                .unrecorded
                .map(|u| u.first_seen_ms)
                .filter(|at| *at <= now)
                .unwrap_or(now);
            c.unrecorded = Some(UnrecordedVersion {
                version,
                first_seen_ms,
            });
            now - first_seen_ms >= UNRECORDED_VERSION_WAIT_MS
        })
    }

    /// Read one Circle's list. `server_highest_key_version` is the newest key
    /// version the server lists (0 if none); it can only cause a refusal.
    pub async fn circle_roster(
        &mut self,
        circle_id: &str,
        server_highest_key_version: u64,
    ) -> RosterResult<CircleRosterView> {
        let (read, needs_confirmation) = self.read_roster(circle_id).await?;
        let current = read.as_ref().map_or(0, |r| r.state.current_key_version);
        let mut unrecorded_key_version = None;
        if needs_confirmation.is_none() && server_highest_key_version > current {
            let ask = self.note_unrecorded_version(circle_id, server_highest_key_version)?;
            unrecorded_key_version = Some((server_highest_key_version, ask));
        }
        let (_, cached) = self.cached_circle(circle_id)?;
        Ok(CircleRosterView {
            state: read.map(|r| r.state),
            needs_confirmation,
            uncommitted_key_version: cached.created.map(|c| c.version),
            unrecorded_key_version,
        })
    }

    /// Ids of all Circles with a saved list, as the server reports them, plus
    /// those this device knows of.
    pub async fn circle_ids_with_roster(&mut self) -> Result<Vec<String>, OrchestratorError> {
        let out = self.lab.list_circle_ids().await;
        let mut ids: BTreeSet<String> = self.finish(out)?.into_iter().collect();
        ids.extend(self.cached_circle_ids()?);
        Ok(ids.into_iter().collect())
    }

    fn cached_circle_ids(&self) -> Result<Vec<String>, OrchestratorError> {
        let raw = self
            .placements
            .load(&cache_key(&self.did))
            .map_err(OrchestratorError::Mls)?;
        Ok(decode_cache(raw.as_deref())
            .circles
            .into_iter()
            .filter(|(_, c)| c.accepted.is_some())
            .map(|(id, _)| id)
            .collect())
    }

    /// The owner answered who is in the Circle. Also how a new Circle starts.
    pub async fn confirm_circle_roster(
        &mut self,
        circle_id: &str,
        space_uri: &str,
        answer: &RosterConfirmation,
    ) -> RosterResult<CircleOwnerState> {
        let out = self
            .lab
            .confirm_circle_roster(circle_id, space_uri, answer)
            .await;
        let read = self.finish(out)?;
        self.update_circle(circle_id, |c| {
            *c = CachedCircle {
                accepted: Some((&read).into()),
                ..CachedCircle::default()
            };
        })?;
        Ok(read.state)
    }

    pub async fn approve_circle_member(
        &mut self,
        circle_id: &str,
        did: &str,
        include_missed_posts: bool,
    ) -> RosterResult<(CircleOwnerState, ApprovalPlan)> {
        let accepted = self.begin_roster_change(circle_id).await?;
        let out = self
            .lab
            .approve_circle_member(circle_id, accepted.as_ref(), did, include_missed_posts)
            .await;
        self.end_roster_change(circle_id, out).await
    }

    pub async fn remove_circle_member(
        &mut self,
        circle_id: &str,
        did: &str,
    ) -> RosterResult<CircleOwnerState> {
        let accepted = self.begin_roster_change(circle_id).await?;
        let out = self
            .lab
            .remove_circle_member(circle_id, accepted.as_ref(), did)
            .await
            .map(|read| (read, ()));
        Ok(self.end_roster_change(circle_id, out).await?.0)
    }

    pub async fn settle_circle_member(
        &mut self,
        circle_id: &str,
        did: &str,
        seq: u64,
    ) -> RosterResult<CircleOwnerState> {
        let accepted = self.begin_roster_change(circle_id).await?;
        let out = self
            .lab
            .settle_circle_member(circle_id, accepted.as_ref(), did, seq)
            .await
            .map(|read| (read, ()));
        Ok(self.end_roster_change(circle_id, out).await?.0)
    }

    pub async fn set_circle_history_policy(
        &mut self,
        circle_id: &str,
        new_members_see_history: bool,
    ) -> RosterResult<CircleOwnerState> {
        let accepted = self.begin_roster_change(circle_id).await?;
        let out = self
            .lab
            .set_circle_history_policy(circle_id, accepted.as_ref(), new_members_see_history)
            .await
            .map(|read| (read, ()));
        Ok(self.end_roster_change(circle_id, out).await?.0)
    }

    /// The owner asked for a new key version. With a version nobody recorded,
    /// this is refused until the wait for another device is over.
    pub async fn replace_circle_key(
        &mut self,
        circle_id: &str,
        server_highest_key_version: u64,
    ) -> RosterResult<CircleOwnerState> {
        let view = self
            .circle_roster(circle_id, server_highest_key_version)
            .await?;
        if let Some((version, ask_owner @ false)) = view.unrecorded_key_version {
            return Err(CircleRosterError::UnrecordedKeyVersion { version, ask_owner });
        }
        let accepted = self.begin_roster_change(circle_id).await?;
        let out = self
            .lab
            .require_circle_key_version(circle_id, accepted.as_ref(), server_highest_key_version)
            .await
            .map(|read| (read, ()));
        Ok(self.end_roster_change(circle_id, out).await?.0)
    }

    /// Decide who gets a key version. `key_version` is a recorded version to
    /// wrap again, or `None` to create the next one. `server_member_dids` is
    /// untrusted: it can leave accounts out, never bring one in.
    pub async fn plan_circle_key_wrap(
        &mut self,
        circle_id: &str,
        space_uri: &str,
        key_version: Option<u64>,
        server_member_dids: &[String],
        server_highest_key_version: u64,
    ) -> RosterResult<CircleWrapPlan> {
        let (read, reason) = self.read_roster(circle_id).await?;
        let state = match (read, reason) {
            (Some(read), None) => read.state,
            (_, reason) => {
                return Err(CircleRosterError::NeedsConfirmation(
                    reason.unwrap_or(ConfirmationReason::NoList),
                ))
            }
        };
        if !same_space(&state.space_uri, space_uri) {
            return Err(CircleRosterError::InvalidInput(
                "space_uri is not this Circle's Space".into(),
            ));
        }
        if server_highest_key_version > state.current_key_version {
            let ask_owner = self.note_unrecorded_version(circle_id, server_highest_key_version)?;
            return Err(CircleRosterError::UnrecordedKeyVersion {
                version: server_highest_key_version,
                ask_owner,
            });
        }
        let key_version = match key_version {
            None => state.next_key_version().map_err(map_error)?,
            Some(v) if (1..=state.current_key_version).contains(&v) => v,
            Some(_) => {
                return Err(CircleRosterError::InvalidInput(
                    "key_version is not a recorded version; leave it out to create one".into(),
                ))
            }
        };
        Ok(plan_recipients(
            &state,
            &self.did,
            key_version,
            server_member_dids,
        ))
    }

    /// Remember the record this device is about to publish as `version`.
    pub(crate) fn note_created_key_version(
        &self,
        circle_id: &str,
        version: u64,
        record_digest: &str,
    ) -> Result<(), OrchestratorError> {
        self.update_circle(circle_id, |c| {
            c.created = Some(CreatedVersion {
                version,
                record_digest: record_digest.to_owned(),
            });
        })
    }

    /// Record `version` as current, given the digest of the record read back
    /// from the server. Only a record this device created counts.
    pub(crate) async fn record_circle_key_version(
        &mut self,
        circle_id: &str,
        version: u64,
        record_digest: &str,
    ) -> RosterResult<CircleOwnerState> {
        let (_, cached) = self.cached_circle(circle_id)?;
        if let Some(accepted) = &cached.accepted {
            // A repeat after the first answer was lost.
            if cached.created.is_none() && accepted.state.current_key_version >= version {
                return Ok(accepted.state.clone());
            }
        }
        let ours = cached
            .created
            .is_some_and(|c| c.version == version && c.record_digest == record_digest);
        if !ours {
            return Err(CircleRosterError::InvalidInput(
                "the key record is not the one this device created".into(),
            ));
        }
        let accepted = self.begin_roster_change(circle_id).await?;
        let out = self
            .lab
            .record_circle_key_version(circle_id, accepted.as_ref(), version)
            .await
            .map(|read| (read, ()));
        Ok(self.end_roster_change(circle_id, out).await?.0)
    }

    /// Verify every Circle's list while the current mailbox secret is still
    /// the newest one, and note what has to follow the rotation. A Circle that
    /// cannot be read now is saved again from the copy verified last.
    /// `replace_keys`: the rotation takes access from a device that may hold
    /// the Circle keys.
    pub(super) async fn prepare_rosters_for_rotation(
        &mut self,
        replace_keys: bool,
    ) -> Result<(), OrchestratorError> {
        let ids = match self.circle_ids_with_roster().await {
            Ok(ids) => ids,
            Err(error) => {
                tracing::warn!(%error, "could not list Circles before a mailbox rotation");
                self.cached_circle_ids()?
            }
        };
        for id in &ids {
            if self.read_roster(id).await.is_err() {
                tracing::warn!("could not read a Circle's member list before a mailbox rotation");
            }
        }
        update_cache(&*self.placements, &self.did, |cache| {
            for circle in cache.circles.values_mut() {
                if circle.accepted.is_some() {
                    let owed = circle.after_rotation.is_some_and(|w| w.replace_key);
                    circle.after_rotation = Some(AfterRotation {
                        reseal: true,
                        replace_key: replace_keys || owed,
                    });
                }
            }
        })
    }

    /// Do what [`Self::prepare_rosters_for_rotation`] noted. The rotation has
    /// already happened, so a failure here never fails it: the work stays
    /// noted and comes before the next use of that Circle.
    pub(super) async fn finish_rosters_after_rotation(&mut self) {
        let ids = match self.cached_circle_ids() {
            Ok(ids) => ids,
            Err(error) => {
                tracing::warn!(%error, "could not load Circles after a mailbox rotation");
                return;
            }
        };
        for id in ids {
            if let Err(error) = self.finish_rotation_work(&id).await {
                tracing::warn!(%error, "a Circle still has to be saved again after a rotation");
            }
        }
    }

    /// While a device removal is unfinished the mailbox secret has not changed
    /// yet: a Circle key made now could still be read by the removed device. The
    /// work stays noted until the removal is finished.
    async fn finish_rotation_work(&mut self, circle_id: &str) -> Result<(), OrchestratorError> {
        if self.has_pending_removals() {
            return Ok(());
        }
        let (_, cached) = self.cached_circle(circle_id)?;
        let (Some(mut work), Some(accepted)) = (cached.after_rotation, cached.accepted) else {
            return Ok(());
        };
        if work.reseal {
            let out = self
                .lab
                .reseal_circle_owner_state(&accepted.verified())
                .await;
            let outcome = self.finish(out)?;
            work.reseal = false;
            self.update_circle(circle_id, |c| {
                if let ResealOutcome::Resealed(read) = &outcome {
                    c.accept(read);
                }
                c.after_rotation = Some(work);
            })?;
        }
        if work.replace_key {
            let accepted = self.cached_circle(circle_id)?.1.accepted.map(|a| a.state);
            let out = self
                .lab
                .require_circle_key_version(circle_id, accepted.as_ref(), 0)
                .await;
            // Without a usable list there is nothing to owe: confirming it
            // calls for a new version anyway.
            if let Some(read) = self.finish_roster(out)? {
                self.update_circle(circle_id, |c| c.accept(&read))?;
            }
        }
        self.update_circle(circle_id, |c| c.after_rotation = None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use labyrinth::client::RosterState;

    #[derive(Default)]
    struct Vault(std::sync::Mutex<BTreeMap<String, Vec<u8>>>);

    impl StateVault for Vault {
        fn load(&self, key: &str) -> Result<Option<Vec<u8>>, crate::MLSError> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        fn compare_exchange(
            &self,
            key: &str,
            expected: Option<&[u8]>,
            next: &[u8],
        ) -> Result<bool, crate::MLSError> {
            let mut map = self.0.lock().unwrap();
            if map.get(key).map(Vec::as_slice) != expected {
                return Ok(false);
            }
            map.insert(key.to_owned(), next.to_vec());
            Ok(true)
        }
        fn delete(&self, key: &str) -> Result<(), crate::MLSError> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
    }

    const DID: &str = "did:plc:owner";

    fn read(cas_version: u64, current: u64) -> VerifiedOwnerState {
        let mut state =
            CircleOwnerState::without_roster("c1", "at:space/x", "2026-12-24T10:00:00.000Z");
        state.current_key_version = current;
        VerifiedOwnerState {
            state,
            cid: Some(format!("cid-{cas_version}")),
            cas_version,
            epoch: 0,
        }
    }

    #[test]
    fn an_older_copy_never_replaces_the_accepted_one() {
        let mut c = CachedCircle::default();
        c.accept(&read(4, 2));
        c.accept(&read(3, 9));
        assert_eq!(c.accepted.as_ref().unwrap().cas_version, 4);
        assert_eq!(c.accepted.unwrap().state.current_key_version, 2);
    }

    #[test]
    fn recording_a_version_settles_what_was_noted_about_it() {
        let mut c = CachedCircle {
            created: Some(CreatedVersion {
                version: 3,
                record_digest: "d".into(),
            }),
            unrecorded: Some(UnrecordedVersion {
                version: 3,
                first_seen_ms: 1,
            }),
            ..CachedCircle::default()
        };
        c.accept(&read(1, 2));
        assert!(c.created.is_some() && c.unrecorded.is_some());
        c.accept(&read(2, 3));
        assert!(c.created.is_none() && c.unrecorded.is_none());
    }

    #[test]
    fn restoring_forgets_accepted_lists_and_an_unreadable_cache_counts_as_restored() {
        let vault = Vault::default();
        update_cache(&vault, DID, |cache| {
            cache
                .circles
                .entry("c1".into())
                .or_default()
                .accept(&read(1, 1));
        })
        .unwrap();
        let load = || decode_cache(vault.load(&cache_key(DID)).unwrap().as_deref());
        assert!(!load().restored);
        assert_eq!(load().circles.len(), 1);
        mark_restored(&vault, DID).unwrap();
        assert!(load().restored);
        assert!(load().circles.is_empty());
        clear_cache(&vault, DID).unwrap();
        assert_eq!(load(), RosterCache::default());
        assert!(decode_cache(Some(b"{")).restored);
    }

    proptest::proptest! {
        /// Whatever the server lists, only the owner's approved accounts are
        /// recipients, and every listed stranger is reported.
        #[test]
        fn recipients_are_always_approved(
            roster in proptest::collection::btree_map(0u8..12, (proptest::bool::ANY, 0u64..6, proptest::bool::ANY), 0..10),
            listed in proptest::collection::vec(0u8..16, 0..20),
            current in 0u64..6,
            key_version in 1u64..8,
        ) {
            let name = |n: u8| if n == 0 { DID.to_owned() } else { format!("did:plc:m{n}") };
            let mut state = CircleOwnerState::without_roster("c1", "at:space/x", "2026-12-24T10:00:00.000Z");
            state.current_key_version = current;
            for (n, (approved, history_from, settled)) in &roster {
                state.roster.insert(name(*n), labyrinth::client::RosterEntry {
                    state: if *approved { RosterState::Approved } else { RosterState::Removed },
                    seq: 1,
                    history_from: *history_from,
                    settled: *settled,
                    decided_at: String::new(),
                });
            }
            let listed: Vec<String> = listed.into_iter().map(name).collect();
            let plan = plan_recipients(&state, DID, key_version, &listed);
            let mut seen = BTreeSet::new();
            for did in &plan.recipients {
                let entry = state.roster.get(did).expect("recipient has an entry");
                proptest::prop_assert!(did != DID && seen.insert(did.clone()));
                proptest::prop_assert_eq!(entry.state, RosterState::Approved);
                proptest::prop_assert!(entry.history_from <= key_version);
                // Unlisted only while the grant is on its way.
                proptest::prop_assert!(listed.contains(did) || (!entry.settled && key_version >= current));
            }
            for did in listed.iter().filter(|d| *d != DID && !state.is_approved(d)) {
                proptest::prop_assert!(plan.unapproved.iter().any(|(d, _)| d == did));
            }
        }
    }

    #[test]
    fn both_forms_of_a_space_uri_name_the_same_space() {
        assert!(same_space(
            "at://did:plc:owner/space/t/1",
            "at:space/did:plc:owner/t/1"
        ));
        assert!(!same_space(
            "at:space/did:plc:owner/t/1",
            "at:space/did:plc:owner/t/2"
        ));
    }
}
