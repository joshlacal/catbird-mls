//! UniFFI surface for the owner-approved member list of a Circle.
//!
//! The list lives in this account's encrypted owner state and only changes
//! through the calls here. A member list from a server is always an input
//! called `server_member_dids`: it is compared with the approved list, and can
//! leave accounts out of a key wrap but never bring one in.

use std::collections::BTreeSet;

use labyrinth::client::{ApprovalPlan, CircleOwnerState, RosterConfirmation, RosterState};

use super::circles_ffi::{
    key_record_identity, malformed, resolve_members, CircleFfiError, CircleUnapprovedAccount,
};
use crate::client::CatbirdMlsClient;
use crate::labyrinth::session::circle_roster::{
    plan_recipients, CircleRosterError, CircleRosterView, ConfirmationReason,
};
use crate::labyrinth::LabyrinthSession;

/// Why the owner has to confirm the member list. Until then no key is wrapped
/// and the list cannot be changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CircleConfirmationReason {
    /// No list was ever confirmed. The only list there is comes from the server.
    NoList,
    /// This device was restored from a recovery method and cannot tell whether
    /// the list it was offered is the newest one.
    Restored,
    /// A device that has since been removed could have written this list.
    RemovedDevice,
    /// The list lacks changes this device has already seen.
    MissingChanges,
}

impl From<ConfirmationReason> for CircleConfirmationReason {
    fn from(reason: ConfirmationReason) -> Self {
        match reason {
            ConfirmationReason::NoList => Self::NoList,
            ConfirmationReason::Restored => Self::Restored,
            ConfirmationReason::RemovedDevice => Self::RemovedDevice,
            ConfirmationReason::MissingChanges => Self::MissingChanges,
        }
    }
}

impl From<CircleRosterError> for CircleFfiError {
    fn from(error: CircleRosterError) -> Self {
        match error {
            CircleRosterError::NeedsConfirmation(why) => Self::NeedsConfirmation {
                confirmation: why.into(),
            },
            CircleRosterError::UnrecordedKeyVersion { version, ask_owner } => {
                Self::UnrecordedKeyVersion { version, ask_owner }
            }
            CircleRosterError::InvalidInput(reason) => Self::Malformed { reason },
            CircleRosterError::Session(error) => error.into(),
        }
    }
}

/// One account the owner approved or removed. A removed account keeps its entry.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CircleRosterMember {
    pub did: String,
    /// False once the owner removed the account.
    pub approved: bool,
    /// Earliest key version the account may receive.
    pub history_from: u64,
    /// Identifies the decision; pass it to `settle_circle_member`.
    pub seq: u64,
    /// Whether the matching change of the server's list is done. If not, it is
    /// still to be made (grant if `approved`, removal if not).
    pub settled: bool,
    pub decided_at: String,
}

/// The member list of one Circle and what needs the owner's attention.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CircleRoster {
    pub circle_id: String,
    /// Set: show the confirmation sheet. `members` is then only a proposal.
    pub needs_confirmation: Option<CircleConfirmationReason>,
    pub members: Vec<CircleRosterMember>,
    /// Whether accounts added from now on see earlier posts.
    pub new_members_see_history: bool,
    pub current_key_version: u64,
    /// A new key version is owed: create one with `circle_key_wrap`.
    pub needs_new_key_version: bool,
    /// This device created this version but has not recorded it. Read the key
    /// record back and pass it to `record_circle_key_version`.
    pub uncommitted_key_version: Option<u64>,
    /// The server holds this key version and no verified list mentions it.
    pub unrecorded_key_version: Option<u64>,
    /// The wait for another device to record it is over: offer
    /// `replace_circle_key`.
    pub ask_owner_to_replace_key: bool,
    pub confirmed_at: Option<String>,
    /// On the server's list without the owner's approval.
    pub unapproved: Vec<CircleUnapprovedAccount>,
    /// Approved, but no longer on the server's list.
    pub missing: Vec<String>,
}

/// The owner's answer to "who is in this Circle?".
#[derive(Debug, Clone, uniffi::Record)]
pub struct CircleRosterConfirmRequest {
    pub circle_id: String,
    pub space_uri: String,
    pub approved_dids: Vec<String>,
    pub rejected_dids: Vec<String>,
    /// The server's current list, to tell which changes are still to be made
    /// there. Empty for a new Circle.
    pub server_member_dids: Vec<String>,
    pub new_members_see_history: bool,
    /// Newest key version the server lists, 0 if none.
    pub server_highest_key_version: u64,
}

/// What has to happen after an account was approved.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CircleApproval {
    /// Earliest key version the account may receive.
    pub history_from: u64,
    /// True: create `key_version`, then grant. False: grant, then wrap the
    /// versions from `history_from` to `key_version` again.
    pub needs_new_key_version: bool,
    pub key_version: u64,
    /// Pass to `settle_circle_member` once the server has granted access.
    pub seq: u64,
    pub previously_removed: bool,
}

impl From<ApprovalPlan> for CircleApproval {
    fn from(plan: ApprovalPlan) -> Self {
        Self {
            history_from: plan.history_from,
            needs_new_key_version: plan.needs_new_version,
            key_version: plan.key_version,
            seq: plan.seq,
            previously_removed: plan.previously_removed,
        }
    }
}

/// Whether an account has verified keys a Circle key could be wrapped to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CircleRecipientCheck {
    pub can_receive_key: bool,
    /// Diagnostic text when it cannot.
    pub reason: Option<String>,
}

pub(super) fn unapproved_accounts(
    state: Option<&CircleOwnerState>,
    accounts: Vec<(String, bool)>,
) -> Vec<CircleUnapprovedAccount> {
    accounts
        .into_iter()
        .map(|(did, previously_removed)| CircleUnapprovedAccount {
            removed_at: state
                .and_then(|s| s.roster.get(&did))
                .map(|e| e.decided_at.clone()),
            did,
            previously_removed,
        })
        .collect()
}

fn roster_dto(
    circle_id: &str,
    owner: &str,
    view: CircleRosterView,
    server_member_dids: &[String],
) -> CircleRoster {
    let (unrecorded_key_version, ask_owner_to_replace_key) = match view.unrecorded_key_version {
        Some((version, ask)) => (Some(version), ask),
        None => (None, false),
    };
    let empty = CircleOwnerState::without_roster(circle_id, "", "");
    let state = view.state.as_ref().unwrap_or(&empty);
    let plan = plan_recipients(state, owner, state.current_key_version, server_member_dids);
    CircleRoster {
        circle_id: circle_id.to_owned(),
        needs_confirmation: view.needs_confirmation.map(Into::into),
        members: state
            .roster
            .iter()
            .map(|(did, entry)| CircleRosterMember {
                did: did.clone(),
                approved: entry.state == RosterState::Approved,
                history_from: entry.history_from,
                seq: entry.seq,
                settled: entry.settled,
                decided_at: entry.decided_at.clone(),
            })
            .collect(),
        new_members_see_history: state.new_members_see_history(),
        current_key_version: state.current_key_version,
        needs_new_key_version: state.needs_new_version(),
        uncommitted_key_version: view.uncommitted_key_version,
        unrecorded_key_version,
        ask_owner_to_replace_key,
        confirmed_at: state.roster_confirmed.as_ref().map(|c| c.at.clone()),
        unapproved: unapproved_accounts(Some(state), plan.unapproved),
        missing: plan.missing,
    }
}

fn changed(circle_id: &str, owner: &str, state: CircleOwnerState) -> CircleRoster {
    let view = CircleRosterView {
        state: Some(state),
        needs_confirmation: None,
        uncommitted_key_version: None,
        unrecorded_key_version: None,
    };
    let mut roster = roster_dto(circle_id, owner, view, &[]);
    // No server list was given, so nothing can be said about it.
    roster.missing.clear();
    roster
}

fn check_member(owner: &str, did: &str) -> Result<(), CircleFfiError> {
    if did == owner {
        return Err(malformed("the owner is not a list member"));
    }
    if !did.starts_with("did:") {
        return Err(malformed("member is not a DID"));
    }
    Ok(())
}

pub async fn circle_roster_for_session(
    session: &mut LabyrinthSession,
    circle_id: &str,
    server_member_dids: &[String],
    server_highest_key_version: u64,
) -> Result<CircleRoster, CircleFfiError> {
    let view = session
        .circle_roster(circle_id, server_highest_key_version)
        .await?;
    Ok(roster_dto(
        circle_id,
        session.did(),
        view,
        server_member_dids,
    ))
}

pub async fn confirm_circle_roster_for_session(
    session: &mut LabyrinthSession,
    req: CircleRosterConfirmRequest,
) -> Result<CircleRoster, CircleFfiError> {
    let owner = session.did().to_owned();
    let approved: BTreeSet<String> = req.approved_dids.into_iter().collect();
    let rejected: BTreeSet<String> = req.rejected_dids.into_iter().collect();
    for did in approved.iter().chain(&rejected) {
        check_member(&owner, did)?;
    }
    if !approved.is_disjoint(&rejected) {
        return Err(malformed("an account is both approved and rejected"));
    }
    let answer = RosterConfirmation {
        approved,
        rejected,
        listed: req.server_member_dids.into_iter().collect(),
        new_members_see_history: req.new_members_see_history,
        highest_key_version: req.server_highest_key_version,
    };
    let state = session
        .confirm_circle_roster(&req.circle_id, &req.space_uri, &answer)
        .await?;
    Ok(changed(&req.circle_id, &owner, state))
}

pub async fn approve_circle_member_for_session(
    session: &mut LabyrinthSession,
    circle_id: &str,
    did: &str,
    include_missed_posts: bool,
) -> Result<CircleApproval, CircleFfiError> {
    check_member(session.did(), did)?;
    let (_, plan) = session
        .approve_circle_member(circle_id, did, include_missed_posts)
        .await?;
    Ok(plan.into())
}

/// Record a created key version. `record_json` is the key record as read back
/// from the server after writing it.
pub async fn record_circle_key_version_for_session(
    session: &mut LabyrinthSession,
    circle_id: &str,
    record_json: &str,
) -> Result<CircleRoster, CircleFfiError> {
    let (version, digest) = key_record_identity(record_json)?;
    let state = session
        .record_circle_key_version(circle_id, version, &digest)
        .await?;
    Ok(changed(circle_id, session.did(), state))
}

pub async fn check_circle_key_recipient_for_session(
    session: &mut LabyrinthSession,
    did: &str,
) -> Result<CircleRecipientCheck, CircleFfiError> {
    check_member(session.did(), did)?;
    let resolved = resolve_members(session, &[did]).await?;
    let can_receive_key = resolved.roster.iter().any(|(d, _)| d == did);
    Ok(CircleRecipientCheck {
        can_receive_key,
        reason: (!can_receive_key).then(|| {
            resolved
                .excluded
                .into_iter()
                .find(|(d, _)| d == did)
                .map_or_else(
                    || super::circles_ffi::NO_PUBLISHED_EPOCH.to_owned(),
                    |(_, reason)| reason,
                )
        }),
    })
}

#[uniffi::export]
impl CatbirdMlsClient {
    /// Read and verify a Circle's member list. Pass the server's current member
    /// list and newest key version to learn what differs.
    pub fn circle_roster(
        &self,
        circle_id: String,
        server_member_dids: Vec<String>,
        server_highest_key_version: u64,
    ) -> Result<CircleRoster, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            circle_roster_for_session(
                &mut session,
                &circle_id,
                &server_member_dids,
                server_highest_key_version,
            )
            .await
        })?
    }

    /// The list this device verified last, for display while offline.
    pub fn cached_circle_roster(
        &self,
        circle_id: String,
    ) -> Result<Option<CircleRoster>, CircleFfiError> {
        let state = crate::labyrinth::session::circle_roster::cached_state(
            &*self.native_archive_deps()?.placements,
            self.account_did(),
            &circle_id,
        )?;
        Ok(state.map(|state| changed(&circle_id, self.account_did(), state)))
    }

    /// Ids of all Circles this account keeps a member list for.
    pub fn circle_ids_with_roster(&self) -> Result<Vec<String>, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            Ok(session.circle_ids_with_roster().await?)
        })?
    }

    /// Store the owner's answer. Always owes a new key version. Also the first
    /// step when creating a Circle.
    pub fn confirm_circle_roster(
        &self,
        request: CircleRosterConfirmRequest,
    ) -> Result<CircleRoster, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            confirm_circle_roster_for_session(&mut session, request).await
        })?
    }

    /// Approve an account and learn what has to follow. For an account removed
    /// earlier, `include_missed_posts` also gives it the posts made meanwhile.
    pub fn approve_circle_member(
        &self,
        circle_id: String,
        did: String,
        include_missed_posts: bool,
    ) -> Result<CircleApproval, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            approve_circle_member_for_session(&mut session, &circle_id, &did, include_missed_posts)
                .await
        })?
    }

    /// Remove an account for good. Call before any network call about it.
    pub fn remove_circle_member(
        &self,
        circle_id: String,
        did: String,
    ) -> Result<CircleRoster, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            check_member(session.did(), &did)?;
            let state = session.remove_circle_member(&circle_id, &did).await?;
            Ok(changed(&circle_id, session.did(), state))
        })?
    }

    /// The server's list now matches decision `seq` about `did`.
    pub fn settle_circle_member(
        &self,
        circle_id: String,
        did: String,
        seq: u64,
    ) -> Result<CircleRoster, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            check_member(session.did(), &did)?;
            let state = session.settle_circle_member(&circle_id, &did, seq).await?;
            Ok(changed(&circle_id, session.did(), state))
        })?
    }

    /// Set whether accounts added from now on see earlier posts.
    pub fn set_circle_history_policy(
        &self,
        circle_id: String,
        new_members_see_history: bool,
    ) -> Result<CircleRoster, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            let state = session
                .set_circle_history_policy(&circle_id, new_members_see_history)
                .await?;
            Ok(changed(&circle_id, session.did(), state))
        })?
    }

    /// Owe a new key version, for example to replace one nobody recorded.
    /// Create it with `circle_key_wrap` afterwards, passing the
    /// same `server_highest_key_version`.
    pub fn replace_circle_key(
        &self,
        circle_id: String,
        server_highest_key_version: u64,
    ) -> Result<CircleRoster, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            let state = session
                .replace_circle_key(&circle_id, server_highest_key_version)
                .await?;
            Ok(changed(&circle_id, session.did(), state))
        })?
    }

    /// Record a key version this device created, once its record was read back
    /// from the server. Retry at the next launch if this fails.
    pub fn record_circle_key_version(
        &self,
        circle_id: String,
        record_json: String,
    ) -> Result<CircleRoster, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            record_circle_key_version_for_session(&mut session, &circle_id, &record_json).await
        })?
    }

    /// Whether `did` has verified keys a Circle key could be wrapped to.
    /// Wraps nothing.
    pub fn check_circle_key_recipient(
        &self,
        did: String,
    ) -> Result<CircleRecipientCheck, CircleFfiError> {
        self.circles_run(async {
            let mut session = self.open_archive_session().await?;
            check_circle_key_recipient_for_session(&mut session, &did).await
        })?
    }
}
