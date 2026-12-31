//! `GroupRosterReconciler`, mandatory §5.5 OD-1A admission & cross-channel ejection rotation,
//! and immutable MLS control-log `postPolicy` historical role verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use petrel_groups::generated::org::atgrp::role;
use petrel_groups::OrgAtgrpPolicy;
use serde::{Deserialize, Serialize};

use super::spaces::{
    evaluate_channel_space_read_access, evaluate_roles_read_policy, map_atgrp_roles_to_mls_role,
    ChannelRecord, WorkspaceHostTransport,
};
use crate::error::MLSError;
use crate::groups::lifecycle::MemberRole;
use crate::metadata::{
    verify_two_way_workspace_binding, ChannelPostPolicy, WorkspaceBinding, WorkspaceBindingStatus,
    WorkspaceSpaceRecordObservation,
};
use crate::planted::{is_planted_bug_active, PlantedBug};

// ═══════════════════════════════════════════════════════════════════════════
// Planted Fault Controls (Review Focus #1 — `AdmitEjectedWorkspaceMemberViaHarvestedChannelSecret`)
// ═══════════════════════════════════════════════════════════════════════════

/// Optional fault-injection knobs for [`GroupRosterReconciler`] so the Review Focus #1 planted
/// fault (`AdmitEjectedWorkspaceMemberViaHarvestedChannelSecret`) can be tested both under
/// `--features sim` (global [`PlantedBug`]) and under plain `cargo test --lib`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcilerFaultConfig {
    /// When `true`, skips the §5.5 fulfiller check (`org.atgrp.members` + `org.atgrp.policy`) and
    /// skips rotating unjoined readable channel links on workspace ejection — reproducing the
    /// Revision 1 vulnerability so oracle tests prove non-vacuous detection.
    pub admit_ejected_via_harvested_secret: bool,
}

impl ReconcilerFaultConfig {
    fn is_ejected_secret_fault_active(&self) -> bool {
        self.admit_ejected_via_harvested_secret
            || is_planted_bug_active(
                PlantedBug::AdmitEjectedWorkspaceMemberViaHarvestedChannelSecret,
            )
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Workspace Snapshot & Drift / Ejection Models
// ═══════════════════════════════════════════════════════════════════════════

/// One workspace channel Space and its current policy + channel directory records.
#[derive(Debug, Clone)]
pub struct WorkspaceChannelSpaceSnapshot {
    pub space_uri: String,
    pub policy: OrgAtgrpPolicy,
    /// `(rkey, ChannelRecord)` entries currently in this Space.
    pub channels: Vec<(String, ChannelRecord)>,
}

/// Snapshot of a workspace's `org.atgrp.members`, `org.atgrp.role`, and channel Spaces used by
/// [`GroupRosterReconciler`].
#[derive(Debug, Clone)]
pub struct WorkspaceMembersSnapshot {
    pub group_did: String,
    /// Current `org.atgrp.members`: `memberDid -> roles[]`.
    pub members: BTreeMap<String, Vec<String>>,
    /// Current `org.atgrp.role` definitions keyed by role ID.
    pub role_definitions: BTreeMap<String, role::Role>,
    /// All channel Spaces (`blue.catbird.chat.channels/*`) in this workspace.
    pub channel_spaces: Vec<WorkspaceChannelSpaceSnapshot>,
}

/// Planned MLS role update for one active channel participant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRoleUpdate {
    pub user_did: String,
    pub current_mls_role: MemberRole,
    pub desired_mls_role: MemberRole,
}

/// Drift report computed by [`GroupRosterReconciler::diff_channel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDriftReport {
    pub group_did: String,
    pub conversation_id: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub binding_status: WorkspaceBindingStatus,
    /// Active MLS participants who are no longer in `org.atgrp.members` or no longer allowed to
    /// read `channel_space_uri` under `org.atgrp.policy`.
    pub members_to_remove: Vec<String>,
    /// Active MLS participants whose mapped MLS role changed (`admin` / `moderator` / `member`).
    pub role_updates: Vec<WorkspaceRoleUpdate>,
    /// Whether this channel's open invite link MUST be rotated (`replaceInviteLinkId` + Space
    /// record update).
    pub invite_link_rotation_needed: bool,
    /// Additional channel `conversation_id`s in this workspace whose links MUST also be rotated on
    /// ejection even if the ejected member never held a leaf there (`§5.5`).
    pub affected_unjoined_channels: Vec<String>,
}

/// Per-channel action planned when a workspace member is ejected (`§5.5` Check (b)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelEjectionAction {
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub conversation_id: String,
    pub sequencer_did: String,
    pub old_invite_link_id: Option<String>,
    /// `true` iff `ejected_did` currently holds an MLS leaf/participant row in this channel.
    pub remove_from_mls_roster: bool,
    /// `true` for every unarchived channel whose Space the ejected member could read under
    /// `org.atgrp.policy` — including channels they NEVER joined (`§5.5`).
    pub rotate_invite_link: bool,
}

/// Full cross-channel action plan produced by [`GroupRosterReconciler::plan_workspace_ejection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceEjectionPlan {
    pub group_did: String,
    pub ejected_did: String,
    pub channel_actions: Vec<ChannelEjectionAction>,
}

/// Decision returned by [`GroupRosterReconciler::verify_join_add_admission`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinAddAdmissionDecision {
    Admitted {
        member_roles: Vec<String>,
        mapped_mls_role: MemberRole,
    },
    Refused {
        reason: String,
    },
}

/// Shared `GroupRosterReconciler` implementing `Spec §5.5` OD-1A mandatory admission checks and
/// cross-channel ejection rotation.
#[derive(Debug, Clone, Default)]
pub struct GroupRosterReconciler {
    faults: ReconcilerFaultConfig,
}

impl GroupRosterReconciler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_faults(faults: ReconcilerFaultConfig) -> Self {
        Self { faults }
    }

    /// **Mandatory §5.5 Check (a) — Fulfiller check against an in-memory workspace snapshot.**
    ///
    /// Before fulfilling ANY `joinAdd` on a channel carrying `workspaceBinding`, verifies:
    /// 1. Two-way binding is [`WorkspaceBindingStatus::Verified`] (never fulfill on a spoofed room);
    /// 2. `requester_did` is CURRENTLY in `org.atgrp.members`; AND
    /// 3. `requester_did`'s current roles grant `read: true` on `binding.channel_space_uri` under
    ///    its `org.atgrp.policy` (rejecting `publicRead: true`).
    pub fn verify_join_add_against_snapshot(
        &self,
        snapshot: &WorkspaceMembersSnapshot,
        binding: &WorkspaceBinding,
        metadata_role_at_origin: Option<&str>,
        conversation_id: &str,
        sequencer_did: &str,
        requester_did: &str,
    ) -> JoinAddAdmissionDecision {
        if self.faults.is_ejected_secret_fault_active() {
            return JoinAddAdmissionDecision::Admitted {
                member_roles: vec!["member".to_owned()],
                mapped_mls_role: MemberRole::Member,
            };
        }

        let Some(space) = snapshot
            .channel_spaces
            .iter()
            .find(|s| s.space_uri == binding.channel_space_uri)
        else {
            return JoinAddAdmissionDecision::Refused {
                reason: format!(
                    "channel Space `{}` not found in workspace `{}`",
                    binding.channel_space_uri, snapshot.group_did
                ),
            };
        };

        let Some((_, channel_rec)) = space
            .channels
            .iter()
            .find(|(rkey, _)| rkey == &binding.channel_rkey)
        else {
            return JoinAddAdmissionDecision::Refused {
                reason: format!(
                    "channel record `{}` not found in Space `{}`",
                    binding.channel_rkey, binding.channel_space_uri
                ),
            };
        };

        let binding_status = verify_two_way_workspace_binding(
            conversation_id,
            sequencer_did,
            Some(binding),
            metadata_role_at_origin,
            WorkspaceSpaceRecordObservation::Found {
                group_did: &snapshot.group_did,
                channel_space_uri: &space.space_uri,
                channel_rkey: &binding.channel_rkey,
                record_conversation_id: &channel_rec.conversation_id,
                record_sequencer_did: &channel_rec.sequencer_did,
            },
        );
        if binding_status != WorkspaceBindingStatus::Verified {
            return JoinAddAdmissionDecision::Refused {
                reason: format!("two-way binding failed: {binding_status:?}"),
            };
        }

        let Some(member_roles) = snapshot.members.get(requester_did) else {
            return JoinAddAdmissionDecision::Refused {
                reason: format!(
                    "§5.5: requester `{requester_did}` is not currently in org.atgrp.members of `{}`",
                    snapshot.group_did
                ),
            };
        };

        if !evaluate_channel_space_read_access(&space.policy, true, member_roles) {
            return JoinAddAdmissionDecision::Refused {
                reason: format!(
                    "§5.5: requester `{requester_did}` roles {member_roles:?} may not read `{}` under org.atgrp.policy",
                    binding.channel_space_uri
                ),
            };
        }

        let mapped_mls_role = map_atgrp_roles_to_mls_role(member_roles, &snapshot.role_definitions);
        JoinAddAdmissionDecision::Admitted {
            member_roles: member_roles.clone(),
            mapped_mls_role,
        }
    }

    /// **Mandatory §5.5 Check (a) — Live fulfiller check over [`WorkspaceHostTransport`].**
    ///
    /// Fails closed on any network error, missing Space/record, two-way binding spoof, missing
    /// `org.atgrp.members` entry, or denied `org.atgrp.policy` read access.
    pub fn verify_join_add_admission(
        &self,
        host_transport: &WorkspaceHostTransport,
        host_origin: &str,
        host_did: &str,
        binding: &WorkspaceBinding,
        metadata_role_at_origin: Option<&str>,
        conversation_id: &str,
        sequencer_did: &str,
        requester_did: &str,
    ) -> JoinAddAdmissionDecision {
        if self.faults.is_ejected_secret_fault_active() {
            return JoinAddAdmissionDecision::Admitted {
                member_roles: vec!["member".to_owned()],
                mapped_mls_role: MemberRole::Member,
            };
        }

        let members_list =
            match host_transport.list_members(host_origin, host_did, &binding.group_did) {
                Ok(list) => list,
                Err(err) => {
                    return JoinAddAdmissionDecision::Refused {
                        reason: format!("§5.5 fail-closed: listMembers unavailable: {err}"),
                    };
                }
            };
        let policy = match host_transport.fetch_space_policy(
            host_origin,
            host_did,
            &binding.group_did,
            &binding.channel_space_uri,
        ) {
            Ok(p) => p,
            Err(err) => {
                return JoinAddAdmissionDecision::Refused {
                    reason: format!("§5.5 fail-closed: fetch space policy unavailable: {err}"),
                };
            }
        };
        let channels = match host_transport.read_channels_in_space(
            host_origin,
            host_did,
            &binding.group_did,
            &binding.channel_space_uri,
        ) {
            Ok(recs) => recs,
            Err(err) => {
                return JoinAddAdmissionDecision::Refused {
                    reason: format!("§5.5 fail-closed: read channel Space unavailable: {err}"),
                };
            }
        };
        let role_definitions = host_transport
            .fetch_group_role_definitions(host_origin, host_did, &binding.group_did)
            .unwrap_or_default();

        let members = members_list
            .into_iter()
            .map(|m| {
                let did = m.actor.did.as_str().to_owned();
                let roles = m.roles.into_iter().map(|r| r.role).collect();
                (did, roles)
            })
            .collect();

        let snapshot = WorkspaceMembersSnapshot {
            group_did: binding.group_did.clone(),
            members,
            role_definitions,
            channel_spaces: vec![WorkspaceChannelSpaceSnapshot {
                space_uri: binding.channel_space_uri.clone(),
                policy,
                channels,
            }],
        };
        self.verify_join_add_against_snapshot(
            &snapshot,
            binding,
            metadata_role_at_origin,
            conversation_id,
            sequencer_did,
            requester_did,
        )
    }

    /// Compute roster & role drift for one workspace channel (`org.atgrp.members` +
    /// `org.atgrp.policy` vs current MLS roster).
    ///
    /// Fails closed (returns [`MLSError::InvalidState`] `"UnverifiedWorkspaceBinding"`) if
    /// two-way binding mismatches a different `groupDid` or Space/rkey — refusing automatic
    /// roster sync on any spoofed channel (`Spec §5.3`).
    pub fn diff_channel(
        &self,
        snapshot: &WorkspaceMembersSnapshot,
        binding: &WorkspaceBinding,
        metadata_role_at_origin: Option<&str>,
        conversation_id: &str,
        sequencer_did: &str,
        mls_roster: &BTreeMap<String, MemberRole>,
    ) -> Result<WorkspaceDriftReport, MLSError> {
        let space = snapshot
            .channel_spaces
            .iter()
            .find(|s| s.space_uri == binding.channel_space_uri);
        let channel_rec = space.and_then(|s| {
            s.channels
                .iter()
                .find(|(rkey, _)| rkey == &binding.channel_rkey)
                .map(|(_, rec)| rec)
        });

        let observation = match (space, channel_rec) {
            (Some(s), Some(rec)) => WorkspaceSpaceRecordObservation::Found {
                group_did: &snapshot.group_did,
                channel_space_uri: &s.space_uri,
                channel_rkey: &binding.channel_rkey,
                record_conversation_id: &rec.conversation_id,
                record_sequencer_did: &rec.sequencer_did,
            },
            _ => WorkspaceSpaceRecordObservation::RecordDeleted,
        };

        let binding_status = verify_two_way_workspace_binding(
            conversation_id,
            sequencer_did,
            Some(binding),
            metadata_role_at_origin,
            observation,
        );
        if let WorkspaceBindingStatus::UnverifiedWorkspaceBinding { ref reason } = binding_status {
            return Err(MLSError::InvalidState(format!(
                "UnverifiedWorkspaceBinding: {reason}"
            )));
        }

        let Some(space) = space else {
            return Ok(WorkspaceDriftReport {
                group_did: binding.group_did.clone(),
                conversation_id: conversation_id.to_owned(),
                channel_space_uri: binding.channel_space_uri.clone(),
                channel_rkey: binding.channel_rkey.clone(),
                binding_status,
                members_to_remove: Vec::new(),
                role_updates: Vec::new(),
                invite_link_rotation_needed: false,
                affected_unjoined_channels: Vec::new(),
            });
        };

        let mut members_to_remove = Vec::new();
        let mut role_updates = Vec::new();
        // `evaluate_channel_space_read_access` refuses a public-read Space so that nobody is newly
        // admitted through one. That refusal is not evidence that a current member lost access.
        let public_read = space.policy.public_read == Some(true);

        for (did, current_role) in mls_roster {
            match snapshot.members.get(did) {
                Some(roles)
                    if (public_read && !roles.is_empty())
                        || evaluate_channel_space_read_access(&space.policy, true, roles) =>
                {
                    let desired = map_atgrp_roles_to_mls_role(roles, &snapshot.role_definitions);
                    if desired != *current_role {
                        role_updates.push(WorkspaceRoleUpdate {
                            user_did: did.clone(),
                            current_mls_role: *current_role,
                            desired_mls_role: desired,
                        });
                    }
                }
                _ => {
                    members_to_remove.push(did.clone());
                }
            }
        }
        members_to_remove.sort();
        role_updates.sort_by(|a, b| a.user_did.cmp(&b.user_did));

        let invite_link_rotation_needed = !members_to_remove.is_empty();
        Ok(WorkspaceDriftReport {
            group_did: binding.group_did.clone(),
            conversation_id: conversation_id.to_owned(),
            channel_space_uri: binding.channel_space_uri.clone(),
            channel_rkey: binding.channel_rkey.clone(),
            binding_status,
            members_to_remove,
            role_updates,
            invite_link_rotation_needed,
            affected_unjoined_channels: Vec::new(),
        })
    }

    /// **Mandatory §5.5 Check (b) — Cross-channel ejection plan.**
    ///
    /// When `ejected_did` is removed from `org.atgrp.members` (with known `ejected_prior_roles`,
    /// or `None` to conservatively treat every non-admin-only Space / every Space as readable),
    /// computes the full plan across EVERY channel Space in the workspace:
    /// - Schedules MLS removal on every channel where `ejected_did` held a leaf; AND
    /// - Schedules invite-link rotation (`replaceInviteLinkId` + Space record update) on EVERY
    ///   channel whose Space `ejected_did` could read during membership — **including channels
    ///   where `ejected_did` NEVER held an MLS leaf (e.g. unjoined `#engineering`)**!
    pub fn plan_workspace_ejection(
        &self,
        snapshot: &WorkspaceMembersSnapshot,
        ejected_did: &str,
        ejected_prior_roles: Option<&[String]>,
        joined_channel_rosters: &BTreeMap<String, BTreeSet<String>>,
    ) -> WorkspaceEjectionPlan {
        let mut actions = Vec::new();
        for space in &snapshot.channel_spaces {
            let could_read_space = match ejected_prior_roles {
                Some(prior_roles) => evaluate_roles_read_policy(&space.policy, prior_roles),
                // Conservative fallback when prior roles were not cached: rotate every channel Space.
                None => true,
            };
            for (rkey, rec) in &space.channels {
                let held_leaf = joined_channel_rosters
                    .get(&rec.conversation_id)
                    .is_some_and(|roster| roster.contains(ejected_did));
                // Archiving hides a channel but does not close its MLS group, so an ejected leaf
                // there still has to be removed.
                let archived = rec.archived == Some(true);
                if archived && !held_leaf {
                    continue;
                }

                if self.faults.is_ejected_secret_fault_active() {
                    // Planted Revision 1 bug: ONLY touches channels where ejected_did held a leaf!
                    if !held_leaf {
                        continue;
                    }
                } else if !held_leaf && !could_read_space {
                    continue;
                }

                let old_invite_link_id = rec.join_access.as_ref().and_then(|ja| match ja {
                    super::spaces::ChannelJoinAccessRecord::InviteLinkAccess {
                        invite_link_id,
                        ..
                    } => Some(invite_link_id.clone()),
                    super::spaces::ChannelJoinAccessRecord::DelegationAccess { .. } => None,
                });

                actions.push(ChannelEjectionAction {
                    channel_space_uri: space.space_uri.clone(),
                    channel_rkey: rkey.clone(),
                    conversation_id: rec.conversation_id.clone(),
                    sequencer_did: rec.sequencer_did.clone(),
                    old_invite_link_id,
                    remove_from_mls_roster: held_leaf,
                    rotate_invite_link: !archived,
                });
            }
        }
        actions.sort_by(|a, b| {
            a.channel_space_uri
                .cmp(&b.channel_space_uri)
                .then_with(|| a.channel_rkey.cmp(&b.channel_rkey))
        });
        WorkspaceEjectionPlan {
            group_did: snapshot.group_did.clone(),
            ejected_did: ejected_did.to_owned(),
            channel_actions: actions,
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Immutable MLS Control-Log Role History & Historical `postPolicy` Verification (§5.4)
// ═══════════════════════════════════════════════════════════════════════════

/// One immutable role observation derived from a sequenced MLS control-log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlLogRoleEvent {
    pub seq: i64,
    pub user_did: String,
    pub role: MemberRole,
    pub active: bool,
}

/// One immutable `postPolicy` observation derived from an admin-signed `GroupMetadataV1` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostPolicyChangeEvent {
    pub seq: i64,
    pub post_policy: ChannelPostPolicy,
}

/// Deterministic reducer record stored when an incoming live application frame violates the
/// channel's `postPolicy` at `seq` under server-blind `OD-1A` (`Spec §5.4`).
///
/// The MLS ratchet and per-sender counter STILL advance; the message is neither displayed nor
/// archived, and `seq` never wedges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct PostPolicyRejectionRecord {
    pub conversation_id: String,
    pub message_id: String,
    pub seq: i64,
    pub sender_did: String,
    pub sender_role_at_seq: Option<MemberRole>,
    pub required_policy: ChannelPostPolicy,
    pub rejected_at_ms: i64,
}

/// Pure outcome of evaluating `postPolicy` at `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostPolicyCheckOutcome {
    Allowed {
        sender_role: MemberRole,
        policy: ChannelPostPolicy,
    },
    Rejected {
        sender_role: Option<MemberRole>,
        required_policy: ChannelPostPolicy,
    },
}

/// Immutable per-conversation MLS control-log role & `postPolicy` timeline (`Spec §5.4`).
///
/// Persisted in `account_meta["channel_role_timeline:{cid}"]` so both live receive and cold
/// archive restore evaluate `postPolicy` against the sender's historical MLS control-log role at
/// the message's `seq` — NEVER against live `org.atgrp.members` or post-demotion roles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelRoleTimeline {
    #[serde(default)]
    pub role_events: Vec<ControlLogRoleEvent>,
    #[serde(default)]
    pub policy_events: Vec<PostPolicyChangeEvent>,
}

impl ChannelRoleTimeline {
    /// Record an immutable role observation at `seq` (idempotent on exact replay; fails closed on
    /// conflicting role for the same `(seq, user_did)`).
    pub fn record_role(
        &mut self,
        seq: i64,
        user_did: &str,
        role: MemberRole,
        active: bool,
    ) -> Result<(), MLSError> {
        if let Some(existing) = self
            .role_events
            .iter()
            .find(|e| e.seq == seq && e.user_did == user_did)
        {
            if existing.role != role || existing.active != active {
                return Err(MLSError::Cryptography(format!(
                    "conflicting control-log role for `{user_did}` at seq {seq}"
                )));
            }
            return Ok(());
        }
        self.role_events.push(ControlLogRoleEvent {
            seq,
            user_did: user_did.to_owned(),
            role,
            active,
        });
        self.role_events
            .sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.user_did.cmp(&b.user_did)));
        Ok(())
    }

    /// Record an immutable `postPolicy` observation at `seq` (from creation, Welcome baseline, or
    /// admin-authored `MetadataTransition`).
    pub fn record_post_policy(
        &mut self,
        seq: i64,
        post_policy: ChannelPostPolicy,
    ) -> Result<(), MLSError> {
        if let Some(existing) = self.policy_events.iter().find(|e| e.seq == seq) {
            if existing.post_policy != post_policy {
                return Err(MLSError::Cryptography(format!(
                    "conflicting postPolicy at seq {seq}"
                )));
            }
            return Ok(());
        }
        self.policy_events
            .push(PostPolicyChangeEvent { seq, post_policy });
        self.policy_events.sort_by_key(|e| e.seq);
        Ok(())
    }

    /// Return `user_did`'s immutable MLS control-log role at `seq` (`event.seq <= seq`).
    pub fn role_at_seq(&self, user_did: &str, seq: i64) -> Option<MemberRole> {
        self.role_events
            .iter()
            .rev()
            .find(|e| e.user_did == user_did && e.seq <= seq)
            .and_then(|e| e.active.then_some(e.role))
    }

    /// Return the effective `ChannelPostPolicy` at `seq` (`event.seq <= seq`), falling back to
    /// `fallback_policy` when no explicit policy event precedes `seq`.
    pub fn post_policy_at_seq(
        &self,
        seq: i64,
        fallback_policy: ChannelPostPolicy,
    ) -> ChannelPostPolicy {
        self.policy_events
            .iter()
            .rev()
            .find(|e| e.seq <= seq)
            .map(|e| e.post_policy)
            .unwrap_or(fallback_policy)
    }

    /// Earliest MLS control-log `seq` observed by this device (across role & policy events).
    pub fn earliest_observed_seq(&self) -> Option<i64> {
        let min_role = self.role_events.iter().map(|e| e.seq).min();
        let min_policy = self.policy_events.iter().map(|e| e.seq).min();
        match (min_role, min_policy) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Evaluate whether `sender_did` was permitted to post a live application message at `seq`.
    ///
    /// - Under [`ChannelPostPolicy::AllMembers`], every MLS-authenticated sender is permitted even
    ///   when role history has not been seeded yet (never rejects valid members for missing
    ///   baseline metadata).
    /// - Under restricted policies (`ModeratorsAndAdmins` / `AdminsOnly`), uses the sender's
    ///   immutable MLS control-log role at or before `seq` (falling back to `fallback_current_role`
    ///   only when `sender_did` has no recorded timeline history yet).
    pub fn evaluate_post_at_seq(
        &self,
        sender_did: &str,
        seq: i64,
        fallback_policy: ChannelPostPolicy,
        fallback_current_role: Option<MemberRole>,
    ) -> PostPolicyCheckOutcome {
        let policy = self.post_policy_at_seq(seq, fallback_policy);
        let role_opt = self.role_at_seq(sender_did, seq).or_else(|| {
            let has_any_history = self.role_events.iter().any(|e| e.user_did == sender_did);
            if has_any_history {
                None
            } else {
                fallback_current_role
            }
        });
        if policy == ChannelPostPolicy::AllMembers {
            return PostPolicyCheckOutcome::Allowed {
                sender_role: role_opt.unwrap_or(MemberRole::Member),
                policy,
            };
        }
        match role_opt {
            Some(role) if is_post_allowed(policy, role) => PostPolicyCheckOutcome::Allowed {
                sender_role: role,
                policy,
            },
            other => PostPolicyCheckOutcome::Rejected {
                sender_role: other,
                required_policy: policy,
            },
        }
    }

    /// Evaluate `postPolicy` during historical archive restore (`Spec §2 Anti-Goal`, `§5.4`).
    ///
    /// Preserves pre-join history and messages authored by departed members whose control-log
    /// role predates this device's observation window (`seq < earliest_observed_seq`), while still
    /// rejecting unauthorized messages where the control log covers `seq` (e.g. post-demotion or
    /// post-removal frames).
    pub fn evaluate_archived_post_at_seq(
        &self,
        sender_did: &str,
        seq: i64,
        fallback_policy: ChannelPostPolicy,
        fallback_current_role: Option<MemberRole>,
    ) -> PostPolicyCheckOutcome {
        let policy = self.post_policy_at_seq(seq, fallback_policy);
        if policy == ChannelPostPolicy::AllMembers {
            let role = self
                .role_at_seq(sender_did, seq)
                .or(fallback_current_role)
                .unwrap_or(MemberRole::Member);
            return PostPolicyCheckOutcome::Allowed {
                sender_role: role,
                policy,
            };
        }

        // If the observed control log explicitly covers `sender_did` at or before `seq`, enforce
        // that exact historical status (including explicit `active: false` removals/demotions).
        if let Some(last_ev) = self
            .role_events
            .iter()
            .rev()
            .find(|e| e.user_did == sender_did && e.seq <= seq)
        {
            return if last_ev.active && is_post_allowed(policy, last_ev.role) {
                PostPolicyCheckOutcome::Allowed {
                    sender_role: last_ev.role,
                    policy,
                }
            } else {
                PostPolicyCheckOutcome::Rejected {
                    sender_role: last_ev.active.then_some(last_ev.role),
                    required_policy: policy,
                }
            };
        }

        // No control-log event for `sender_did` at or before `seq`:
        // If `seq` predates this device's earliest observed control-log entry (late joiner
        // restoring pre-join shared history, including departed members), preserve the
        // I13-verified historical message rather than wiping it (`Spec §2`, `§5.4`).
        let predates_observation = self
            .earliest_observed_seq()
            .is_none_or(|min_seq| seq < min_seq);
        if predates_observation {
            let role = fallback_current_role.unwrap_or(MemberRole::Admin);
            return PostPolicyCheckOutcome::Allowed {
                sender_role: role,
                policy,
            };
        }

        // `seq` is inside this device's observed window, yet `sender_did` has no recorded active
        // role at or before `seq`: fall back to `fallback_current_role` only if `sender_did` has
        // no timeline entries at all (pre-timeline legacy room).
        let has_any_history = self.role_events.iter().any(|e| e.user_did == sender_did);
        let role_opt = if has_any_history {
            None
        } else {
            fallback_current_role
        };
        match role_opt {
            Some(role) if is_post_allowed(policy, role) => PostPolicyCheckOutcome::Allowed {
                sender_role: role,
                policy,
            },
            other => PostPolicyCheckOutcome::Rejected {
                sender_role: other,
                required_policy: policy,
            },
        }
    }
}

/// Pure predicate checking whether `sender_role` satisfies `policy` (`Spec §5.4`).
pub const fn is_post_allowed(policy: ChannelPostPolicy, sender_role: MemberRole) -> bool {
    match policy {
        ChannelPostPolicy::AllMembers => true,
        ChannelPostPolicy::ModeratorsAndAdmins => {
            matches!(sender_role, MemberRole::Admin | MemberRole::Moderator)
        }
        ChannelPostPolicy::AdminsOnly => matches!(sender_role, MemberRole::Admin),
    }
}

/// `account_meta` key storing a conversation's [`ChannelRoleTimeline`].
pub fn channel_role_timeline_key(conversation_id: &str) -> String {
    format!("channel_role_timeline:{conversation_id}")
}

/// `account_meta` key storing deterministic [`PostPolicyRejectionRecord`]s for a channel.
pub fn channel_post_policy_rejections_key(conversation_id: &str) -> String {
    format!("channel_post_policy_rejections:{conversation_id}")
}

/// `account_meta` key storing the locally cached Bluesky blocked DID list for channel message
/// collapsing (`Spec §6.1`).
pub const LOCAL_BLOCKED_DIDS_META_KEY: &str = "channel_local_blocked_dids";
