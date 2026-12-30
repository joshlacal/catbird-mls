//! Admin-signed `generation + 1` sequencer migration and ATProto non-CAS
//! equivocation resolution (`Workstream C P2-5a`).
//!
//! Because federated delivery services share no cross-DS global CAS when an
//! old sequencer fails, two active admins may concurrently sign valid
//! `resetActivationEntry` transitions for the same `(generation, sequencer_term)`
//! targeting two different delivery services. Clients resolve precedence
//! deterministically via the total order:
//!
//! `(generation, sequencer_term, Reverse(canonical_did(sequencer_did)))`
//!
//! Equal `(generation, sequencer_term)` with two distinct delivery services is
//! never silently ignored: the lexicographically smaller canonical DID wins
//! deterministically and a durable [`SequencerEquivocationAlert`] is persisted
//! so callers and UI can surface the fork.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::chat_v2::ids::{BareDid, MAX_SAFE_INTEGER};
use crate::error::MLSError;

#[cfg(not(target_arch = "wasm32"))]
use crate::storage::{SqlReadTx, SqlTx};

/// Valid closed-enum `blue.catbird.chat.defs#resetReason` wire values.
pub const VALID_RESET_REASONS: [&str; 4] = [
    "localStateLost",
    "poisonedState",
    "epochDivergence",
    "manualRecovery",
];

/// Default `resetReason` used when callers omit an explicit reason.
pub const DEFAULT_RESET_REASON: &str = "manualRecovery";

/// Candidate sequencer authority for a conversation generation and term.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SequencerCandidate {
    pub generation: i64,
    pub sequencer_term: i64,
    pub sequencer_did: String,
}

/// Durable split-brain / honest ATProto non-CAS equivocation alert recorded
/// when two authenticated admin-signed migrations target different delivery
/// services at the same `(generation, sequencer_term)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SequencerEquivocationAlert {
    pub conversation_id: String,
    pub generation: i64,
    pub sequencer_term: i64,
    pub winning_sequencer_did: String,
    pub competing_sequencer_did: String,
    pub observed_at_ms: i64,
}

/// Deterministic outcome of comparing a current local sequencer authority
/// against an incoming authenticated sequencer candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SequencerPrecedenceDecision {
    /// Incoming strictly supersedes current (higher `generation`, or equal
    /// `generation` with strictly higher `sequencer_term`).
    AdoptIncoming { winner: SequencerCandidate },
    /// Incoming matches current `(generation, sequencer_term, canonical_did)`.
    KeepCurrent { winner: SequencerCandidate },
    /// Same `(generation, sequencer_term)` with distinct delivery services
    /// where `incoming` wins the `lex_min(canonical_did)` tie-break.
    AdoptEquivocationWinner {
        winner: SequencerCandidate,
        alert: SequencerEquivocationAlert,
    },
    /// Same `(generation, sequencer_term)` with distinct delivery services
    /// where `current` retains the `lex_min(canonical_did)` tie-break.
    KeepCurrentWithEquivocation {
        winner: SequencerCandidate,
        alert: SequencerEquivocationAlert,
    },
    /// Incoming has a stale `generation` or stale `sequencer_term`.
    RejectedStale,
}

impl SequencerPrecedenceDecision {
    /// Winning authority candidate, or `None` when [`Self::RejectedStale`].
    pub fn winner(&self) -> Option<&SequencerCandidate> {
        match self {
            Self::AdoptIncoming { winner }
            | Self::KeepCurrent { winner }
            | Self::AdoptEquivocationWinner { winner, .. }
            | Self::KeepCurrentWithEquivocation { winner, .. } => Some(winner),
            Self::RejectedStale => None,
        }
    }

    /// Equivocation alert emitted on an equal-`(generation, sequencer_term)`
    /// split-brain tie-break, if any.
    pub fn alert(&self) -> Option<&SequencerEquivocationAlert> {
        match self {
            Self::AdoptEquivocationWinner { alert, .. }
            | Self::KeepCurrentWithEquivocation { alert, .. } => Some(alert),
            Self::AdoptIncoming { .. } | Self::KeepCurrent { .. } | Self::RejectedStale => None,
        }
    }
}

/// Verified sequencer migration payload carried on a signed `resetActivationBody`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetSequencerMigration {
    pub new_sequencer_did: String,
    pub new_sequencer_term: i64,
}

/// Persisted pre-migration coordinate and roster for the latest migrated
/// generation so competing equal-`(generation, sequencer_term)` admin-signed
/// migrations from another DS can be verified fail-closed after the local row
/// has already advanced to `generation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SequencerMigrationPrior {
    pub generation: i64,
    pub sequencer_term: i64,
    pub prior_coordinate: Value,
    pub prior_roster: Value,
}

/// Canonical ASCII-lowercased, trimmed representation of a sequencer DID used
/// for deterministic tie-breaking.
pub fn canonical_sequencer_did(did: &str) -> String {
    did.trim().to_ascii_lowercase()
}

/// Validate a bare delivery-service DID strictly (`did:plc:` or `did:web:`, no
/// fragment, query, path, port, or uppercase characters).
pub fn validate_bare_sequencer_did(did: &str, field: &str) -> Result<String, MLSError> {
    let parsed = BareDid::parse(did)
        .map_err(|e| MLSError::invalid_input(format!("{field} must be a valid bare DID: {e}")))?;
    Ok(parsed.as_str().to_owned())
}

/// Validate an optional `resetReason` enum value, defaulting to
/// [`DEFAULT_RESET_REASON`].
pub fn validate_reset_reason(reason: Option<&str>) -> Result<&'static str, MLSError> {
    match reason {
        None => Ok(DEFAULT_RESET_REASON),
        Some(value) => VALID_RESET_REASONS
            .iter()
            .copied()
            .find(|valid| *valid == value)
            .ok_or_else(|| {
                MLSError::invalid_input(format!(
                    "invalid resetReason `{value}`; expected one of: {}",
                    VALID_RESET_REASONS.join(", ")
                ))
            }),
    }
}

/// `account_meta` key storing the durable per-conversation `sequencer_term`
/// (decimal string; absent defaults to `0`).
pub fn sequencer_term_key(conversation_id: &str) -> String {
    format!("sequencer_term:{conversation_id}")
}

/// `account_meta` key storing the durable JSON array of
/// [`SequencerEquivocationAlert`] records for `conversation_id`.
pub fn sequencer_equivocation_key(conversation_id: &str) -> String {
    format!("sequencer_equivocation:{conversation_id}")
}

/// `account_meta` key storing the [`SequencerMigrationPrior`] anchor for the
/// current migrated generation of `conversation_id`.
pub fn sequencer_migration_prior_key(conversation_id: &str) -> String {
    format!("sequencer_migration_prior:{conversation_id}")
}

/// Deterministic ATProto non-CAS sequencer precedence resolver.
///
/// Compares `(generation, sequencer_term, Reverse(canonical_did(sequencer_did)))`:
/// - Higher `generation` strictly wins (`AdoptIncoming`).
/// - Same `generation` and higher `sequencer_term` strictly wins (`AdoptIncoming`).
/// - Same `(generation, sequencer_term)` and identical canonical DID keeps
///   current (`KeepCurrent`).
/// - Same `(generation, sequencer_term)` and distinct canonical DIDs picks
///   `lex_min(canonical_did)` and emits a [`SequencerEquivocationAlert`].
/// - Stale `generation` or stale `sequencer_term` returns `RejectedStale`.
pub fn resolve_sequencer_precedence(
    conversation_id: &str,
    current: &SequencerCandidate,
    incoming: &SequencerCandidate,
    observed_at_ms: i64,
) -> Result<SequencerPrecedenceDecision, MLSError> {
    if conversation_id.trim().is_empty() {
        return Err(MLSError::invalid_input(
            "sequencer precedence requires a non-empty conversation_id",
        ));
    }
    if current.generation < 0
        || current.sequencer_term < 0
        || current.generation > MAX_SAFE_INTEGER
        || current.sequencer_term > MAX_SAFE_INTEGER
    {
        return Err(MLSError::invalid_input(
            "current sequencer candidate has out-of-range generation or sequencer_term",
        ));
    }
    if incoming.generation < 0
        || incoming.sequencer_term < 0
        || incoming.generation > MAX_SAFE_INTEGER
        || incoming.sequencer_term > MAX_SAFE_INTEGER
    {
        return Err(MLSError::invalid_input(
            "incoming sequencer candidate has out-of-range generation or sequencer_term",
        ));
    }
    let current_did = canonical_sequencer_did(&current.sequencer_did);
    let incoming_did = canonical_sequencer_did(&incoming.sequencer_did);
    if current_did.is_empty() || incoming_did.is_empty() {
        return Err(MLSError::invalid_input(
            "sequencer precedence requires non-empty sequencer DIDs",
        ));
    }

    let normalized_current = SequencerCandidate {
        generation: current.generation,
        sequencer_term: current.sequencer_term,
        sequencer_did: current_did.clone(),
    };
    let normalized_incoming = SequencerCandidate {
        generation: incoming.generation,
        sequencer_term: incoming.sequencer_term,
        sequencer_did: incoming_did.clone(),
    };

    match incoming.generation.cmp(&current.generation) {
        Ordering::Less => Ok(SequencerPrecedenceDecision::RejectedStale),
        Ordering::Greater => Ok(SequencerPrecedenceDecision::AdoptIncoming {
            winner: normalized_incoming,
        }),
        Ordering::Equal => match incoming.sequencer_term.cmp(&current.sequencer_term) {
            Ordering::Less => Ok(SequencerPrecedenceDecision::RejectedStale),
            Ordering::Greater => Ok(SequencerPrecedenceDecision::AdoptIncoming {
                winner: normalized_incoming,
            }),
            Ordering::Equal => match incoming_did.cmp(&current_did) {
                Ordering::Equal => Ok(SequencerPrecedenceDecision::KeepCurrent {
                    winner: normalized_current,
                }),
                Ordering::Less => Ok(SequencerPrecedenceDecision::AdoptEquivocationWinner {
                    winner: normalized_incoming,
                    alert: SequencerEquivocationAlert {
                        conversation_id: conversation_id.to_owned(),
                        generation: current.generation,
                        sequencer_term: current.sequencer_term,
                        winning_sequencer_did: incoming_did,
                        competing_sequencer_did: current_did,
                        observed_at_ms,
                    },
                }),
                Ordering::Greater => Ok(SequencerPrecedenceDecision::KeepCurrentWithEquivocation {
                    winner: normalized_current,
                    alert: SequencerEquivocationAlert {
                        conversation_id: conversation_id.to_owned(),
                        generation: current.generation,
                        sequencer_term: current.sequencer_term,
                        winning_sequencer_did: current_did,
                        competing_sequencer_did: incoming_did,
                        observed_at_ms,
                    },
                }),
            },
        },
    }
}

/// Fail-closed parser for optional `(newSequencerDid, newSequencerTerm)` on a
/// `resetActivationBody`.
///
/// Requires BOTH fields together or NEITHER. When present, `newSequencerDid`
/// must be a valid canonical bare DID and `newSequencerTerm` must be an integer
/// in `1..=MAX_SAFE_INTEGER`.
pub fn extract_reset_activation_migration(
    verified_body: &Value,
) -> Result<Option<ResetSequencerMigration>, MLSError> {
    let raw_did = verified_body.get("newSequencerDid");
    let raw_term = verified_body.get("newSequencerTerm");
    match (raw_did, raw_term) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(MLSError::Cryptography(
            "reset activation: newSequencerDid and newSequencerTerm must be present together"
                .into(),
        )),
        (Some(did_val), Some(term_val)) => {
            let did_str = did_val.as_str().ok_or_else(|| {
                MLSError::Cryptography("reset activation: newSequencerDid must be a string".into())
            })?;
            let bare_did = BareDid::parse(did_str).map_err(|e| {
                MLSError::Cryptography(format!(
                    "reset activation: invalid newSequencerDid bare DID: {e}"
                ))
            })?;
            let term = term_val
                .as_i64()
                .filter(|term| (1..=MAX_SAFE_INTEGER).contains(term))
                .ok_or_else(|| {
                    MLSError::Cryptography(
                        "reset activation: newSequencerTerm must be an integer >= 1".into(),
                    )
                })?;
            Ok(Some(ResetSequencerMigration {
                new_sequencer_did: bare_did.as_str().to_owned(),
                new_sequencer_term: term,
            }))
        }
    }
}

/// Fail-closed parser for optional `newSequencerDid` on a `resetRequestBody`.
pub fn extract_reset_request_new_sequencer_did(
    verified_body: &Value,
) -> Result<Option<String>, MLSError> {
    let Some(did_val) = verified_body.get("newSequencerDid") else {
        return Ok(None);
    };
    let did_str = did_val.as_str().ok_or_else(|| {
        MLSError::Cryptography("reset request: newSequencerDid must be a string".into())
    })?;
    let bare_did = BareDid::parse(did_str).map_err(|e| {
        MLSError::Cryptography(format!(
            "reset request: invalid newSequencerDid bare DID: {e}"
        ))
    })?;
    Ok(Some(bare_did.as_str().to_owned()))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn read_sequencer_term(tx: &SqlReadTx<'_>, cid: &str) -> Result<i64, MLSError> {
    let Some(raw) = tx.get_account_meta(&sequencer_term_key(cid))? else {
        return Ok(0);
    };
    let parsed = raw.trim().parse::<i64>().map_err(|e| {
        MLSError::Cryptography(format!("corrupt sequencer_term for {cid} ({raw:?}): {e}"))
    })?;
    if !(0..=MAX_SAFE_INTEGER).contains(&parsed) {
        return Err(MLSError::Cryptography(format!(
            "out-of-range sequencer_term {parsed} for {cid}"
        )));
    }
    Ok(parsed)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn write_sequencer_term(
    tx: &SqlTx<'_>,
    cid: &str,
    term: i64,
    now_ms: i64,
) -> Result<(), MLSError> {
    if !(0..=MAX_SAFE_INTEGER).contains(&term) {
        return Err(MLSError::invalid_input(format!(
            "sequencer_term {term} is out of safe-integer bounds"
        )));
    }
    tx.put_account_meta(&sequencer_term_key(cid), &term.to_string(), now_ms)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn read_sequencer_equivocation_alerts(
    tx: &SqlReadTx<'_>,
    cid: &str,
) -> Result<Vec<SequencerEquivocationAlert>, MLSError> {
    let Some(raw) = tx.get_account_meta(&sequencer_equivocation_key(cid))? else {
        return Ok(Vec::new());
    };
    serde_json::from_str(&raw).map_err(|e| {
        MLSError::Cryptography(format!(
            "corrupt sequencer_equivocation alerts for {cid}: {e}"
        ))
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn record_sequencer_equivocation_alert(
    tx: &SqlTx<'_>,
    alert: &SequencerEquivocationAlert,
    now_ms: i64,
) -> Result<bool, MLSError> {
    let mut alerts = read_sequencer_equivocation_alerts(tx, &alert.conversation_id)?;
    let duplicate = alerts.iter().any(|existing| {
        existing.generation == alert.generation
            && existing.sequencer_term == alert.sequencer_term
            && existing.winning_sequencer_did == alert.winning_sequencer_did
            && existing.competing_sequencer_did == alert.competing_sequencer_did
    });
    if duplicate {
        return Ok(false);
    }
    alerts.push(alert.clone());
    let encoded = serde_json::to_string(&alerts)
        .map_err(|e| MLSError::Internal(format!("serialize sequencer_equivocation alerts: {e}")))?;
    tx.put_account_meta(
        &sequencer_equivocation_key(&alert.conversation_id),
        &encoded,
        now_ms,
    )?;
    Ok(true)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn read_sequencer_migration_prior(
    tx: &SqlReadTx<'_>,
    cid: &str,
) -> Result<Option<SequencerMigrationPrior>, MLSError> {
    let Some(raw) = tx.get_account_meta(&sequencer_migration_prior_key(cid))? else {
        return Ok(None);
    };
    let prior: SequencerMigrationPrior = serde_json::from_str(&raw).map_err(|e| {
        MLSError::Cryptography(format!("corrupt sequencer_migration_prior for {cid}: {e}"))
    })?;
    Ok(Some(prior))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn write_sequencer_migration_prior(
    tx: &SqlTx<'_>,
    cid: &str,
    prior: &SequencerMigrationPrior,
    now_ms: i64,
) -> Result<(), MLSError> {
    let encoded = serde_json::to_string(prior)
        .map_err(|e| MLSError::Internal(format!("serialize sequencer_migration_prior: {e}")))?;
    tx.put_account_meta(&sequencer_migration_prior_key(cid), &encoded, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CID: &str = "11111111-1111-4111-8111-111111111111";
    const ALPHA: &str = "did:web:alpha.example.com";
    const BETA: &str = "did:web:beta.example.com";
    const GAMMA: &str = "did:web:gamma.example.com";

    fn cand(generation: i64, sequencer_term: i64, sequencer_did: &str) -> SequencerCandidate {
        SequencerCandidate {
            generation,
            sequencer_term,
            sequencer_did: sequencer_did.to_owned(),
        }
    }

    #[test]
    fn precedence_higher_generation_strictly_wins() {
        let decision =
            resolve_sequencer_precedence(CID, &cand(0, 5, ALPHA), &cand(1, 1, GAMMA), 1_000)
                .unwrap();
        assert_eq!(
            decision,
            SequencerPrecedenceDecision::AdoptIncoming {
                winner: cand(1, 1, GAMMA),
            }
        );
        assert!(decision.alert().is_none());
    }

    #[test]
    fn precedence_same_generation_higher_term_strictly_wins() {
        let decision =
            resolve_sequencer_precedence(CID, &cand(1, 1, ALPHA), &cand(1, 2, GAMMA), 2_000)
                .unwrap();
        assert_eq!(
            decision,
            SequencerPrecedenceDecision::AdoptIncoming {
                winner: cand(1, 2, GAMMA),
            }
        );
        assert!(decision.alert().is_none());
    }

    #[test]
    fn precedence_equal_gen_term_competing_ds_adopts_lex_min_and_emits_alert() {
        let decision =
            resolve_sequencer_precedence(CID, &cand(1, 1, GAMMA), &cand(1, 1, BETA), 3_000)
                .unwrap();
        assert_eq!(
            decision,
            SequencerPrecedenceDecision::AdoptEquivocationWinner {
                winner: cand(1, 1, BETA),
                alert: SequencerEquivocationAlert {
                    conversation_id: CID.to_owned(),
                    generation: 1,
                    sequencer_term: 1,
                    winning_sequencer_did: BETA.to_owned(),
                    competing_sequencer_did: GAMMA.to_owned(),
                    observed_at_ms: 3_000,
                },
            }
        );
    }

    #[test]
    fn precedence_equal_gen_term_competing_ds_keeps_lex_min_and_emits_alert() {
        let decision =
            resolve_sequencer_precedence(CID, &cand(1, 1, BETA), &cand(1, 1, GAMMA), 4_000)
                .unwrap();
        assert_eq!(
            decision,
            SequencerPrecedenceDecision::KeepCurrentWithEquivocation {
                winner: cand(1, 1, BETA),
                alert: SequencerEquivocationAlert {
                    conversation_id: CID.to_owned(),
                    generation: 1,
                    sequencer_term: 1,
                    winning_sequencer_did: BETA.to_owned(),
                    competing_sequencer_did: GAMMA.to_owned(),
                    observed_at_ms: 4_000,
                },
            }
        );
    }

    #[test]
    fn precedence_identical_candidate_is_idempotent_without_alert() {
        let decision = resolve_sequencer_precedence(
            CID,
            &cand(1, 1, BETA),
            &cand(1, 1, "  DID:WEB:BETA.EXAMPLE.COM "),
            5_000,
        )
        .unwrap();
        assert_eq!(
            decision,
            SequencerPrecedenceDecision::KeepCurrent {
                winner: cand(1, 1, BETA),
            }
        );
        assert!(decision.alert().is_none());
    }

    #[test]
    fn precedence_rejects_stale_generation_and_stale_term() {
        let stale_gen =
            resolve_sequencer_precedence(CID, &cand(2, 1, GAMMA), &cand(1, 9, ALPHA), 6_000)
                .unwrap();
        assert_eq!(stale_gen, SequencerPrecedenceDecision::RejectedStale);
        assert!(stale_gen.winner().is_none());

        let stale_term =
            resolve_sequencer_precedence(CID, &cand(2, 3, GAMMA), &cand(2, 2, ALPHA), 6_000)
                .unwrap();
        assert_eq!(stale_term, SequencerPrecedenceDecision::RejectedStale);
        assert!(stale_term.winner().is_none());
    }

    #[test]
    fn precedence_rejects_malformed_inputs() {
        assert!(
            resolve_sequencer_precedence("", &cand(0, 0, ALPHA), &cand(1, 1, BETA), 1).is_err()
        );
        assert!(
            resolve_sequencer_precedence(CID, &cand(-1, 0, ALPHA), &cand(1, 1, BETA), 1).is_err()
        );
        assert!(resolve_sequencer_precedence(CID, &cand(0, 0, ""), &cand(1, 1, BETA), 1).is_err());
        assert!(
            resolve_sequencer_precedence(CID, &cand(0, 0, ALPHA), &cand(1, -1, BETA), 1).is_err()
        );
    }

    #[test]
    fn extract_reset_activation_migration_enforces_atomic_pair_and_bounds() {
        assert_eq!(
            extract_reset_activation_migration(&json!({})).unwrap(),
            None
        );
        assert_eq!(
            extract_reset_activation_migration(&json!({
                "newSequencerDid": BETA,
                "newSequencerTerm": 1,
            }))
            .unwrap(),
            Some(ResetSequencerMigration {
                new_sequencer_did: BETA.to_owned(),
                new_sequencer_term: 1,
            })
        );
        // Half-present DID only
        assert!(extract_reset_activation_migration(&json!({
            "newSequencerDid": BETA,
        }))
        .is_err());
        // Half-present term only
        assert!(extract_reset_activation_migration(&json!({
            "newSequencerTerm": 1,
        }))
        .is_err());
        // Zero / negative term
        assert!(extract_reset_activation_migration(&json!({
            "newSequencerDid": BETA,
            "newSequencerTerm": 0,
        }))
        .is_err());
        assert!(extract_reset_activation_migration(&json!({
            "newSequencerDid": BETA,
            "newSequencerTerm": -2,
        }))
        .is_err());
        // Fragment / invalid DID
        assert!(extract_reset_activation_migration(&json!({
            "newSequencerDid": format!("{BETA}#mls-receipt-1"),
            "newSequencerTerm": 1,
        }))
        .is_err());
        assert!(extract_reset_activation_migration(&json!({
            "newSequencerDid": "https://beta.ds.example",
            "newSequencerTerm": 1,
        }))
        .is_err());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn record_sequencer_equivocation_alert_reports_insert_vs_dedup() {
        let db = crate::storage::MlsAccountDb::open_in_memory_for_test().unwrap();
        let alert = SequencerEquivocationAlert {
            conversation_id: CID.to_owned(),
            generation: 1,
            sequencer_term: 1,
            winning_sequencer_did: BETA.to_owned(),
            competing_sequencer_did: GAMMA.to_owned(),
            observed_at_ms: 1_000,
        };

        let first = db
            .write_tx(|tx| record_sequencer_equivocation_alert(tx, &alert, 1_000))
            .unwrap();
        assert!(first, "first alert insertion must return true");

        let duplicate_later = SequencerEquivocationAlert {
            observed_at_ms: 2_000,
            ..alert.clone()
        };
        let second = db
            .write_tx(|tx| record_sequencer_equivocation_alert(tx, &duplicate_later, 2_000))
            .unwrap();
        assert!(!second, "duplicate alert must return false");

        let distinct = SequencerEquivocationAlert {
            sequencer_term: 2,
            observed_at_ms: 3_000,
            ..alert.clone()
        };
        let third = db
            .write_tx(|tx| record_sequencer_equivocation_alert(tx, &distinct, 3_000))
            .unwrap();
        assert!(third, "distinct alert must return true");

        let persisted = db
            .read_tx(|tx| read_sequencer_equivocation_alerts(tx, CID))
            .unwrap();
        assert_eq!(persisted, vec![alert, distinct]);
    }
}
