//! Case custody ledger, ported from `probe_runtime.custody` (SCE-02).
//!
//! REVIEW ONLY. Money-touching actions are distinct events, sealed into
//! per-case hash chains with integrity verification. Recording is
//! evidence, never an authorization or veto.

use sce_chain::{attach_integrity, verify_chain, GENESIS};
use serde_json::{json, Value};
use std::collections::HashMap;

pub const CUSTODY_SCHEMA_VERSION: &str = "sce.custody.v1";

pub const EVENT_CREATION: &str = "creation";
pub const EVENT_SUBMISSION: &str = "submission";
pub const EVENT_PROVIDER_ACCEPTANCE: &str = "provider_acceptance";
pub const EVENT_PENDING: &str = "pending";
pub const EVENT_DECLINE: &str = "decline";
pub const EVENT_SETTLEMENT: &str = "settlement";
pub const EVENT_REVERSAL: &str = "reversal";

/// Which events may directly follow which (lifecycle order).
fn allowed_previous(event: &str) -> Option<&'static [&'static str]> {
    Some(match event {
        EVENT_CREATION => &[],
        EVENT_SUBMISSION => &[EVENT_CREATION],
        EVENT_PROVIDER_ACCEPTANCE => &[EVENT_SUBMISSION],
        EVENT_PENDING => &[EVENT_PROVIDER_ACCEPTANCE, EVENT_PENDING],
        EVENT_DECLINE => &[EVENT_PROVIDER_ACCEPTANCE, EVENT_PENDING],
        EVENT_SETTLEMENT => &[EVENT_PROVIDER_ACCEPTANCE, EVENT_PENDING],
        EVENT_REVERSAL => &[EVENT_SETTLEMENT],
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyError(pub String);

impl std::fmt::Display for CustodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "custody transition refused: {}", self.0)
    }
}

/// Append-only, per-case hash-chained custody events.
#[derive(Default)]
pub struct CustodyLedger {
    by_case: HashMap<String, Vec<Value>>,
}

impl CustodyLedger {
    pub fn new() -> Self {
        CustodyLedger { by_case: HashMap::new() }
    }

    /// Append one lifecycle event, sealed into the case's chain.
    /// Fail-closed: unknown events, out-of-lifecycle transitions,
    /// backwards timestamps, empty case ids/actors are refused and
    /// nothing is appended.
    pub fn record(
        &mut self,
        case_id: &str,
        event: &str,
        actor: &str,
        payload: Value,
        now: f64,
    ) -> Result<Value, CustodyError> {
        if case_id.is_empty() {
            return Err(CustodyError("case_id must be a non-empty string".into()));
        }
        if actor.is_empty() {
            return Err(CustodyError("actor must be a non-empty string".into()));
        }
        let allowed = allowed_previous(event)
            .ok_or_else(|| CustodyError(format!("unknown custody event: {event:?}")))?;

        let chain = self.by_case.entry(case_id.to_string()).or_default();
        if chain.is_empty() {
            if event != EVENT_CREATION {
                return Err(CustodyError(format!(
                    "case {case_id:?} does not exist; 'creation' must come first"
                )));
            }
        } else {
            if event == EVENT_CREATION {
                return Err(CustodyError(format!("case {case_id:?} already exists")));
            }
            let previous = chain.last().unwrap()["event"].as_str().unwrap_or("");
            if !allowed.contains(&previous) {
                return Err(CustodyError(format!(
                    "{event:?} cannot follow {previous:?} for case {case_id:?}"
                )));
            }
            if now < chain.last().unwrap()["ts"].as_f64().unwrap_or(0.0) {
                return Err(CustodyError(format!(
                    "timestamps must not go backwards for case {case_id:?}"
                )));
            }
        }

        let prev_hash = chain
            .last()
            .map(|r| r["integrity"]["record_hash"].as_str().unwrap_or(GENESIS).to_string())
            .unwrap_or_else(|| GENESIS.to_string());
        let record = attach_integrity(
            &json!({
                "schema_version": CUSTODY_SCHEMA_VERSION,
                "case_id": case_id,
                "seq": chain.len(),
                "event": event,
                "actor": actor,
                "ts": now,
                "payload": payload,
            }),
            &prev_hash,
        );
        chain.push(record.clone());
        Ok(record)
    }

    /// Sealed events for one case, in order.
    pub fn events(&self, case_id: &str) -> Vec<Value> {
        self.by_case.get(case_id).cloned().unwrap_or_default()
    }

    /// Current lifecycle state, or None if unknown.
    pub fn state(&self, case_id: &str) -> Option<&'static str> {
        let chain = self.by_case.get(case_id)?;
        let last = chain.last()?["event"].as_str()?;
        Some(match last {
            EVENT_CREATION => "created",
            EVENT_SUBMISSION => "submitted",
            EVENT_PROVIDER_ACCEPTANCE => "accepted",
            EVENT_PENDING => "pending",
            EVENT_DECLINE => "declined",
            EVENT_SETTLEMENT => "settled",
            EVENT_REVERSAL => "reversed",
            _ => return None,
        })
    }

    /// A verifiable checkpoint: event count, last event, head hash.
    pub fn checkpoint(&self, case_id: &str) -> Value {
        let chain = self.events(case_id);
        json!({
            "case_id": case_id,
            "event_count": chain.len(),
            "last_event": chain.last().and_then(|r| r["event"].as_str()),
            "state": self.state(case_id),
            "head_hash": chain.last()
                .map(|r| r["integrity"]["record_hash"].as_str().unwrap_or(GENESIS))
                .unwrap_or(GENESIS),
        })
    }

    /// Integrity of one case's chain.
    pub fn verify_case(&self, case_id: &str) -> bool {
        verify_chain(&self.events(case_id))
    }

    /// Replay the sealed records into a summary computed from the
    /// sealed events only.
    pub fn replay(&self, case_id: &str) -> Value {
        let chain = self.events(case_id);
        if chain.is_empty() {
            return json!({"case_id": case_id, "known": false, "events": [], "state": null});
        }
        json!({
            "case_id": case_id,
            "known": true,
            "events": chain.iter().map(|r| r["event"].clone()).collect::<Vec<_>>(),
            "state": self.state(case_id),
            "intact": verify_chain(&chain),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_case(ledger: &mut CustodyLedger, now: f64) {
        ledger.record("c-1", EVENT_CREATION, "agent", json!({}), now).unwrap();
        ledger.record("c-1", EVENT_SUBMISSION, "agent", json!({}), now + 1.0).unwrap();
        ledger.record("c-1", EVENT_PROVIDER_ACCEPTANCE, "agent", json!({}), now + 2.0).unwrap();
    }

    #[test]
    fn full_lifecycle_in_order() {
        let mut l = CustodyLedger::new();
        full_case(&mut l, 1000.0);
        l.record("c-1", EVENT_SETTLEMENT, "p", json!({}), 1003.0).unwrap();
        l.record("c-1", EVENT_REVERSAL, "p", json!({}), 1004.0).unwrap();
        assert_eq!(l.state("c-1"), Some("reversed"));
        assert!(l.verify_case("c-1"));
    }

    #[test]
    fn decline_and_settlement_are_distinct() {
        let mut a = CustodyLedger::new();
        a.record("a", EVENT_CREATION, "x", json!({}), 1000.0).unwrap();
        a.record("a", EVENT_SUBMISSION, "x", json!({}), 1001.0).unwrap();
        a.record("a", EVENT_PROVIDER_ACCEPTANCE, "x", json!({}), 1002.0).unwrap();
        a.record("a", EVENT_DECLINE, "p", json!({}), 1003.0).unwrap();
        assert_eq!(a.state("a"), Some("declined"));
    }

    #[test]
    fn nothing_precedes_creation() {
        let mut l = CustodyLedger::new();
        for e in [EVENT_SUBMISSION, EVENT_SETTLEMENT, EVENT_REVERSAL] {
            assert!(l.record("c-1", e, "a", json!({}), 1000.0).is_err());
        }
    }

    #[test]
    fn double_creation_is_refused() {
        let mut l = CustodyLedger::new();
        l.record("c-1", EVENT_CREATION, "a", json!({}), 1000.0).unwrap();
        assert!(l.record("c-1", EVENT_CREATION, "a", json!({}), 1001.0).is_err());
    }

    #[test]
    fn reversal_requires_settlement_and_is_terminal() {
        let mut l = CustodyLedger::new();
        full_case(&mut l, 1000.0);
        assert!(l.record("c-1", EVENT_REVERSAL, "p", json!({}), 1003.0).is_err());
        l.record("c-1", EVENT_SETTLEMENT, "p", json!({}), 1003.0).unwrap();
        l.record("c-1", EVENT_REVERSAL, "p", json!({}), 1004.0).unwrap();
        for e in [EVENT_SETTLEMENT, EVENT_PENDING, EVENT_SUBMISSION] {
            assert!(l.record("c-1", e, "p", json!({}), 1005.0).is_err());
        }
    }

    #[test]
    fn backwards_timestamp_is_refused() {
        let mut l = CustodyLedger::new();
        l.record("c-1", EVENT_CREATION, "a", json!({}), 1000.0).unwrap();
        assert!(l.record("c-1", EVENT_SUBMISSION, "a", json!({}), 999.0).is_err());
    }

    #[test]
    fn unknown_event_is_refused() {
        let mut l = CustodyLedger::new();
        assert!(l.record("c-1", "refunded_hard", "a", json!({}), 1000.0).is_err());
    }

    #[test]
    fn tampering_breaks_verification_and_replay_reports_it() {
        let mut l = CustodyLedger::new();
        full_case(&mut l, 1000.0);
        l.by_case.get_mut("c-1").unwrap()[1]["payload"]["amount"] = json!(1);
        assert!(!l.verify_case("c-1"));
        assert_eq!(l.replay("c-1")["intact"], json!(false));
    }

    #[test]
    fn checkpoint_reports_head_hash() {
        let mut l = CustodyLedger::new();
        full_case(&mut l, 1000.0);
        let cp = l.checkpoint("c-1");
        assert_eq!(cp["event_count"], json!(3));
        assert_eq!(cp["state"], json!("accepted"));
        assert_ne!(cp["head_hash"], json!(GENESIS));
    }

    #[test]
    fn cases_are_isolated() {
        let mut l = CustodyLedger::new();
        l.record("a", EVENT_CREATION, "x", json!({}), 1000.0).unwrap();
        l.record("b", EVENT_CREATION, "x", json!({}), 1000.0).unwrap();
        assert_eq!(l.events("a")[0]["integrity"]["prev_hash"], json!(GENESIS));
        assert_eq!(l.events("b")[0]["integrity"]["prev_hash"], json!(GENESIS));
    }
}
