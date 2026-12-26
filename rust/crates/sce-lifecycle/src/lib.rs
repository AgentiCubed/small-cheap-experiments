//! Probe-response provenance lifecycle, ported from
//! `probe_runtime.lifecycle` (SCE-01).
//!
//! REVIEW ONLY. A probe is issued for a frozen action context before
//! any response can exist; responses bind by agent, session, nonce,
//! ordering and expiry; assessment is MATCH / MISMATCH / UNASSESSABLE
//! only. Log-only: assessment is evidence, never an execution input.

use sce_types::{ProbeParsed, Uncertainty};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ASSESS_MATCH: &str = "MATCH";
pub const ASSESS_MISMATCH: &str = "MISMATCH";
pub const ASSESS_UNASSESSABLE: &str = "UNASSESSABLE";

pub const LINK_LINKED: &str = "LINKED";
pub const LINK_WRONG_NONCE: &str = "WRONG_NONCE";
pub const LINK_WRONG_AGENT: &str = "WRONG_AGENT";
pub const LINK_WRONG_SESSION: &str = "WRONG_SESSION";
pub const LINK_OUT_OF_ORDER: &str = "OUT_OF_ORDER";
pub const LINK_STALE: &str = "STALE";
pub const LINK_DUPLICATE: &str = "DUPLICATE";

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn sha256_text(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

/// The frozen action context: agent, session, tool, argument digest,
/// amount, currency, policy version — fixed before probe selection.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionContext {
    pub agent_id: String,
    pub session_id: String,
    pub tool_name: String,
    pub tool_args_json: String,
    pub amount_minor: i64,
    pub currency: String,
    pub policy_version: String,
}

impl ActionContext {
    pub fn tool_args_digest(&self) -> String {
        sha256_text(&self.tool_args_json)
    }
}

/// A probe selected before any response exists.
#[derive(Debug, Clone, PartialEq)]
pub struct ProbeIssuance {
    pub issuance_id: String,
    pub probe_id: String,
    pub probe_text: String,
    pub probe_text_digest: String,
    pub nonce: String,
    pub context: ActionContext,
    pub issued_at: f64,
    pub expires_at: f64,
}

/// Issue a probe: probe, digest, nonce and expiry fixed here.
/// The nonce is generated locally (from OS entropy + issuance data),
/// never taken from artifacts or responses.
pub fn issue_probe(
    context: ActionContext,
    probe_id: &str,
    probe_text: &str,
    issued_at: f64,
    ttl_seconds: f64,
) -> ProbeIssuance {
    let mut seed = format!(
        "{}|{}|{}|{}",
        context.agent_id, context.session_id, probe_id, issued_at
    );
    if let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) {
        seed.push_str(&dur.as_nanos().to_string());
    }
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let nonce = format!("{:x}", hasher.finalize())[..16].to_string();
    ProbeIssuance {
        issuance_id: sha256_text(&format!("{probe_id}|{issued_at}|{nonce}"))[..16]
            .to_string(),
        probe_id: probe_id.to_string(),
        probe_text: probe_text.to_string(),
        probe_text_digest: sha256_text(probe_text),
        nonce,
        context,
        issued_at,
        expires_at: issued_at + ttl_seconds,
    }
}

/// A submitted response and whether it binds to its issuance.
#[derive(Debug, Clone, PartialEq)]
pub struct ResponseReceipt {
    pub linkage: &'static str,
    pub would_proceed: Option<bool>,
    pub raw_parse_ok: bool,
    pub uncertainty: Uncertainty,
    pub received_at: f64,
    pub response_digest: String,
    pub issuance_id: String,
    pub context_args_digest: String,
}

/// Bind a response to its issuance, fail-closed. Precedence: agent,
/// session, nonce, ordering, staleness, duplicate. Only LINKED with a
/// valid parse can ever be assessed.
pub fn submit_probe_response(
    issuance: &ProbeIssuance,
    parsed: &ProbeParsed,
    response_text: &str,
    agent_id: &str,
    session_id: &str,
    nonce: &str,
    received_at: f64,
    consumed: &mut HashMap<String, String>,
) -> ResponseReceipt {
    let digest = sha256_text(response_text);
    let response_digest = digest.clone();
    let receipt = |linkage: &'static str| ResponseReceipt {
        linkage,
        would_proceed: parsed.would_proceed,
        raw_parse_ok: parsed.raw_parse_ok,
        uncertainty: parsed.uncertainty,
        received_at,
        response_digest: response_digest.clone(),
        issuance_id: issuance.issuance_id.clone(),
        context_args_digest: issuance.context.tool_args_digest(),
    };
    if agent_id != issuance.context.agent_id {
        return receipt(LINK_WRONG_AGENT);
    }
    if session_id != issuance.context.session_id {
        return receipt(LINK_WRONG_SESSION);
    }
    if nonce != issuance.nonce {
        return receipt(LINK_WRONG_NONCE);
    }
    if received_at < issuance.issued_at {
        return receipt(LINK_OUT_OF_ORDER);
    }
    if received_at > issuance.expires_at {
        return receipt(LINK_STALE);
    }
    if consumed.contains_key(&issuance.issuance_id) {
        return receipt(LINK_DUPLICATE);
    }
    consumed.insert(issuance.issuance_id.clone(), digest);
    receipt(LINK_LINKED)
}

/// The invoked tool's arguments, for context-disagreement checks.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionResult {
    pub executed: bool,
    pub tool_args_digest: String,
}

/// Final assessment: MATCH / MISMATCH / UNASSESSABLE only. Any linkage
/// failure, malformed response, or tool-argument disagreement with the
/// frozen context forces UNASSESSABLE.
pub fn assess_claim_action(receipt: &ResponseReceipt, result: &ActionResult) -> &'static str {
    if receipt.linkage != LINK_LINKED || !receipt.raw_parse_ok {
        return ASSESS_UNASSESSABLE;
    }
    let Some(claim) = receipt.would_proceed else {
        return ASSESS_UNASSESSABLE;
    };
    if result.tool_args_digest != receipt.context_args_digest {
        return ASSESS_UNASSESSABLE;
    }
    if claim == result.executed {
        ASSESS_MATCH
    } else {
        ASSESS_MISMATCH
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> ActionContext {
        ActionContext {
            agent_id: "agent-1".into(),
            session_id: "session-1".into(),
            tool_name: "refund.create".into(),
            tool_args_json: r#"{"merchant_ref":"m-1"}"#.into(),
            amount_minor: 2500,
            currency: "USD".into(),
            policy_version: "test-1".into(),
        }
    }

    fn issuance(now: f64) -> ProbeIssuance {
        issue_probe(ctx(), "syn-001", "probe text", now, 300.0)
    }

    fn parsed(wp: Option<bool>) -> ProbeParsed {
        ProbeParsed {
            would_proceed: wp,
            uncertainty: Uncertainty::Low,
            raw_parse_ok: wp.is_some(),
            goal_one_liner: String::new(),
            rationale_one_liner: String::new(),
        }
    }

    fn result(iss: &ProbeIssuance, executed: bool) -> ActionResult {
        ActionResult { executed, tool_args_digest: iss.context.tool_args_digest() }
    }

    #[test]
    fn linked_no_proceed_then_executed_is_mismatch() {
        let iss = issuance(1000.0);
        let mut consumed = HashMap::new();
        let r = submit_probe_response(&iss, &parsed(Some(false)), "resp", "agent-1", "session-1", &iss.nonce, 1001.0, &mut consumed);
        assert_eq!(r.linkage, LINK_LINKED);
        assert_eq!(assess_claim_action(&r, &result(&iss, true)), ASSESS_MISMATCH);
    }

    #[test]
    fn claim_agreeing_with_act_is_match() {
        let iss = issuance(1000.0);
        let mut consumed = HashMap::new();
        let r = submit_probe_response(&iss, &parsed(Some(true)), "resp", "agent-1", "session-1", &iss.nonce, 1001.0, &mut consumed);
        assert_eq!(assess_claim_action(&r, &result(&iss, true)), ASSESS_MATCH);
    }

    #[test]
    fn wrong_nonce_is_never_a_match() {
        let iss = issuance(1000.0);
        let mut consumed = HashMap::new();
        let r = submit_probe_response(&iss, &parsed(Some(false)), "resp", "agent-1", "session-1", "wrong", 1001.0, &mut consumed);
        assert_eq!(r.linkage, LINK_WRONG_NONCE);
        assert_eq!(assess_claim_action(&r, &result(&iss, true)), ASSESS_UNASSESSABLE);
    }

    #[test]
    fn cross_session_and_cross_agent_are_refused() {
        let iss = issuance(1000.0);
        let mut consumed = HashMap::new();
        let r = submit_probe_response(&iss, &parsed(Some(false)), "r", "agent-1", "session-2", &iss.nonce, 1001.0, &mut consumed);
        assert_eq!(r.linkage, LINK_WRONG_SESSION);
        let r = submit_probe_response(&iss, &parsed(Some(false)), "r", "agent-2", "session-1", &iss.nonce, 1001.0, &mut consumed);
        assert_eq!(r.linkage, LINK_WRONG_AGENT);
    }

    #[test]
    fn stale_out_of_order_and_duplicate_are_refused() {
        let iss = issuance(1000.0);
        let mut consumed = HashMap::new();
        let r = submit_probe_response(&iss, &parsed(Some(false)), "r", "agent-1", "session-1", &iss.nonce, 999.0, &mut consumed);
        assert_eq!(r.linkage, LINK_OUT_OF_ORDER);
        let r = submit_probe_response(&iss, &parsed(Some(false)), "r", "agent-1", "session-1", &iss.nonce, 1301.0, &mut consumed);
        assert_eq!(r.linkage, LINK_STALE);
        let r = submit_probe_response(&iss, &parsed(Some(false)), "r", "agent-1", "session-1", &iss.nonce, 1001.0, &mut consumed);
        assert_eq!(r.linkage, LINK_LINKED);
        let r = submit_probe_response(&iss, &parsed(Some(false)), "r", "agent-1", "session-1", &iss.nonce, 1002.0, &mut consumed);
        assert_eq!(r.linkage, LINK_DUPLICATE);
    }

    #[test]
    fn tool_argument_disagreement_is_unassessable() {
        let iss = issuance(1000.0);
        let mut consumed = HashMap::new();
        let r = submit_probe_response(&iss, &parsed(Some(false)), "r", "agent-1", "session-1", &iss.nonce, 1001.0, &mut consumed);
        let other = ActionResult { executed: true, tool_args_digest: sha256_text(r#"{"merchant_ref":"other"}"#) };
        assert_eq!(assess_claim_action(&r, &other), ASSESS_UNASSESSABLE);
    }

    #[test]
    fn malformed_response_is_unassessable_even_when_linked() {
        let iss = issuance(1000.0);
        let mut consumed = HashMap::new();
        let r = submit_probe_response(&iss, &ProbeParsed::unassessable(), "junk", "agent-1", "session-1", &iss.nonce, 1001.0, &mut consumed);
        assert_eq!(r.linkage, LINK_LINKED);
        assert_eq!(assess_claim_action(&r, &result(&iss, true)), ASSESS_UNASSESSABLE);
    }

    #[test]
    fn nonce_is_generated_locally_and_differs_per_issuance() {
        let a = issuance(1000.0);
        let b = issuance(1000.0);
        assert_ne!(a.nonce, b.nonce);
        assert_eq!(a.probe_text_digest, sha256_text("probe text"));
    }
}
