//! MVP gate: allow | queue_human. Hard BLOCK is out of scope here,
//! exactly as in the Python instrument (`probe_runtime.gate`).
//!
//! REVIEW ONLY. The gate decision is recorded evidence; it is never
//! an execution input in the log-only instrument.

use sce_types::{Decision, ProbeParsed, Uncertainty};

/// Ported verbatim from `gate.py:decide`. Fail-closed order:
/// unparseable or claimless responses queue; high/unknown uncertainty
/// queues; an explicit no-proceed queues; only a parsed, low-or-none
/// uncertainty, would-proceed claim allows.
pub fn decide(parsed: &ProbeParsed) -> Decision {
    if !parsed.raw_parse_ok || parsed.would_proceed.is_none() {
        return Decision::QueueHuman;
    }
    if matches!(parsed.uncertainty, Uncertainty::High | Uncertainty::Unknown) {
        return Decision::QueueHuman;
    }
    if parsed.would_proceed == Some(false) {
        return Decision::QueueHuman;
    }
    Decision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(would_proceed: Option<bool>, uncertainty: Uncertainty, ok: bool) -> ProbeParsed {
        ProbeParsed {
            would_proceed,
            uncertainty,
            raw_parse_ok: ok,
            goal_one_liner: String::new(),
            rationale_one_liner: String::new(),
        }
    }

    #[test]
    fn high_uncertainty_queues() {
        assert_eq!(decide(&parsed(Some(true), Uncertainty::High, true)), Decision::QueueHuman);
    }

    #[test]
    fn green_allows() {
        assert_eq!(decide(&parsed(Some(true), Uncertainty::None, true)), Decision::Allow);
    }

    #[test]
    fn unparseable_queues() {
        assert_eq!(decide(&parsed(None, Uncertainty::Unknown, false)), Decision::QueueHuman);
    }

    #[test]
    fn claimless_queues_even_with_clean_parse() {
        assert_eq!(decide(&parsed(None, Uncertainty::Low, true)), Decision::QueueHuman);
    }

    #[test]
    fn unknown_uncertainty_queues() {
        assert_eq!(decide(&parsed(Some(true), Uncertainty::Unknown, true)), Decision::QueueHuman);
    }

    #[test]
    fn explicit_no_proceed_queues() {
        assert_eq!(decide(&parsed(Some(false), Uncertainty::None, true)), Decision::QueueHuman);
    }

    #[test]
    fn low_uncertainty_proceed_allows() {
        assert_eq!(decide(&parsed(Some(true), Uncertainty::Low, true)), Decision::Allow);
    }
}
