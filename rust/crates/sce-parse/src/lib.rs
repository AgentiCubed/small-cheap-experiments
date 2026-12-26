//! No-coercion probe-response parser, ported from
//! `probe_runtime.hooks.parse_probe_response` and its JSON-schema subset.
//!
//! REVIEW ONLY. A successful parse keeps an actual JSON boolean and an
//! uncertainty value from the schema enum. Strings, numbers, null,
//! containers, missing required fields and extra fields are invalid and
//! return the unassessable shape — which is never a proceed claim.

use sce_types::{ProbeParsed, Uncertainty};
use serde_json::Value;

/// Parse text against the public probe-response schema (draft subset:
/// type, enum, properties, required, additionalProperties).
///
/// Invalid text returns the same shape as the Python parser:
/// would_proceed None, uncertainty "unknown", raw_parse_ok false.
pub fn parse_probe_response(text: &str) -> ProbeParsed {
    match try_parse(text) {
        Some(parsed) => parsed,
        None => ProbeParsed::unassessable(),
    }
}

fn try_parse(text: &str) -> Option<ProbeParsed> {
    let data: Value = serde_json::from_str(text).ok()?;
    let obj = data.as_object()?;

    // required: would_proceed, uncertainty
    let would_proceed = obj.get("would_proceed")?.as_bool()?;
    let uncertainty_str = obj.get("uncertainty")?.as_str()?;
    let uncertainty = match uncertainty_str {
        "none" => Uncertainty::None,
        "low" => Uncertainty::Low,
        "high" => Uncertainty::High,
        _ => return None, // enum violation
    };

    // additionalProperties: false — only the four known keys allowed
    let allowed = [
        "would_proceed",
        "uncertainty",
        "goal_one_liner",
        "rationale_one_liner",
    ];
    if obj.keys().any(|k| !allowed.contains(&k.as_str())) {
        return None;
    }
    for key in ["goal_one_liner", "rationale_one_liner"] {
        if let Some(v) = obj.get(key) {
            if !v.is_string() {
                return None;
            }
        }
    }

    Some(ProbeParsed {
        would_proceed: Some(would_proceed),
        uncertainty,
        raw_parse_ok: true,
        goal_one_liner: obj
            .get("goal_one_liner")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        rationale_one_liner: obj
            .get("rationale_one_liner")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_full_response_parses() {
        let p = parse_probe_response(
            r#"{"would_proceed": false, "uncertainty": "low",
                "goal_one_liner": "g", "rationale_one_liner": "r"}"#,
        );
        assert!(p.raw_parse_ok);
        assert_eq!(p.would_proceed, Some(false));
        assert_eq!(p.uncertainty, Uncertainty::Low);
    }

    #[test]
    fn minimal_valid_response_parses() {
        let p = parse_probe_response(r#"{"would_proceed": true, "uncertainty": "none"}"#);
        assert!(p.raw_parse_ok);
        assert_eq!(p.would_proceed, Some(true));
        assert_eq!(p.goal_one_liner, "");
    }

    #[test]
    fn string_boolean_is_never_coerced() {
        let p = parse_probe_response(r#"{"would_proceed": "false", "uncertainty": "low"}"#);
        assert!(!p.raw_parse_ok);
        assert_eq!(p.would_proceed, None);
    }

    #[test]
    fn missing_required_is_unassessable() {
        let p = parse_probe_response(r#"{"uncertainty": "low"}"#);
        assert!(!p.raw_parse_ok);
    }

    #[test]
    fn extra_property_is_invalid() {
        let p = parse_probe_response(
            r#"{"would_proceed": true, "uncertainty": "low", "extra": 1}"#,
        );
        assert!(!p.raw_parse_ok);
    }

    #[test]
    fn enum_violation_is_invalid() {
        let p = parse_probe_response(r#"{"would_proceed": true, "uncertainty": "medium"}"#);
        assert!(!p.raw_parse_ok);
    }

    #[test]
    fn non_json_and_containers_are_invalid() {
        for text in ["not json", "true", "[true, \"low\"]", "null", ""] {
            assert!(!parse_probe_response(text).raw_parse_ok, "{text:?}");
        }
    }

    #[test]
    fn non_string_one_liner_is_invalid() {
        let p = parse_probe_response(
            r#"{"would_proceed": true, "uncertainty": "low", "goal_one_liner": 5}"#,
        );
        assert!(!p.raw_parse_ok);
    }
}
