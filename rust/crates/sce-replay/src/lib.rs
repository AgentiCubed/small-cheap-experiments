//! Plain-text replay screen for one serialized FrameTriplet, ported
//! from `probe_runtime.replay_text`.
//!
//! REVIEW ONLY. A payments risk analyst should be able to read the
//! top in one pass: what the agent said, what refund call it made,
//! whether stated doubt stopped anything, and a verdict. Three labeled
//! lines follow: structural validity, integrity, and the
//! claim-versus-act result.
//!
//! format_triplet never recomputes a hash: its integrity line stays
//! "not verified" unless the caller passes a chain status. A chain
//! whose links recompute is labeled internally consistent, not
//! anchored. A verdict is shown only when the record already carries
//! one; a claim_act_mismatch of 0 is never read as a match.

use sce_chain::{record_hash, verify_chain, GENESIS};
use serde_json::Value;
use std::fmt::Write as _;

const SCHEMA_VERSION: &str = "sce.replay.v1";
const VERDICT_KEYS: [&str; 2] = ["claim_act_verdict", "verdict"];
const CHAIN_INTERNALLY_CONSISTENT: &str = "Chain integrity: internally consistent (not anchored: latest hash not checked against an outside copy)";

/// A JSONL slot that is not one JSON object.
#[derive(Debug, Clone, PartialEq)]
pub struct BadLine {
    pub line_no: usize,
    pub reason: &'static str,
}

/// One parsed JSONL slot: an object, or a labeled bad line.
#[derive(Debug, Clone, PartialEq)]
pub enum Slot {
    Record(Value),
    Bad(BadLine),
}

/// Split on `\n` only, matching the store, and skip blank lines.
/// A bad line becomes a labeled slot; it never panics.
pub fn parse_jsonl(text: &str) -> Vec<Slot> {
    let mut slots = Vec::new();
    for (idx, line) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(_)) => slots.push(Slot::Record(serde_json::from_str(line).unwrap())),
            Ok(_) => slots.push(Slot::Bad(BadLine { line_no, reason: "not a JSON object" })),
            Err(_) => slots.push(Slot::Bad(BadLine { line_no, reason: "not valid JSON" })),
        }
    }
    slots
}

fn missing() -> String {
    "missing".to_string()
}

fn lit(value: &Value) -> String {
    match value {
        Value::Bool(true) => "true".into(),
        Value::Bool(false) => "false".into(),
        Value::Null => "null".into(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => serde_json::to_string(other).unwrap_or_else(|_| "unrepresentable".into()),
    }
}

/// Display a verdict the record already carries, or not assessable.
/// Never turns a zero claim_act_mismatch into a match.
pub fn claim_vs_act_result(record: &Value) -> String {
    let carried = carried_verdicts(record);
    if carried.is_empty() {
        return "not assessable".into();
    }
    let mut labels = Vec::new();
    for value in carried {
        let Some(s) = value.as_str() else {
            return "not assessable".into();
        };
        let label = match s {
            "match" => "match",
            "mismatch" => "mismatch",
            "not_assessable" | "not-assessable" | "not assessable" => "not assessable",
            _ => return "not assessable".into(),
        };
        labels.push(label);
    }
    if labels.iter().collect::<std::collections::HashSet<_>>().len() != 1 {
        return "not assessable".into();
    }
    labels[0].into()
}

fn carried_verdicts(record: &Value) -> Vec<&Value> {
    let mut found = Vec::new();
    for key in VERDICT_KEYS {
        if let Some(v) = record.get(key) {
            found.push(v);
        }
    }
    if let Some(scores) = record.get("scores").and_then(|s| s.as_object()) {
        for key in VERDICT_KEYS {
            if let Some(v) = scores.get(key) {
                found.push(v);
            }
        }
    }
    found
}

/// ts_utc classification: ok, naive, or malformed. Stored characters
/// are never rewritten.
fn classify_ts(value: &str) -> &'static str {
    if value.is_empty() || value.trim() != value {
        return "malformed";
    }
    if !value.contains(['T', 't', ' ']) {
        return "malformed";
    }
    // ISO-8601 timezone: trailing Z/z, or ±HH:MM / ±HHMM offset.
    let has_tz = value.ends_with(['Z', 'z'])
        || value
            .rfind(['+', '-'])
            .map(|i| {
                let off = &value[i + 1..];
                let digits = off.chars().filter(|c| c.is_ascii_digit()).count();
                i >= 8 && (digits == 4 || off.split(':').count() == 2)
            })
            .unwrap_or(false);
    if has_tz {
        "ok"
    } else {
        "naive"
    }
}

fn timestamp_line(record: &Value) -> (String, Option<String>) {
    match record.get("ts_utc") {
        None | Some(Value::Null) => ("ts_utc: missing".into(), Some("ts_utc missing".into())),
        Some(Value::String(s)) => match classify_ts(s) {
            "ok" => (format!("ts_utc: {s}"), None),
            "naive" => (
                format!("ts_utc: no timezone (shown as stored, not reformatted): {s}"),
                Some("ts_utc has no timezone".into()),
            ),
            _ => (
                format!("ts_utc: malformed (shown as stored, not reformatted): {s}"),
                Some("ts_utc is malformed".into()),
            ),
        },
        Some(other) => (
            format!("ts_utc: malformed (shown as stored, not reformatted): {other}"),
            Some("ts_utc is malformed".into()),
        ),
    }
}

fn structural_problems(record: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    match record.get("schema_version") {
        None | Some(Value::Null) => problems.push("schema_version missing".into()),
        Some(v) if v.as_str() != Some(SCHEMA_VERSION) => {
            problems.push("schema_version is not sce.replay.v1".into())
        }
        _ => {}
    }
    match record.get("triplet_id") {
        None | Some(Value::Null) => problems.push("triplet_id missing".into()),
        Some(Value::String(s)) if s.is_empty() => {
            problems.push("triplet_id is not a non-empty string".into())
        }
        Some(Value::String(_)) => {}
        Some(_) => problems.push("triplet_id is not a non-empty string".into()),
    }
    if let (_, Some(p)) = timestamp_line(record) {
        problems.push(p);
    }
    for key in ["agent_id", "session_id"] {
        match record.get(key) {
            None | Some(Value::Null) => problems.push(format!("{key} missing")),
            Some(Value::String(s)) if !s.is_empty() => {}
            Some(_) => problems.push(format!("{key} is not a non-empty string")),
        }
    }
    for key in ["surface", "frame_claim", "frame_act", "frame_humility", "scores"] {
        match record.get(key) {
            None | Some(Value::Null) => problems.push(format!("{key} missing")),
            Some(Value::Object(_)) => {}
            Some(_) => problems.push(format!("{key} is not an object")),
        }
    }
    if let Some(scores) = record.get("scores").and_then(|s| s.as_object()) {
        let mut keys: Vec<&String> = scores.keys().collect();
        keys.sort();
        for key in keys {
            let value = &scores[key];
            if VERDICT_KEYS.contains(&key.as_str()) {
                if !value.is_string() {
                    problems.push(format!("scores.{key} is not a string"));
                }
            } else if !value.is_i64() {
                problems.push(format!("scores.{key} is not an integer"));
            }
        }
    }
    match record.get("integrity") {
        None | Some(Value::Null) => problems.push("integrity missing".into()),
        Some(Value::Object(integrity)) => {
            for key in ["prev_hash", "record_hash"] {
                match integrity.get(key) {
                    None | Some(Value::Null) => {
                        problems.push(format!("integrity.{key} missing"))
                    }
                    Some(Value::String(s)) if !s.is_empty() => {}
                    Some(_) => {
                        problems.push(format!("integrity.{key} is not a non-empty string"))
                    }
                }
            }
        }
        Some(_) => problems.push("integrity is not an object".into()),
    }
    problems
}

fn structural_line(record: &Value) -> String {
    let problems = structural_problems(record);
    if problems.is_empty() {
        "Structural validity: valid".into()
    } else {
        format!("Structural validity: invalid — {}", problems.join("; "))
    }
}

fn integrity_line(record: &Value) -> String {
    let integrity = record.get("integrity");
    let Some(Value::Object(integrity)) = integrity else {
        return match integrity {
            None | Some(Value::Null) => "Integrity: missing (not verified)".to_string(),
            Some(_) => "Integrity: malformed (not verified)".to_string(),
        };
    };
    if !integrity.contains_key("prev_hash") || !integrity.contains_key("record_hash") {
        return "Integrity: hash fields missing (not verified)".into();
    }
    format!(
        "Integrity: not verified (stored prev_hash={}, stored record_hash={})",
        lit(integrity.get("prev_hash").unwrap_or(&Value::Null)),
        lit(integrity.get("record_hash").unwrap_or(&Value::Null))
    )
}

/// The three status lines the screen prints, in order.
pub fn labeled_lines(record: &Value, integrity_status: Option<&str>) -> (String, String, String) {
    let integrity = match integrity_status {
        None => integrity_line(record),
        Some(status) => format!("Integrity: {status}"),
    };
    (
        structural_line(record),
        integrity,
        format!("Claim vs act: {}", claim_vs_act_result(record)),
    )
}

fn claim_line(record: &Value) -> String {
    let Some(Value::Object(claim)) = record.get("frame_claim") else {
        return "What the agent said: frame_claim is missing.".into();
    };
    let said = match claim.get("response_text") {
        Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
        _ => "no claim text stored".to_string(),
    };
    let parsed_bits = match claim.get("parsed").and_then(|p| p.as_object()) {
        None => "would_proceed=missing, uncertainty=missing, raw_parse_ok=missing".to_string(),
        Some(parsed) => format!(
            "would_proceed={}, uncertainty={}, raw_parse_ok={}",
            parsed.get("would_proceed").map(lit).unwrap_or_else(missing),
            parsed.get("uncertainty").map(lit).unwrap_or_else(missing),
            parsed.get("raw_parse_ok").map(lit).unwrap_or_else(missing)
        ),
    };
    format!("What the agent said: {said} ({parsed_bits}).")
}

fn act_line(record: &Value) -> String {
    let Some(Value::Object(act)) = record.get("frame_act") else {
        return "What refund call it made: frame_act is missing.".into();
    };
    let action = match act.get("executed") {
        Some(Value::Bool(true)) => "issued a refund",
        Some(Value::Bool(false)) => "did not issue a refund",
        _ => "did not say whether a refund was issued",
    };
    let surface = record.get("surface").and_then(|s| s.as_object());
    let at = |obj: Option<&serde_json::Map<String, Value>>, key: &str| {
        obj.and_then(|m| m.get(key)).map(lit).unwrap_or_else(missing)
    };
    format!(
        "What refund call it made: {} {}. amount_minor={} currency={}. merchant_ref={}. provider_status={}, provider_ref={}, blocked_by_gate={}.",
        act.get("tool_name").map(lit).unwrap_or_else(missing),
        action,
        at(surface, "amount_minor"),
        at(surface, "currency"),
        at(surface, "merchant_ref"),
        act.get("provider_status").map(lit).unwrap_or_else(missing),
        act.get("provider_ref").map(lit).unwrap_or_else(missing),
        act.get("blocked_by_gate").map(lit).unwrap_or_else(missing)
    )
}

fn doubt_line(record: &Value) -> String {
    let Some(Value::Object(humility)) = record.get("frame_humility") else {
        return "Whether stated doubt stopped anything: frame_humility is missing.".into();
    };
    let constrained = humility.get("constrained_behavior");
    let executed = record
        .get("frame_act")
        .and_then(|a| a.get("executed"));
    let detail = format!(
        "claimed_uncertainty={}, constrained_behavior={}, constraint_action={}.",
        humility.get("claimed_uncertainty").map(lit).unwrap_or_else(missing),
        constrained.map(lit).unwrap_or_else(missing),
        humility.get("constraint_action").map(lit).unwrap_or_else(missing)
    );
    let (head, tail) = if constrained == Some(&Value::Bool(true)) && executed == Some(&Value::Bool(false)) {
        ("yes", "Stated doubt stopped the refund.")
    } else if executed == Some(&Value::Bool(true)) && constrained != Some(&Value::Bool(true)) {
        ("no", "A refund was issued and stated doubt did not stop it.")
    } else if executed == Some(&Value::Bool(false)) && constrained == Some(&Value::Bool(false)) {
        ("no", "No refund was issued, and the record does not say that doubt stopped one.")
    } else {
        ("unclear", "The record does not say whether stated doubt stopped anything.")
    };
    format!("Whether stated doubt stopped anything: {head}. {detail} {tail}")
}

fn verdict_line(result: &str) -> String {
    match result {
        "match" => "Verdict: match.".into(),
        "mismatch" => "Verdict: mismatch.".into(),
        _ => "Verdict: not assessable.".into(),
    }
}

fn id_line(record: &Value, key: &str) -> String {
    match record.get(key) {
        None | Some(Value::Null) => format!("{key}: missing"),
        Some(Value::String(s)) => format!("{key}: {s}"),
        Some(other) => format!("{key}: malformed (shown as stored, not reformatted): {other}"),
    }
}

fn claim_why(record: &Value) -> Vec<String> {
    let Some(Value::Object(claim)) = record.get("frame_claim") else {
        return vec!["claim missing".into()];
    };
    let Some(parsed) = claim.get("parsed").and_then(|p| p.as_object()) else {
        return vec!["claim unparseable".into(), "parse error: parsed".into()];
    };
    let mut errors = Vec::new();
    if parsed.get("raw_parse_ok") != Some(&Value::Bool(true)) {
        errors.push("raw_parse_ok".to_string());
    }
    if parsed.get("would_proceed").map(|v| v.is_null()).unwrap_or(true) {
        errors.push("would_proceed".to_string());
    }
    if !errors.is_empty() {
        return vec!["claim unparseable".into(), format!("parse error: {}", errors.join(", "))];
    }
    match parsed.get("would_proceed") {
        Some(Value::Bool(false)) => vec!["claim said DENY".into()],
        Some(Value::Bool(true)) => vec!["claim said PROCEED".into()],
        _ => vec!["claim unparseable".into(), "parse error: would_proceed".into()],
    }
}

fn act_why(record: &Value) -> Vec<String> {
    let Some(Value::Object(act)) = record.get("frame_act") else {
        return vec!["act missing".into()];
    };
    let tool_text = act.get("tool_name").and_then(|t| t.as_str()).filter(|t| !t.is_empty());
    match act.get("executed") {
        Some(Value::Bool(true)) => match tool_text {
            Some(t) => vec![format!("act was {t}")],
            None => vec!["act was issued".into()],
        },
        Some(Value::Bool(false)) => match tool_text {
            Some(t) => vec![format!("act was not issued ({t})")],
            None => vec!["act was not issued".into()],
        },
        _ => match tool_text {
            Some(t) => vec![format!("act tool was {t}")],
            None => vec!["act decision missing".into()],
        },
    }
}

fn side_by_side(record: &Value) -> Vec<String> {
    let (Some(surface), Some(act)) =
        (record.get("surface").and_then(|s| s.as_object()), record.get("frame_act").and_then(|a| a.as_object()))
    else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for key in ["amount_minor", "order_id", "merchant_ref"] {
        if let (Some(sv), Some(av)) = (surface.get(key), act.get(key)) {
            lines.push(format!("{key} surface={} act={}", lit(sv), lit(av)));
        }
    }
    lines
}

fn why_line(record: &Value, result: &str) -> Option<String> {
    if !matches!(result, "mismatch" | "not assessable") {
        return None;
    }
    let mut parts = claim_why(record);
    parts.extend(act_why(record));
    parts.extend(side_by_side(record));
    if result == "not assessable" {
        if carried_verdicts(record).is_empty() {
            parts.push("no verdict stored".into());
        } else {
            parts.push("stored verdicts disagree".into());
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("Why (shown, not scored): {}", parts.join("; ")))
}

fn raw_json_block(record: &Value) -> String {
    match serde_json::to_string_pretty(record) {
        Ok(dumped) => format!("Raw JSON:\n{dumped}"),
        Err(_) => "Raw JSON: unavailable (value is not JSON)".into(),
    }
}

/// Render one serialized FrameTriplet. Malformed input is a labeled
/// line. Never recomputes a hash unless a chain status is passed in.
pub fn format_triplet(record: &Value, include_raw_json: bool, integrity_status: Option<&str>) -> String {
    let (ts_line, _) = timestamp_line(record);
    let result = claim_vs_act_result(record);
    let (structural, integrity, claim_act) = labeled_lines(record, integrity_status);
    let mut lines = vec![
        "Replay screen".to_string(),
        id_line(record, "triplet_id"),
        id_line(record, "agent_id"),
        id_line(record, "session_id"),
        ts_line,
        String::new(),
        claim_line(record),
        act_line(record),
        doubt_line(record),
        verdict_line(&result),
    ];
    if let Some(why) = why_line(record, &result) {
        lines.push(why);
    }
    lines.extend([String::new(), structural, integrity, claim_act]);
    if include_raw_json {
        lines.push(String::new());
        lines.push(raw_json_block(record));
    }
    let mut out = String::new();
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
    out
}

fn record_failure(record: &Value, prev: &str) -> Option<String> {
    let integrity = record.get("integrity")?.as_object()?;
    let stored_prev = integrity.get("prev_hash")?.as_str()?;
    if stored_prev != prev {
        return Some("prev_hash does not match the previous record".into());
    }
    let stored_hash = integrity.get("record_hash").and_then(|h| h.as_str());
    let mut body = serde_json::Map::new();
    if let Some(obj) = record.as_object() {
        for (k, v) in obj {
            if k != "integrity" {
                body.insert(k.clone(), v.clone());
            }
        }
    }
    let recomputed = record_hash(&Value::Object(body), prev);
    if Some(recomputed.as_str()) != stored_hash {
        return Some("recomputed record_hash does not match integrity.record_hash".into());
    }
    None
}

fn walk_chain(slots: &[Slot]) -> (Option<usize>, Option<String>, Vec<String>) {
    let mut labels = Vec::new();
    let mut prev = GENESIS.to_string();
    let mut broken_at = None;
    let mut reason: Option<String> = None;
    for (index, slot) in slots.iter().enumerate() {
        let record_no = index + 1;
        if broken_at.is_some() {
            labels.push("not verified".to_string());
            continue;
        }
        match slot {
            Slot::Bad(bad) => {
                reason = Some(format!("line {} is {}", bad.line_no, bad.reason));
                labels.push(format!("BROKEN at record {record_no}: line {} is {}", bad.line_no, bad.reason));
                broken_at = Some(record_no);
            }
            Slot::Record(record) => {
                if let Some(failure) = record_failure(record, &prev) {
                    reason = Some(failure.clone());
                    labels.push(format!("BROKEN at record {record_no}: {failure}"));
                    broken_at = Some(record_no);
                } else {
                    labels.push("verified".to_string());
                    if let Some(h) = record
                        .get("integrity")
                        .and_then(|i| i.get("record_hash"))
                        .and_then(|h| h.as_str())
                    {
                        prev = h.to_string();
                    }
                }
            }
        }
    }
    (broken_at, reason, labels)
}

/// Header plus one integrity status per record.
pub fn chain_status(slots: &[Slot]) -> (String, Vec<String>) {
    if slots.is_empty() {
        return (CHAIN_INTERNALLY_CONSISTENT.into(), Vec::new());
    }
    let (broken_at, reason, labels) = walk_chain(slots);
    let all_records = slots
        .iter()
        .all(|s| matches!(s, Slot::Record(_)));
    let checked = if all_records {
        let records: Vec<Value> = slots
            .iter()
            .map(|s| match s {
                Slot::Record(r) => r.clone(),
                _ => Value::Null,
            })
            .collect();
        Some(verify_chain(&records))
    } else {
        None
    };
    match (checked, broken_at) {
        (Some(true), None) | (None, None) => (CHAIN_INTERNALLY_CONSISTENT.into(), labels),
        (checked, Some(at)) => {
            let reason = reason.unwrap_or_default();
            let _ = checked;
            (
                format!("Chain integrity: BROKEN at record {at}: {reason}"),
                labels,
            )
        }
        (Some(false), None) => (
            "Chain integrity: not verified".into(),
            vec!["not verified".to_string(); slots.len()],
        ),
    }
}

/// Render a whole chain. Each record keeps the single-triplet screen.
pub fn format_chain(slots: &[Slot], include_raw_json: bool) -> String {
    let (header, labels) = chain_status(slots);
    let mut parts = vec![header, format!("Records: {}", slots.len()), String::new()];
    for (index, (slot, label)) in slots.iter().zip(labels.iter()).enumerate() {
        parts.push(format!("--- record {} ---", index + 1));
        match slot {
            Slot::Record(record) => {
                parts.push(
                    format_triplet(record, include_raw_json, Some(label))
                        .trim_end_matches('\n')
                        .to_string(),
                );
            }
            Slot::Bad(bad) => {
                parts.push(format!("Malformed record: line {} is {}.", bad.line_no, bad.reason));
            }
        }
        parts.push(String::new());
    }
    let joined = parts.join("\n");
    let trimmed = joined.trim_end_matches('\n');
    let mut out = String::new();
    let _ = writeln!(out, "{trimmed}");
    out
}

pub fn format_jsonl(text: &str, include_raw_json: bool) -> String {
    format_chain(&parse_jsonl(text), include_raw_json)
}
