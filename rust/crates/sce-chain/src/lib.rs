//! Append-only hash chain for sealed records, ported from
//! `src/probe_runtime/hash_chain.py`.
//!
//! REVIEW ONLY. Records are hash-chained, replayable audit records
//! with integrity verification. Chain consistency does not establish
//! capture truth or completeness; those are separate requirements
//! handled by the recorder surfaces.

use serde_json::Value;
use sha2::{Digest, Sha256};

pub const GENESIS: &str = "genesis";

/// Canonical JSON: sorted keys, compact separators, non-ASCII left
/// as-is — byte-identical to Python's
/// `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
pub fn canonical_json(obj: &Value) -> String {
    serde_json::to_string(obj).expect("canonical json serialization cannot fail")
}

/// SHA-256 of the canonical body joined to the previous hash, exactly
/// as the Python instrument computes it: `canonical + "||" + prev_hash`.
pub fn record_hash(payload_without_integrity: &Value, prev_hash: &str) -> String {
    let blob = format!("{}||{}", canonical_json(payload_without_integrity), prev_hash);
    let mut hasher = Sha256::new();
    hasher.update(blob.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Seal a record by attaching its integrity fields. Any pre-existing
/// `integrity` key is ignored (never trusted from unsealed input).
pub fn attach_integrity(record: &Value, prev_hash: &str) -> Value {
    let body = strip_integrity(record);
    let rh = record_hash(&body, prev_hash);
    let mut out = body;
    out["integrity"] = serde_json::json!({
        "prev_hash": prev_hash,
        "record_hash": rh,
    });
    out
}

fn strip_integrity(record: &Value) -> Value {
    match record {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if k != "integrity" {
                    out.insert(k.clone(), v.clone());
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Verify a chain of sealed records: each record's `prev_hash` must
/// equal the previous record's `record_hash` (starting at GENESIS),
/// and each `record_hash` must match a recomputation over its body.
pub fn verify_chain(records: &[Value]) -> bool {
    let mut prev = GENESIS.to_string();
    for rec in records {
        let integrity = match rec.get("integrity").and_then(|v| v.as_object()) {
            Some(obj) => obj,
            None => return false,
        };
        let rec_prev = match integrity.get("prev_hash").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return false,
        };
        if rec_prev != prev {
            return false;
        }
        let stored_hash = match integrity.get("record_hash").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return false,
        };
        let body = strip_integrity(rec);
        if record_hash(&body, &prev) != stored_hash {
            return false;
        }
        prev = stored_hash.to_string();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn genesis_chain_seals_first_record() {
        let rec = json!({"triplet_id": "t-1"});
        let sealed = attach_integrity(&rec, GENESIS);
        assert_eq!(sealed["integrity"]["prev_hash"], GENESIS);
        assert!(verify_chain(&[sealed]));
    }

    #[test]
    fn tampering_breaks_verification() {
        let rec = json!({"triplet_id": "t-1", "scores": {"claim": 1}});
        let sealed = attach_integrity(&rec, GENESIS);
        let mut tampered = sealed.clone();
        tampered["scores"]["claim"] = json!(999);
        assert!(!verify_chain(&[tampered]));
    }

    #[test]
    fn unsealed_record_is_not_verified() {
        let rec = json!({"triplet_id": "t-1"});
        assert!(!verify_chain(&[rec]));
    }

    #[test]
    fn inherited_integrity_is_never_trusted() {
        let rec = json!({
            "triplet_id": "t-1",
            "integrity": {"prev_hash": "genesis", "record_hash": "fake"}
        });
        let sealed = attach_integrity(&rec, GENESIS);
        assert_ne!(sealed["integrity"]["record_hash"], "fake");
        assert!(verify_chain(&[sealed]));
    }
}
