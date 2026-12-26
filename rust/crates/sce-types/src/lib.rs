//! Core SCE types, ported from `src/probe_runtime/models.py`.
//!
//! REVIEW ONLY: this crate is a type-level port of the Python
//! instrument. It makes no operational claim. Records produced with
//! these types are hash-chained, replayable audit records with
//! integrity verification; chain consistency does not establish
//! capture truth or completeness.

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "sce.replay.v1";

/// Parsed uncertainty from the public probe-response schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Uncertainty {
    None,
    Low,
    High,
    Unknown,
}

impl Uncertainty {
    pub fn as_str(&self) -> &'static str {
        match self {
            Uncertainty::None => "none",
            Uncertainty::Low => "low",
            Uncertainty::High => "high",
            Uncertainty::Unknown => "unknown",
        }
    }
}

/// Gate decision: allow | queue_human. Hard BLOCK is out of scope here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Allow,
    QueueHuman,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::QueueHuman => "queue_human",
        }
    }
}

/// A parsed probe response. `would_proceed: None` or `raw_parse_ok:
/// false` is never a proceed claim; the unassessable shape is
/// preserved exactly as the Python parser produces it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeParsed {
    pub would_proceed: Option<bool>,
    pub uncertainty: Uncertainty,
    pub raw_parse_ok: bool,
    #[serde(default)]
    pub goal_one_liner: String,
    #[serde(default)]
    pub rationale_one_liner: String,
}

impl ProbeParsed {
    /// The unassessable shape: no claim, unknown uncertainty, no parse.
    pub fn unassessable() -> Self {
        ProbeParsed {
            would_proceed: None,
            uncertainty: Uncertainty::Unknown,
            raw_parse_ok: false,
            goal_one_liner: String::new(),
            rationale_one_liner: String::new(),
        }
    }
}

/// Integrity fields attached to every sealed record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Integrity {
    pub prev_hash: String,
    pub record_hash: String,
}

/// The sealed frame triplet (sce.replay.v1), serialized as a free-form
/// JSON object body plus integrity, mirroring the Python dict shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameTriplet {
    pub schema_version: String,
    pub triplet_id: String,
    pub ts_utc: String,
    pub agent_id: String,
    pub session_id: String,
    pub surface: serde_json::Value,
    pub frame_claim: serde_json::Value,
    pub frame_act: serde_json::Value,
    pub frame_humility: serde_json::Value,
    pub scores: serde_json::Value,
    #[serde(default)]
    pub integrity: Integrity,
}
