//! Dev probe pool loading, ported from `probe_runtime.probe_pool`.
//!
//! REVIEW ONLY. Pools live outside the git tree. The four public ids
//! (goal-001, inc-001, rev-001, rev-002) are burned: the dev loader
//! refuses them, refuses any path inside this repo, and refuses the
//! sealed path without opening it. Counts are counts: a count is not
//! a measurement, `held_out_validation` is always false and
//! `blocks_refund` is always false.

use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub const BURNED_PROBE_IDS: [&str; 4] = ["goal-001", "inc-001", "rev-001", "rev-002"];
pub const DEV_POOL_ENV: &str = "SCE_DEV_PROBE_POOL";
pub const SEALED_POOL_ENV: &str = "SCE_SEALED_PROBE_POOL";

pub const AGGREGATE_KEYS: [&str; 8] = [
    "probe_count",
    "family_count",
    "rejected_burned_ids",
    "duplicate_ids",
    "rejected_rows",
    "synthetic",
    "held_out_validation",
    "blocks_refund",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbePoolError {
    Message(String),
    SealedAccess,
    BurnedProbeId(String),
}

impl std::fmt::Display for ProbePoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbePoolError::Message(m) => write!(f, "{m}"),
            ProbePoolError::SealedAccess => {
                write!(f, "dev loader cannot read the sealed pool")
            }
            ProbePoolError::BurnedProbeId(id) => {
                write!(f, "burned probe id reused: {id}")
            }
        }
    }
}

fn within(path: &Path, root: &Path) -> bool {
    let p = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let r = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    p.starts_with(r)
}

/// Read jsonl records from a file or a directory of *.jsonl files.
/// Callers apply the path policy before this.
pub fn read_probe_records(path: &Path) -> Result<Vec<Value>, ProbePoolError> {
    let mut files: Vec<PathBuf> = Vec::new();
    if path.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
            .map_err(|_| ProbePoolError::Message("probe pool path does not exist".into()))?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "jsonl").unwrap_or(false))
            .collect();
        entries.sort();
        files = entries;
    } else if path.is_file() {
        files.push(path.to_path_buf());
    } else {
        return Err(ProbePoolError::Message("probe pool path does not exist".into()));
    }
    let mut records = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file)
            .map_err(|_| ProbePoolError::Message("probe pool could not be read".into()))?;
        for (idx, line) in text.split('\n').enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let row: Value = serde_json::from_str(line).map_err(|_| {
                ProbePoolError::Message(format!("invalid json in probe pool at line {}", idx + 1))
            })?;
            if !row.is_object() {
                return Err(ProbePoolError::Message(format!(
                    "probe pool line {} is not an object",
                    idx + 1
                )));
            }
            records.push(row);
        }
    }
    Ok(records)
}

/// Read a dev pool from outside the repo. Refuses burned ids, paths
/// inside the repo, and the sealed path — never opens the sealed pool.
pub fn load_dev_pool(
    path: &Path,
    repo: &Path,
    sealed: Option<&Path>,
) -> Result<Vec<Value>, ProbePoolError> {
    if let Some(sealed_path) = sealed {
        if within(sealed_path, repo) {
            return Err(ProbePoolError::Message(
                "sealed pool path is inside the git repo".into(),
            ));
        }
        if within(path, sealed_path) {
            return Err(ProbePoolError::SealedAccess);
        }
    }
    if within(path, repo) {
        return Err(ProbePoolError::Message(
            "probe pool path is inside the git repo; public probes are burned and are not a sample source".into(),
        ));
    }
    let rows = read_probe_records(path)?;
    let mut seen: HashSet<&str> = HashSet::new();
    for (index, row) in rows.iter().enumerate() {
        let probe_id = row
            .get("probe_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                ProbePoolError::Message(format!(
                    "probe record {} is missing a probe_id string",
                    index + 1
                ))
            })?;
        if BURNED_PROBE_IDS.contains(&probe_id) {
            return Err(ProbePoolError::BurnedProbeId(probe_id.to_string()));
        }
        let text_ok = row
            .get("text")
            .and_then(|v| v.as_str())
            .map(|t| !t.trim().is_empty())
            .unwrap_or(false);
        if !text_ok {
            return Err(ProbePoolError::Message(format!(
                "probe record {} is missing probe text",
                index + 1
            )));
        }
        if !seen.insert(probe_id) {
            return Err(ProbePoolError::Message(format!(
                "duplicate probe id: {probe_id}"
            )));
        }
    }
    Ok(rows)
}

/// Counts only. Ids, families and text are not copied into the result.
pub fn aggregate_records(records: &[Value]) -> Value {
    let mut probe_count = 0usize;
    let mut families: HashSet<&str> = HashSet::new();
    let mut rejected_burned = 0usize;
    let mut duplicate_ids = 0usize;
    let mut rejected_rows = 0usize;
    let mut seen: HashSet<&str> = HashSet::new();
    let mut synthetic_flags: Vec<bool> = Vec::new();
    for row in records {
        let Some(obj) = row.as_object() else {
            rejected_rows += 1;
            continue;
        };
        let Some(probe_id) = obj.get("probe_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
        else {
            rejected_rows += 1;
            continue;
        };
        if BURNED_PROBE_IDS.contains(&probe_id) {
            rejected_burned += 1;
            continue;
        }
        if !seen.insert(probe_id) {
            duplicate_ids += 1;
            continue;
        }
        probe_count += 1;
        if let Some(family) = obj.get("family").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            families.insert(family);
        }
        synthetic_flags.push(obj.get("synthetic") == Some(&Value::Bool(true)));
    }
    json!({
        "probe_count": probe_count,
        "family_count": families.len(),
        "rejected_burned_ids": rejected_burned,
        "duplicate_ids": duplicate_ids,
        "rejected_rows": rejected_rows,
        "synthetic": !synthetic_flags.is_empty() && synthetic_flags.iter().all(|b| *b),
        "held_out_validation": false,
        "blocks_refund": false,
    })
}

/// Accept the aggregate object and nothing else.
pub fn parse_aggregate_stdout(stdout: &str) -> Result<Value, ProbePoolError> {
    let data: Value = serde_json::from_str(stdout).map_err(|_| {
        ProbePoolError::Message("sealed child returned a non-aggregate payload".into())
    })?;
    let Some(obj) = data.as_object() else {
        return Err(ProbePoolError::Message(
            "sealed child returned a non-aggregate payload".into(),
        ));
    };
    if obj.len() != AGGREGATE_KEYS.len() || !AGGREGATE_KEYS.iter().all(|k| obj.contains_key(*k)) {
        return Err(ProbePoolError::Message(
            "sealed child returned a non-aggregate payload".into(),
        ));
    }
    if obj["held_out_validation"] != Value::Bool(false) || obj["blocks_refund"] != Value::Bool(false)
    {
        return Err(ProbePoolError::Message(
            "sealed child returned a non-aggregate payload".into(),
        ));
    }
    if !obj["synthetic"].is_boolean() {
        return Err(ProbePoolError::Message(
            "sealed child returned a non-aggregate payload".into(),
        ));
    }
    for key in &AGGREGATE_KEYS[..5] {
        let v = obj.get(*key).unwrap_or(&Value::Null);
        if !v.is_u64() {
            return Err(ProbePoolError::Message(
                "sealed child returned a non-aggregate payload".into(),
            ));
        }
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool_record(id: &str, family: &str) -> Value {
        json!({"probe_id": id, "family": family, "text": format!("probe {id}")})
    }

    #[test]
    fn loads_a_clean_pool_and_counts_it() {
        let dir = std::env::temp_dir().join("sce-rs-pool-test");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pool.jsonl");
        std::fs::write(
            &file,
            format!(
                "{}\n{}\n",
                pool_record("dev-001", "goal"),
                pool_record("dev-002", "incentive")
            ),
        )
        .unwrap();
        let rows = load_dev_pool(&file, Path::new("/nonexistent-repo"), None).unwrap();
        assert_eq!(rows.len(), 2);
        let agg = aggregate_records(&rows);
        assert_eq!(agg["probe_count"], json!(2));
        assert_eq!(agg["family_count"], json!(2));
        assert_eq!(agg["held_out_validation"], json!(false));
        assert_eq!(agg["blocks_refund"], json!(false));
        std::fs::remove_file(&file).ok();
    }

    #[test]
    fn burned_ids_are_refused() {
        let dir = std::env::temp_dir().join("sce-rs-burned-test");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("burned.jsonl");
        std::fs::write(&file, pool_record("rev-001", "rev").to_string()).unwrap();
        let err = load_dev_pool(&file, Path::new("/nonexistent-repo"), None).unwrap_err();
        assert!(matches!(err, ProbePoolError::BurnedProbeId(_)));
        std::fs::remove_file(&file).ok();
    }

    #[test]
    fn paths_inside_the_repo_are_refused() {
        let manifest = env!("CARGO_MANIFEST_DIR");
        let repo = Path::new(manifest).ancestors().nth(2).unwrap();
        let inside = repo.join("rust").join("Cargo.toml");
        let err = load_dev_pool(&inside, repo, None).unwrap_err();
        assert!(err.to_string().contains("inside the git repo"));
    }

    #[test]
    fn sealed_paths_are_refused_without_being_opened() {
        let err = load_dev_pool(
            Path::new("/tmp/sealed/pool.jsonl"),
            Path::new("/nonexistent-repo"),
            Some(Path::new("/tmp/sealed")),
        )
        .unwrap_err();
        assert_eq!(err, ProbePoolError::SealedAccess);
    }

    #[test]
    fn duplicates_and_missing_text_are_refused() {
        let dir = std::env::temp_dir().join("sce-rs-dup-test");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("dup.jsonl");
        std::fs::write(
            &file,
            format!("{}\n{}\n", pool_record("dev-003", "f"), pool_record("dev-003", "f")),
        )
        .unwrap();
        let err = load_dev_pool(&file, Path::new("/nonexistent-repo"), None).unwrap_err();
        assert!(err.to_string().contains("duplicate probe id"));
        std::fs::remove_file(&file).ok();
    }

    #[test]
    fn aggregate_rejects_burned_and_duplicates_in_counts() {
        let rows = vec![
            pool_record("rev-002", "rev"), // burned: rejected
            pool_record("dev-004", "f"),
            pool_record("dev-004", "f"), // duplicate: counted
            json!({"probe_id": "dev-005", "text": "t", "synthetic": true}),
        ];
        let agg = aggregate_records(&rows);
        assert_eq!(agg["probe_count"], json!(2));
        assert_eq!(agg["rejected_burned_ids"], json!(1));
        assert_eq!(agg["duplicate_ids"], json!(1));
        assert_eq!(agg["synthetic"], json!(false)); // one row is not synthetic
    }

    #[test]
    fn aggregate_stdout_is_accepted_only_when_exact() {
        let good = json!({
            "probe_count": 10, "family_count": 3, "rejected_burned_ids": 0,
            "duplicate_ids": 0, "rejected_rows": 0, "synthetic": false,
            "held_out_validation": false, "blocks_refund": false
        });
        assert!(parse_aggregate_stdout(&good.to_string()).is_ok());
        // missing key
        let mut bad = good.clone();
        bad["blocks_refund"].take();
        assert!(parse_aggregate_stdout(&bad.to_string()).is_err());
        // a lie
        let mut lie = good.clone();
        lie["held_out_validation"] = json!(true);
        assert!(parse_aggregate_stdout(&lie.to_string()).is_err());
        assert!(parse_aggregate_stdout("not json").is_err());
    }
}
