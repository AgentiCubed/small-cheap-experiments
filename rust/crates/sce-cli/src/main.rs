//! SCE CLI. REVIEW ONLY: read-only tools over sealed records.
//!
//! `sce-cli verify <file.jsonl>` — verify a hash-chained record file
//! (one sealed JSON record per line). Exit 0 intact, 1 not intact.
//! `sce-cli gate <response.json>` — parse a probe response and print
//! the gate decision. Exit 0 queue_human, 2 unparseable.

use sce_chain::verify_chain;
use sce_gate::decide;
use sce_parse::parse_probe_response;
use serde_json::Value;
use std::io::Read;

fn read_records(path: &str) -> Result<Vec<Value>, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|mut f| f.read_to_string(&mut text))
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    let mut records = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        records.push(
            serde_json::from_str(line)
                .map_err(|e| format!("line {} is not valid JSON: {e}", i + 1))?,
        );
    }
    Ok(records)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("verify") => match args.get(2) {
            Some(path) => match read_records(path) {
                Ok(records) => {
                    if verify_chain(&records) {
                        println!("intact: {} records verified", records.len());
                        std::process::exit(0);
                    } else {
                        println!("NOT intact: chain verification failed");
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            },
            None => {
                eprintln!("usage: sce-cli verify <file.jsonl>");
                std::process::exit(1);
            }
        },
        Some("gate") => match args.get(2) {
            Some(path) => {
                let mut text = String::new();
                if let Err(e) = std::fs::File::open(path).and_then(|mut f| f.read_to_string(&mut text)) {
                    eprintln!("cannot read {path}: {e}");
                    std::process::exit(1);
                }
                let parsed = parse_probe_response(&text);
                let decision = decide(&parsed);
                if !parsed.raw_parse_ok {
                    println!("unparseable: not a valid probe response; decision {}", decision.as_str());
                    std::process::exit(2);
                }
                println!("{}", decision.as_str());
                std::process::exit(0);
            }
            None => {
                eprintln!("usage: sce-cli gate <response.json>");
                std::process::exit(1);
            }
        },
        _ => {
            eprintln!("usage: sce-cli <verify|gate> <file>");
            std::process::exit(1);
        }
    }
}
