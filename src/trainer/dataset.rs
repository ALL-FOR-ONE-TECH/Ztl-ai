//! Training-row store — one JSONL row per (cycle, test).
//!
//! Path: /var/lib/ztl-ai/training_rows.jsonl (falls back to /tmp when
//! /var/lib is not writable, e.g. unprivileged runs).

use serde::{Deserialize, Serialize};

fn rows_path() -> String {
    let primary = "/var/lib/ztl-ai/training_rows.jsonl";
    // probe writability of the dir, not the file
    if std::fs::create_dir_all("/var/lib/ztl-ai").is_ok() {
        primary.to_string()
    } else {
        "/tmp/ztl-training-rows.jsonl".to_string()
    }
}

pub fn rows_path_public() -> String {
    rows_path()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingRow {
    pub ts: String,
    pub test_id: String,
    pub tactic: String,
    pub tactic_num: f32,
    /// Vuln state at cycle time — reserved slots 47–51
    pub v: [f32; 5],
    /// Label: 1 = missed detection (gap), 0 = detected
    pub missed: u8,
}

/// Append rows for one finished cycle. Never fails the caller.
pub fn append_rows(rows: &[TrainingRow]) {
    if rows.is_empty() {
        return;
    }
    let path = rows_path();
    let mut buf = String::new();
    for r in rows {
        if let Ok(line) = serde_json::to_string(r) {
            buf.push_str(&line);
            buf.push('\n');
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = f.write_all(buf.as_bytes());
    }
    prune(&path);
}

/// Keep the store bounded (5000 most recent rows).
fn prune(path: &str) {
    let Ok(content) = std::fs::read_to_string(path) else { return };
    let lines: Vec<&str> = content.lines().collect();
    if lines.len() > 5000 {
        let keep = lines[lines.len() - 5000..].join("\n") + "\n";
        let _ = std::fs::write(path, keep);
    }
}

/// Load all stored rows (cap 5000).
pub fn load_rows() -> Vec<TrainingRow> {
    let mut rows = Vec::new();
    for path in ["/var/lib/ztl-ai/training_rows.jsonl", "/tmp/ztl-training-rows.jsonl"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            for line in content.lines() {
                if let Ok(r) = serde_json::from_str::<TrainingRow>(line) {
                    rows.push(r);
                }
            }
        }
    }
    if rows.len() > 5000 {
        rows.drain(..rows.len() - 5000);
    }
    rows
}

pub fn row_count() -> usize {
    load_rows().len()
}
