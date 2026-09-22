use ztl_ai::agents::{Orchestrator, SystemState};
use ztl_ai::atomic::matrix::MatrixTest;
use ztl_ai::prelude::*;
use ztl_ai::trainer::{self, TrainingRow, VulnFeatures, tactic_num};
use ztl_ai::vulnscan::VulnScanner;

use std::io::Write;
use std::process::Command;
use std::time::Duration;

const HISTORY_PATH: &str = "/var/lib/ztl-ai/coverage_history.jsonl";
const CUSTOM_TESTS_PATH: &str = "/etc/ztl-ai/custom_tests.json";
const BATTERY_VERSION: &str = "1.1.0-39T";

/// Continuous autonomous validation daemon.
///
/// - Runs the full multi-agent cycle every `interval` seconds
/// - Appends coverage metrics to a JSONL history (drift tracking)
/// - Alerts on coverage REGRESSION (rules removed, system drift)
/// - Hot-upgrades the test battery from /etc/ztl-ai/custom_tests.json
///   when that file changes (drop in new tests, daemon picks them up)
fn main() -> Result<()> {
    env_logger::init();

    let interval: u64 = std::env::args()
        .find(|a| a.starts_with("--interval"))
        .and_then(|a| a.split('=').nth(1).map(|v| v.parse().ok().unwrap_or(900)))
        .unwrap_or(900);

    println!("╔══════════════════════════════════════════╗");
    println!("║  ZTL-AI Continuous Validation Daemon     ║");
    println!("║  battery v{} — interval {}s", BATTERY_VERSION, interval);
    println!("╚══════════════════════════════════════════╝");

    std::fs::create_dir_all("/var/lib/ztl-ai")?;
    std::fs::create_dir_all("/etc/ztl-ai")?;

    let mut orch = Orchestrator::new(3);
    let mut last_detected: Option<usize> = None;
    let mut custom_mtime: Option<u64> = file_mtime(CUSTOM_TESTS_PATH);
    let mut custom_tests: Option<Vec<MatrixTest>> = load_custom_tests();

    loop {
        // Hot upgrade: reload custom tests if the file changed
        let mtime = file_mtime(CUSTOM_TESTS_PATH);
        if mtime != custom_mtime {
            println!("[daemon] test battery upgrade detected — reloading custom tests");
            custom_mtime = mtime;
            custom_tests = load_custom_tests();
        }

        println!("\n[daemon] cycle start (battery v{})", BATTERY_VERSION);
        let mut state: SystemState = Orchestrator::fresh_state(custom_tests.clone());
        let summary = orch.run_cycle_with(&mut state)?;

        let pct = if summary.total > 0 {
            (summary.detected as f32 / summary.total as f32) * 100.0
        } else {
            0.0
        };

        // Drift detection
        if let Some(prev) = last_detected {
            if summary.detected < prev {
                log_regression(prev, summary.detected);
            }
        }
        last_detected = Some(summary.detected);

        append_history(summary.detected, summary.total, pct, summary.remediations)?;

        // ── On-device mass training step (CPU, ms) ──
        // Quiet vuln scan → one training row per test → retrain risk model.
        // Never fails the loop: all errors are swallowed with a log line.
        training_step(&mut state);

        println!("[daemon] cycle done: {}/{} ({:.0}%) | rounds={} | remediations={} | next in {}s",
            summary.detected, summary.total, pct, summary.rounds, summary.remediations, interval);

        std::thread::sleep(Duration::from_secs(interval));
    }
}

fn file_mtime(path: &str) -> Option<u64> {
    std::fs::metadata(path).ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

fn load_custom_tests() -> Option<Vec<MatrixTest>> {
    let data = std::fs::read_to_string(CUSTOM_TESTS_PATH).ok()?;
    match serde_json::from_str::<Vec<MatrixTest>>(&data) {
        Ok(tests) => {
            println!("[daemon] loaded {} custom tests", tests.len());
            Some(tests)
        }
        Err(e) => {
            eprintln!("[daemon] invalid custom_tests.json: {}", e);
            None
        }
    }
}

fn append_history(detected: usize, total: usize, pct: f32, remediations: usize) -> Result<()> {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(HISTORY_PATH)?;
    writeln!(f, r#"{{"ts":"{}","battery":"{}","detected":{},"total":{},"pct":{:.1},"remediations":{}}}"#,
        chrono::Utc::now().to_rfc3339(), BATTERY_VERSION, detected, total, pct, remediations)?;
    Ok(())
}

fn training_step(state: &mut SystemState) {
    // Quiet scan (no stdout spam in journal)
    let mut scanner = VulnScanner::new();
    scanner.scan_quiet();
    let vf = VulnFeatures::from_findings(&scanner.findings);
    let v = vf.to_array();
    state.vuln_state = v;

    let ts = chrono::Utc::now().to_rfc3339();
    let rows: Vec<TrainingRow> = state.battery.tests.iter()
        .filter_map(|t| state.results.get(&t.id).map(|det| TrainingRow {
            ts: ts.clone(),
            test_id: t.id.clone(),
            tactic: t.tactic.clone(),
            tactic_num: tactic_num(&t.tactic),
            v,
            missed: if *det { 0 } else { 1 },
        }))
        .collect();
    if rows.is_empty() {
        return;
    }
    trainer::append_rows(&rows);
    let total = trainer::row_count();
    match trainer::retrain() {
        Some(m) => println!("[daemon] training: +{} rows ({} total) | {}",
            rows.len(), total, m.stats_line()),
        None => println!("[daemon] training: +{} rows ({} total) | collecting (need ≥10 to train)",
            rows.len(), total),
    }
}

fn log_regression(prev: usize, now: usize) {
    let msg = format!("COVERAGE REGRESSION: {} -> {} detected. Security rules may have been removed or the system drifted.", prev, now);
    println!("[daemon] ⚠ {}", msg);
    // journald captures stdout; also mark it in syslog if available
    let _ = Command::new("logger")
        .args(["-t", "ztl-ai", "-p", "daemon.warning", &msg])
        .output();
}
