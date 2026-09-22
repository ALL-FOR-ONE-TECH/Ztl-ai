use ztl_ai::agents::Orchestrator;
use ztl_ai::atomic::matrix::MatrixRunner;
use ztl_ai::vulnscan::VulnScanner;

const HISTORY_PATH: &str = "/var/lib/ztl-ai/coverage_history.jsonl";

/// ZTL-AI unified testing binary — one entry point for everything.
///
///   ztl-test validate   run one full autonomous multi-agent cycle
///   ztl-test daemon     continuous validation daemon (foreground)
///   ztl-test matrix     ATT&CK matrix gap report (one-shot)
///   ztl-test purple     8-test purple team battery (one-shot)
///   ztl-test status     system + coverage status
///   ztl-test report     coverage history summary
///   ztl-test train      retrain on-device risk model from stored rows
///   ztl-test impact     Impact & exploitability proof report (evidence only)
///   ztl-test loop       full assessment loop (validate→vulnscan→impact→train)
fn main() {
    env_logger::init();
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");

    match cmd {
        "validate" => validate(),
        "daemon" => daemon(),
        "matrix" => matrix(),
        "purple" => purple(),
        "status" => status(),
        "report" => report(),
        "vulnscan" => vulnscan(),
        "train" => train(),
        "impact" => impact(),
        "loop" => loop_mode(&args),
        _ => help(),
    }
}

fn validate() {
    println!("╔══════════════════════════════════════╗");
    println!("║  ZTL-AI Validation — Multi-Agent     ║");
    println!("╚══════════════════════════════════════╝\n");
    let mut orch = Orchestrator::new(4);
    match orch.run() {
        Ok(s) => println!("Result: {}/{} detected | rounds={} | remediations={}",
            s.detected, s.total, s.rounds, s.remediations),
        Err(e) => eprintln!("Fatal: {}", e),
    }
}

fn daemon() {
    println!("Use: sudo systemctl start ztl-ai   (installed service)");
    println!("Or foreground: ztl-daemon --interval=900");
}

fn matrix() {
    println!("╔════════════════════════════════════╗");
    println!("║  ATT&CK Matrix Gap Analyzer        ║");
    println!("╚════════════════════════════════════╝\n");
    let mut runner = MatrixRunner::new();
    runner.run_all();
    for (t, detected) in &runner.results {
        let icon = if *detected { "✅" } else { "❌" };
        println!("  {} {} {:<22} {} [P{}]",
            icon, t.mitre, t.tactic, t.name, t.gap_priority);
    }
    runner.cleanup();
    let rep = runner.generate_gap_report();
    std::fs::write("/tmp/ztl-matrix-gap-report.md", &rep).expect("write");
    println!("\nReport: /tmp/ztl-matrix-gap-report.md");
}

fn purple() {
    println!("╔════════════════════════════════════╗");
    println!("║  Purple Team Battery (8 tests)     ║");
    println!("╚════════════════════════════════════╝\n");
    let mut runner = ztl_ai::atomic::AtomicRunner::new();
    let results = runner.run_all();
    for r in &results {
        let icon = if r.detected { "✅ DETECTED " } else { "❌ MISSED   " };
        println!("  {} {} {} - {}", icon, r.test.id, r.test.mitre, r.test.name);
    }
    runner.cleanup();
    let rep = runner.generate_report();
    std::fs::write("/tmp/ztl-purple-team-report.md", &rep).expect("write");
    println!("\nReport: /tmp/ztl-purple-team-report.md");
}

fn vulnscan() {
    println!("╔════════════════════════════════════╗");
    println!("║  ZTL-AI Vulnerability Scanner      ║");
    println!("╚════════════════════════════════════╝\n");
    let mut scanner = VulnScanner::new();
    scanner.scan();
    println!("\n{}", scanner.summary_line());
    for f in &scanner.findings {
        if matches!(f.severity, ztl_ai::vulnscan::Severity::Info) { continue; }
        let icon = match f.severity {
            ztl_ai::vulnscan::Severity::Critical => "🔴",
            ztl_ai::vulnscan::Severity::High => "🟠",
            ztl_ai::vulnscan::Severity::Medium => "🟡",
            ztl_ai::vulnscan::Severity::Low => "🔵",
            ztl_ai::vulnscan::Severity::Info => "⚪",
        };
        let cve = f.cve.as_ref().map(|c| format!(" ({})", c)).unwrap_or_default();
        println!("  {} [{}] {}{}", icon, f.severity.label(), f.title, cve);
        if !f.evidence.is_empty() { println!("     Evidence: {}", f.evidence); }
        if !f.remediation.is_empty() { println!("     Fix: {}", f.remediation); }
    }
    let report = scanner.report();
    std::fs::write("/tmp/ztl-vulnscan-report.md", &report).expect("write");
    println!("\nReport: /tmp/ztl-vulnscan-report.md");
}

fn train() {
    println!("╔════════════════════════════════════╗");
    println!("║  ZTL-AI On-Device Trainer (CPU)    ║");
    println!("╚════════════════════════════════════╝\n");
    let n = ztl_ai::trainer::row_count();
    println!("  stored rows: {}", n);
    match ztl_ai::trainer::retrain() {
        Some(m) => {
            println!("  {}", m.stats_line());
            println!("  model: {}", ztl_ai::trainer::risk_model::model_path_public());
            // Show what the model currently predicts per tactic
            println!("\n  P(missed) by tactic at current vuln state:");
            let mut scanner = ztl_ai::vulnscan::VulnScanner::new();
            scanner.scan_quiet();
            let v = ztl_ai::trainer::VulnFeatures::from_findings(&scanner.findings).to_array();
            for t in ztl_ai::trainer::TACTICS {
                let p = m.predict_miss(&v, ztl_ai::trainer::tactic_num(t));
                println!("    {:<20} {:.0}%", t, p * 100.0);
            }
        }
        None => println!("  need ≥10 rows to train (run 'ztl-test validate' or start the daemon)"),
    }
}

fn impact() {
    println!("╔════════════════════════════════════╗");
    println!("║  ZTL-AI Impact & Exploitability    ║");
    println!("║  (evidence only — no exploitation) ║");
    println!("╚════════════════════════════════════╝\n");
    let mut scanner = ztl_ai::vulnscan::VulnScanner::new();
    scanner.scan_quiet();
    let proofs = ztl_ai::impact::build_proofs(&scanner.findings);
    let blast = ztl_ai::impact::map_blast_radius();
    let confirmed = proofs.iter()
        .filter(|p| p.chain.verdict == ztl_ai::impact::Verdict::Confirmed).count();
    println!("  proofs: {} ({} CONFIRMED)", proofs.len(), confirmed);
    for p in &proofs {
        println!("  [{}] {} — {}",
            p.chain.verdict.label(), p.chain.title,
            p.cve.as_deref().unwrap_or("config"));
    }
    let rep = ztl_ai::impact::executive_report(&proofs, &blast);
    std::fs::write("/tmp/ztl-impact-report.md", &rep).expect("write");
    println!("\nReport: /tmp/ztl-impact-report.md");
}

fn status() {
    println!("╔════════════════════════════════════╗");
    println!("║  ZTL-AI System Status              ║");
    println!("╚════════════════════════════════════╝\n");

    let auditd = std::process::Command::new("systemctl")
        .args(["is-active", "auditd"])
        .output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let daemon = std::process::Command::new("systemctl")
        .args(["is-active", "ztl-ai"])
        .output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let rules = std::process::Command::new("sudo")
        .args(["auditctl", "-l"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().count()).unwrap_or(0);
    let clamav = std::process::Command::new("which").arg("clamscan")
        .output().map(|o| o.status.success()).unwrap_or(false);

    println!("  auditd:        {}", auditd);
    println!("  ztl-ai daemon: {}", daemon);
    println!("  audit rules:   {}", rules);
    println!("  clamav:        {}", if clamav { "installed" } else { "missing" });
    println!("  custom tests:  {}", if std::path::Path::new("/etc/ztl-ai/custom_tests.json").exists() { "present" } else { "none" });

    if let Ok(hist) = std::fs::read_to_string(HISTORY_PATH) {
        let lines: Vec<&str> = hist.lines().collect();
        println!("  history:       {} cycles recorded", lines.len());
        if let Some(last) = lines.last() {
            println!("  last cycle:    {}", last);
        }
    } else {
        println!("  history:       none yet");
    }
    println!("  training rows: {}", ztl_ai::trainer::row_count());
    match ztl_ai::trainer::risk_model::RiskModel::load() {
        Some(m) => println!("  {}", m.stats_line()),
        None => println!("  risk model:    not trained yet (run 'ztl-test train')"),
    }
}

fn report() {
    println!("╔════════════════════════════════════╗");
    println!("║  Coverage History                  ║");
    println!("╚════════════════════════════════════╝\n");
    match std::fs::read_to_string(HISTORY_PATH) {
        Ok(hist) => {
            for line in hist.lines() {
                println!("  {}", line);
            }
        }
        Err(_) => println!("  No history yet — run 'ztl-test validate' or start the daemon"),
    }
}

/// Full assessment loop: one pass runs the multi-agent validation cycle,
/// a quiet vulnerability scan, impact proofs, and a retrain — then repeats.
///
///   ztl-test loop [--repeat=N] [--sleep=S]
///
/// All assessment only: benign TTP markers, read-only checks, no exploits.
fn loop_mode(args: &[String]) {
    let repeat: usize = args.iter().find_map(|a| {
        a.strip_prefix("--repeat=").and_then(|v| v.parse().ok())
    }).unwrap_or(1);
    let sleep_s: u64 = args.iter().find_map(|a| {
        a.strip_prefix("--sleep=").and_then(|v| v.parse().ok())
    }).unwrap_or(300);

    println!("╔══════════════════════════════════════╗");
    println!("║  ZTL-AI Full Assessment Loop         ║");
    println!("║  iterations={} sleep={}s", repeat, sleep_s);
    println!("╚══════════════════════════════════════╝");

    for i in 1..=repeat {
        println!("\n[loop {}/{}] ── validate ──", i, repeat);
        let mut orch = Orchestrator::new(4);
        let mut state = Orchestrator::fresh_state(None);
        let summary = match orch.run_cycle_with(&mut state) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[loop] validation cycle failed: {}", e);
                continue;
            }
        };
        println!("[loop] coverage: {}/{} | rounds={} | remediations={}",
            summary.detected, summary.total, summary.rounds, summary.remediations);

        println!("[loop {}/{}] ── vulnscan + train ──", i, repeat);
        let mut scanner = VulnScanner::new();
        scanner.scan_quiet();
        let vf = ztl_ai::trainer::VulnFeatures::from_findings(&scanner.findings);
        let v = vf.to_array();
        let ts = chrono::Utc::now().to_rfc3339();
        let rows: Vec<ztl_ai::trainer::TrainingRow> = state.battery.tests.iter()
            .filter_map(|t| state.results.get(&t.id).map(|det| {
                ztl_ai::trainer::TrainingRow {
                    ts: ts.clone(),
                    test_id: t.id.clone(),
                    tactic: t.tactic.clone(),
                    tactic_num: ztl_ai::trainer::tactic_num(&t.tactic),
                    v,
                    missed: if *det { 0 } else { 1 },
                }
            }))
            .collect();
        ztl_ai::trainer::append_rows(&rows);
        let train_msg = match ztl_ai::trainer::retrain() {
            Some(m) => m.stats_line(),
            None => format!("collecting ({} rows, need ≥10)", ztl_ai::trainer::row_count()),
        };
        println!("[loop] training: +{} rows | {}", rows.len(), train_msg);

        println!("[loop {}/{}] ── impact ──", i, repeat);
        let proofs = ztl_ai::impact::build_proofs(&scanner.findings);
        let blast = ztl_ai::impact::map_blast_radius();
        let confirmed = proofs.iter()
            .filter(|p| p.chain.verdict == ztl_ai::impact::Verdict::Confirmed).count();
        let score = ztl_ai::impact::report::risk_score(&proofs);
        let rep = ztl_ai::impact::executive_report(&proofs, &blast);
        std::fs::write("/tmp/ztl-impact-report.md", &rep).expect("write");
        println!("[loop] impact: {}/{} CONFIRMED | risk {:.0}/100",
            confirmed, proofs.len(), score);

        append_loop_history(i, &summary, confirmed, proofs.len(), score);

        if i < repeat {
            println!("[loop] sleeping {}s…", sleep_s);
            std::thread::sleep(std::time::Duration::from_secs(sleep_s));
        }
    }
    println!("\n[loop] done. Reports: /tmp/ztl-impact-report.md, /tmp/ztl-agents-report.md");
}

fn append_loop_history(
    iter: usize,
    s: &ztl_ai::agents::CycleSummary,
    confirmed: usize,
    proofs: usize,
    risk: f32,
) {
    let path = "/var/lib/ztl-ai/loop_history.jsonl";
    let line = format!(
        "{{\"ts\":\"{}\",\"iter\":{},\"detected\":{},\"total\":{},\"remediations\":{},\"confirmed\":{},\"proofs\":{},\"risk\":{:.0}}}\n",
        chrono::Utc::now().to_rfc3339(), iter, s.detected, s.total,
        s.remediations, confirmed, proofs, risk);
    if std::fs::OpenOptions::new().create(true).append(true).open(path)
        .and_then(|mut f| { use std::io::Write; f.write_all(line.as_bytes()) })
        .is_err()
    {
        let _ = std::fs::OpenOptions::new().create(true).append(true)
            .open("/tmp/ztl-loop-history.jsonl")
            .and_then(|mut f| { use std::io::Write; f.write_all(line.as_bytes()) });
    }
}

fn help() {
    println!("ZTL-AI Unified Testing Binary — authorized self-test only

USAGE:
  ztl-test <COMMAND>

COMMANDS:
  validate   One full autonomous multi-agent cycle (recon→plan→execute→remediate→verify)
  daemon     Show how to run the continuous daemon
  matrix     39-test ATT&CK matrix gap report
  purple     8-test purple team battery
  vulnscan   Real vulnerability scan (kernel CVEs, config, SUID, capabilities, services)
  train      Retrain on-device risk model (CPU) from stored cycle rows
  impact     Impact & exploitability proof report (evidence only, no exploitation)
  loop       Full assessment loop: validate→vulnscan→impact→train (repeatable)
  status     System + coverage status
  report     Coverage history
");
}
