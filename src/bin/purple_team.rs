use ztl_ai::atomic::AtomicRunner;

/// Purple-team coverage validation: run safe atomic tests against the
/// installed security stack (auditd + clamav + lynis) on THIS host,
/// then report real detection coverage with MITRE mapping.
fn main() {
    env_logger::init();

    println!("╔═══════════════════════════════╗");
    println!("║  ZTL-AI Purple Team Validator ║");
    println!("║  Self-test on authorized host ║");
    println!("╚═══════════════════════════════╝\n");

    let mut runner = AtomicRunner::new();
    let results = runner.run_all();

    println!("\nResults:");
    for r in &results {
        let icon = if r.detected { "✅ DETECTED " } else { "❌ MISSED   " };
        println!("  {} {} {} - {}", icon, r.test.id, r.test.mitre, r.test.name);
    }

    println!("\nClamAV EICAR verification:");
    if runner.verify_av_detection() {
        println!("  ✅ ClamAV flagged EICAR test file");
    } else {
        println!("  ❌ ClamAV did not flag EICAR test file");
    }

    let report = runner.generate_report();
    std::fs::write("/tmp/ztl-purple-team-report.md", &report).expect("write report");
    println!("\nReport written: /tmp/ztl-purple-team-report.md");

    runner.cleanup();
}
