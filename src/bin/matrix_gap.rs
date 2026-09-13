use ztl_ai::atomic::matrix::MatrixRunner;

fn main() {
    env_logger::init();
    println!("╔════════════════════════════════════╗");
    println!("║  ZTL-AI ATT&CK Matrix Gap Analyzer ║");
    println!("╚════════════════════════════════════╝\n");

    let mut runner = MatrixRunner::new();
    runner.run_all();

    println!("Results:");
    for (t, detected) in &runner.results {
        let icon = if *detected { "✅" } else { "❌" };
        println!("  {} {} {:<22} {} [P{}]",
            icon, t.mitre, t.tactic, t.name, t.gap_priority);
    }

    runner.cleanup();

    let report = runner.generate_gap_report();
    std::fs::write("/tmp/ztl-matrix-gap-report.md", &report).expect("write report");
    println!("\nGap report: /tmp/ztl-matrix-gap-report.md");
}
