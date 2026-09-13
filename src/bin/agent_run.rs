use ztl_ai::agents::Orchestrator;

/// Autonomous multi-agent validation run on the local (authorized) host.
fn main() {
    env_logger::init();
    println!("╔══════════════════════════════════════╗");
    println!("║  ZTL-AI Multi-Agent Autonomous Loop  ║");
    println!("╚══════════════════════════════════════╝\n");

    let mut orch = Orchestrator::new(4);
    match orch.run() {
        Ok(_) => println!("Report: /tmp/ztl-agents-report.md"),
        Err(e) => eprintln!("Fatal: {}", e),
    }
}
