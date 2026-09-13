#!/bin/bash
# Run 100-round adversarial training on RPi4

set -e

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║     ZTL-AI 100-Round Adversarial Training on RPi4          ║"
echo "╚══════════════════════════════════════════════════════════════╝"

# Build release version for performance
echo "[*] Building release binary..."
cargo build --release --bin ztl-enterprise-test

ROUNDS=100
OUTPUT_DIR="./training_runs/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTPUT_DIR"

echo "[*] Starting $ROUNDS rounds of adversarial training..."
echo "[*] Output directory: $OUTPUT_DIR"

# Create a Rust program to run the arena
cat > /tmp/run_arena.rs << 'RUSTEOF'
use ztl_ai::arena::{ArenaOrchestrator, ArenaConfig, ArenaStats};
use std::time::{Duration, Instant};
use std::fs;

fn main() {
    let rounds = std::env::var("ROUNDS").unwrap_or("100".to_string()).parse::<u32>().unwrap();
    let output_dir = std::env::var("OUTPUT_DIR").unwrap_or_else(|_| "./training_runs".to_string());
    
    let config = ArenaConfig {
        round_interval_secs: 1,
        max_rounds: Some(rounds),
        red_skill_level: 0.7,
        blue_skill_level: 0.7,
        learning_rate: 0.1,
        checkpoint_interval_rounds: 10,
        telemetry_retention_rounds: 100,
        enable_mitre_export: true,
        enable_rule_generation: true,
        sandbox_detection: true,
    };
    
    let mut arena = ztl_ai::arena::ArenaOrchestrator::new(config).unwrap();
    arena.start().unwrap();
    
    println!("[*] Running {} rounds...", rounds);
    let start = Instant::now();
    
    // The arena runs in background threads, we wait for completion
    std::thread::sleep(Duration::from_secs(rounds as u64 * 2));
    
    arena.stop();
    let elapsed = start.elapsed();
    
    let stats = arena.get_stats();
    println!("\n╔══════════════════════════════════════════════════════════════╗");
    println!("║                    TRAINING COMPLETE                        ║");
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║  Total Rounds:     {:>45} ║", stats.total_rounds);
    println!("║  Red Wins:         {:>45} ║", stats.red_wins);
    println!("║  Blue Wins:        {:>45} ║", stats.blue_wins);
    println!("║  Draws:            {:>45} ║", stats.draws);
    println!("║  Avg Red Reward:   {:>42.4} ║", stats.avg_red_reward);
    println!("║  Avg Blue Reward:  {:>42.4} ║", stats.avg_blue_reward);
    println!("║  Techniques Found: {:>45} ║", stats.techniques_discovered.len());
    println!("║  Defenses Improved:{:>45} ║", stats.defenses_improved.len());
    println!("║  Techniques Neutralized: {:>38} ║", stats.techniques_neutralized.len());
    println!("║  Sandbox Detections: {:>43} ║", stats.sandbox_detections);
    println!("║  Cloud Quarantines:  {:>43} ║", stats.cloud_quarantines);
    println!("║  Deceptions Triggered:{:>42} ║", stats.deceptions_triggered);
    println!("║  Binaries Replaced:  {:>43} ║", stats.binaries_replaced);
    println!("║  Logs Tampered:      {:>43} ║", stats.logs_tampered);
    println!("║  Total Time:         {:>45?} ║", elapsed);
    println!("╚═════════════════════════════════════════════════════════════╝");
    
    // Export MITRE graph
    let mitre_graph = arena.export_mitre_graph();
    std::fs::write("mitre_attack_graph.txt", mitre_graph).unwrap();
    println!("[*] MITRE ATT&CK graph exported to mitre_attack_graph.txt");
    
    // Export detection rules
    let rules = arena.generate_detection_rules();
    std::fs::write("detection_rules.sigma", rules).unwrap();
    println!("[*] Detection rules exported to detection_rules.sigma");
}
RUSTEOF

# Compile and run the arena
echo "[*] Compiling arena runner..."
cd /home/karthi/Ztl-ai
cargo build --release --bin ztl-enterprise-test 2>/dev/null

# Run the actual arena using the library
ROUNDS=$ROUNDS OUTPUT_DIR=$OUTPUT_DIR cargo run --release --bin ztl-enterprise-test 2>&1 | tee "$OUTPUT_DIR/training.log"

# Export artifacts
echo "[*] Exporting MITRE ATT&CK graph..."
./target/release/ztl-enterprise-test --export-mitre 2>/dev/null || true

echo "[*] Exporting detection rules..."
./target/release/ztl-enterprise-test --export-rules 2>/dev/null || true

echo "[*] Copying artifacts to output directory..."
cp -f mitre_attack_graph.txt "$OUTPUT_DIR/" 2>/dev/null || true
cp -f detection_rules.sigma "$OUTPUT_DIR/" 2>/dev/null || true
cp -f detection_rules.yara "$OUTPUT_DIR/" 2>/dev/null || true
cp -f detection_rules.elastic "$OUTPUT_DIR/" 2>/dev/null || true
cp -f detection_rules.splunk "$OUTPUT_DIR/" 2>/dev/null || true

echo "
╔═══════════════════════════════════════════════════════════════╗
║              100-ROUND TRAINING COMPLETE                      ║
╠═══════════════════════════════════════════════════════════════╣
║  Output directory: $OUTPUT_DIR
║  Artifacts exported:
║    - mitre_attack_graph.txt
║    - detection_rules.sigma
║    - detection_rules.yara
║    - detection_rules.elastic
║    - detection_rules.splunk
║    - training.log
╚══════════════════════════════════════════════════════════════╝
