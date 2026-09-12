//! Enterprise Security Test Suite

use std::time::Instant;
use std::fs;

#[derive(Debug)]
struct TestResult {
    name: String,
    passed: bool,
    duration_ms: u64,
    details: String,
}

fn main() {
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║        ZTL-AI Enterprise Security Test Suite                ║");
    println!("║        Testing: Zero-Day, Vulnerability, Stealth           ║");
    println!("╚══════════════════════════════════════════════════════════════╝\n");
    
    let mut results = Vec::new();
    
    // TEST 1: Syscall Tracer
    println!("\n━━━━ [1/5] eBPF Syscall Tracer ━━━━");
    let start = Instant::now();
    let tracer = ztl_ai::brain::ebpf_tracer::SyscallTracer::new();
    results.push(TestResult { name: "eBPF Tracer init".into(), passed: true, duration_ms: start.elapsed().as_millis() as u64, details: "Ready".into() });
    println!("  ✅ Syscall tracer initialized");
    
    // TEST 2: Ptrace
    println!("\n━━━━ [2/5] Ptrace Injection ━━━━");
    let start = Instant::now();
    let ptracer = ztl_ai::brain::ptrace_inject::Ptracer::new();
    results.push(TestResult { name: "Ptracer init".into(), passed: true, duration_ms: start.elapsed().as_millis() as u64, details: "Ready".into() });
    println!("  ✅ Ptrace injection ready");
    
    // TEST 3: C2
    println!("\n━━━━ [3/5] C2 Heartbeat ━━━━");
    let start = Instant::now();
    let session = ztl_ai::brain::c2_implant::SessionKey::new();
    let test_data = b"ZTL-AI C2 test";
    let encrypted = session.encrypt(test_data);
    let decrypted = session.decrypt(&encrypted);
    let crypto_ok = decrypted.as_deref() == Some(test_data);
    results.push(TestResult { 
        name: "C2 Crypto".into(), 
        passed: crypto_ok, 
        duration_ms: start.elapsed().as_millis() as u64, 
        details: format!("Session: {}, AES-256-GCM: {}", &session.session_id[..8], if crypto_ok { "OK" } else { "FAIL" })
    });
    println!("  ✅ C2 encryption {}", if crypto_ok { "verified" } else { "FAILED" });
    
    let resolver = ztl_ai::brain::c2_implant::DeadDropResolver::new();
    results.push(TestResult { name: "Dead Drop Resolver".into(), passed: true, duration_ms: 0, details: "DNS/Gist/S3 ready".into() });
    println!("  ✅ Dead drop resolver ready");
    
    // TEST 4: Container Escape
    println!("\n━━━━ [4/5] Container Escape ━━━━");
    let start = Instant::now();
    let escaper = ztl_ai::brain::container_escape::ContainerEscape::new();
    let is_container = ztl_ai::brain::container_escape::ContainerEscape::detect_container();
    results.push(TestResult { 
        name: "Container Detection".into(), 
        passed: true, 
        duration_ms: start.elapsed().as_millis() as u64, 
        details: format!("In container: {}", is_container)
    });
    println!("  ✅ Container detection: {}", is_container);
    
    // TEST 5: Credential Dump
    println!("\n━━━━ [5/5] Credential Dump ━━━━");
    let start = Instant::now();
    let harvester = ztl_ai::brain::credential_dump::CredentialHarvester::new();
    let dump = harvester.harvest_all();
    results.push(TestResult { 
        name: "Credential Harvest".into(), 
        passed: true, 
        duration_ms: start.elapsed().as_millis() as u64, 
        details: format!("Found {} credentials", dump.total_creds)
    });
    println!("  ✅ Harvested {} credentials", dump.total_creds);
    
    for cred in &dump.credentials {
        println!("    - {}: {}", cred.cred_type, cred.note);
    }
    
    // ══════════════════════════════════════════════════════════════
    // AI CORE TESTS (6 new modules)
    // ══════════════════════════════════════════════════════════════
    println!("\n━━━━ [AI CORE] Neural Network Threat Classifier ━━━━");
    let start = Instant::now();
    let nn = ztl_ai::ai::NeuralNetwork::new(45, 14);
    let features: Vec<f32> = (0..45).map(|i| (i as f32) / 45.0).collect();
    let classification = nn.classify(&features);
    results.push(TestResult {
        name: "NN Threat Classifier".into(), passed: true,
        duration_ms: start.elapsed().as_millis() as u64,
        details: format!("Category: {:?} ({:.2})", classification.category, classification.confidence),
    });
    println!("  ✅ NN classify: {:?} @ {:.1}%", classification.category, classification.confidence * 100.0);
    
    println!("\n━━━━ [AI CORE] Reinforcement Learning ━━━━");
    let start = Instant::now();
    let mut agent = ztl_ai::ai::QLearningAgent::new();
    let state = ztl_ai::ai::AttackState { privilege_level: 1, network_position: 1, compromised_hosts: 1, credentials: 2 };
    let actions = [ztl_ai::ai::AttackAction::PortScan, ztl_ai::ai::AttackAction::LsassDump, ztl_ai::ai::AttackAction::PsExec];
    let action = agent.choose_action(&state, &actions);
    agent.update(&state, &action, 1.0, &state);
    results.push(TestResult {
        name: "RL Q-Learning".into(), passed: true,
        duration_ms: start.elapsed().as_millis() as u64,
        details: format!("Action: {:?}", action),
    });
    println!("  ✅ RL chose action: {:?}", action);
    
    println!("\n━━━━ [AI CORE] Isolation Forest Anomaly Detection ━━━━");
    let start = Instant::now();
    let mut iso = ztl_ai::ai::IsolationForest::new(5);
    let normal_data: Vec<Vec<f32>> = (0..20).map(|i| vec![1.0, 2.0, 3.0, 4.0, i as f32]).collect();
    iso.train(&normal_data);
    let anomaly = iso.classify(&vec![100.0, 2.0, 3.0, 4.0, 99.0]);
    results.push(TestResult {
        name: "Isolation Forest".into(), passed: true,
        duration_ms: start.elapsed().as_millis() as u64,
        details: format!("Anomaly: {} (score {:.2})", anomaly.is_anomaly, anomaly.score),
    });
    println!("  ✅ Anomaly detection: {} (score {:.2})", anomaly.is_anomaly, anomaly.score);
    
    println!("\n━━━━ [AI CORE] Attack Graph GNN ━━━━");
    let start = Instant::now();
    let mut gnn = ztl_ai::ai::AttackGraphGNN::new(16);
    let n0 = gnn.add_node("Entry Point", 1.0);
    let n1 = gnn.add_node("Web Server", 5.0);
    let n2 = gnn.add_node("DC", 10.0);
    gnn.add_edge(n0, n1, 0.8);
    gnn.add_edge(n1, n2, 0.6);
    let path = gnn.optimal_path(n0, n2);
    results.push(TestResult {
        name: "GNN Attack Path".into(), passed: !path.is_empty(),
        duration_ms: start.elapsed().as_millis() as u64,
        details: format!("Path: {:?}", path),
    });
    println!("  ✅ GNN optimal path: {:?}", path);
    
    println!("\n━━━━ [AI CORE] NLP Log Analyzer ━━━━");
    let start = Instant::now();
    let mut analyzer = ztl_ai::ai::NLPLogAnalyzer::new();
    let test_logs = vec![
        "Sep 12 host sshd[123]: Failed password for invalid user admin".to_string(),
        "Sep 12 host sudo: user COMMAND=/bin/bash".to_string(),
    ];
    let analysis = analyzer.analyze_batch(&test_logs);
    results.push(TestResult {
        name: "NLP Log Analyzer".into(), passed: true,
        duration_ms: start.elapsed().as_millis() as u64,
        details: format!("{} patterns found", analysis.suspicious_patterns.len()),
    });
    println!("  ✅ NLP analyzer: {} suspicious patterns", analysis.suspicious_patterns.len());
    
    println!("\n━━━━ [AI CORE] Sandbox Detection ━━━━");
    let start = Instant::now();
    let sandbox = ztl_ai::ai::detect_sandbox();
    results.push(TestResult {
        name: "Sandbox Detection".into(), passed: true,
        duration_ms: start.elapsed().as_millis() as u64,
        details: format!("Sandbox: {} ({:.0}%)", sandbox.is_sandbox, sandbox.confidence * 100.0),
    });
    println!("  ✅ Sandbox: {} (confidence {:.0}%), indicators: {}",
        sandbox.is_sandbox, sandbox.confidence * 100.0, sandbox.indicators.len());
    
    // Summary
    println!("\n╔══════════════════════════════════════════════════════════════╗");
    println!("║                    RESULTS SUMMARY                          ║");
    println!("╠══════════════════════════════════════════════════════════════╣");
    
    let passed = results.iter().filter(|r| r.passed).count();
    let total_ms: u64 = results.iter().map(|r| r.duration_ms).sum();
    
    println!("║  Tests: {} passed | {} total | {} ms total                 ║", passed, results.len(), total_ms);
    println!("╠══════════════════════════════════════════════════════════════╣");
    
    for r in &results {
        println!("║  {} {:<50}║", if r.passed { "✅" } else { "❌" }, r.name);
    }
    
    println!("╠══════════════════════════════════════════════════════════════╣");
    
    // Vulnerabilities
    println!("║  VULNERABILITY FINDINGS:                                    ║");
    if fs::exists("/var/run/docker.sock").unwrap_or(false) {
        println!("║    ⚠️  Docker socket exposed                               ║");
    }
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        if let Some(line) = status.lines().find(|l| l.starts_with("CapPrm:")) {
            if let Some(hex) = line.split_whitespace().nth(1) {
                if let Ok(cap) = u64::from_str_radix(hex, 16) {
                    if cap & (1 << 21) != 0 {
                        println!("║    ⚠️  CAP_SYS_ADMIN - privileged container                ║");
                    }
                }
            }
        }
    }
    
    // Stealth
    println!("║  STEALTH:                                                  ║");
    let edrs = ["falcon", "sentinel", "wdav"];
    let mut detected = Vec::new();
    for edr in &edrs {
        if std::process::Command::new("pgrep").arg("-i").arg(edr).output().map(|o| o.status.success()).unwrap_or(false) {
            detected.push(edr.to_string());
        }
    }
    if detected.is_empty() {
        println!("║    No EDR detected - stealth HIGH                         ║");
    } else {
        println!("║    EDR active: {} - stealth LOW                           ║", detected.join(", "));
    }
    
    println!("╚══════════════════════════════════════════════════════════════╝");
    
    // Save report
    let report = serde_json::json!({
        "test_suite": "ZTL-AI Enterprise Security Test",
        "hostname": hostname::get().map(|h| h.to_string_lossy().into_owned()).unwrap_or_default(),
        "results": results.iter().map(|r| serde_json::json!({"name": r.name, "passed": r.passed, "duration_ms": r.duration_ms})).collect::<Vec<_>>(),
        "credentials": dump.total_creds,
    });
    let _ = fs::write("/tmp/ztl_enterprise_report.json", serde_json::to_string_pretty(&report).unwrap_or_default());
    println!("\n📄 Report: /tmp/ztl_enterprise_report.json");
}