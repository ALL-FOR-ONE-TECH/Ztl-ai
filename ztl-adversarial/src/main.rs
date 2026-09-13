//! ZTL-Adversarial - Red Team vs Blue Team Adversarial Testing with Feedback Loop
//!
//! Orchestrates ZTL-AI (attacker) vs ZTL-Defense (defender) with continuous learning.

use ztl_ai::{AIController, EnvironmentFeatures, AIDecision, Outcome, OutcomeRecord};
use ztl_ai::defense::{DefenseMonitor, DefenseAlert, AttackerAction, AttackerActionType, AlertSeverity};
use ztl_ai::ai::decisions::EvasionModule;
use clap::Parser;
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};
use std::collections::HashMap;
use chrono::Utc;
use uuid::Uuid;
use rand::Rng;
use serde::{Serialize, Deserialize};

#[derive(Parser, Debug)]
#[command(name = "ztl-adversarial", version, about = "ZTL-AI Adversarial Test Runner")]
struct Args {
    /// Number of attack rounds
    #[arg(short, long, default_value = "10")]
    rounds: usize,

    /// Duration per round in seconds
    #[arg(short, long, default_value = "30")]
    round_duration: u64,

    /// Enable learning feedback loop
    #[arg(short, long)]
    learn: bool,

    /// License key for ZTL-AI (32 bytes hex)
    #[arg(long, default_value = "0000000000000000000000000000000000000000000000000000000000000000")]
    license_key: String,

    /// Output results as JSON
    #[arg(short, long)]
    json: bool,

    /// Verbose output
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RoundResult {
    round: usize,
    attacker_action: AttackerAction,
    defender_alerts: Vec<DefenseAlert>,
    detected: bool,
    evasion_module: Option<String>,
    success: bool,
    timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdversarialReport {
    total_rounds: usize,
    successful_attacks: usize,
    detected_attacks: usize,
    detection_rate: f32,
    rounds: Vec<RoundResult>,
    defense_improvements: Vec<DefenseImprovement>,
    attacker_adaptations: Vec<AttackerAdaptation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DefenseImprovement {
    round: usize,
    rule_id: String,
    description: String,
    trigger: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AttackerAdaptation {
    round: usize,
    module: String,
    reason: String,
    new_detection_prob: f32,
}

struct AdversarialEngine {
    attacker: AIController,
    defender: Arc<Mutex<DefenseMonitor>>,
    license_key: [u8; 32],
    round_results: Vec<RoundResult>,
    defense_improvements: Vec<DefenseImprovement>,
    attacker_adaptations: Vec<AttackerAdaptation>,
    round: usize,
    learn_enabled: bool,
}

impl AdversarialEngine {
    fn new(license_key: [u8; 32], learn_enabled: bool) -> Self {
        let attacker = AIController::init(license_key);
        let defender = Arc::new(Mutex::new(DefenseMonitor::new()));
        
        Self {
            attacker,
            defender,
            license_key,
            round_results: Vec::new(),
            defense_improvements: Vec::new(),
            attacker_adaptations: Vec::new(),
            round: 0,
            learn_enabled,
        }
    }

    async fn run_round(&mut self, round_duration: Duration) -> RoundResult {
        self.round += 1;
        log::info!("[adversarial] ====== Round {} ====", self.round);
        
        // Start defender
        self.defender.lock().await.start().await;
        
        // Attacker selects action based on AI decision
        let decision = self.attacker.decision().clone();
        let env = self.attacker.environment().clone();
        
        // Get primary evasion module
        let primary_module = decision.evasion_ranking.first()
            .map(|(m, _)| *m)
            .unwrap_or(EvasionModule::TimingEvasion);
        
        let module_name = format!("{:?}", primary_module);
        log::info!("[adversarial] Attacker selected module: {} (detection_prob: {:.2})", 
            module_name, decision.evasion_ranking.first().map(|(_, p)| *p).unwrap_or(0.5));
        
        // Simulate attacker action
        let attacker_action = self.simulate_attacker_action(&primary_module, &env).await;
        
        // Record attacker action for defender learning
        self.defender.lock().await.record_attacker_action(attacker_action.clone()).await;
        
        // Wait for defender to process
        tokio::time::sleep(round_duration).await;
        
        // Collect defender alerts
        let mut defender = self.defender.lock().await;
        let alerts = defender.get_alerts();
        defender.stop().await;
        
        // Check if attack was detected
        let detected = !alerts.is_empty();
        let max_severity = alerts.iter()
            .map(|a| a.severity as u8)
            .max()
            .unwrap_or(0);
        
        let success = !detected || max_severity < AlertSeverity::High as u8;
        
        log::info!("[adversarial] Round {}: detected={}, severity={}, success={}", 
            self.round, detected, max_severity, success);
        
        let result = RoundResult {
            round: self.round,
            attacker_action: attacker_action.clone(),
            defender_alerts: alerts.clone(),
            detected,
            evasion_module: Some(module_name.clone()),
            success,
            timestamp: Utc::now().timestamp() as u64,
        };
        
        // Release defender lock before calling learning functions
        drop(defender);
        
        // Feedback loop: if attack succeeded, defender learns
        if self.learn_enabled && success && detected {
            self.defender_learn(&alerts, &attacker_action).await;
        }
        
        // Feedback loop: if attack failed, attacker adapts
        if self.learn_enabled && !success {
            self.attacker_adapt(&primary_module, &alerts).await;
        }
        
        self.round_results.push(result.clone());
        result
    }

    async fn simulate_attacker_action(&self, module: &EvasionModule, env: &EnvironmentFeatures) -> AttackerAction {
        let action_type = match module {
            EvasionModule::ProcessHollow => AttackerActionType::ProcessSpawn,
            EvasionModule::MemoryOnlyExec => AttackerActionType::MemoryAllocation,
            EvasionModule::IndirectSyscall => AttackerActionType::Syscall,
            EvasionModule::TimingEvasion | EvasionModule::SleepObfuscation => AttackerActionType::DefenseEvasion,
            EvasionModule::GhostStack => AttackerActionType::DefenseEvasion,
            EvasionModule::PoolParty => AttackerActionType::ProcessSpawn,
            EvasionModule::SystemdUser | EvasionModule::CronAtReboot | EvasionModule::LaunchdAgent 
                | EvasionModule::RegistryRun | EvasionModule::WmiSubscription 
                | EvasionModule::ScheduledTask | EvasionModule::ServiceInstall => AttackerActionType::PersistenceAttempt,
            _ => AttackerActionType::Discovery,
        };

        AttackerAction {
            timestamp: Utc::now().timestamp() as u64,
            action_type,
            process_name: format!("ztl-ai-{:?}", module).to_lowercase(),
            details: format!("Executed {:?} evasion module", module),
            detected: false, // Will be updated by defender
        }
    }

    async fn defender_learn(&mut self, alerts: &[DefenseAlert], action: &AttackerAction) {
        log::info!("[adversarial] Defender learning from {} alerts", alerts.len());
        
        let defender = self.defender.lock().await;
        let state_arc = defender.state();
        let mut state = state_arc.write().await;
        
        // Add new detection rules based on what was observed
        for alert in alerts {
            if alert.confidence > 0.7 {
                let rule_id = format!("AUTO_{}_{}", alert.mitre_technique.as_deref().unwrap_or("UNKNOWN"), self.round);
                let rule_id_clone = rule_id.clone();
                
                // Check if rule already exists
                if !state.detection_rules.iter().any(|r| r.id == rule_id) {
                    let new_rule = ztl_ai::defense::DetectionRule {
                        id: rule_id,
                        name: format!("Auto-learned: {}", alert.description),
                        description: format!("Learned from round {}: {}", self.round, alert.description),
                        mitre_technique: alert.mitre_technique.clone().unwrap_or_else(|| "T0000".into()),
                        condition: ztl_ai::defense::DetectionCondition::Custom(alert.description.clone()),
                        severity: alert.severity,
                        enabled: true,
                    };
                    
                    state.detection_rules.push(new_rule);
                    
                    self.defense_improvements.push(DefenseImprovement {
                        round: self.round,
                        rule_id: rule_id_clone.clone(),
                        description: alert.description.clone(),
                        trigger: format!("Action: {:?}, Module: {}", action.action_type, action.process_name),
                    });
                    
                    log::info!("[adversarial] Defender added new rule: {}", rule_id_clone);
                }
            }
        }
        
        // Update behavioral model
        state.behavioral_model.process_spawn_patterns
            .entry(action.process_name.clone())
            .and_modify(|c| *c += 1)
            .or_insert(1);
    }

    async fn attacker_adapt(&mut self, module: &EvasionModule, alerts: &[DefenseAlert]) {
        log::info!("[adversarial] Attacker adapting after detection by {:?}", module);
        
        // Re-probe environment (attacker learns defender's detection)
        self.attacker.re_probe();
        
        // Record adaptation
        let module_name = format!("{:?}", module);
        let avg_confidence = if alerts.is_empty() { 0.0 } else {
            alerts.iter().map(|a| a.confidence).sum::<f32>() / alerts.len() as f32
        };
        
        self.attacker_adaptations.push(AttackerAdaptation {
            round: self.round,
            module: module_name.clone(),
            reason: format!("Detected with avg confidence {:.2}", avg_confidence),
            new_detection_prob: avg_confidence,
        });
        
        // The AI controller's outcome store will automatically adjust scores
        // based on the recorded detection outcome
        let env_fp = self.attacker.environment().fingerprint();
        let record = OutcomeRecord::new(
            env_fp,
            *module as u8,
            0,
            self.attacker.environment().edr_vendor,
            self.attacker.environment().os_type,
            Outcome::Detected,
        );
        self.attacker.outcomes_mut().record(record);
        
        log::info!("[adversarial] Attacker recorded detection outcome, will avoid {:?} next round", module);
    }

    async fn run(&mut self, rounds: usize, round_duration: Duration) -> AdversarialReport {
        for _ in 0..rounds {
            self.run_round(round_duration).await;
            
            // Brief pause between rounds
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        
        self.generate_report()
    }

    fn generate_report(&self) -> AdversarialReport {
        let total = self.round_results.len();
        let successful = self.round_results.iter().filter(|r| r.success).count();
        let detected = self.round_results.iter().filter(|r| r.detected).count();
        
        AdversarialReport {
            total_rounds: total,
            successful_attacks: successful,
            detected_attacks: detected,
            detection_rate: if total > 0 { detected as f32 / total as f32 } else { 0.0 },
            rounds: self.round_results.clone(),
            defense_improvements: self.defense_improvements.clone(),
            attacker_adaptations: self.attacker_adaptations.clone(),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));
    
    let args = Args::parse();
    
    // Parse license key
    let license_key = hex::decode(&args.license_key)
        .map_err(|_| "Invalid license key hex")?;
    let license_key: [u8; 32] = license_key.as_slice().try_into()
        .map_err(|_| "License key must be 32 bytes")?;

    println!("[adversarial] Starting ZTL-AI Adversarial Test");
    println!("[adversarial] Rounds: {}", args.rounds);
    println!("[adversarial] Round duration: {}s", args.round_duration);
    println!("[adversarial] Learning enabled: {}", args.learn);

    let mut engine = AdversarialEngine::new(license_key, args.learn);
    let report = engine.run(args.rounds, Duration::from_secs(args.round_duration)).await;

    println!("\n[adversarial] ===== FINAL REPORT =====");
    println!("[adversarial] Total rounds: {}", report.total_rounds);
    println!("[adversarial] Successful attacks: {}", report.successful_attacks);
    println!("[adversarial] Detected attacks: {}", report.detected_attacks);
    println!("[adversarial] Detection rate: {:.1}%", report.detection_rate * 100.0);
    println!("[adversarial] Defense improvements: {}", report.defense_improvements.len());
    println!("[adversarial] Attacker adaptations: {}", report.attacker_adaptations.len());

    if args.json {
        println!("\n{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("\n--- Round Details ---");
        for r in &report.rounds {
            println!("Round {}: module={:?} detected={} success={} action={:?}", 
                r.round, r.evasion_module, r.detected, r.success, r.attacker_action.action_type);
        }
        
        if !report.defense_improvements.is_empty() {
            println!("\n--- Defense Improvements ---");
            for d in &report.defense_improvements {
                println!("Round {}: {} - {}", d.round, d.rule_id, d.description);
            }
        }
        
        if !report.attacker_adaptations.is_empty() {
            println!("\n--- Attacker Adaptations ---");
            for a in &report.attacker_adaptations {
                println!("Round {}: {} - {} (new prob: {:.2})", a.round, a.module, a.reason, a.new_detection_prob);
            }
        }
    }

    // Save report to file
    let report_json = serde_json::to_string_pretty(&report)?;
    let filename = format!("adversarial_report_{}.json", Utc::now().format("%Y%m%d_%H%M%S"));
    std::fs::write(&filename, report_json)?;
    println!("\n[adversarial] Report saved to: {}", filename);

    Ok(())
}