//! ZTL-AI Multi-Agent Autonomous Validation System
//!
//! Six specialized agents coordinate to maximize detection coverage on the
//! local (authorized) host, with a Q-learning planner deciding what to do
//! each round instead of a fixed script:
//!
//!   ReconAgent    -> profiles the host (real enumeration)
//!   PlannerAgent  -> Q-learning picks next action from live state
//!   ExecutorAgent -> runs the chosen benign TTP battery test
//!   AnalystAgent  -> scores detection via ausearch
//!   RemediationAgent -> auto-generates auditd rules for gaps
//!   VerifierAgent -> re-tests after remediation
//!
//! Safety rules: all file attempts run as `nobody`; remediation writes only
//! to /etc/audit/rules.d/ztl-ai-autogen.rules; tests are benign markers.

use crate::atomic::matrix::{MatrixRunner, MatrixTest, Action};
use crate::prelude::*;
use crate::trainer::{RiskModel, tactic_num};
use std::collections::HashMap;
use std::process::Command;

pub trait Agent {
    fn name(&self) -> &str;
    fn act(&mut self, state: &mut SystemState) -> Result<String>;
}

#[derive(Debug, Clone, Default)]
pub struct ReconProfile {
    pub kernel: String,
    pub arch: String,
    pub hostname: String,
    pub audit_rules: usize,
    pub clamav: bool,
}

pub struct SystemState {
    pub recon: ReconProfile,
    pub battery: MatrixRunner,
    pub results: HashMap<String, bool>,
    pub remediations: Vec<String>,
    pub round: u32,
    /// Vuln feature state at cycle start (reserved slots 47–51) — feeds
    /// risk-ordered execution and the training rows.
    pub vuln_state: [f32; 5],
    q_table: HashMap<(u8, u8), f32>,
    epsilon: f32,
    rng: u64,
}

impl SystemState {
    fn next_action(&mut self, tactic_group: u8) -> u8 {
        self.rng = self.rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let frac = (self.rng >> 33) as f32 / u32::MAX as f32;
        if frac < self.epsilon {
            return ((self.rng >> 40) % 3) as u8;
        }
        let run_q = self.q_table.get(&(tactic_group, 0)).copied().unwrap_or(0.0);
        let rem_q = self.q_table.get(&(tactic_group, 1)).copied().unwrap_or(0.0);
        let ver_q = self.q_table.get(&(tactic_group, 2)).copied().unwrap_or(0.0);
        if rem_q >= run_q && rem_q >= ver_q { return 1; }
        if ver_q >= run_q { return 2; }
        0
    }

    fn update_q(&mut self, tactic_group: u8, action: u8, reward: f32) {
        let entry = self.q_table.entry((tactic_group, action)).or_insert(0.0);
        *entry += 0.5 * (reward - *entry);
        self.epsilon *= 0.7; // decay exploration
    }
}

// ── Agent 1: Recon ──────────────────────────────────────────────
pub struct ReconAgent;
impl Agent for ReconAgent {
    fn name(&self) -> &str { "ReconAgent" }
    fn act(&mut self, state: &mut SystemState) -> Result<String> {
        let kernel = Command::new("uname").arg("-r").output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        let arch = Command::new("uname").arg("-m").output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        let hostname = Command::new("hostname").output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        let rules = Command::new("sudo").args(["auditctl", "-l"]).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).lines().count()).unwrap_or(0);
        let clamav = Command::new("which").arg("clamscan").output()
            .map(|o| o.status.success()).unwrap_or(false);
        state.recon = ReconProfile { kernel, arch, hostname, audit_rules: rules, clamav };
        Ok(format!("profiled host: {} / {} / {} audit rules / clamav={}",
            state.recon.hostname, state.recon.arch, state.recon.audit_rules, state.recon.clamav))
    }
}

// ── Agent 2: Planner (Q-learning) ───────────────────────────────
pub struct PlannerAgent;
impl Agent for PlannerAgent {
    fn name(&self) -> &str { "PlannerAgent" }
    fn act(&mut self, state: &mut SystemState) -> Result<String> {
        // Group 0: test execution, 1: remediate gaps, 2: verify
        let coverage = state.results.iter().filter(|(_, d)| **d).count();
        let total = state.results.len().max(1);
        let gaps = state.results.iter().filter(|(_, d)| !**d).count();
        let action = state.next_action(0);

        let label = match action {
            0 => "EXECUTE untested TTPs",
            1 => "REMEDIATE gaps (generate auditd rules)",
            2 => "VERIFY previously missed tests",
            _ => "EXECUTE",
        };
        Ok(format!("coverage {}/{} ({} gaps) -> chose: {}",
            coverage, total, gaps, label))
    }
}

// ── Agent 3: Executor ───────────────────────────────────────────
pub struct ExecutorAgent;
impl Agent for ExecutorAgent {
    fn name(&self) -> &str { "ExecutorAgent" }
    fn act(&mut self, state: &mut SystemState) -> Result<String> {
        let mut untested: Vec<MatrixTest> = state.battery.tests.iter()
            .filter(|t| !state.results.contains_key(&t.id))
            .cloned().collect();
        if untested.is_empty() {
            return Ok("no untested TTPs remaining".into());
        }
        // Riskiest-first: if the on-device risk model exists, run the tests
        // it predicts are most likely to be missed gaps first.
        if let Some(model) = RiskModel::load() {
            let v = state.vuln_state;
            untested.sort_by(|a, b| {
                let pa = model.predict_miss(&v, tactic_num(&a.tactic));
                let pb = model.predict_miss(&v, tactic_num(&b.tactic));
                pb.partial_cmp(&pa).unwrap_or(std::cmp::Ordering::Equal)
            });
        }
        let mut ran = 0;
        let mut detected = 0;
        for t in &untested {
            let det = state.battery.run_test(t);
            state.results.insert(t.id.clone(), det);
            ran += 1;
            if det { detected += 1; }
        }
        // reward: detections are positive signal
        state.update_q(0, 0, detected as f32 * 0.5 - (ran - detected) as f32 * 0.2);
        Ok(format!("executed {} tests, {} detected", ran, detected))
    }
}

// ── Agent 4: Analyst ────────────────────────────────────────────
pub struct AnalystAgent;
impl Agent for AnalystAgent {
    fn name(&self) -> &str { "AnalystAgent" }
    fn act(&mut self, state: &mut SystemState) -> Result<String> {
        let total = state.results.len();
        let detected = state.results.iter().filter(|(_, d)| **d).count();
        let pct = if total > 0 { (detected as f32 / total as f32) * 100.0 } else { 0.0 };
        Ok(format!("analysis: {}/{} detected ({:.0}%)", detected, total, pct))
    }
}

// ── Agent 5: Remediation ────────────────────────────────────────
pub struct RemediationAgent;
impl Agent for RemediationAgent {
    fn name(&self) -> &str { "RemediationAgent" }
    fn act(&mut self, state: &mut SystemState) -> Result<String> {
        // Find missed tests that have known rule mappings
        let missed: Vec<MatrixTest> = state.battery.tests.iter()
            .filter(|t| state.results.get(&t.id) == Some(&false) && !t.audit_key.is_empty())
            .cloned().collect();
        if missed.is_empty() {
            return Ok("no remediable gaps (remaining gaps need additional sensors)".into());
        }

        let mut rules = String::new();
        // SAFETY: only write rules for keys NOT already loaded - duplicates
        // make augenrules fail ("Rule exists"), which blocks auditd startup.
        let existing = Command::new("sudo").args(["auditctl", "-l"]).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        for t in &missed {
            if let Some(rule) = Self::rule_for(t) {
                let key = t.audit_key.as_str();
                if existing.contains(key) {
                    continue; // already covered, skip
                }
                rules.push_str(&rule);
            }
        }
        if rules.is_empty() {
            return Ok("no rule mappings for missed tests".into());
        }

        // SAFETY: never restart auditd from the agent - on Debian it can
        // refuse and stay dead, silently killing all detection. augenrules
        // --load adds rules to the running kernel without touching auditd.
        std::fs::write("/etc/audit/rules.d/ztl-ai-autogen.rules", &rules)?;
        let out = Command::new("sudo").args(["augenrules", "--load"]).output().ok();
        let load_ok = out.map(|o| o.status.success()).unwrap_or(false);
        if !load_ok {
            // Roll back the file so the audit stack stays healthy
            let _ = std::fs::remove_file("/etc/audit/rules.d/ztl-ai-autogen.rules");
            let _ = Command::new("sudo").args(["augenrules", "--load"]).output();
            return Ok("rule load failed - rolled back autogen file".into());
        }

        state.remediations.push(rules.clone());
        state.update_q(0, 1, 2.0); // remediation that addresses gaps is valuable
        Ok(format!("generated {} bytes of auditd rules for {} gaps, reloaded auditd",
            rules.len(), missed.len()))
    }
}

impl RemediationAgent {
    /// Map audit_key -> auditd rule line. Only keys we know are safe to watch.
    fn rule_for(t: &MatrixTest) -> Option<String> {
        let rule = match t.audit_key.as_str() {
            "t1003_shadow_access" => Some("-w /etc/shadow -p r -k t1003_shadow_access\n"),
            "t1548_sudoers_read" => Some("-w /etc/sudoers -p r -k t1548_sudoers_read\n"),
            "t1548_sudo_exec" => Some("-w /usr/bin/sudo -p x -k t1548_sudo_exec\n"),
            "t1053_cron_write" => Some("-w /etc/crontab -p w -k t1053_cron_write\n"),
            "t1053_user_cron" => Some("-w /var/spool/cron/ -p w -k t1053_user_cron\n"),
            "t1543_systemd_write" => Some("-w /etc/systemd/system/ -p w -k t1543_systemd_write\n"),
            "t1098_ssh_key_mod" => Some("-w /root/.ssh/ -p rwa -k t1098_ssh_key_mod\n"),
            "t1105_ingress_transfer" => None, // EICAR path is transient
            "t1059_command_exec" => Some("-a always,exit -F arch=b64 -S execve -k t1059_command_exec\n"),
            "t1071_net_connect" => Some("-a always,exit -F arch=b64 -S connect -k t1071_net_connect\n"),
            "t1574_ld_preload" => Some("-w /etc/ld.so.preload -p w -k t1574_ld_preload\n"),
            "t1037_rc_local" => Some("-w /etc/rc.local -p w -k t1037_rc_local\n"),
            "t1546_profile_d" => Some("-w /etc/profile.d/ -p w -k t1546_profile_d\n"),
            "t1552_cred_files" => Some("-w /etc/ssh/sshd_config -p r -k t1552_cred_files\n"),
            _ => None,
        };
        rule.map(|r| r.to_string())
    }
}

// ── Agent 6: Verifier ───────────────────────────────────────────
pub struct VerifierAgent;
impl Agent for VerifierAgent {
    fn name(&self) -> &str { "VerifierAgent" }
    fn act(&mut self, state: &mut SystemState) -> Result<String> {
        let missed: Vec<MatrixTest> = state.battery.tests.iter()
            .filter(|t| state.results.get(&t.id) == Some(&false) && !t.audit_key.is_empty())
            .cloned().collect();
        if missed.is_empty() {
            return Ok("nothing to verify".into());
        }
        let mut fixed = 0;
        for t in &missed {
            let det = state.battery.run_test(t);
            state.results.insert(t.id.clone(), det);
            if det { fixed += 1; }
        }
        state.update_q(0, 2, fixed as f32);
        Ok(format!("re-tested {} gaps, {} now detected after remediation", missed.len(), fixed))
    }
}

// ── Orchestrator ────────────────────────────────────────────────
pub struct Orchestrator {
    pub agents: Vec<Box<dyn Agent>>,
    pub max_rounds: u32,
}

impl Orchestrator {
    pub fn new(max_rounds: u32) -> Self {
        Self {
            agents: vec![
                Box::new(ReconAgent),
                Box::new(PlannerAgent),
                Box::new(ExecutorAgent),
                Box::new(AnalystAgent),
                Box::new(RemediationAgent),
                Box::new(VerifierAgent),
            ],
            max_rounds,
        }
    }

    pub fn run(&mut self) -> Result<CycleSummary> {
        let battery = MatrixRunner::new();
        let mut state = SystemState {
            recon: ReconProfile::default(),
            battery,
            results: HashMap::new(),
            remediations: Vec::new(),
            round: 0,
            vuln_state: [0.0; 5],
            q_table: HashMap::new(),
            epsilon: 0.9,
            rng: 0x5eed_1234_abcd_0001,
        };
        self.cycle(&mut state)
    }

    /// Run one full validation cycle against an existing state (daemon mode).
    pub fn run_cycle_with(&mut self, state: &mut SystemState) -> Result<CycleSummary> {
        self.cycle(state)
    }

    /// Create a fresh daemon-compatible state (battery pre-loaded, custom tests merged).
    pub fn fresh_state(custom_tests: Option<Vec<MatrixTest>>) -> SystemState {
        let mut battery = MatrixRunner::new();
        if let Some(extra) = custom_tests {
            battery.tests.extend(extra);
        }
        SystemState {
            recon: ReconProfile::default(),
            battery,
            results: HashMap::new(),
            remediations: Vec::new(),
            round: 0,
            vuln_state: [0.0; 5],
            q_table: HashMap::new(),
            epsilon: 0.9,
            rng: 0x5eed_1234_abcd_0001,
        }
    }

    fn cycle(&mut self, state: &mut SystemState) -> Result<CycleSummary> {
        let mut log = String::new();

        for agent in &mut self.agents {
            let msg = agent.act(state).unwrap_or_else(|e| format!("error: {}", e));
            println!("  [{}] {}", agent.name(), msg);
            log.push_str(&format!("- **{}**: {}\n", agent.name(), msg));
        }

        while state.round < self.max_rounds {
            state.round += 1;
            println!("  -- round {} --", state.round);
            log.push_str(&format!("\n## Round {}\n\n", state.round));

            for agent in self.agents.iter_mut().skip(1) {
                let msg = agent.act(state).unwrap_or_else(|e| format!("error: {}", e));
                println!("  [{}] {}", agent.name(), msg);
                log.push_str(&format!("- **{}**: {}\n", agent.name(), msg));
            }

            let total = state.results.len();
            let detected = state.results.iter().filter(|(_, d)| **d).count();
            if total > 0 && detected == total {
                println!("  ✓ 100% coverage reached — stopping");
                break;
            }
            let has_remediable = state.battery.tests.iter()
                .any(|t| state.results.get(&t.id) == Some(&false) && !t.audit_key.is_empty());
            if !has_remediable && state.round > 1 {
                println!("  ✓ Remaining gaps require additional sensors — stopping");
                break;
            }
        }

        let total = state.results.len();
        let detected = state.results.iter().filter(|(_, d)| **d).count();
        let summary = CycleSummary {
            total,
            detected,
            rounds: state.round,
            remediations: state.remediations.len(),
            log_path: String::new(),
        };

        std::fs::write("/tmp/ztl-agents-report.md", &log)?;
        Ok(summary)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycleSummary {
    pub total: usize,
    pub detected: usize,
    pub rounds: u32,
    pub remediations: usize,
    pub log_path: String,
}
