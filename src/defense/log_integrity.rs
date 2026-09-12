//! Log Integrity Verifier - Detects log hijacking, injection, quarantine anomalies
//!
//! Monitors integrity of logging infrastructure across Linux, Windows, and Cloud:
//! - ETW provider hijacking / DLL injection
//! - systemd-journald socket/unit tampering
//! - rsyslog module/config injection
//! - auditd rule manipulation
//! - CloudWatch/Fluentd/Fluent Bit config tampering
//! - K8s audit log webhook interception
//! - Log sequence gaps (AI quarantine detection)
//! - Binary integrity of logging tools

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};

// ── Event Types ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogIntegrityEvent {
    pub timestamp: u64,
    pub event_type: LogIntegrityEventType,
    pub severity: Severity,
    pub source: String,
    pub details: String,
    pub indicators: Vec<String>,
    pub mitre_technique: Option<String>,
    pub recommended_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LogIntegrityEventType {
    EtwProviderHijack,
    EtwDllInjection,
    JournaldSocketHijack,
    JournaldUnitTamper,
    RsyslogModuleInjection,
    RsyslogConfigTamper,
    AuditdRuleManipulation,
    CloudWatchConfigTamper,
    FluentdConfigTamper,
    FluentBitConfigTamper,
    K8sAuditWebhookIntercept,
    LogSequenceGap,
    LogInjection,
    BinaryReplacement,
    LogForwarderHijack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

// ── Baseline Snapshots ─────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingBaseline {
    pub timestamp: u64,
    pub etw_providers: HashMap<String, EtwProviderInfo>,
    pub journald_units: HashMap<String, JournaldUnitInfo>,
    pub rsyslog_modules: Vec<RsyslogModuleInfo>,
    pub rsyslog_config_hash: String,
    pub auditd_rules_hash: String,
    pub auditd_config_hash: String,
    pub cloudwatch_agent_hash: Option<String>,
    pub fluentd_config_hash: Option<String>,
    pub fluentbit_config_hash: Option<String>,
    pub k8s_audit_webhook_hash: Option<String>,
    pub log_forwarders: HashMap<String, LogForwarderInfo>,
    pub critical_binaries: HashMap<String, BinaryInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwProviderInfo {
    pub guid: String,
    pub name: String,
    pub dll_path: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournaldUnitInfo {
    pub unit_name: String,
    pub fragment_path: String,
    pub exec_start: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsyslogModuleInfo {
    pub name: String,
    pub path: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogForwarderInfo {
    pub name: String,
    pub config_path: String,
    pub config_hash: String,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInfo {
    pub path: String,
    pub hash: String,
    pub size: u64,
    pub inode: u64,
    pub mtime: u64,
    pub signatures: Vec<String>, // Authenticode, GPG, etc.
}

// ── Verifier Configuration ─────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogIntegrityConfig {
    pub check_interval_secs: u64,
    pub enable_etw: bool,
    pub enable_journald: bool,
    pub enable_rsyslog: bool,
    pub enable_auditd: bool,
    pub enable_cloudwatch: bool,
    pub enable_fluentd: bool,
    pub enable_fluentbit: bool,
    pub enable_k8s_audit: bool,
    pub enable_sequence_analysis: bool,
    pub enable_binary_integrity: bool,
    pub sequence_gap_threshold: usize,
    pub custom_binary_paths: Vec<String>,
}

impl Default for LogIntegrityConfig {
    fn default() -> Self {
        Self {
            check_interval_secs: 60,
            enable_etw: true,
            enable_journald: true,
            enable_rsyslog: true,
            enable_auditd: true,
            enable_cloudwatch: true,
            enable_fluentd: true,
            enable_fluentbit: true,
            enable_k8s_audit: true,
            enable_sequence_analysis: true,
            enable_binary_integrity: true,
            sequence_gap_threshold: 100,
            custom_binary_paths: vec![
                "/usr/bin/journalctl".into(),
                "/usr/bin/rsyslogd".into(),
                "/usr/sbin/auditd".into(),
                "/usr/bin/aws".into(),
                "/usr/bin/kubectl".into(),
                "/usr/bin/docker".into(),
                "/usr/bin/fluentd".into(),
                "/usr/bin/fluent-bit".into(),
                "/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent".into(),
            ],
        }
    }
}

// ── Log Integrity Verifier ─────────────────────────────────────────────

pub struct LogIntegrityVerifier {
    config: LogIntegrityConfig,
    baseline: Option<LoggingBaseline>,
    events: Vec<LogIntegrityEvent>,
    last_sequence_numbers: HashMap<String, u64>,
}

impl LogIntegrityVerifier {
    pub fn new(config: LogIntegrityConfig) -> Self {
        Self {
            config,
            baseline: None,
            events: Vec::new(),
            last_sequence_numbers: HashMap::new(),
        }
    }

    /// Initialize baseline snapshot
    pub fn initialize_baseline(&mut self) -> Result<(), String> {
        let mut baseline = LoggingBaseline {
            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
            etw_providers: HashMap::new(),
            journald_units: HashMap::new(),
            rsyslog_modules: Vec::new(),
            rsyslog_config_hash: String::new(),
            auditd_rules_hash: String::new(),
            auditd_config_hash: String::new(),
            cloudwatch_agent_hash: None,
            fluentd_config_hash: None,
            fluentbit_config_hash: None,
            k8s_audit_webhook_hash: None,
            log_forwarders: HashMap::new(),
            critical_binaries: HashMap::new(),
        };

        // ETW Providers (Windows)
        #[cfg(target_os = "windows")]
        if self.config.enable_etw {
            baseline.etw_providers = self.collect_etw_providers()?;
        }

        // systemd-journald (Linux)
        #[cfg(target_os = "linux")]
        if self.config.enable_journald {
            baseline.journald_units = self.collect_journald_units()?;
        }

        // rsyslog
        if self.config.enable_rsyslog {
            baseline.rsyslog_modules = self.collect_rsyslog_modules()?;
            baseline.rsyslog_config_hash = self.hash_file("/etc/rsyslog.conf")?;
        }

        // auditd
        if self.config.enable_auditd {
            baseline.auditd_rules_hash = self.hash_file("/etc/audit/audit.rules")?;
            baseline.auditd_config_hash = self.hash_file("/etc/audit/auditd.conf")?;
        }

        // CloudWatch Agent
        if self.config.enable_cloudwatch {
            baseline.cloudwatch_agent_hash = self.find_and_hash_cloudwatch_agent();
        }

        // Fluentd
        if self.config.enable_fluentd {
            baseline.fluentd_config_hash = self.hash_file("/etc/fluent/fluent.conf").ok();
        }

        // Fluent Bit
        if self.config.enable_fluentbit {
            baseline.fluentbit_config_hash = self.hash_file("/etc/fluent-bit/fluent-bit.conf").ok();
        }

        // K8s Audit Webhook
        if self.config.enable_k8s_audit {
            baseline.k8s_audit_webhook_hash = self.hash_file("/etc/kubernetes/audit-policy.yaml").ok();
        }

        // Log Forwarders
        baseline.log_forwarders = self.collect_log_forwarders()?;

        // Critical Binaries
        if self.config.enable_binary_integrity {
            baseline.critical_binaries = self.collect_critical_binaries()?;
        }

        self.baseline = Some(baseline);
        Ok(())
    }

    /// Run verification checks
    pub fn verify(&mut self) -> Vec<LogIntegrityEvent> {
        let mut new_events = Vec::new();

        if self.baseline.is_none() {
            let _ = self.initialize_baseline();
        }

        let baseline = self.baseline.as_ref().unwrap();

        // ETW Checks
        #[cfg(target_os = "windows")]
        if self.config.enable_etw {
            new_events.extend(self.check_etw_providers(baseline));
        }

        // journald Checks
        #[cfg(target_os = "linux")]
        if self.config.enable_journald {
            new_events.extend(self.check_journald(baseline));
        }

        // rsyslog Checks
        if self.config.enable_rsyslog {
            new_events.extend(self.check_rsyslog(baseline));
        }

        // auditd Checks
        if self.config.enable_auditd {
            new_events.extend(self.check_auditd(baseline));
        }

        // CloudWatch Checks
        if self.config.enable_cloudwatch {
            new_events.extend(self.check_cloudwatch(baseline));
        }

        // Fluentd/Fluent Bit Checks
        if self.config.enable_fluentd {
            new_events.extend(self.check_fluentd(baseline));
        }
        if self.config.enable_fluentbit {
            new_events.extend(self.check_fluentbit(baseline));
        }

        // K8s Audit Checks
        if self.config.enable_k8s_audit {
            new_events.extend(self.check_k8s_audit(baseline));
        }

        // Log Forwarder Checks
        new_events.extend(self.check_log_forwarders(baseline));

        // Binary Integrity Checks
        if self.config.enable_binary_integrity {
            new_events.extend(self.check_binary_integrity(baseline));
        }

        // Log Sequence Analysis
        if self.config.enable_sequence_analysis {
            new_events.extend(self.check_log_sequences());
        }

        // Log Injection Detection
        new_events.extend(self.check_log_injection());

        self.events.extend(new_events.clone());
        new_events
    }

    // ── ETW Provider Checks (Windows) ────────────────────────────────────

    #[cfg(target_os = "windows")]
    fn collect_etw_providers(&self) -> Result<HashMap<String, EtwProviderInfo>, String> {
        let mut providers = HashMap::new();
        // Use wevtutil or PowerShell to enumerate ETW providers
        let output = Command::new("wevtutil")
            .args(&["enum-providers"])
            .output()
            .map_err(|e| e.to_string())?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if let Some(guid_start) = line.find('{') {
                if let Some(guid_end) = line.find('}') {
                    let guid = line[guid_start..=guid_end].to_string();
                    let name = line[..guid_start].trim().to_string();
                    // Get provider details
                    let detail_output = Command::new("wevtutil")
                        .args(&["gp", &guid])
                        .output();
                    if let Ok(detail) = detail_output {
                        let detail_str = String::from_utf8_lossy(&detail.stdout);
                        let dll_path = detail_str.lines()
                            .find(|l| l.contains("ImagePath"))
                            .and_then(|l| l.split(':').nth(1))
                            .map(|s| s.trim().to_string())
                            .unwrap_or_default();
                        providers.insert(guid.clone(), EtwProviderInfo {
                            guid: guid.clone(),
                            name,
                            dll_path,
                            enabled: true,
                        });
                    }
                }
            }
        }
        Ok(providers)
    }

    #[cfg(target_os = "windows")]
    fn check_etw_providers(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();
        let current = self.collect_etw_providers().unwrap_or_default();

        // Check for new/removed providers
        for (guid, info) in &current {
            if let Some(base) = baseline.etw_providers.get(guid) {
                // Check DLL path change (DLL injection)
                if base.dll_path != info.dll_path {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::EtwDllInjection,
                        severity: Severity::Critical,
                        source: "ETW".into(),
                        details: format!("ETW provider {} DLL changed: {} -> {}", guid, base.dll_path, info.dll_path),
                        indicators: vec![guid.clone(), base.dll_path.clone(), info.dll_path.clone()],
                        mitre_technique: Some("T1562.002".into()),
                        recommended_action: "Investigate DLL injection, verify binary signatures".into(),
                    });
                }
            } else {
                // New provider registered
                events.push(LogIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: LogIntegrityEventType::EtwProviderHijack,
                    severity: Severity::High,
                    source: "ETW".into(),
                    details: format!("New ETW provider registered: {} ({})", info.name, guid),
                    indicators: vec![guid.clone(), info.dll_path.clone()],
                    mitre_technique: Some("T1562.002".into()),
                    recommended_action: "Verify legitimate provider registration".into(),
                });
            }
        }

        // Check for removed providers
        for (guid, base) in &baseline.etw_providers {
            if !current.contains_key(guid) {
                events.push(LogIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: LogIntegrityEventType::EtwProviderHijack,
                    severity: Severity::High,
                    source: "ETW".into(),
                    details: format!("ETW provider removed: {} ({})", base.name, guid),
                    indicators: vec![guid.clone()],
                    mitre_technique: Some("T1562.002".into()),
                    recommended_action: "Investigate provider removal, possible logging evasion".into(),
                });
            }
        }

        events
    }

    // ── systemd-journald Checks (Linux) ────────────────────────────────

    #[cfg(target_os = "linux")]
    fn collect_journald_units(&self) -> Result<HashMap<String, JournaldUnitInfo>, String> {
        let mut units = HashMap::new();
        
        // Get systemd-journald and related units
        let output = Command::new("systemctl")
            .args(&["list-units", "--type=service", "--all", "--no-legend"])
            .output()
            .map_err(|e| e.to_string())?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 1 {
                let unit_name = parts[0];
                if unit_name.contains("journald") || unit_name.contains("journal") || unit_name.contains("syslog") {
                    // Get unit details
                    let detail = Command::new("systemctl")
                        .args(&["show", unit_name, "--property=FragmentPath,ExecStart"])
                        .output()
                        .map_err(|e| e.to_string())?;
                    
                    let detail_str = String::from_utf8_lossy(&detail.stdout);
                    let fragment_path = detail_str.lines()
                        .find(|l| l.starts_with("FragmentPath="))
                        .map(|l| l.trim_start_matches("FragmentPath=").to_string())
                        .unwrap_or_default();
                    let exec_start = detail_str.lines()
                        .find(|l| l.starts_with("ExecStart="))
                        .map(|l| l.trim_start_matches("ExecStart=").to_string())
                        .unwrap_or_default();

                    // Hash the binary
                    let hash = if !exec_start.is_empty() {
                        let bin_path = exec_start.split_whitespace().next().unwrap_or("");
                        self.hash_file(bin_path).unwrap_or_default()
                    } else {
                        String::new()
                    };

                    units.insert(unit_name.to_string(), JournaldUnitInfo {
                        unit_name: unit_name.to_string(),
                        fragment_path,
                        exec_start,
                        hash,
                    });
                }
            }
        }

        Ok(units)
    }

    #[cfg(target_os = "linux")]
    fn check_journald(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();
        let current = self.collect_journald_units().unwrap_or_default();

        // Check for unit file changes
        for (name, info) in &current {
            if let Some(base) = baseline.journald_units.get(name) {
                if base.hash != info.hash && !info.hash.is_empty() {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::JournaldUnitTamper,
                        severity: Severity::Critical,
                        source: "systemd-journald".into(),
                        details: format!("journald unit binary changed: {}", name),
                        indicators: vec![name.clone(), base.hash.clone(), info.hash.clone()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: "Verify systemd-journald binary integrity, check for unit file tampering".into(),
                    });
                }
                if base.exec_start != info.exec_start {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::JournaldUnitTamper,
                        severity: Severity::High,
                        source: "systemd-journald".into(),
                        details: format!("journald unit ExecStart changed: {}", name),
                        indicators: vec![name.clone(), base.exec_start.clone(), info.exec_start.clone()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: "Check for unit file modification".into(),
                    });
                }
            }
            }

            // Check for new units
            for (name, info) in &current {
                if !baseline.journald_units.contains_key(name) {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::JournaldUnitTamper,
                        severity: Severity::Medium,
                        source: "systemd-journald".into(),
                        details: format!("New journald-related unit: {}", name),
                        indicators: vec![name.clone()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: "Verify legitimate unit registration".into(),
                    });
                }
            }

            // Check journald socket
            let socket_path = "/run/systemd/journal/socket";
            if let Ok(metadata) = fs::metadata(socket_path) {
                let inode = metadata.ino();
                // Could track inode changes here
            }

            events
        }

    // ── rsyslog Checks ──────────────────────────────────────────────────

    fn collect_rsyslog_modules(&self) -> Result<Vec<RsyslogModuleInfo>, String> {
        let mut modules = Vec::new();
        
        // Parse rsyslog.conf for module loads
        if let Ok(content) = fs::read_to_string("/etc/rsyslog.conf") {
            for line in content.lines() {
                let line = line.trim();
                if line.starts_with("module(load=") || line.starts_with("$ModLoad") {
                    let module_name = if line.starts_with("module(load=") {
                        line.trim_start_matches("module(load=\"").trim_end_matches("\")").to_string()
                    } else {
                        line.trim_start_matches("$ModLoad").trim().to_string()
                    };
                    
                    // Find module path
                    let module_path = format!("/usr/lib/rsyslog/{}.so", module_name);
                    let hash = self.hash_file(&module_path).unwrap_or_default();
                    
                    modules.push(RsyslogModuleInfo {
                        name: module_name,
                        path: module_path,
                        hash,
                    });
                }
            }
        }

        // Also check /etc/rsyslog.d/
        if let Ok(entries) = fs::read_dir("/etc/rsyslog.d/") {
            for entry in entries.flatten() {
                if let Ok(content) = fs::read_to_string(entry.path()) {
                    for line in content.lines() {
                        let line = line.trim();
                        if line.starts_with("module(load=") || line.starts_with("$ModLoad") {
                            let module_name = if line.starts_with("module(load=") {
                                line.trim_start_matches("module(load=\"").trim_end_matches("\")").to_string()
                            } else {
                                line.trim_start_matches("$ModLoad").trim().to_string()
                            };
                            let module_path = format!("/usr/lib/rsyslog/{}.so", module_name);
                            let hash = self.hash_file(&module_path).unwrap_or_default();
                            modules.push(RsyslogModuleInfo {
                                name: module_name,
                                path: module_path,
                                hash,
                            });
                        }
                    }
                }
            }
        }

        Ok(modules)
    }

    fn check_rsyslog(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();

        // Check config hash
        let current_hash = self.hash_file("/etc/rsyslog.conf").unwrap_or_default();
        if current_hash != baseline.rsyslog_config_hash && !current_hash.is_empty() {
            events.push(LogIntegrityEvent {
                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                event_type: LogIntegrityEventType::RsyslogConfigTamper,
                severity: Severity::High,
                source: "rsyslog".into(),
                details: "rsyslog.conf modified".into(),
                indicators: vec![baseline.rsyslog_config_hash.clone(), current_hash],
                mitre_technique: Some("T1562.001".into()),
                recommended_action: "Review rsyslog.conf changes, check for malicious forwarding rules".into(),
            });
        }

        // Check modules
        let current_modules = self.collect_rsyslog_modules().unwrap_or_default();
        for current in &current_modules {
            if let Some(base) = baseline.rsyslog_modules.iter().find(|m| m.name == current.name) {
                if base.hash != current.hash && !current.hash.is_empty() {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::RsyslogModuleInjection,
                        severity: Severity::Critical,
                        source: "rsyslog".into(),
                        details: format!("rsyslog module binary changed: {}", current.name),
                        indicators: vec![current.name.clone(), base.hash.clone(), current.hash.clone()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: "Verify rsyslog module integrity, check for malicious modules".into(),
                    });
}
            }
            }

            events
        }

    // ── auditd Checks ──────────────────────────────────────────────────

    fn check_auditd(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();

        // Check rules hash
        let rules_hash = self.hash_file("/etc/audit/audit.rules").unwrap_or_default();
        if rules_hash != baseline.auditd_rules_hash && !rules_hash.is_empty() {
            events.push(LogIntegrityEvent {
                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                event_type: LogIntegrityEventType::AuditdRuleManipulation,
                severity: Severity::High,
                source: "auditd".into(),
                details: "audit.rules modified".into(),
                indicators: vec![baseline.auditd_rules_hash.clone(), rules_hash],
                mitre_technique: Some("T1562.001".into()),
                recommended_action: "Review audit rule changes, check for rule suppression".into(),
            });
        }

        // Check config hash
        let config_hash = self.hash_file("/etc/audit/auditd.conf").unwrap_or_default();
        if config_hash != baseline.auditd_config_hash && !config_hash.is_empty() {
            events.push(LogIntegrityEvent {
                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                event_type: LogIntegrityEventType::AuditdRuleManipulation,
                severity: Severity::Medium,
                source: "auditd".into(),
                details: "auditd.conf modified".into(),
                indicators: vec![baseline.auditd_config_hash.clone(), config_hash],
                mitre_technique: Some("T1562.001".into()),
                recommended_action: "Review auditd.conf changes".into(),
            });
        }

        // Check auditd binary
        let auditd_path = "/usr/sbin/auditd";
        let current_hash = self.hash_file(auditd_path).unwrap_or_default();
        if let Some(base) = baseline.critical_binaries.get(auditd_path) {
            if base.hash != current_hash && !current_hash.is_empty() {
                events.push(LogIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: LogIntegrityEventType::BinaryReplacement,
                    severity: Severity::Critical,
                    source: "auditd".into(),
                    details: "auditd binary replaced".into(),
                    indicators: vec![auditd_path.into(), base.hash.clone(), current_hash],
                    mitre_technique: Some("T1036.005".into()),
                    recommended_action: "Verify auditd binary signature, check for binary replacement".into(),
                });
            }
        }

        events
    }

    // ── CloudWatch Agent ───────────────────────────────────────────────

    fn find_and_hash_cloudwatch_agent(&self) -> Option<String> {
        let paths = [
            "/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent",
            "/usr/bin/amazon-cloudwatch-agent",
            "/usr/local/bin/amazon-cloudwatch-agent",
        ];
        for path in &paths {
            if let Ok(hash) = self.hash_file(path) {
                if !hash.is_empty() {
                    return Some(hash);
                }
            }
        }
        None
    }

    fn check_cloudwatch(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();
        let current = self.find_and_hash_cloudwatch_agent();
        
        if let (Some(base), Some(current)) = (&baseline.cloudwatch_agent_hash, current) {
            if base.as_str() != current.as_str() {
                events.push(LogIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: LogIntegrityEventType::CloudWatchConfigTamper,
                    severity: Severity::High,
                    source: "CloudWatch Agent".into(),
                    details: "CloudWatch agent binary changed".into(),
                    indicators: vec![base.clone(), current],
                    mitre_technique: Some("T1562.001".into()),
                    recommended_action: "Verify CloudWatch agent integrity".into(),
                });
            }
        }
        events
    }

    // ── Fluentd ────────────────────────────────────────────────────────

    fn check_fluentd(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();
        let current = self.hash_file("/etc/fluent/fluent.conf").ok();
        
        if let (Some(base), Some(current)) = (&baseline.fluentd_config_hash, current) {
            if base.as_str() != current.as_str() {
                events.push(LogIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: LogIntegrityEventType::FluentdConfigTamper,
                    severity: Severity::High,
                    source: "Fluentd".into(),
                    details: "Fluentd configuration modified".into(),
                    indicators: vec![base.clone(), current],
                    mitre_technique: Some("T1562.001".into()),
                    recommended_action: "Review Fluentd config for malicious filter/output changes".into(),
                });
            }
        }
        events
    }

    // ── Fluent Bit ─────────────────────────────────────────────────────

    fn check_fluentbit(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();
        let current = self.hash_file("/etc/fluent-bit/fluent-bit.conf").ok();
        
        if let (Some(base), Some(current)) = (&baseline.fluentbit_config_hash, current) {
            if base.as_str() != current.as_str() {
                events.push(LogIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: LogIntegrityEventType::FluentBitConfigTamper,
                    severity: Severity::High,
                    source: "Fluent Bit".into(),
                    details: "Fluent Bit configuration modified".into(),
                    indicators: vec![base.clone(), current],
                    mitre_technique: Some("T1562.001".into()),
                    recommended_action: "Review Fluent Bit config for malicious filter/output changes".into(),
                });
            }
        }
        events
    }

    // ── K8s Audit Webhook ──────────────────────────────────────────────

    fn check_k8s_audit(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();
        let current = self.hash_file("/etc/kubernetes/audit-policy.yaml").ok();
        
        if let (Some(base), Some(current)) = (&baseline.k8s_audit_webhook_hash, current) {
            if base.as_str() != current.as_str() {
                events.push(LogIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: LogIntegrityEventType::K8sAuditWebhookIntercept,
                    severity: Severity::Critical,
                    source: "Kubernetes Audit".into(),
                    details: "K8s audit policy modified - possible webhook interception".into(),
                    indicators: vec![base.clone(), current],
                    mitre_technique: Some("T1562.001".into()),
                    recommended_action: "Verify audit policy, check for webhook interception".into(),
                });
            }
        }
        events
    }

    // ── Log Forwarders ─────────────────────────────────────────────────

    fn collect_log_forwarders(&self) -> Result<HashMap<String, LogForwarderInfo>, String> {
        let mut forwarders = HashMap::new();
        
        // Check common forwarder configs
        let configs = [
            ("filebeat", "/etc/filebeat/filebeat.yml"),
            ("logstash", "/etc/logstash/logstash.yml"),
            ("vector", "/etc/vector/vector.toml"),
            ("promtail", "/etc/promtail/config.yml"),
            ("fluent-bit", "/etc/fluent-bit/fluent-bit.conf"),
            ("fluentd", "/etc/fluent/fluent.conf"),
        ];

        for (name, path) in &configs {
            if Path::new(path).exists() {
                let hash = self.hash_file(path).unwrap_or_default();
                forwarders.insert(name.to_string(), LogForwarderInfo {
                    name: name.to_string(),
                    config_path: path.to_string(),
                    config_hash: hash,
                    pid: self.get_process_pid(name),
                });
            }
        }

        Ok(forwarders)
    }

    fn get_process_pid(&self, name: &str) -> Option<u32> {
        let output = Command::new("pgrep").arg(name).output().ok()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout.trim().parse().ok()
    }

    fn check_log_forwarders(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();
        let current = self.collect_log_forwarders().unwrap_or_default();

        for (name, info) in &current {
            if let Some(base) = baseline.log_forwarders.get(name) {
                if base.config_hash != info.config_hash && !info.config_hash.is_empty() {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::LogForwarderHijack,
                        severity: Severity::High,
                        source: name.clone(),
                        details: format!("{} configuration modified", name),
                        indicators: vec![base.config_hash.clone(), info.config_hash.clone()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: format!("Review {} configuration for malicious changes", name),
                    });
                }
            }
        }
        events
    }

    // ── Binary Integrity ───────────────────────────────────────────────

    fn collect_critical_binaries(&self) -> Result<HashMap<String, BinaryInfo>, String> {
        let mut binaries = HashMap::new();
        let mut paths = self.config.custom_binary_paths.clone();
        
        // Add standard logging binaries
        paths.extend(vec![
            "/usr/bin/journalctl".into(),
            "/usr/bin/rsyslogd".into(),
            "/usr/sbin/auditd".into(),
            "/usr/bin/logger".into(),
            "/usr/bin/dmesg".into(),
        ]);

        for path in &paths {
            if Path::new(path).exists() {
                if let Ok(metadata) = fs::metadata(path) {
                    let hash = self.hash_file(path).unwrap_or_default();
                    binaries.insert(path.clone(), BinaryInfo {
                        path: path.clone(),
                        hash,
                        size: metadata.len(),
                        inode: metadata.ino(),
                        mtime: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH).duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        signatures: self.get_binary_signatures(path),
                    });
                }
            }
        }
        Ok(binaries)
    }

    fn get_binary_signatures(&self, path: &str) -> Vec<String> {
        let mut sigs = Vec::new();
        
        // Check for GPG signature
        if let Ok(output) = Command::new("gpg").args(&["--verify", path]).output() {
            if output.status.success() {
                sigs.push("GPG".into());
            }
        }

        // Check for RPM signature
        if let Ok(output) = Command::new("rpm").args(&["-K", path]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.contains("OK") {
                sigs.push("RPM".into());
            }
        }

        // Check for dpkg signature
        if let Ok(output) = Command::new("dpkg-sig").args(&["--verify", path]).output() {
            if output.status.success() {
                sigs.push("DEB".into());
            }
        }

        // Windows Authenticode
        #[cfg(target_os = "windows")]
        {
            if let Ok(output) = Command::new("powershell").args(&["-Command", &format!("Get-AuthenticodeSignature '{}'", path)]).output() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if stdout.contains("Valid") {
                    sigs.push("Authenticode".into());
                }
            }
        }

        sigs
    }

    fn check_binary_integrity(&self, baseline: &LoggingBaseline) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();
        let current = self.collect_critical_binaries().unwrap_or_default();

        for (path, info) in &current {
            if let Some(base) = baseline.critical_binaries.get(path) {
                // Hash mismatch
                if base.hash != info.hash && !info.hash.is_empty() {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::BinaryReplacement,
                        severity: Severity::Critical,
                        source: "BinaryIntegrity".into(),
                        details: format!("Critical logging binary replaced: {}", path),
                        indicators: vec![path.clone(), base.hash.clone(), info.hash.clone()],
                        mitre_technique: Some("T1036.005".into()),
                        recommended_action: "Verify binary signature, investigate replacement".into(),
                    });
                }

                // Inode change (binary replaced in place)
                if base.inode != info.inode {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::BinaryReplacement,
                        severity: Severity::High,
                        source: "BinaryIntegrity".into(),
                        details: format!("Critical logging binary inode changed: {}", path),
                        indicators: vec![path.clone(), base.inode.to_string(), info.inode.to_string()],
                        mitre_technique: Some("T1036.005".into()),
                        recommended_action: "Investigate binary replacement via package manager or manual".into(),
                    });
                }

                // Mtime change without package manager
                if base.mtime != info.mtime {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::BinaryReplacement,
                        severity: Severity::Medium,
                        source: "BinaryIntegrity".into(),
                        details: format!("Critical logging binary mtime changed: {}", path),
                        indicators: vec![path.clone(), base.mtime.to_string(), info.mtime.to_string()],
                        mitre_technique: Some("T1036.005".into()),
                        recommended_action: "Check if change was via package manager".into(),
                    });
                }

                // Signature loss
                let lost_sigs: Vec<String> = base.signatures.iter()
                    .filter(|s| !info.signatures.contains(s))
                    .cloned()
                    .collect();
                if !lost_sigs.is_empty() {
                    events.push(LogIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: LogIntegrityEventType::BinaryReplacement,
                        severity: Severity::High,
                        source: "BinaryIntegrity".into(),
                        details: format!("Critical logging binary lost signatures: {}", path),
                        indicators: lost_sigs,
                        mitre_technique: Some("T1553.002".into()),
                        recommended_action: "Binary lost valid signatures - possible tampering".into(),
                    });
                }
            }
        }
        events
    }

    // ── Log Sequence Analysis (AI Quarantine Detection) ────────────────

    fn check_log_sequences(&mut self) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();

        // Check journalctl for gaps
        if let Ok(output) = Command::new("journalctl").args(&["-n", "1000", "--output=json"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut prev_seq: Option<u64> = None;
            let mut gap_count = 0;

            for line in stdout.lines() {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(line) {
                    if let Some(seq) = json["__MONOTONIC_TIMESTAMP"].as_u64() {
                        if let Some(prev) = prev_seq {
                            let gap = seq.saturating_sub(prev);
                            if gap > 1000000 { // > 1 second gap in microseconds
                                gap_count += 1;
                            }
                        }
                        prev_seq = Some(seq);
                    }
                }
            }

            if gap_count > self.config.sequence_gap_threshold {
                events.push(LogIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: LogIntegrityEventType::LogSequenceGap,
                    severity: Severity::Medium,
                    source: "journald".into(),
                    details: format!("Detected {} log sequence gaps (possible AI quarantine)", gap_count),
                    indicators: vec![gap_count.to_string()],
                    mitre_technique: Some("T1562.001".into()),
                    recommended_action: "Investigate log gaps - possible AI quarantine or log suppression".into(),
                });
            }
        }

        // Check rsyslog for gaps (via imuxsock sequence numbers)
        if let Ok(output) = Command::new("journalctl").args(&["-u", "rsyslog", "-n", "500", "--output=json"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut count = 0;
            for _ in stdout.lines() { count += 1; }
            if count < 10 {
                events.push(LogIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: LogIntegrityEventType::LogSequenceGap,
                    severity: Severity::Medium,
                    source: "rsyslog".into(),
                    details: "Very few rsyslog entries - possible suppression".into(),
                    indicators: vec![count.to_string()],
                    mitre_technique: Some("T1562.001".into()),
                    recommended_action: "Check rsyslog service status and configuration".into(),
                });
            }
        }

        events
    }

    // ── Log Injection Detection ────────────────────────────────────────

    fn check_log_injection(&self) -> Vec<LogIntegrityEvent> {
        let mut events = Vec::new();

        // Check for anomalous log entries (very long, binary data, control chars)
        if let Ok(output) = Command::new("journalctl").args(&["-n", "500", "--output=json"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(line) {
                    if let Some(message) = json["MESSAGE"].as_str() {
                        // Check for injection patterns
                        if message.len() > 10000 {
                            events.push(LogIntegrityEvent {
                                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                                event_type: LogIntegrityEventType::LogInjection,
                                severity: Severity::Medium,
                                source: "journald".into(),
                                details: format!("Abnormally long log message ({} bytes)", message.len()),
                                indicators: vec!["length".into(), message.len().to_string()],
                                mitre_technique: Some("T1562.001".into()),
                                recommended_action: "Investigate log injection attempt".into(),
                            });
                        }

                        // Check for control characters
                        if message.chars().any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t') {
                            events.push(LogIntegrityEvent {
                                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                                event_type: LogIntegrityEventType::LogInjection,
                                severity: Severity::Medium,
                                source: "journald".into(),
                                details: "Log message contains control characters".into(),
                                indicators: vec!["control_chars".into()],
                                mitre_technique: Some("T1562.001".into()),
                                recommended_action: "Investigate log injection attempt".into(),
                            });
                        }

                        // Check for format string attacks
                        if message.contains("%n") || message.contains("%s%n") {
                            events.push(LogIntegrityEvent {
                                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                                event_type: LogIntegrityEventType::LogInjection,
                                severity: Severity::High,
                                source: "journald".into(),
                                details: "Possible format string attack in log message".into(),
                                indicators: vec!["format_string".into()],
                                mitre_technique: Some("T1562.001".into()),
                                recommended_action: "Investigate format string attack via logging".into(),
                            });
                        }
                    }
                }
            }
        }

        events
    }

    // ── Helpers ────────────────────────────────────────────────────────

    fn hash_file(&self, path: &str) -> Result<String, String> {
        if !Path::new(path).exists() {
            return Ok(String::new());
        }
        let content = fs::read(path).map_err(|e| e.to_string())?;
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        content.hash(&mut hasher);
        Ok(format!("{:x}", hasher.finish()))
    }

    /// Get recent events
    pub fn get_events(&self) -> &[LogIntegrityEvent] {
        &self.events
    }

    /// Clear events
    pub fn clear_events(&mut self) {
        self.events.clear();
    }

    /// Generate report
    pub fn generate_report(&self) -> String {
        let mut report = String::new();
        report.push_str("=== Log Integrity Verification Report ===\n");
        report.push_str(&format!("Total events: {}\n\n", self.events.len()));

        let mut by_type: HashMap<String, usize> = HashMap::new();
        let mut by_severity: HashMap<String, usize> = HashMap::new();

        for event in &self.events {
            *by_type.entry(format!("{:?}", event.event_type)).or_insert(0) += 1;
            *by_severity.entry(format!("{:?}", event.severity)).or_insert(0) += 1;
        }

        report.push_str("By Event Type:\n");
        for (k, v) in by_type { report.push_str(&format!("  {}: {}\n", k, v)); }

        report.push_str("\nBy Severity:\n");
        for (k, v) in by_severity { report.push_str(&format!("  {}: {}\n", k, v)); }

        report.push_str("\nRecent Events:\n");
        for event in self.events.iter().rev().take(20) {
            report.push_str(&format!(
                "  [{}] {:?} [{:?}] {} - {}\n",
                event.timestamp,
                event.event_type,
                event.severity,
                event.source,
                event.details
            ));
        }

        report
    }
}