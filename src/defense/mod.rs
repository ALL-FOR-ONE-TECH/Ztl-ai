//! Defense Monitoring Agent - Blue Team AI that monitors system for attacker activity

use crate::features::vector::EnvironmentFeatures;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefenseAlert {
    pub timestamp: u64,
    pub severity: AlertSeverity,
    pub source: AlertSource,
    pub description: String,
    pub indicators: Vec<String>,
    pub mitre_technique: Option<String>,
    pub confidence: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertSeverity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertSource {
    ProcessMonitor,
    FileMonitor,
    NetworkMonitor,
    MemoryMonitor,
    KernelMonitor,
    BehavioralAnalysis,
    AiCorrelation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefenseState {
    pub alerts: Vec<DefenseAlert>,
    pub process_baseline: HashMap<u32, ProcessBaseline>,
    pub file_baseline: HashMap<String, FileBaseline>,
    pub network_baseline: NetworkBaseline,
    pub behavioral_model: BehavioralModel,
    pub detection_rules: Vec<DefenseDetectionRule>,
    pub learning_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessBaseline {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    pub parent_pid: u32,
    pub start_time: u64,
    pub cpu_usage: f32,
    pub memory_usage: u64,
    pub open_files: Vec<String>,
    pub network_connections: Vec<NetworkConnection>,
    pub syscall_profile: HashMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileBaseline {
    pub path: String,
    pub hash: String,
    pub size: u64,
    pub permissions: u32,
    pub owner: u32,
    pub modified: u64,
    pub accessed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkBaseline {
    pub listening_ports: Vec<u16>,
    pub established_connections: Vec<NetworkConnection>,
    pub dns_queries: Vec<String>,
    pub unusual_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnection {
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: String,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralModel {
    pub process_spawn_patterns: HashMap<String, u64>,
    pub file_access_patterns: HashMap<String, u64>,
    pub network_patterns: HashMap<String, u64>,
    pub syscall_sequences: HashMap<String, u64>,
    pub anomaly_threshold: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefenseDetectionRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub mitre_technique: String,
    pub condition: DetectionCondition,
    pub severity: AlertSeverity,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DetectionCondition {
    ProcessNameMatch(String),
    ProcessCmdlineContains(String),
    FilePathMatch(String),
    FileHashMatch(String),
    NetworkPortMatch(u16),
    NetworkDomainMatch(String),
    SyscallSequenceMatch(Vec<String>),
    MemoryRegionAnomaly,
    KernelModuleLoad,
    PersistenceArtifact(String),
    Custom(String),
}

pub struct DefenseMonitor {
    state: Arc<RwLock<DefenseState>>,
    monitors: Vec<Box<dyn Monitor + Send + Sync>>,
    alert_sender: tokio::sync::mpsc::UnboundedSender<DefenseAlert>,
    alert_receiver: tokio::sync::mpsc::UnboundedReceiver<DefenseAlert>,
    start_time: Instant,
}

#[async_trait::async_trait]
trait Monitor {
    async fn start(&mut self, state: Arc<RwLock<DefenseState>>, sender: tokio::sync::mpsc::UnboundedSender<DefenseAlert>);
    async fn stop(&mut self);
    fn name(&self) -> &str;
}

struct ProcessMonitor;
struct FileMonitor;
struct NetworkMonitor;
struct MemoryMonitor;
struct KernelMonitor;
struct BehavioralAnalyzer;

impl DefenseMonitor {
    pub fn new() -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            state: Arc::new(RwLock::new(DefenseState::default())),
            monitors: vec![
                Box::new(ProcessMonitor),
                Box::new(FileMonitor),
                Box::new(NetworkMonitor),
                Box::new(MemoryMonitor),
                Box::new(KernelMonitor),
                Box::new(BehavioralAnalyzer),
            ],
            alert_sender: tx,
            alert_receiver: rx,
            start_time: Instant::now(),
        }
    }

    pub async fn start(&mut self) {
        log::info!("[defense] Starting defense monitoring system");
        
        // Establish baselines
        self.establish_baselines().await;
        
        // Start all monitors
        for monitor in &mut self.monitors {
            let state = self.state.clone();
            let sender = self.alert_sender.clone();
            monitor.start(state, sender).await;
        }
        
        // Start alert processor
        let state = self.state.clone();
        tokio::spawn(async move {
            Self::process_alerts(state).await;
        });
        
        // Start behavioral learning
        let state = self.state.clone();
        tokio::spawn(async move {
            Self::behavioral_learning_loop(state).await;
        });
    }

    pub async fn stop(&mut self) {
        for monitor in &mut self.monitors {
            monitor.stop().await;
        }
    }

    pub fn get_alerts(&mut self) -> Vec<DefenseAlert> {
        let mut alerts = Vec::new();
        while let Ok(alert) = self.alert_receiver.try_recv() {
            alerts.push(alert);
        }
        alerts
    }

    pub async fn get_state(&self) -> DefenseState {
        self.state.read().await.clone()
    }

    pub fn state(&self) -> Arc<RwLock<DefenseState>> {
        self.state.clone()
    }

    async fn establish_baselines(&self) {
        let mut state = self.state.write().await;
        
        // Collect current process list as baseline
        if let Ok(output) = std::process::Command::new("ps").args(&["aux"]).output() {
            let output_str = String::from_utf8_lossy(&output.stdout);
            for line in output_str.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 11 {
                    if let (Ok(pid), Ok(cpu), Ok(mem)) = (parts[1].parse::<u32>(), parts[2].parse::<f32>(), parts[3].parse::<f32>()) {
                        let name = parts[10].to_string();
                        let cmdline = parts[10..].join(" ");
                        state.process_baseline.insert(pid, ProcessBaseline {
                            pid,
                            name: name.clone(),
                            cmdline,
                            parent_pid: 0,
                            start_time: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                            cpu_usage: cpu,
                            memory_usage: (mem * 1024.0 * 1024.0) as u64,
                            open_files: Vec::new(),
                            network_connections: Vec::new(),
                            syscall_profile: HashMap::new(),
                        });
                    }
                }
            }
        }

        // Collect listening ports
        if let Ok(output) = std::process::Command::new("ss").args(&["-tuln"]).output() {
            let output_str = String::from_utf8_lossy(&output.stdout);
            for line in output_str.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 5 && parts[0] == "LISTEN" {
                    if let Some(addr) = parts[4].split(':').last() {
                        if let Ok(port) = addr.parse::<u16>() {
                            state.network_baseline.listening_ports.push(port);
                        }
                    }
                }
            }
        }

        // Load detection rules
        state.detection_rules = Self::default_detection_rules();
        state.learning_enabled = true;
        
        log::info!("[defense] Baselines established: {} processes, {} listening ports", 
            state.process_baseline.len(), state.network_baseline.listening_ports.len());
    }

    fn default_detection_rules() -> Vec<DefenseDetectionRule> {
        vec![
            DefenseDetectionRule {
                id: "T1055.001".into(),
                name: "Process Injection".into(),
                description: "Detects process injection via ptrace or memory manipulation".into(),
                mitre_technique: "T1055.001".into(),
                condition: DetectionCondition::SyscallSequenceMatch(vec!["ptrace".into(), "process_vm_writev".into()]),
                severity: AlertSeverity::High,
                enabled: true,
            },
            DefenseDetectionRule {
                id: "T1543.002".into(),
                name: "Systemd Service Creation".into(),
                description: "Detects creation of new systemd services for persistence".into(),
                mitre_technique: "T1543.002".into(),
                condition: DetectionCondition::FilePathMatch("/etc/systemd/system/".into()),
                severity: AlertSeverity::High,
                enabled: true,
            },
            DefenseDetectionRule {
                id: "T1059.004".into(),
                name: "Unix Shell Execution".into(),
                description: "Detects suspicious shell command execution".into(),
                mitre_technique: "T1059.004".into(),
                condition: DetectionCondition::ProcessCmdlineContains("base64 -d".into()),
                severity: AlertSeverity::Medium,
                enabled: true,
            },
            DefenseDetectionRule {
                id: "T1071.001".into(),
                name: "Web Protocols C2".into(),
                description: "Detects beaconing to external C2 servers".into(),
                mitre_technique: "T1071.001".into(),
                condition: DetectionCondition::NetworkDomainMatch("".into()),
                severity: AlertSeverity::High,
                enabled: true,
            },
            DefenseDetectionRule {
                id: "T1027".into(),
                name: "Obfuscated Files".into(),
                description: "Detects obfuscated/encoded payloads".into(),
                mitre_technique: "T1027".into(),
                condition: DetectionCondition::FileHashMatch("".into()),
                severity: AlertSeverity::Medium,
                enabled: true,
            },
            DefenseDetectionRule {
                id: "T1014".into(),
                name: "Rootkit/Kernel Module".into(),
                description: "Detects unauthorized kernel module loading".into(),
                mitre_technique: "T1014".into(),
                condition: DetectionCondition::KernelModuleLoad,
                severity: AlertSeverity::Critical,
                enabled: true,
            },
        ]
    }

    async fn process_alerts(state: Arc<RwLock<DefenseState>>) {
        // This would be called from alert_receiver in real implementation
        // For now, we just log that alert processing is running
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn behavioral_learning_loop(state: Arc<RwLock<DefenseState>>) {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let mut state = state.write().await;
            if state.learning_enabled {
                Self::update_behavioral_model(&mut state).await;
            }
        }
    }

    async fn update_behavioral_model(state: &mut DefenseState) {
        // Update process spawn patterns
        // In real implementation, compare current processes with baseline
        // and update frequency counts for anomaly detection
        
        // Decay old patterns
        for (_, count) in state.behavioral_model.process_spawn_patterns.iter_mut() {
            *count = (*count as f32 * 0.95) as u64;
        }
        for (_, count) in state.behavioral_model.file_access_patterns.iter_mut() {
            *count = (*count as f32 * 0.95) as u64;
        }
        for (_, count) in state.behavioral_model.network_patterns.iter_mut() {
            *count = (*count as f32 * 0.95) as u64;
        }
    }

    pub async fn record_attacker_action(&self, action: AttackerAction) {
        let mut state = self.state.write().await;
        state.behavioral_model.process_spawn_patterns
            .entry(action.process_name)
            .and_modify(|c| *c += 1)
            .or_insert(1);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackerAction {
    pub timestamp: u64,
    pub action_type: AttackerActionType,
    pub process_name: String,
    pub details: String,
    pub detected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttackerActionType {
    ProcessSpawn,
    FileWrite,
    NetworkConnection,
    MemoryAllocation,
    Syscall,
    PersistenceAttempt,
    PrivilegeEscalation,
    DefenseEvasion,
    CredentialAccess,
    Discovery,
    LateralMovement,
    Collection,
    Exfiltration,
    Impact,
}

impl Default for DefenseState {
    fn default() -> Self {
        Self {
            alerts: Vec::new(),
            process_baseline: HashMap::new(),
            file_baseline: HashMap::new(),
            network_baseline: NetworkBaseline {
                listening_ports: Vec::new(),
                established_connections: Vec::new(),
                dns_queries: Vec::new(),
                unusual_domains: Vec::new(),
            },
            behavioral_model: BehavioralModel {
                process_spawn_patterns: HashMap::new(),
                file_access_patterns: HashMap::new(),
                network_patterns: HashMap::new(),
                syscall_sequences: HashMap::new(),
                anomaly_threshold: 0.7,
            },
            detection_rules: Vec::new(),
            learning_enabled: true,
        }
    }
}

// Monitor implementations
#[async_trait::async_trait]
impl Monitor for ProcessMonitor {
    async fn start(&mut self, state: Arc<RwLock<DefenseState>>, sender: tokio::sync::mpsc::UnboundedSender<DefenseAlert>) {
        let name = self.name().to_string();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                if let Err(e) = Self::scan_processes(&state, &sender).await {
                    log::error!("[{}] Scan error: {}", name, e);
                }
            }
        });
    }

    async fn stop(&mut self) {}

    fn name(&self) -> &str { "ProcessMonitor" }
}

impl ProcessMonitor {
    async fn scan_processes(
        state: &Arc<RwLock<DefenseState>>,
        sender: &tokio::sync::mpsc::UnboundedSender<DefenseAlert>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let output = std::process::Command::new("ps").args(&["aux"]).output()?;
        let output_str = String::from_utf8_lossy(&output.stdout);
        
        let mut current_processes = HashMap::new();
        for line in output_str.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 11 {
                if let (Ok(pid), Ok(cpu), Ok(mem)) = (parts[1].parse::<u32>(), parts[2].parse::<f32>(), parts[3].parse::<f32>()) {
                    let name = parts[10].to_string();
                    let cmdline = parts[10..].join(" ");
                    current_processes.insert(pid, ProcessBaseline {
                        pid,
                        name: name.clone(),
                        cmdline: cmdline.clone(),
                        parent_pid: 0,
                        start_time: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                        cpu_usage: cpu,
                        memory_usage: (mem * 1024.0 * 1024.0) as u64,
                        open_files: Vec::new(),
                        network_connections: Vec::new(),
                        syscall_profile: HashMap::new(),
                    });

                    // Check for suspicious processes
                    let suspicious_keywords = ["base64 -d", "curl | bash", "wget | bash", "nc -e", "/dev/tcp", "python -c", "perl -e", "ruby -e"];
                    for kw in suspicious_keywords {
                        if cmdline.contains(kw) {
                            let _ = sender.send(DefenseAlert {
                                timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                                severity: AlertSeverity::High,
                                source: AlertSource::ProcessMonitor,
                                description: format!("Suspicious command detected: {}", kw),
                                indicators: vec![cmdline.clone()],
                                mitre_technique: Some("T1059.004".into()),
                                confidence: 0.85,
                            });
                        }
                    }

                    // Check for new processes not in baseline
                    let state_read = state.read().await;
                    if !state_read.process_baseline.contains_key(&pid) {
                        let _ = sender.send(DefenseAlert {
                            timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                            severity: AlertSeverity::Medium,
                            source: AlertSource::ProcessMonitor,
                            description: format!("New process spawned: {} (PID: {})", name, pid),
                            indicators: vec![cmdline.clone()],
                            mitre_technique: Some("T1059".into()),
                            confidence: 0.6,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Monitor for FileMonitor {
    async fn start(&mut self, state: Arc<RwLock<DefenseState>>, sender: tokio::sync::mpsc::UnboundedSender<DefenseAlert>) {
        let name = self.name().to_string();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                interval.tick().await;
                if let Err(e) = Self::scan_files(&state, &sender).await {
                    log::error!("[{}] Scan error: {}", name, e);
                }
            }
        });
    }

    async fn stop(&mut self) {}

    fn name(&self) -> &str { "FileMonitor" }
}

impl FileMonitor {
    async fn scan_files(
        state: &Arc<RwLock<DefenseState>>,
        sender: &tokio::sync::mpsc::UnboundedSender<DefenseAlert>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Monitor critical system directories for changes
        let critical_paths = [
            "/etc/systemd/system/",
            "/etc/cron.d/",
            "/etc/crontab",
            "/etc/rc.local",
            "/root/.ssh/authorized_keys",
            "/home/*/.ssh/authorized_keys",
            "/tmp/",
            "/var/tmp/",
        ];

        for path in critical_paths {
            if path.contains("*") {
                continue; // Skip glob for simplicity
            }
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    let path_buf = entry.path();
                    if let Ok(metadata) = entry.metadata() {
                        let modified = metadata.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH)
                            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                        
                        let state_read = state.read().await;
                        if let Some(baseline) = state_read.file_baseline.get(path_buf.to_str().unwrap_or("")) {
                            if modified > baseline.modified {
                                let _ = sender.send(DefenseAlert {
                                    timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                                    severity: AlertSeverity::High,
                                    source: AlertSource::FileMonitor,
                                    description: format!("Critical file modified: {}", path_buf.display()),
                                    indicators: vec![path_buf.to_string_lossy().to_string()],
                                    mitre_technique: Some("T1543.002".into()),
                                    confidence: 0.8,
                                });
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Monitor for NetworkMonitor {
    async fn start(&mut self, state: Arc<RwLock<DefenseState>>, sender: tokio::sync::mpsc::UnboundedSender<DefenseAlert>) {
        let name = self.name().to_string();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                if let Err(e) = Self::scan_network(&state, &sender).await {
                    log::error!("[{}] Scan error: {}", name, e);
                }
            }
        });
    }

    async fn stop(&mut self) {}

    fn name(&self) -> &str { "NetworkMonitor" }
}

impl NetworkMonitor {
    async fn scan_network(
        state: &Arc<RwLock<DefenseState>>,
        sender: &tokio::sync::mpsc::UnboundedSender<DefenseAlert>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Check established connections
        if let Ok(output) = std::process::Command::new("ss").args(&["-tunap"]).output() {
            let output_str = String::from_utf8_lossy(&output.stdout);
            for line in output_str.lines().skip(1) {
                if line.contains("ESTAB") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 6 {
                        let local = parts[4];
                        let remote = parts[5];
                        
                        // Check for connections to suspicious ports or IPs
                        if remote.contains(":4444") || remote.contains(":1337") || remote.contains(":31337") {
                            let _ = sender.send(DefenseAlert {
                                timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                                severity: AlertSeverity::Critical,
                                source: AlertSource::NetworkMonitor,
                                description: format!("Connection to suspicious port: {} -> {}", local, remote),
                                indicators: vec![local.into(), remote.into()],
                                mitre_technique: Some("T1071.001".into()),
                                confidence: 0.9,
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Monitor for MemoryMonitor {
    async fn start(&mut self, state: Arc<RwLock<DefenseState>>, sender: tokio::sync::mpsc::UnboundedSender<DefenseAlert>) {
        let name = self.name().to_string();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                if let Err(e) = Self::scan_memory(&state, &sender).await {
                    log::error!("[{}] Scan error: {}", name, e);
                }
            }
        });
    }

    async fn stop(&mut self) {}

    fn name(&self) -> &str { "MemoryMonitor" }
}

impl MemoryMonitor {
    async fn scan_memory(
        _state: &Arc<RwLock<DefenseState>>,
        sender: &tokio::sync::mpsc::UnboundedSender<DefenseAlert>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Check for memory regions with unusual permissions (RWX)
        if let Ok(output) = std::process::Command::new("bash").args(&["-c", "cat /proc/*/maps 2>/dev/null | grep rwx"]).output() {
            if !output.stdout.is_empty() {
                let _ = sender.send(DefenseAlert {
                    timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                    severity: AlertSeverity::Critical,
                    source: AlertSource::MemoryMonitor,
                    description: "RWX memory region detected - possible shellcode injection".into(),
                    indicators: vec!["RWX memory mapping".into()],
                    mitre_technique: Some("T1055".into()),
                    confidence: 0.95,
                });
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Monitor for KernelMonitor {
    async fn start(&mut self, state: Arc<RwLock<DefenseState>>, sender: tokio::sync::mpsc::UnboundedSender<DefenseAlert>) {
        let name = self.name().to_string();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                interval.tick().await;
                if let Err(e) = Self::scan_kernel(&state, &sender).await {
                    log::error!("[{}] Scan error: {}", name, e);
                }
            }
        });
    }

    async fn stop(&mut self) {}

    fn name(&self) -> &str { "KernelMonitor" }
}

impl KernelMonitor {
    async fn scan_kernel(
        _state: &Arc<RwLock<DefenseState>>,
        sender: &tokio::sync::mpsc::UnboundedSender<DefenseAlert>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Check loaded kernel modules
        if let Ok(output) = std::process::Command::new("lsmod").output() {
            let output_str = String::from_utf8_lossy(&output.stdout);
            for line in output_str.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if !parts.is_empty() {
                    let module_name = parts[0];
                    // Check for suspicious modules
                    let suspicious = ["rootkit", "keylogger", "hide", "stealth", "bypass"];
                    for s in suspicious {
                        if module_name.to_lowercase().contains(s) {
                            let _ = sender.send(DefenseAlert {
                                timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                                severity: AlertSeverity::Critical,
                                source: AlertSource::KernelMonitor,
                                description: format!("Suspicious kernel module loaded: {}", module_name),
                                indicators: vec![module_name.into()],
                                mitre_technique: Some("T1014".into()),
                                confidence: 0.9,
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Monitor for BehavioralAnalyzer {
    async fn start(&mut self, state: Arc<RwLock<DefenseState>>, sender: tokio::sync::mpsc::UnboundedSender<DefenseAlert>) {
        let name = self.name().to_string();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                if let Err(e) = Self::analyze_behavior(&state, &sender).await {
                    log::error!("[{}] Analysis error: {}", name, e);
                }
            }
        });
    }

    async fn stop(&mut self) {}

    fn name(&self) -> &str { "BehavioralAnalyzer" }
}

impl BehavioralAnalyzer {
    async fn analyze_behavior(
        state: &Arc<RwLock<DefenseState>>,
        sender: &tokio::sync::mpsc::UnboundedSender<DefenseAlert>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let state_read = state.read().await;
        
        // Check for rapid process spawning (fork bomb or malware)
        let recent_processes = state_read.process_baseline.len();
        if recent_processes > 500 {
            let _ = sender.send(DefenseAlert {
                timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                severity: AlertSeverity::High,
                source: AlertSource::BehavioralAnalysis,
                description: format!("Unusually high process count: {}", recent_processes),
                indicators: vec!["process_count".into()],
                mitre_technique: Some("T1499".into()),
                confidence: 0.7,
            });
        }

        // Check for beaconing patterns (regular intervals)
        // This would analyze network connection timing
        // For now, just a placeholder
        
        Ok(())
    }
}

pub mod deception;
pub mod log_integrity;
pub mod cloud_quarantine;
pub mod binary_integrity;
// pub mod rule_compiler;
pub use deception::{DeceptionEngine, DeceptionConfig, DeceptionEvent, Bait, BaitPacks, ProcessInfo, BackendType, Severity as DeceptionSeverity};
pub use log_integrity::{LogIntegrityVerifier, LogIntegrityConfig, LogIntegrityEvent, LogIntegrityEventType, Severity as LogIntegritySeverity, LoggingBaseline};
pub use cloud_quarantine::{CloudQuarantineAnalyzer, CloudQuarantineConfig, CloudQuarantineEvent, CloudQuarantineEventType, Severity as CloudQuarantineSeverity, TelemetryRecord, CloudEndpoint};
pub use binary_integrity::{BinaryIntegrityMonitor, BinaryIntegrityConfig, BinaryIntegrityEvent, BinaryIntegrityEventType, Severity as BinaryIntegritySeverity, BinaryBaseline};
// pub use rule_compiler::{RuleCompiler, RuleCompilerConfig, DetectionRule, RuleFormat, RuleSeverity, SigmaRule, YaraRule, ElasticRule, SplunkRule};