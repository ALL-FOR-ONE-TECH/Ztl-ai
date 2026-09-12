//! Binary Integrity Monitor - Detects application replacement / binary planting
//!
//! Detects when legitimate binaries (kubectl, docker, ssh, aws, etc.) are replaced
//! by malicious wrappers via:
//! - Binary patching / overwrite
//! - memfd_create + execveat (in-memory execution)
//! - ptrace injection into running processes
//! - Symlink / hardlink manipulation
//! - LD_PRELOAD / library injection
//! - PATH hijacking
//! - Package manager verification failures
//! - Inode / mtime / size anomalies

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};

// ── Event Types ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryIntegrityEvent {
    pub timestamp: u64,
    pub event_type: BinaryIntegrityEventType,
    pub severity: Severity,
    pub binary_path: String,
    pub details: String,
    pub indicators: Vec<String>,
    pub mitre_technique: Option<String>,
    pub recommended_action: String,
    pub confidence: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BinaryIntegrityEventType {
    BinaryHashMismatch,
    BinaryInodeChange,
    BinaryMtimeAnomaly,
    BinarySizeAnomaly,
    BinarySignatureLoss,
    SymlinkReplacement,
    HardlinkAnomaly,
    PathHijack,
    LdPreloadInjection,
    LibraryInjection,
    MemfdExecution,
    PtraceAttachment,
    PackageManagerMismatch,
    CapabilitiesChange,
    SetuidChange,
    ExtendedAttributesChange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

// ── Binary Baseline ────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryBaseline {
    pub path: String,
    pub hash: String,
    pub size: u64,
    pub inode: u64,
    pub mtime: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub capabilities: Vec<String>,
    pub signatures: Vec<String>,
    pub linked_libraries: Vec<String>,
    pub symlink_target: Option<String>,
    pub hardlink_count: u64,
    pub extended_attrs: HashMap<String, String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub first_seen: u64,
    pub last_verified: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryIntegrityConfig {
    pub check_interval_secs: u64,
    pub monitor_paths: Vec<String>,
    pub critical_binaries: Vec<String>,
    pub package_managers: Vec<String>,
    pub check_hash: bool,
    pub check_inode: bool,
    pub check_mtime: bool,
    pub check_size: bool,
    pub check_signatures: bool,
    pub check_capabilities: bool,
    pub check_libraries: bool,
    pub check_symlinks: bool,
    pub check_hardlinks: bool,
    pub check_ld_preload: bool,
    pub check_capabilities_bits: bool,
    pub check_setuid: bool,
    pub check_extended_attrs: bool,
    pub check_package_manager: bool,
    pub check_memfd: bool,
    pub check_ptrace: bool,
    pub mtime_tolerance_secs: u64,
    pub size_tolerance_percent: f32,
    pub custom_binaries: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub verify_on_exec: bool,
    pub baseline_refresh_interval_hours: u64,
}

impl Default for BinaryIntegrityConfig {
    fn default() -> Self {
        Self {
            check_interval_secs: 60,
            monitor_paths: vec![
                "/usr/bin".into(),
                "/usr/sbin".into(),
                "/bin".into(),
                "/sbin".into(),
                "/usr/local/bin".into(),
                "/usr/local/sbin".into(),
                "/opt".into(),
            ],
            critical_binaries: vec![
                // Kubernetes / Container
                "kubectl".into(),
                "docker".into(),
                "containerd".into(),
                "crictl".into(),
                "helm".into(),
                "kubelet".into(),
                "kube-proxy".into(),
                "kube-apiserver".into(),
                // Cloud CLIs
                "aws".into(),
                "gcloud".into(),
                "az".into(),
                "oci".into(),
                "doctl".into(),
                // SSH / Remote Access
                "ssh".into(),
                "sshd".into(),
                "scp".into(),
                "sftp".into(),
                "ssh-keygen".into(),
                "ssh-agent".into(),
                // System Admin
                "systemctl".into(),
                "systemd".into(),
                "journalctl".into(),
                "crontab".into(),
                "at".into(),
                "sudo".into(),
                "su".into(),
                "doas".into(),
                "pkexec".into(),
                // Network
                "curl".into(),
                "wget".into(),
                "nc".into(),
                "nmap".into(),
                "ss".into(),
                "ip".into(),
                "iptables".into(),
                "nft".into(),
                // Package Managers
                "apt".into(),
                "apt-get".into(),
                "dpkg".into(),
                "rpm".into(),
                "yum".into(),
                "dnf".into(),
                "pacman".into(),
                "apk".into(),
                "zypper".into(),
                // Development
                "git".into(),
                "make".into(),
                "gcc".into(),
                "python3".into(),
                "python".into(),
                "node".into(),
                "npm".into(),
                "go".into(),
                "rustc".into(),
                "cargo".into(),
            ],
            package_managers: vec![
                "apt".into(),
                "rpm".into(),
                "dpkg".into(),
                "pacman".into(),
                "apk".into(),
            ],
            check_hash: true,
            check_inode: true,
            check_mtime: true,
            check_size: true,
            check_signatures: true,
            check_capabilities: true,
            check_libraries: true,
            check_symlinks: true,
            check_hardlinks: true,
            check_ld_preload: true,
            check_capabilities_bits: true,
            check_setuid: true,
            check_extended_attrs: true,
            check_package_manager: true,
            check_memfd: true,
            check_ptrace: true,
            mtime_tolerance_secs: 300,
            size_tolerance_percent: 5.0,
            custom_binaries: Vec::new(),
            excluded_paths: Vec::new(),
            verify_on_exec: false,
            baseline_refresh_interval_hours: 24,
        }
    }
}

// ── Binary Integrity Monitor ──────────────────────────────────────────

pub struct BinaryIntegrityMonitor {
    config: BinaryIntegrityConfig,
    baselines: Arc<Mutex<HashMap<String, BinaryBaseline>>>,
    events: Arc<Mutex<Vec<BinaryIntegrityEvent>>>,
    exec_cache: Arc<Mutex<HashMap<String, u64>>>, // path -> last exec time
}

impl BinaryIntegrityMonitor {
    pub fn new(config: BinaryIntegrityConfig) -> Self {
        Self {
            config,
            baselines: Arc::new(Mutex::new(HashMap::new())),
            events: Arc::new(Mutex::new(Vec::new())),
            exec_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Initialize baseline for all monitored binaries
    pub fn initialize_baseline(&mut self) -> Result<(), String> {
        let mut baselines = HashMap::new();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

        // Collect all binaries to monitor
        let mut all_binaries = self.config.critical_binaries.clone();
        all_binaries.extend(self.config.custom_binaries.clone());

        // Also scan monitor paths
        for path in &self.config.monitor_paths {
            if let Ok(entries) = Self::scan_directory(path) {
                all_binaries.extend(entries);
            }
        }

        // Deduplicate
        let mut unique = HashSet::new();
        all_binaries.retain(|b| unique.insert(b.clone()));

        // Baseline each binary
        for binary_name in all_binaries {
            if self.config.excluded_paths.iter().any(|e| binary_name.contains(e)) {
                continue;
            }

            if let Some(path) = Self::find_binary(&binary_name) {
                if let Ok(baseline) = self.create_baseline(&path) {
                    baselines.insert(path.clone(), baseline);
                }
            }
        }

        let mut baselines_lock = self.baselines.lock().unwrap();
        *baselines_lock = baselines;
        Ok(())
    }

    /// Create baseline for a single binary
    fn create_baseline(&self, path: &str) -> Result<BinaryBaseline, String> {
        let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
        
        let hash = self.compute_hash(path)?;
        let signatures = self.get_binary_signatures(path);
        let libraries = self.get_linked_libraries(path)?;
        let capabilities = self.get_capabilities(path)?;
        let symlink_target = if fs::read_link(path).is_ok() {
            Some(fs::read_link(path).unwrap().to_string_lossy().into_owned())
        } else {
            None
        };
        let extended_attrs = self.get_extended_attrs(path)?;
        let (package_name, package_version) = self.get_package_info(path)?;

        Ok(BinaryBaseline {
            path: path.into(),
            hash,
            size: metadata.len(),
            inode: metadata.ino(),
            mtime: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH).duration_since(UNIX_EPOCH).unwrap().as_secs(),
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            capabilities,
            signatures,
            linked_libraries: libraries,
            symlink_target,
            hardlink_count: metadata.nlink(),
            extended_attrs,
            package_name,
            package_version,
            first_seen: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
            last_verified: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
        })
    }

    /// Run integrity checks
    pub fn verify(&mut self) -> Vec<BinaryIntegrityEvent> {
        let mut new_events = Vec::new();
        let baselines = self.baselines.lock().unwrap().clone();

        for (path, baseline) in baselines {
            if !Path::new(&path).exists() {
                new_events.push(BinaryIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: BinaryIntegrityEventType::BinaryHashMismatch,
                    severity: Severity::Critical,
                    binary_path: path.clone(),
                    details: format!("Critical binary missing: {}", path),
                    indicators: vec!["missing".into()],
                    mitre_technique: Some("T1036.005".into()),
                    recommended_action: "Binary deleted - possible removal or replacement".into(),
                    confidence: 0.95,
                });
                continue;
            }

            new_events.extend(self.check_binary(&baseline));
        }

        // Check for PATH hijacking
        new_events.extend(self.check_path_hijacking());

        // Check LD_PRELOAD
        if self.config.check_ld_preload {
            new_events.extend(self.check_ld_preload());
        }

        // Check for memfd execution
        if self.config.check_memfd {
            new_events.extend(self.check_memfd_execution());
        }

        // Check for ptrace attachment
        if self.config.check_ptrace {
            new_events.extend(self.check_ptrace_attachment());
        }

        // Store events
        let mut events = self.events.lock().unwrap();
        events.extend(new_events.clone());

        // Trim old events
        if events.len() > 10000 {
            let drain_count = events.len() - 5000;
            events.drain(0..drain_count);
        }

        new_events
    }

    /// Check a single binary against its baseline
    fn check_binary(&self, baseline: &BinaryBaseline) -> Vec<BinaryIntegrityEvent> {
        let mut events = Vec::new();
        let path = &baseline.path;

        let metadata = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return events,
        };

        // Hash check
        if self.config.check_hash {
            if let Ok(current_hash) = self.compute_hash(path) {
                if current_hash != baseline.hash {
                    events.push(BinaryIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: BinaryIntegrityEventType::BinaryHashMismatch,
                        severity: Severity::Critical,
                        binary_path: path.into(),
                        details: format!("Binary hash mismatch: {} (baseline: {}, current: {})", path, baseline.hash, current_hash),
                        indicators: vec![baseline.hash.clone(), current_hash],
                        mitre_technique: Some("T1036.005".into()),
                        recommended_action: "Binary replaced - investigate immediately".into(),
                        confidence: 0.95,
                    });
                }
            }
        }

        // Inode check
        if self.config.check_inode && metadata.ino() != baseline.inode {
            events.push(BinaryIntegrityEvent {
                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                event_type: BinaryIntegrityEventType::BinaryInodeChange,
                severity: Severity::High,
                binary_path: path.into(),
                details: format!("Binary inode changed: {} (baseline: {}, current: {})", path, baseline.inode, metadata.ino()),
                indicators: vec![baseline.inode.to_string(), metadata.ino().to_string()],
                mitre_technique: Some("T1036.005".into()),
                recommended_action: "Binary replaced in-place - investigate package manager or manual replacement".into(),
                confidence: 0.9,
            });
        }

        // Mtime check
        if self.config.check_mtime {
            let current_mtime = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH).duration_since(UNIX_EPOCH).unwrap().as_secs();
            if current_mtime > baseline.mtime + self.config.mtime_tolerance_secs {
                events.push(BinaryIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: BinaryIntegrityEventType::BinaryMtimeAnomaly,
                    severity: Severity::Medium,
                    binary_path: path.into(),
                    details: format!("Binary mtime changed unexpectedly: {} (baseline: {}, current: {})", path, baseline.mtime, current_mtime),
                    indicators: vec![baseline.mtime.to_string(), current_mtime.to_string()],
                    mitre_technique: Some("T1036.005".into()),
                    recommended_action: "Verify change was via package manager".into(),
                    confidence: 0.7,
                });
            }
        }

        // Size check
        if self.config.check_size {
            let size_diff_percent = ((metadata.len() as f32 - baseline.size as f32).abs() / baseline.size as f32) * 100.0;
            if size_diff_percent > self.config.size_tolerance_percent {
                events.push(BinaryIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: BinaryIntegrityEventType::BinarySizeAnomaly,
                    severity: Severity::High,
                    binary_path: path.into(),
                    details: format!("Binary size anomaly: {} (baseline: {} bytes, current: {} bytes, diff: {:.1}%)", path, baseline.size, metadata.len(), size_diff_percent),
                    indicators: vec![baseline.size.to_string(), metadata.len().to_string(), format!("{:.1}%", size_diff_percent)],
                    mitre_technique: Some("T1036.005".into()),
                    recommended_action: "Binary size changed significantly - possible wrapper injection".into(),
                    confidence: 0.85,
                });
            }
        }

        // Signature check
        if self.config.check_signatures {
            let current_sigs = self.get_binary_signatures(path);
            let lost_sigs: Vec<String> = baseline.signatures.iter()
                .filter(|s| !current_sigs.contains(s))
                .cloned()
                .collect();
            if !lost_sigs.is_empty() {
                events.push(BinaryIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: BinaryIntegrityEventType::BinarySignatureLoss,
                    severity: Severity::High,
                    binary_path: path.into(),
                    details: format!("Binary lost signatures: {} ({})", path, lost_sigs.join(", ")),
                    indicators: lost_sigs,
                    mitre_technique: Some("T1553.002".into()),
                    recommended_action: "Binary lost valid signatures - possible tampering".into(),
                    confidence: 0.9,
                });
            }
        }

        // Capabilities check
        if self.config.check_capabilities {
            let current_caps = self.get_capabilities(path).unwrap_or_default();
            let lost_caps: Vec<String> = baseline.capabilities.iter()
                .filter(|c| !current_caps.contains(c))
                .cloned()
                .collect();
            let gained_caps: Vec<String> = current_caps.iter()
                .filter(|c| !baseline.capabilities.contains(c))
                .cloned()
                .collect();
            if !lost_caps.is_empty() || !gained_caps.is_empty() {
                events.push(BinaryIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: BinaryIntegrityEventType::CapabilitiesChange,
                    severity: Severity::High,
                    binary_path: path.into(),
                    details: format!("Binary capabilities changed: {} (lost: {:?}, gained: {:?})", path, lost_caps, gained_caps),
                    indicators: lost_caps.iter().chain(gained_caps.iter()).cloned().collect(),
                    mitre_technique: Some("T1548.003".into()),
                    recommended_action: "Binary capabilities modified - possible privilege escalation setup".into(),
                    confidence: 0.85,
                });
            }
        }

        // Library injection check
        if self.config.check_libraries {
            let current_libs = self.get_linked_libraries(path).unwrap_or_default();
            let unexpected_libs: Vec<String> = current_libs.iter()
                .filter(|l| !baseline.linked_libraries.contains(l))
                .cloned()
                .collect();
            if !unexpected_libs.is_empty() {
                events.push(BinaryIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: BinaryIntegrityEventType::LibraryInjection,
                    severity: Severity::High,
                    binary_path: path.into(),
                    details: format!("Binary loaded unexpected libraries: {} ({})", path, unexpected_libs.join(", ")),
                    indicators: unexpected_libs,
                    mitre_technique: Some("T1574.001".into()),
                    recommended_action: "Unexpected libraries loaded - possible LD_PRELOAD or library injection".into(),
                    confidence: 0.8,
                });
            }
        }

        // Symlink check
        if self.config.check_symlinks {
            if let Ok(target) = fs::read_link(path) {
                let target_str = target.to_string_lossy().into_owned();
                if baseline.symlink_target.as_ref() != Some(&target_str) {
                    events.push(BinaryIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: BinaryIntegrityEventType::SymlinkReplacement,
                        severity: Severity::High,
                        binary_path: path.into(),
                        details: format!("Symlink target changed: {} -> {} (was: {:?})", path, target_str, baseline.symlink_target),
                        indicators: vec![target_str, baseline.symlink_target.clone().unwrap_or_default()],
                        mitre_technique: Some("T1036.005".into()),
                        recommended_action: "Symlink target changed - possible binary redirection".into(),
                        confidence: 0.9,
                    });
                }
            }
        }

        // Hardlink count check
        if self.config.check_hardlinks && metadata.nlink() != baseline.hardlink_count {
            events.push(BinaryIntegrityEvent {
                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                event_type: BinaryIntegrityEventType::HardlinkAnomaly,
                severity: Severity::Medium,
                binary_path: path.into(),
                details: format!("Hardlink count changed: {} (baseline: {}, current: {})", path, baseline.hardlink_count, metadata.nlink()),
                indicators: vec![baseline.hardlink_count.to_string(), metadata.nlink().to_string()],
                mitre_technique: Some("T1036.005".into()),
                recommended_action: "Hardlink count changed - possible binary manipulation".into(),
                confidence: 0.7,
            });
        }

        // Capabilities bits check
        if self.config.check_capabilities_bits {
            let current_mode = metadata.mode();
            if current_mode != baseline.mode {
                events.push(BinaryIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: BinaryIntegrityEventType::CapabilitiesChange,
                    severity: Severity::High,
                    binary_path: path.into(),
                    details: format!("Binary mode/capabilities bits changed: {} (baseline: {:o}, current: {:o})", path, baseline.mode, current_mode),
                    indicators: vec![format!("{:o}", baseline.mode), format!("{:o}", current_mode)],
                    mitre_technique: Some("T1548.003".into()),
                    recommended_action: "Binary permissions/capabilities modified".into(),
                    confidence: 0.8,
                });
            }
        }

        // Setuid check
        if self.config.check_setuid {
            let current_mode = metadata.mode();
            let was_setuid = (baseline.mode & 0o4000) != 0;
            let is_setuid = (current_mode & 0o4000) != 0;
            if was_setuid != is_setuid {
                events.push(BinaryIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: BinaryIntegrityEventType::SetuidChange,
                    severity: if is_setuid { Severity::Critical } else { Severity::High },
                    binary_path: path.into(),
                    details: format!("Binary setuid bit changed: {} (was: {}, now: {})", path, was_setuid, is_setuid),
                    indicators: vec![was_setuid.to_string(), is_setuid.to_string()],
                    mitre_technique: Some("T1548.001".into()),
                    recommended_action: if is_setuid { "Binary gained setuid - possible privilege escalation" } else { "Binary lost setuid - functionality may be broken" }.into(),
                    confidence: 0.9,
                });
            }
        }

        // Extended attributes check
        if self.config.check_extended_attrs {
            let current_attrs = self.get_extended_attrs(path).unwrap_or_default();
            for (key, base_val) in &baseline.extended_attrs {
                if current_attrs.get(key) != Some(base_val) {
                    events.push(BinaryIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: BinaryIntegrityEventType::ExtendedAttributesChange,
                        severity: Severity::Medium,
                        binary_path: path.into(),
                        details: format!("Extended attribute changed: {} (key: {}, baseline: {}, current: {})", path, key, base_val, current_attrs.get(key).unwrap_or(&"missing".into())),
                        indicators: vec![key.clone(), base_val.clone(), current_attrs.get(key).unwrap_or(&"missing".into()).clone()],
                        mitre_technique: Some("T1036.005".into()),
                        recommended_action: "Extended attributes modified - possible tampering marker".into(),
                        confidence: 0.75,
                    });
                }
            }
        }

        // Package manager verification
        if self.config.check_package_manager {
            if let (Some(pkg_name), Some(pkg_version)) = (&baseline.package_name, &baseline.package_version) {
                if let Ok((current_name_opt, current_version_opt)) = self.get_package_info(path) {
                    let current_name = current_name_opt.unwrap_or_default();
                    let current_version = current_version_opt.unwrap_or_default();
                    if current_name != *pkg_name || current_version != *pkg_version {
                        events.push(BinaryIntegrityEvent {
                            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                            event_type: BinaryIntegrityEventType::PackageManagerMismatch,
                            severity: Severity::High,
                            binary_path: path.into(),
                            details: format!("Package mismatch: {} (baseline: {} {}, current: {} {})", path, pkg_name, pkg_version, current_name, current_version),
                            indicators: vec![pkg_name.clone(), pkg_version.clone(), current_name.clone(), current_version.clone()],
                            mitre_technique: Some("T1036.005".into()),
                            recommended_action: "Binary not from expected package - possible manual replacement".into(),
                            confidence: 0.9,
                        });
                    }
                }
            }
        }

        // Extended attributes new keys
        if self.config.check_extended_attrs {
            let current_attrs = self.get_extended_attrs(path).unwrap_or_default();
            for key in current_attrs.keys() {
                if !baseline.extended_attrs.contains_key(key) {
                    events.push(BinaryIntegrityEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: BinaryIntegrityEventType::ExtendedAttributesChange,
                        severity: Severity::Low,
                        binary_path: path.into(),
                        details: format!("New extended attribute on binary: {} (key: {})", path, key),
                        indicators: vec![key.clone()],
                        mitre_technique: Some("T1036.005".into()),
                        recommended_action: "New extended attribute - possible tampering marker".into(),
                        confidence: 0.6,
                    });
                }
            }
        }

        events
    }

    // ── PATH Hijacking Check ───────────────────────────────────────────

    fn check_path_hijacking(&self) -> Vec<BinaryIntegrityEvent> {
        let mut events = Vec::new();
        let path_env = std::env::var("PATH").unwrap_or_default();
        let paths: Vec<&str> = path_env.split(':').collect();

        for critical in &self.config.critical_binaries {
            // Find all instances in PATH
            let mut found = Vec::new();
            for dir in &paths {
                let full = Path::new(dir).join(critical);
                if full.exists() {
                    if let Ok(hash) = self.compute_hash(full.to_str().unwrap_or("")) {
                        found.push((dir.to_string(), hash));
                    }
                }
            }

            if found.len() > 1 {
                // Multiple versions in PATH - potential hijack
                let first_hash = &found[0].1;
                for (dir, hash) in &found[1..] {
                    if hash != first_hash {
                        events.push(BinaryIntegrityEvent {
                            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                            event_type: BinaryIntegrityEventType::PathHijack,
                            severity: Severity::Critical,
                            binary_path: critical.clone(),
                            details: format!("PATH hijack: {} found in multiple locations with different hashes ({} vs {})", critical, found[0].0, dir),
                            indicators: vec![critical.clone(), found[0].0.clone(), dir.clone(), first_hash.clone(), hash.clone()],
                            mitre_technique: Some("T1574.007".into()),
                            recommended_action: "PATH hijacking detected - earlier PATH entry shadows legitimate binary".into(),
                            confidence: 0.95,
                        });
                    }
                }
            }
        }
        events
    }

    // ── LD_PRELOAD Check ───────────────────────────────────────────────

    fn check_ld_preload(&self) -> Vec<BinaryIntegrityEvent> {
        let mut events = Vec::new();

        // Check environment
        if let Ok(ld_preload) = std::env::var("LD_PRELOAD") {
            events.push(BinaryIntegrityEvent {
                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                event_type: BinaryIntegrityEventType::LdPreloadInjection,
                severity: Severity::Critical,
                binary_path: "environment".into(),
                details: format!("LD_PRELOAD set: {}", ld_preload),
                indicators: vec![ld_preload],
                mitre_technique: Some("T1574.006".into()),
                recommended_action: "LD_PRELOAD injection detected - library injection active".into(),
                confidence: 0.95,
            });
        }

        // Check /etc/ld.so.preload
        if let Ok(content) = fs::read_to_string("/etc/ld.so.preload") {
            if !content.trim().is_empty() {
                events.push(BinaryIntegrityEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: BinaryIntegrityEventType::LdPreloadInjection,
                    severity: Severity::Critical,
                    binary_path: "/etc/ld.so.preload".into(),
                    details: format!("/etc/ld.so.preload contains: {}", content.trim()),
                    indicators: vec![content.trim().to_string()],
                    mitre_technique: Some("T1574.006".into()),
                    recommended_action: "System-wide LD_PRELOAD injection via /etc/ld.so.preload".into(),
                    confidence: 0.95,
                });
            }
        }

        events
    }

    // ── memfd Execution Detection ──────────────────────────────────────

    fn check_memfd_execution(&self) -> Vec<BinaryIntegrityEvent> {
        let mut events = Vec::new();

        // Check /proc/*/fd/ for memfd
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
                    let fd_path = format!("/proc/{}/fd", pid);
                    if let Ok(fd_entries) = fs::read_dir(fd_path) {
                        for fd_entry in fd_entries.flatten() {
                            if let Ok(target) = fs::read_link(fd_entry.path()) {
                                let target_str = target.to_string_lossy();
                                if target_str.contains("memfd:") || target_str.contains("/memfd:") {
                                    events.push(BinaryIntegrityEvent {
                                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                                        event_type: BinaryIntegrityEventType::MemfdExecution,
                                        severity: Severity::Critical,
                                        binary_path: format!("/proc/{}/fd/{}", pid, fd_entry.file_name().to_string_lossy()),
                                        details: format!("Process {} has memfd file descriptor: {}", pid, target_str),
                                        indicators: vec![pid.to_string(), target_str.to_string()],
                                        mitre_technique: Some("T1055.013".into()),
                                        recommended_action: "memfd_create execution detected - in-memory binary execution".into(),
                                        confidence: 0.9,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        // Check for execveat with AT_EMPTY_PATH (memfd execution)
        // This would require kernel audit or eBPF - placeholder for now

        events
    }

    // ── Ptrace Attachment Detection ────────────────────────────────────

    fn check_ptrace_attachment(&self) -> Vec<BinaryIntegrityEvent> {
        let mut events = Vec::new();

        // Check for processes being traced
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
                    let status_path = format!("/proc/{}/status", pid);
                    if let Ok(content) = fs::read_to_string(&status_path) {
                        for line in content.lines() {
                            if line.starts_with("TracerPid:") {
                                let tracer_pid = line.split_whitespace().nth(1).unwrap_or("0").parse::<u32>().unwrap_or(0);
                                if tracer_pid != 0 {
                                    // Get tracer info
                                    let tracer_comm = fs::read_to_string(format!("/proc/{}/comm", tracer_pid))
                                        .unwrap_or_default()
                                        .trim()
                                        .to_string();
                                    
                                    events.push(BinaryIntegrityEvent {
                                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                                        event_type: BinaryIntegrityEventType::PtraceAttachment,
                                        severity: Severity::Critical,
                                        binary_path: format!("/proc/{}", pid),
                                        details: format!("Process {} being traced by PID {} ({})", pid, tracer_pid, tracer_comm),
                                        indicators: vec![pid.to_string(), tracer_pid.to_string(), tracer_comm],
                                        mitre_technique: Some("T1055.008".into()),
                                        recommended_action: "Ptrace attachment detected - possible debugger or injection".into(),
                                        confidence: 0.9,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        events
    }

    // ── Helpers ────────────────────────────────────────────────────────

    fn scan_directory(dir: &str) -> Result<Vec<String>, String> {
        let mut binaries = Vec::new();
        let mut stack = vec![PathBuf::from(dir)];

        while let Some(current) = stack.pop() {
            if let Ok(entries) = fs::read_dir(&current) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        // Skip mount points and virtual filesystems
                        if !Self::is_virtual_fs(&path) {
                            stack.push(path);
                        }
                    } else if path.is_file() {
                        let metadata = fs::metadata(&path).ok();
                        if let Some(m) = metadata {
                            if m.mode() & 0o111 != 0 { // Executable
                                binaries.push(path.to_string_lossy().into_owned());
                            }
                        }
                    }
                }
            }
        }
        Ok(binaries)
    }

    fn is_virtual_fs(path: &Path) -> bool {
        let virtual_paths = ["/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/run"];
        for vp in &virtual_paths {
            if path.starts_with(vp) {
                return true;
            }
        }
        false
    }

    fn find_binary(name: &str) -> Option<String> {
        // Check PATH
        if let Ok(path_env) = std::env::var("PATH") {
            for dir in path_env.split(':') {
                let full = Path::new(dir).join(name);
                if full.exists() && full.is_file() {
                    let metadata = fs::metadata(&full).ok()?;
                    if metadata.mode() & 0o111 != 0 {
                        return Some(full.to_string_lossy().into_owned());
                    }
                }
            }
        }
        // Check common locations
        for dir in &["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin"] {
            let full = Path::new(dir).join(name);
            if full.exists() {
                return Some(full.to_string_lossy().into_owned());
            }
        }
        None
    }

    fn compute_hash(&self, path: &str) -> Result<String, String> {
        let content = fs::read(path).map_err(|e| e.to_string())?;
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        content.hash(&mut hasher);
        Ok(format!("{:x}", hasher.finish()))
    }

    fn get_binary_signatures(&self, path: &str) -> Vec<String> {
        let mut sigs = Vec::new();

        // GPG
        if let Ok(output) = Command::new("gpg").args(&["--verify", path]).output() {
            if output.status.success() { sigs.push("GPG".into()); }
        }

        // RPM
        if let Ok(output) = Command::new("rpm").args(&["-K", path]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.contains("OK") { sigs.push("RPM".into()); }
        }

        // DEB
        if let Ok(output) = Command::new("dpkg-sig").args(&["--verify", path]).output() {
            if output.status.success() { sigs.push("DEB".into()); }
        }

        // Windows Authenticode
        #[cfg(target_os = "windows")]
        {
            if let Ok(output) = Command::new("powershell").args(&["-Command", &format!("Get-AuthenticodeSignature '{}'", path)]).output() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if stdout.contains("Valid") { sigs.push("Authenticode".into()); }
            }
        }

        sigs
    }

    fn get_linked_libraries(&self, path: &str) -> Result<Vec<String>, String> {
        let output = Command::new("ldd").arg(path).output().map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut libs = Vec::new();
        for line in stdout.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[1] == "=>" {
                libs.push(parts[2].to_string());
            }
        }
        Ok(libs)
    }

    fn get_capabilities(&self, path: &str) -> Result<Vec<String>, String> {
        let output = Command::new("getcap").arg(path).output().map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut caps = Vec::new();
        for line in stdout.lines() {
            if line.contains("=") {
                caps.push(line.trim().to_string());
            }
        }
        Ok(caps)
    }

    fn get_extended_attrs(&self, path: &str) -> Result<HashMap<String, String>, String> {
        let mut attrs = HashMap::new();
        // Use xattr command or libattr
        if let Ok(output) = Command::new("getfattr").args(&["-d", path]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if line.contains("=") {
                    let parts: Vec<&str> = line.splitn(2, '=').collect();
                    if parts.len() == 2 {
                        attrs.insert(parts[0].trim().to_string(), parts[1].trim().trim_matches('"').to_string());
                    }
                }
            }
        }
        Ok(attrs)
    }

    fn get_package_info(&self, path: &str) -> Result<(Option<String>, Option<String>), String> {
        // Try rpm
        if let Ok(output) = Command::new("rpm").args(&["-qf", path]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !stdout.contains("not owned") && !stdout.is_empty() {
                return Ok((Some(stdout.clone()), None));
            }
        }

        // Try dpkg
        if let Ok(output) = Command::new("dpkg").args(&["-S", path]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !stdout.is_empty() {
                let pkg = stdout.split(':').next().unwrap_or("").to_string();
                return Ok((Some(pkg), None));
            }
        }

        // Try pacman
        if let Ok(output) = Command::new("pacman").args(&["-Qo", path]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !stdout.is_empty() {
                return Ok((Some(stdout), None));
            }
        }

        Ok((None, None))
    }

    // ── Public API ─────────────────────────────────────────────────────

    pub fn get_events(&self) -> Vec<BinaryIntegrityEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn clear_events(&mut self) {
        self.events.lock().unwrap().clear();
    }

    pub fn get_baselines(&self) -> HashMap<String, BinaryBaseline> {
        self.baselines.lock().unwrap().clone()
    }

    pub fn generate_report(&self) -> String {
        let events = self.events.lock().unwrap();
        let baselines = self.baselines.lock().unwrap();

        let mut report = String::new();
        report.push_str("=== Binary Integrity Report ===\n");
        report.push_str(&format!("Monitored binaries: {}\n", baselines.len()));
        report.push_str(&format!("Total events: {}\n\n", events.len()));

        let mut by_type: HashMap<String, usize> = HashMap::new();
        let mut by_severity: HashMap<String, usize> = HashMap::new();

        for event in events.iter() {
            *by_type.entry(format!("{:?}", event.event_type)).or_insert(0) += 1;
            *by_severity.entry(format!("{:?}", event.severity)).or_insert(0) += 1;
        }

        report.push_str("By Event Type:\n");
        for (k, v) in by_type { report.push_str(&format!("  {}: {}\n", k, v)); }

        report.push_str("\nBy Severity:\n");
        for (k, v) in by_severity { report.push_str(&format!("  {}: {}\n", k, v)); }

        report.push_str("\nRecent Events:\n");
        for event in events.iter().rev().take(20) {
            report.push_str(&format!(
                "  [{}] {:?} [{:?}] {} (conf: {:.0}%)\n",
                event.timestamp,
                event.event_type,
                event.severity,
                event.details,
                event.confidence * 100.0
            ));
        }

        report
    }
}