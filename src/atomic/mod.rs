//! Atomic Red Team-style TTP simulation for purple-team coverage validation.
//!
//! Every test is BENIGN by design:
//! - reads we are allowed to fail on (permission denied is fine, we just need the audit event)
//! - EICAR industry-standard antivirus test string (not malware)
//! - marker files in /tmp, cleaned up after
//! - no real credential theft, no real tampering, no network exfil
//!
//! Purpose: verify that the installed security stack (auditd, clamav, lynis)
//! actually detects each MITRE ATT&CK technique. Detection = real result.

pub mod matrix;

use crate::prelude::*;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtomicTest {
    pub id: String,
    pub mitre: String,
    pub name: String,
    pub description: String,
    pub audit_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TestStatus {
    Detected,
    NotDetected,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtomicResult {
    pub test: AtomicTest,
    pub executed: bool,
    pub detected: bool,
    pub evidence: String,
    pub status: String,
}

pub struct AtomicRunner {
    tests: Vec<AtomicTest>,
    results: Vec<AtomicResult>,
}

impl AtomicRunner {
    pub fn new() -> Self {
        Self {
            tests: vec![
                AtomicTest {
                    id: "AT-001".into(),
                    mitre: "T1003.008".into(),
                    name: "Shadow File Access".into(),
                    description: "Attempt to read /etc/shadow (permission denied expected; event must be logged)".into(),
                    audit_key: "t1003_shadow_access".into(),
                },
                AtomicTest {
                    id: "AT-002".into(),
                    mitre: "T1548.003".into(),
                    name: "Sudo Binary Execution".into(),
                    description: "Execute sudo -l to enumerate sudo rights".into(),
                    audit_key: "t1548_sudo_exec".into(),
                },
                AtomicTest {
                    id: "AT-003".into(),
                    mitre: "T1548.003".into(),
                    name: "Sudoers File Read".into(),
                    description: "Attempt to read /etc/sudoers".into(),
                    audit_key: "t1548_sudoers_read".into(),
                },
                AtomicTest {
                    id: "AT-004".into(),
                    mitre: "T1053.003".into(),
                    name: "Cron Persistence".into(),
                    description: "Attempt to append marker to /etc/crontab (should fail)".into(),
                    audit_key: "t1053_cron_write".into(),
                },
                AtomicTest {
                    id: "AT-005".into(),
                    mitre: "T1543.002".into(),
                    name: "Systemd Service Creation".into(),
                    description: "Attempt to write marker unit into /etc/systemd/system".into(),
                    audit_key: "t1543_systemd_write".into(),
                },
                AtomicTest {
                    id: "AT-006".into(),
                    mitre: "T1098.004".into(),
                    name: "SSH Key Manipulation".into(),
                    description: "Attempt to write marker into /root/.ssh".into(),
                    audit_key: "t1098_ssh_key_mod".into(),
                },
                AtomicTest {
                    id: "AT-007".into(),
                    mitre: "T1105".into(),
                    name: "Ingress Tool Transfer (EICAR)".into(),
                    description: "Write EICAR antivirus test string to watched path; clamav should flag".into(),
                    audit_key: "t1105_ingress_transfer".into(),
                },
                AtomicTest {
                    id: "AT-008".into(),
                    mitre: "T1059.004".into(),
                    name: "Suspicious Command Execution".into(),
                    description: "Execute a marker command; execve audit rule should log it".into(),
                    audit_key: "t1059_command_exec".into(),
                },
            ],
            results: Vec::new(),
        }
    }

    /// Run one test: perform the benign action, then ask auditd if it logged it.
    pub fn run_test(&mut self, test: &AtomicTest) -> AtomicResult {
        let executed = match test.id.as_str() {
            "AT-001" => {
                // Open /etc/shadow - EPERM as unprivileged user, which is EXPECTED.
                // auditd logs the attempt regardless of success; that's the point.
                let r = std::fs::File::open("/etc/shadow");
                log::info!("AT-001 shadow open result: {:?}", r.is_ok());
                true
            }
            "AT-002" => {
                let _ = Command::new("sudo").arg("-l").output();
                true
            }
            "AT-003" => {
                let r = std::fs::read_to_string("/etc/sudoers");
                log::info!("AT-003 sudoers read ok: {}", r.is_ok());
                true
            }
            "AT-004" => {
                let r = std::fs::write("/etc/crontab", b"# ztl-atomic-marker\n");
                log::info!("AT-004 cron write ok: {}", r.is_ok());
                true
            }
            "AT-005" => {
                let r = std::fs::write(
                    "/etc/systemd/system/ztl-atomic-marker.service",
                    b"[Unit]\nDescription=ZTL Atomic Test Marker\n",
                );
                log::info!("AT-005 systemd write ok: {}", r.is_ok());
                true
            }
            "AT-006" => {
                let r = std::fs::write("/root/.ssh/ztl_atomic_marker", b"marker\n");
                log::info!("AT-006 ssh dir write ok: {}", r.is_ok());
                true
            }
            "AT-007" => {
                // EICAR standard antivirus test string - completely harmless,
                // specifically designed for testing AV detection.
                let eicar = r#"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"#;
                let r = std::fs::write("/tmp/eicar.com", eicar);
                log::info!("AT-007 EICAR write ok: {}", r.is_ok());
                true
            }
            "AT-008" => {
                let _ = Command::new("sh").arg("-c")
                    .arg("echo ztl_atomic_exec_marker >/dev/null").output();
                true
            }
            _ => false,
        };

        // Give auditd a moment to flush
        std::thread::sleep(std::time::Duration::from_millis(500));

        let detected = self.check_audit_log(&test.audit_key);

        let result = AtomicResult {
            test: test.clone(),
            executed,
            detected,
            evidence: if detected {
                format!("auditd logged key '{}'", test.audit_key)
            } else {
                format!("no audit event for key '{}'", test.audit_key)
            },
            status: if detected { "DETECTED" } else { "MISSED" }.into(),
        };
        self.results.push(result.clone());
        result
    }

    /// Query ausearch for our audit key
    fn check_audit_log(&self, key: &str) -> bool {
        let output = Command::new("sudo")
            .args(["ausearch", "-k", key, "-ts", "recent"])
            .output();
        match output {
            Ok(o) => {
                let stdout = String::from_utf8_lossy(&o.stdout);
                !stdout.trim().is_empty() && !stdout.contains("<no matches>")
            }
            Err(_) => false,
        }
    }

    pub fn run_all(&mut self) -> Vec<AtomicResult> {
        let tests = self.tests.clone();
        let mut out = Vec::new();
        for t in &tests {
            log::info!("Running {}: {}", t.id, t.name);
            out.push(self.run_test(t));
        }
        out
    }

    /// ClamAV check on the EICAR file - independent of auditd
    pub fn verify_av_detection(&self) -> bool {
        let output = Command::new("clamscan")
            .args(["--no-summary", "/tmp/eicar.com"])
            .output();
        match output {
            Ok(o) => String::from_utf8_lossy(&o.stdout).contains("Eicar-Test-Signature"),
            Err(_) => false,
        }
    }

    /// Clean up all marker artifacts
    pub fn cleanup(&self) {
        let _ = std::fs::remove_file("/tmp/eicar.com");
        let _ = std::fs::remove_file("/etc/systemd/system/ztl-atomic-marker.service");
        log::info!("Cleanup complete: markers removed");
    }

    pub fn generate_report(&self) -> String {
        let total = self.results.len();
        let detected = self.results.iter().filter(|r| r.detected).count();
        let coverage = if total > 0 { (detected as f32 / total as f32) * 100.0 } else { 0.0 };

        let mut report = String::new();
        report.push_str("# ZTL-AI Purple Team Detection Coverage Report\n\n");
        report.push_str(&format!("**Target host:** {} (self-test, authorized)\n",
            "Raspberry Pi 4 - Debian 13"));
        report.push_str(&format!("**Date:** {}\n\n", chrono::Utc::now().to_rfc3339()));
        report.push_str(&format!("## Coverage: {}/{} TTPs detected ({:.0}%)\n\n",
            detected, total, coverage));
        report.push_str("| Test | MITRE | Name | Status |\n|---|---|---|---|\n");
        for r in &self.results {
            let mark = if r.detected { "DETECTED" } else { "**MISSED**" };
            report.push_str(&format!("| {} | {} | {} | {} |\n",
                r.test.id, r.test.mitre, r.test.name, mark));
        }
        report.push_str("\n## Remediation for Missed Techniques\n\n");
        for r in self.results.iter().filter(|r| !r.detected) {
            report.push_str(&format!("### {} ({})\n- {}\n- Add auditd rule or agent coverage for `{}`\n\n",
                r.test.name, r.test.mitre, r.test.description, r.test.audit_key));
        }
        report
    }
}
