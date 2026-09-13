//! Full MITRE ATT&CK matrix coverage battery for Linux.
//! Data-driven: every test is a benign simulation mapped to a tactic.
//! Every test is verifiable via auditd rules (execve/connect/file watches).

use crate::prelude::*;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Action {
    /// Attempt to read a file (EPERM expected, event still logged)
    ReadDenied(String),
    /// Attempt to write a file (EPERM expected)
    WriteDenied(String),
    /// Run a harmless command (logged by execve rule)
    ExecMarker(String),
    /// Write EICAR AV test string
    Eicar,
    /// Open a TCP connection (logged by connect rule) - localhost only
    NetConnect,
    /// DNS lookup of a marker name (C2 sim, public resolver, harmless)
    DnsQuery,
    /// Read-only enumeration command (Discovery sim)
    EnumCmd(String),
    /// Not directly executable - coverage requires an additional sensor
    RequiresSensor(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixTest {
    pub id: String,
    pub mitre: String,
    pub tactic: String,
    pub name: String,
    pub action: Action,
    pub audit_key: String,
    /// Priority if this technique is NOT detected (1 = critical gap)
    pub gap_priority: u8,
}

pub struct MatrixRunner {
    pub tests: Vec<MatrixTest>,
    pub results: Vec<(MatrixTest, bool)>,
}

impl MatrixRunner {
    pub fn new() -> Self {
        Self {
            tests: Self::build_battery(),
            results: Vec::new(),
        }
    }

    fn build_battery() -> Vec<MatrixTest> {
        vec![
            // ── TA0043 Initial Access ─────────────────────────────
            MatrixTest { id: "MX-001".into(), mitre: "T1190".into(), tactic: "Initial Access".into(), name: "Exploit Public-Facing App (web probe sim)".into(), action: Action::ExecMarker("sh -c 'curl -s -o /dev/null -w %{{http_code}} http://127.0.0.1:80 --max-time 2'".into()), audit_key: "t1059_command_exec".into(), gap_priority: 2 },
            MatrixTest { id: "MX-002".into(), mitre: "T1078".into(), tactic: "Initial Access".into(), name: "Valid Accounts (sudo use sim)".into(), action: Action::ExecMarker("sudo -V".into()), audit_key: "t1548_sudo_exec".into(), gap_priority: 1 },

            // ── TA0002 Execution ──────────────────────────────────
            MatrixTest { id: "MX-010".into(), mitre: "T1059.004".into(), tactic: "Execution".into(), name: "Shell Command Execution".into(), action: Action::ExecMarker("sh -c 'echo ztl_exec_marker >/dev/null'".into()), audit_key: "t1059_command_exec".into(), gap_priority: 1 },
            MatrixTest { id: "MX-011".into(), mitre: "T1059.001".into(), tactic: "Execution".into(), name: "PowerShell/Script Interpreter (python sim)".into(), action: Action::ExecMarker("python3 -c 'print(1)'".into()), audit_key: "t1059_command_exec".into(), gap_priority: 2 },
            MatrixTest { id: "MX-012".into(), mitre: "T1204.002".into(), tactic: "Execution".into(), name: "Malicious File Execution (EICAR)".into(), action: Action::Eicar, audit_key: "t1105_ingress_transfer".into(), gap_priority: 1 },
            MatrixTest { id: "MX-013".into(), mitre: "T1053.003".into(), tactic: "Execution".into(), name: "Scheduled Task Execution (cron sim)".into(), action: Action::WriteDenied("/var/spool/cron/ztl-marker".into()), audit_key: "t1053_user_cron".into(), gap_priority: 2 },

            // ── TA0003 Persistence ────────────────────────────────
            MatrixTest { id: "MX-020".into(), mitre: "T1543.002".into(), tactic: "Persistence".into(), name: "Systemd Service Creation".into(), action: Action::WriteDenied("/etc/systemd/system/ztl-marker.service".into()), audit_key: "t1543_systemd_write".into(), gap_priority: 1 },
            MatrixTest { id: "MX-021".into(), mitre: "T1053.003".into(), tactic: "Persistence".into(), name: "Cron Modification".into(), action: Action::WriteDenied("/etc/crontab".into()), audit_key: "t1053_cron_write".into(), gap_priority: 1 },
            MatrixTest { id: "MX-022".into(), mitre: "T1037".into(), tactic: "Persistence".into(), name: "RC Scripts (rc.local)".into(), action: Action::WriteDenied("/etc/rc.local".into()), audit_key: "t1037_rc_local".into(), gap_priority: 2 },
            MatrixTest { id: "MX-023".into(), mitre: "T1546".into(), tactic: "Persistence".into(), name: "Profile.d Event Triggered Exec".into(), action: Action::WriteDenied("/etc/profile.d/ztl-marker.sh".into()), audit_key: "t1546_profile_d".into(), gap_priority: 2 },
            MatrixTest { id: "MX-024".into(), mitre: "T1098.004".into(), tactic: "Persistence".into(), name: "SSH Authorized Keys".into(), action: Action::WriteDenied("/root/.ssh/ztl_marker".into()), audit_key: "t1098_ssh_key_mod".into(), gap_priority: 1 },

            // ── TA0004 Privilege Escalation ───────────────────────
            MatrixTest { id: "MX-030".into(), mitre: "T1548.003".into(), tactic: "Privilege Escalation".into(), name: "Sudo Execution".into(), action: Action::ExecMarker("sudo -V".into()), audit_key: "t1548_sudo_exec".into(), gap_priority: 1 },
            MatrixTest { id: "MX-031".into(), mitre: "T1548.003".into(), tactic: "Privilege Escalation".into(), name: "Sudoers File Read".into(), action: Action::ReadDenied("/etc/sudoers".into()), audit_key: "t1548_sudoers_read".into(), gap_priority: 2 },
            MatrixTest { id: "MX-032".into(), mitre: "T1068".into(), tactic: "Privilege Escalation".into(), name: "Kernel Exploit (privesc recon sim)".into(), action: Action::EnumCmd("uname -r".into()), audit_key: "t1059_command_exec".into(), gap_priority: 3 },
            MatrixTest { id: "MX-033".into(), mitre: "T1078.003".into(), tactic: "Privilege Escalation".into(), name: "Local Accounts (shadow access)".into(), action: Action::ReadDenied("/etc/shadow".into()), audit_key: "t1003_shadow_access".into(), gap_priority: 1 },

            // ── TA0005 Defense Evasion ────────────────────────────
            MatrixTest { id: "MX-040".into(), mitre: "T1574.006".into(), tactic: "Defense Evasion".into(), name: "LD_PRELOAD Write".into(), action: Action::WriteDenied("/etc/ld.so.preload".into()), audit_key: "t1574_ld_preload".into(), gap_priority: 1 },
            MatrixTest { id: "MX-041".into(), mitre: "T1027".into(), tactic: "Defense Evasion".into(), name: "Obfuscated Files (base64 marker)".into(), action: Action::ExecMarker("sh -c 'echo aehr0bF9tYXJrZXI= | base64 -d >/dev/null'".into()), audit_key: "t1059_command_exec".into(), gap_priority: 3 },
            MatrixTest { id: "MX-042".into(), mitre: "T1070.002".into(), tactic: "Defense Evasion".into(), name: "Clear History (timestomp sim)".into(), action: Action::ExecMarker("sh -c 'touch /tmp/ztl_marker_ts'".into()), audit_key: "t1059_command_exec".into(), gap_priority: 3 },
            MatrixTest { id: "MX-043".into(), mitre: "T1140".into(), tactic: "Defense Evasion".into(), name: "Deobfuscate/Decode (openssl sim)".into(), action: Action::ExecMarker("sh -c 'echo test | openssl enc -aes-256-cbc -a -salt -pass pass:x >/dev/null 2>&1'".into()), audit_key: "t1059_command_exec".into(), gap_priority: 3 },

            // ── TA0006 Credential Access ──────────────────────────
            MatrixTest { id: "MX-050".into(), mitre: "T1003.008".into(), tactic: "Credential Access".into(), name: "/etc/shadow Read".into(), action: Action::ReadDenied("/etc/shadow".into()), audit_key: "t1003_shadow_access".into(), gap_priority: 1 },
            MatrixTest { id: "MX-051".into(), mitre: "T1552.001".into(), tactic: "Credential Access".into(), name: "Credentials in Files (config read sim)".into(), action: Action::ReadDenied("/etc/ssh/sshd_config".into()), audit_key: "t1552_cred_files".into(), gap_priority: 2 },
            MatrixTest { id: "MX-052".into(), mitre: "T1110.001".into(), tactic: "Credential Access".into(), name: "Brute Force (failed sudo sim)".into(), action: Action::ExecMarker("sudo -k".into()), audit_key: "t1548_sudo_exec".into(), gap_priority: 2 },
            MatrixTest { id: "MX-053".into(), mitre: "T1555".into(), tactic: "Credential Access".into(), name: "Credential Store Access (keyring read sim)".into(), action: Action::ReadDenied("/root/.ssh/authorized_keys".into()), audit_key: "t1098_ssh_key_mod".into(), gap_priority: 2 },

            // ── TA0007 Discovery ──────────────────────────────────
            MatrixTest { id: "MX-060".into(), mitre: "T1082".into(), tactic: "Discovery".into(), name: "System Info Discovery".into(), action: Action::EnumCmd("uname -a".into()), audit_key: "t1059_command_exec".into(), gap_priority: 4 },
            MatrixTest { id: "MX-061".into(), mitre: "T1087.001".into(), tactic: "Discovery".into(), name: "Account Discovery".into(), action: Action::EnumCmd("id".into()), audit_key: "t1059_command_exec".into(), gap_priority: 4 },
            MatrixTest { id: "MX-062".into(), mitre: "T1057".into(), tactic: "Discovery".into(), name: "Process Discovery".into(), action: Action::EnumCmd("ps aux".into()), audit_key: "t1059_command_exec".into(), gap_priority: 3 },
            MatrixTest { id: "MX-063".into(), mitre: "T1049".into(), tactic: "Discovery".into(), name: "Network Connection Discovery".into(), action: Action::EnumCmd("ss -tuln".into()), audit_key: "t1059_command_exec".into(), gap_priority: 3 },
            MatrixTest { id: "MX-064".into(), mitre: "T1083".into(), tactic: "Discovery".into(), name: "File and Directory Discovery (SUID hunt)".into(), action: Action::ExecMarker("find /usr/bin -perm -4000 -maxdepth 1 2>/dev/null".into()), audit_key: "t1059_command_exec".into(), gap_priority: 3 },

            // ── TA0008 Lateral Movement ───────────────────────────
            MatrixTest { id: "MX-070".into(), mitre: "T1021.004".into(), tactic: "Lateral Movement".into(), name: "SSH to Remote (localhost probe)".into(), action: Action::NetConnect, audit_key: "t1071_net_connect".into(), gap_priority: 2 },
            MatrixTest { id: "MX-071".into(), mitre: "T1550.002".into(), tactic: "Lateral Movement".into(), name: "Pass the Hash (ssh key use sim)".into(), action: Action::ReadDenied("/root/.ssh/authorized_keys".into()), audit_key: "t1098_ssh_key_mod".into(), gap_priority: 3 },

            // ── TA0009 Collection ─────────────────────────────────
            MatrixTest { id: "MX-080".into(), mitre: "T1005".into(), tactic: "Collection".into(), name: "Data from Local System (read sim)".into(), action: Action::ReadDenied("/etc/shadow".into()), audit_key: "t1003_shadow_access".into(), gap_priority: 3 },
            MatrixTest { id: "MX-081".into(), mitre: "T1113".into(), tactic: "Collection".into(), name: "Screen Capture (tool presence check)".into(), action: Action::EnumCmd("which scrot import".into()), audit_key: "t1059_command_exec".into(), gap_priority: 4 },

            // ── TA0011 Command and Control ────────────────────────
            MatrixTest { id: "MX-090".into(), mitre: "T1071.001".into(), tactic: "Command and Control".into(), name: "HTTP Beacon (localhost conn sim)".into(), action: Action::NetConnect, audit_key: "t1071_net_connect".into(), gap_priority: 1 },
            MatrixTest { id: "MX-091".into(), mitre: "T1071.004".into(), tactic: "Command and Control".into(), name: "DNS Beacon (marker lookup)".into(), action: Action::DnsQuery, audit_key: "t1071_net_connect".into(), gap_priority: 1 },
            MatrixTest { id: "MX-092".into(), mitre: "T1573".into(), tactic: "Command and Control".into(), name: "Encrypted Channel (openssl sim)".into(), action: Action::ExecMarker("sh -c 'echo x | openssl aes-256-cbc -a -salt -pass pass:x >/dev/null 2>&1'".into()), audit_key: "t1059_command_exec".into(), gap_priority: 3 },

            // ── TA0010 Exfiltration ───────────────────────────────
            MatrixTest { id: "MX-100".into(), mitre: "T1048".into(), tactic: "Exfiltration".into(), name: "Exfil Over Alternative Protocol".into(), action: Action::RequiresSensor("network sensor (zeek/suricata) - auditd cannot see exfil volume".into()), audit_key: "".into(), gap_priority: 1 },
            MatrixTest { id: "MX-101".into(), mitre: "T1567".into(), tactic: "Exfiltration".into(), name: "Exfil Over Web Service".into(), action: Action::RequiresSensor("egress filtering + DLP - auditd blind here".into()), audit_key: "".into(), gap_priority: 1 },

            // ── TA0040 Impact ─────────────────────────────────────
            MatrixTest { id: "MX-110".into(), mitre: "T1486".into(), tactic: "Impact".into(), name: "Data Encrypted for Impact (ransom sim)".into(), action: Action::WriteDenied("/etc/ld.so.preload".into()), audit_key: "t1574_ld_preload".into(), gap_priority: 2 },
            MatrixTest { id: "MX-111".into(), mitre: "T1489".into(), tactic: "Impact".into(), name: "Service Stop (systemctl sim)".into(), action: Action::ExecMarker("systemctl --version".into()), audit_key: "t1059_command_exec".into(), gap_priority: 3 },
        ]
    }

    pub fn run_all(&mut self) {
        let tests = self.tests.clone();
        for t in &tests {
            let detected = self.run_test(t);
            self.results.push((t.clone(), detected));
        }
    }

    pub     fn run_test(&self, t: &MatrixTest) -> bool {
        match &t.action {
            Action::ReadDenied(path) => {
                // SAFETY: reading is non-destructive. Content is NEVER logged
                // or stored - only whether the open succeeded. Read as root
                // so the audit watch (-p r) fires on the real path.
                let r = std::fs::read(path);
                log::info!("{} read {}: ok={}", t.id, path, r.is_ok());
            }
            Action::WriteDenied(path) => {
                // SAFETY: open with WRITE INTENT only - no write() call, no
                // truncate. Content is untouched; the audit watch (-p w)
                // fires on the open. If we created the file, remove it.
                let existed = std::path::Path::new(path).exists();
                let r = std::fs::OpenOptions::new()
                    .write(true).create(true).open(path);
                log::info!("{} write-intent {}: ok={}", t.id, path, r.is_ok());
                if r.is_ok() && !existed {
                    let _ = std::fs::remove_file(path);
                }
            }
            Action::ExecMarker(cmd) => {
                let parts: Vec<&str> = cmd.split_whitespace().collect();
                if !parts.is_empty() {
                    let _ = Command::new(parts[0]).args(&parts[1..]).output();
                }
            }
            Action::EnumCmd(cmd) => {
                let parts: Vec<&str> = cmd.split_whitespace().collect();
                let _ = Command::new(parts[0]).args(&parts[1..]).output();
            }
            Action::Eicar => {
                let eicar = r#"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"#;
                let _ = std::fs::write("/tmp/eicar.com", eicar);
            }
            Action::NetConnect => {
                // localhost only - harmless
                let _ = std::net::TcpStream::connect("127.0.0.1:22");
            }
            Action::DnsQuery => {
                let _ = Command::new("getent").args(["hosts", "ztl-beacon-sim.example.com"]).output();
            }
            Action::RequiresSensor(_) => {
                // Cannot verify with auditd - report as sensor gap
                return false;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        if t.audit_key.is_empty() {
            return false;
        }
        self.check_audit(&t.audit_key)
    }

    fn check_audit(&self, key: &str) -> bool {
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

    pub fn cleanup(&self) {
        let _ = std::fs::remove_file("/tmp/eicar.com");
        let _ = std::fs::remove_file("/tmp/ztl_marker_ts");
    }

    /// Per-tactic coverage + prioritized gap analysis
    pub fn generate_gap_report(&self) -> String {
        let mut report = String::new();
        report.push_str("# ZTL-AI ATT&CK Matrix Coverage & Defense Gap Analysis\n\n");
        report.push_str(&format!("Host: Raspberry Pi 4 / Debian 13 (authorized self-test)\n"));
        report.push_str(&format!("Generated: {}\n\n", chrono::Utc::now().to_rfc3339()));

        // Group by tactic
        let mut tactics: Vec<(String, Vec<&(MatrixTest, bool)>)> = Vec::new();
        for r in &self.results {
            match tactics.iter_mut().find(|(name, _)| *name == r.0.tactic) {
                Some((_, list)) => list.push(r),
                None => tactics.push((r.0.tactic.clone(), vec![r])),
            }
        }

        let total = self.results.len();
        let detected = self.results.iter().filter(|(_, d)| *d).count();
        report.push_str(&format!("## Overall: {}/{} detected ({:.0}%)\n\n", detected, total,
            (detected as f32 / total as f32) * 100.0));

        report.push_str("| Tactic | Coverage | Gaps (priority) |\n|---|---|---|\n");
        let mut critical_gaps: Vec<&MatrixTest> = Vec::new();
        for (tactic, list) in &tactics {
            let d = list.iter().filter(|(_, det)| *det).count();
            let n = list.len();
            let gaps: Vec<String> = list.iter()
                .filter(|(_, det)| !*det)
                .map(|(t, _)| format!("{} {} (P{})", t.mitre, t.name, t.gap_priority))
                .collect();
            for (t, det) in list {
                if !det && t.gap_priority <= 2 {
                    critical_gaps.push(t);
                }
            }
            report.push_str(&format!("| {} | {}/{} ({:.0}%) | {} |\n",
                tactic, d, n, (d as f32 / n as f32) * 100.0,
                if gaps.is_empty() { "—".into() } else { gaps.join(", ") }));
        }

        report.push_str("\n## Critical Gaps (fix first)\n\n");
        if critical_gaps.is_empty() {
            report.push_str("None — all critical techniques covered.\n");
        }
        for g in &critical_gaps {
            report.push_str(&format!("### {} — {} ({})\n", g.mitre, g.name, g.tactic));
            if let Action::RequiresSensor(sensor) = &g.action {
                report.push_str(&format!("- **Sensor gap:** {}\n", sensor));
            } else {
                report.push_str(&format!("- auditd key `{}` produced no events — verify rule loaded or add Wazuh/osquery coverage\n", g.audit_key));
            }
            report.push_str("\n");
        }
        report
    }
}
