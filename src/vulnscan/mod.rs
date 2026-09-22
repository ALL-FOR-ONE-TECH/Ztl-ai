use std::process::Command;

#[derive(Debug, Clone)]
pub enum Severity { Critical, High, Medium, Low, Info }

impl Severity {
    pub fn label(&self) -> &str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
    pub fn rank(&self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info => 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
    pub cve: Option<String>,
}

pub struct VulnScanner {
    pub findings: Vec<Finding>,
}

impl VulnScanner {
    pub fn new() -> Self {
        Self { findings: Vec::new() }
    }

    fn add(&mut self, id: &str, sev: Severity, title: &str, evidence: impl Into<String>, remediation: &str) {
        self.findings.push(Finding {
            id: id.to_string(), severity: sev, title: title.to_string(),
            evidence: evidence.into(), remediation: remediation.to_string(),
            cve: None,
        });
    }
    fn add_cve(&mut self, id: &str, sev: Severity, title: &str, evidence: impl Into<String>, remediation: &str, cve: &str) {
        self.findings.push(Finding {
            id: id.to_string(), severity: sev, title: title.to_string(),
            evidence: evidence.into(), remediation: remediation.to_string(),
            cve: Some(cve.to_string()),
        });
    }

    fn sh(cmd: &str) -> String {
        Command::new("sh").arg("-c").arg(cmd)
            .output().map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default()
    }

    fn kernel_version() -> (u32, u32, u32) {
        let rel = Self::sh("uname -r");
        let parts: Vec<&str> = rel.trim().split('.').collect();
        let major = parts.get(0).and_then(|s| s.parse().ok()).unwrap_or(0);
        let minor = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let patch = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        (major, minor, patch)
    }

    fn kernel_in_range(lo: (u32,u32,u32), hi: (u32,u32,u32), ver: (u32,u32,u32)) -> bool {
        ver >= lo && ver <= hi
    }

    fn pkg_version(name: &str) -> String {
        let out = Self::sh(&format!("dpkg-query -W -f='${{Version}}' {} 2>/dev/null", name));
        let v = out.trim().to_string();
        if v.is_empty() { "not installed".into() } else { v }
    }

    fn parse_semver(v: &str) -> Option<(u32,u32,u32)> {
        let cleaned: String = v.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        let parts: Vec<&str> = cleaned.split('.').collect();
        Some((
            parts.get(0)?.parse().ok()?,
            parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0),
            parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0),
        ))
    }

    // ── kernel CVE checks ───────────────────────────────────────────
    pub fn check_kernel_cves(&mut self) {
        let ver = Self::kernel_version();
        let rel = Self::sh("uname -r");

        // CVE-2024-1086: nf_tables use-after-free, 5.14 – 6.7.1
        if Self::kernel_in_range((5,14,0), (6,7,1), ver) {
            self.add_cve("VULN-001", Severity::Critical,
                "nf_tables use-after-free (CVE-2024-1086)",
                &format!("Kernel {} in vulnerable range 5.14–6.7.1", rel.trim()),
                "Upgrade kernel to >= 6.8 or >= 6.7.2", "CVE-2024-1086");
        } else {
            self.add("VULN-001", Severity::Info, "nf_tables CVE-2024-1086", "Not in range", "");
        }

        // CVE-2022-0847: DirtyPipe, 5.8 – 5.16.11, 5.15.25, 5.10.102
        if Self::kernel_in_range((5,8,0), (5,16,11), ver) {
            self.add_cve("VULN-002", Severity::Critical,
                "DirtyPipe (CVE-2022-0847)",
                &format!("Kernel {} in vulnerable range", rel.trim()),
                "Upgrade kernel", "CVE-2022-0847");
        } else {
            self.add("VULN-002", Severity::Info, "DirtyPipe CVE-2022-0847", "Not in range", "");
        }

        // CVE-2021-4034: PwnKit polkit, any version < 0.120
        let polkit_ver = Self::pkg_version("policykit-1");
        if let Some(pv) = Self::parse_semver(&polkit_ver) {
            if pv < (0,120,0) {
                self.add_cve("VULN-003", Severity::Critical,
                    "PwnKit polkit local privilege escalation (CVE-2021-4034)",
                    &format!("polkit {}", polkit_ver),
                    "Upgrade policykit-1 to >= 0.120", "CVE-2021-4034");
            } else {
                self.add("VULN-003", Severity::Info, "PwnKit CVE-2021-4034", &format!("polkit {} patched", polkit_ver), "");
            }
        }

        // CVE-2021-3156: Baron Samedit sudo < 1.9.5p2
        let sudo_out = Self::sh("sudo -V 2>/dev/null | head -1");
        let sudo_ver_str = sudo_out.trim().trim_start_matches("Sudo version ");
        if let Some(sv) = Self::parse_semver(sudo_ver_str) {
            if sv < (1,9,5) || (sv == (1,9,5) && Self::sh("sudo -V 2>/dev/null | head -1").contains("p1")) {
                self.add_cve("VULN-004", Severity::Critical,
                    "Baron Samedit sudo heap overflow (CVE-2021-3156)",
                    &format!("sudo {}", sudo_ver_str),
                    "Upgrade sudo to >= 1.9.5p2", "CVE-2021-3156");
            } else {
                self.add("VULN-004", Severity::Info, "Baron Samedit CVE-2021-3156", &format!("sudo {} patched", sudo_ver_str), "");
            }
        }

        // CVE-2023-4911: Looney Tunables glibc 2.34 – 2.38
        let ldd_out = Self::sh("ldd --version 2>&1 | head -1");
        if let Some(gv) = Self::parse_semver(ldd_out.trim().split(' ').last().unwrap_or("")) {
            if Self::kernel_in_range((2,34,0), (2,38,0), gv) {
                self.add_cve("VULN-005", Severity::Critical,
                    "Looney Tunables glibc (CVE-2023-4911)",
                    &format!("glibc {}", ldd_out.trim()),
                    "Upgrade glibc", "CVE-2023-4911");
            } else {
                self.add("VULN-005", Severity::Info, "Looney Tunables CVE-2023-4911", "Not in range", "");
            }
        }
    }

    // ── kernel config ───────────────────────────────────────────────
    pub fn check_kernel_config(&mut self) {
        let cfg = Self::sh("cat /boot/config-$(uname -r) 2>/dev/null");
        let sysctl = |k: &str| -> String {
            Self::sh(&format!("sysctl -n {} 2>/dev/null", k)).trim().to_string()
        };

        let checks = [
            ("CONFIG_NF_TABLES", "NfTables module", "Critical: unloads firewall", "CONFIG_NF_TABLES"),
            ("CONFIG_USER_NS", "User namespace support", "Helps container escape", "CONFIG_USER_NS"),
            ("CONFIG_BPF_SYSCALL", "BPF syscall", "eBPF exploitation surface", "CONFIG_BPF_SYSCALL"),
            ("CONFIG_BPF_JIT_ALWAYS_ON", "BPF JIT always on", "JIT spraying surface", "CONFIG_BPF_JIT_ALWAYS_ON"),
        ];

        for (key, name, risk, _) in &checks {
            if cfg.contains(&format!("{}=y", key)) || cfg.contains(&format!("{}=m", key)) {
                self.add(&format!("CONF-{}", key), Severity::Medium,
                    &format!("{} enabled", name), &format!("{}: enabled", key), risk);
            } else if !cfg.is_empty() {
                self.add(&format!("CONF-{}", key), Severity::Info,
                    &format!("{} disabled", name), "Not enabled in config", "");
            }
        }

        // sysctls
        let kptr = sysctl("kernel.kptr_restrict");
        if kptr == "0" || kptr.is_empty() {
            self.add("CONF-kptr", Severity::High,
                "kptr_restrict disabled — kernel pointers exposed",
                &format!("kernel.kptr_restrict = {}", if kptr.is_empty() { "?" } else { &kptr }),
                "sysctl kernel.kptr_restrict=1");
        }

        let dmesg = sysctl("kernel.dmesg_restrict");
        if dmesg == "0" || dmesg.is_empty() {
            self.add("CONF-dmesg", Severity::Medium,
                "dmesg_restrict disabled — kernel log readable",
                &format!("kernel.dmesg_restrict = {}", if dmesg.is_empty() { "?" } else { &dmesg }),
                "sysctl kernel.dmesg_restrict=1");
        }

        let perf = sysctl("kernel.perf_event_paranoid");
        if perf.is_empty() || perf.parse::<i32>().unwrap_or(3) < 2 {
            self.add("CONF-perf", Severity::Medium,
                "perf_event_paranoid too low",
                &format!("kernel.perf_event_paranoid = {}", if perf.is_empty() { "?" } else { &perf }),
                "sysctl kernel.perf_event_paranoid=3");
        }

        let userns = sysctl("kernel.unprivileged_userns_clone");
        if userns == "1" {
            self.add("CONF-userns", Severity::Medium,
                "Unprivileged user namespaces enabled",
                "kernel.unprivileged_userns_clone = 1",
                "sysctl kernel.unprivileged_userns_clone=0");
        }
    }

    // ── SUID binaries ───────────────────────────────────────────────
    pub fn check_suid(&mut self) {
        let out = Self::sh("find /usr/bin /bin /usr/sbin /sbin -perm -4000 -type f 2>/dev/null");
        let standard: Vec<&str> = vec![
            "su","sudo","passwd","mount","umount","ping","chsh","chfn",
            "gpasswd","newgrp","fusermount","fusermount3","pkexec","crontab",
        ];
        let mut unusual = Vec::new();
        for line in out.lines() {
            let name = line.rsplit('/').next().unwrap_or(line);
            if !standard.contains(&name) { unusual.push(name.to_string()); }
        }
        if unusual.is_empty() {
            self.add("SUID-001", Severity::Info, "SUID binaries", "Only standard SUID binaries found", "");
        } else {
            self.add(&format!("SUID-001"), Severity::High,
                "Non-standard SUID binaries",
                &format!("Unusual SUID: {}", unusual.join(", ")),
                "Audit each; remove SUID bit if unnecessary");
        }
        self.add("SUID-001-count", Severity::Info, "SUID total count",
            &format!("{} SUID binaries total, {} standard, {} unusual",
                out.lines().count(), standard.len().min(out.lines().count()), unusual.len()), "");
    }

    // ── file capabilities ───────────────────────────────────────────
    pub fn check_capabilities(&mut self) {
        let out = Self::sh("getcap -r /usr /bin /sbin 2>/dev/null | grep -i cap_");
        if out.trim().is_empty() {
            self.add("CAP-001", Severity::Info, "File capabilities", "No files with capabilities found", "");
        } else {
            let dangerous: Vec<&str> = out.lines().filter(|l|
                l.contains("cap_setuid") || l.contains("cap_setgid") ||
                l.contains("cap_dac_override") || l.contains("cap_sys_admin") ||
                l.contains("cap_net_admin")
            ).collect();
            if !dangerous.is_empty() {
                self.add("CAP-001", Severity::Critical,
                    "Dangerous file capabilities",
                    dangerous.join("\n"),
                    "Remove capability or restrict binary");
            } else {
                self.add("CAP-001", Severity::Low,
                    "Files with capabilities (non-critical)",
                    out.trim().to_string(), "Audit each");
            }
        }
    }

    // ── sudo misconfig ──────────────────────────────────────────────
    pub fn check_sudo(&mut self) {
        let out = Self::sh("sudo -n -l 2>&1");
        if out.contains("no sudoers") || out.contains("not allowed") {
            self.add("SUDO-001", Severity::Info, "sudo -l", "Cannot enumerate (expected)", "");
        }
        if out.contains("NOPASSWD") {
            let lines: Vec<&str> = out.lines().filter(|l| l.contains("NOPASSWD")).collect();
            self.add("SUDO-001", Severity::High,
                "NOPASSWD sudo rules found",
                lines.join("\n"),
                "Remove NOPASSWD or restrict scope");
        }
    }

    // ── SSH config ──────────────────────────────────────────────────
    pub fn check_ssh(&mut self) {
        let conf = Self::sh("cat /etc/ssh/sshd_config 2>/dev/null");
        if conf.contains("PermitRootLogin yes") {
            self.add("SSH-001", Severity::High,
                "SSH permits root login",
                "PermitRootLogin yes in /etc/ssh/sshd_config",
                "Set PermitRootLogin no or prohibit-password");
        }
        if conf.contains("PasswordAuthentication yes") {
            self.add("SSH-002", Severity::Medium,
                "SSH password authentication enabled",
                "PasswordAuthentication yes in /etc/ssh/sshd_config",
                "Use key-based auth only");
        }
    }

    // ── Docker socket ───────────────────────────────────────────────
    pub fn check_docker(&mut self) {
        if std::path::Path::new("/var/run/docker.sock").exists() {
            self.add("DOCKER-001", Severity::Critical,
                "Docker socket accessible",
                "/var/run/docker.sock exists — root escape via container mount",
                "Restrict docker socket permissions or use rootless Docker");
        }
    }

    // ── world-writable sensitive paths ──────────────────────────────
    pub fn check_world_writable(&mut self) {
        let out = Self::sh("find /etc /usr /var -maxdepth 3 -perm -o+w -type f 2>/dev/null | head -20");
        if out.trim().is_empty() {
            self.add("WW-001", Severity::Info, "World-writable sensitive files", "None found", "");
        } else {
            self.add("WW-001", Severity::Medium,
                "World-writable files in sensitive directories",
                out.trim().to_string(),
                "chmod o-w on each file");
        }
    }

    // ── running services exposure ───────────────────────────────────
    pub fn check_services(&mut self) {
        let out = Self::sh("ss -tlnp 2>/dev/null | grep LISTEN");
        for line in out.lines() {
            if line.contains("0.0.0.0:") || line.contains("*:") {
                let addr = line.split_whitespace().nth(3).unwrap_or("");
                if !addr.starts_with("127.") && !addr.starts_with("::1") {
                    self.add(&format!("SVC-{:03}", self.findings.len()), Severity::Medium,
                        "Service listening on all interfaces",
                        addr.to_string(),
                        "Bind to 127.0.0.1 if local-only");
                }
            }
        }
    }

    // ── run all checks ──────────────────────────────────────────────
    pub fn scan(&mut self) {
        println!("── Kernel CVE applicability ──"); self.check_kernel_cves();
        println!("── Kernel config & sysctls ──"); self.check_kernel_config();
        println!("── SUID binaries ──"); self.check_suid();
        println!("── File capabilities ──"); self.check_capabilities();
        println!("── Sudo config ──"); self.check_sudo();
        println!("── SSH config ──"); self.check_ssh();
        println!("── Docker socket ──"); self.check_docker();
        println!("── World-writable ble paths ──"); self.check_world_writable();
        println!("── Network services ──"); self.check_services();
    }

    /// Same checks, no stdout — for daemon/training use.
    pub fn scan_quiet(&mut self) {
        self.check_kernel_cves();
        self.check_kernel_config();
        self.check_suid();
        self.check_capabilities();
        self.check_sudo();
        self.check_ssh();
        self.check_docker();
        self.check_world_writable();
        self.check_services();
    }

    // ── report ──────────────────────────────────────────────────────
    pub fn report(&self) -> String {
        let mut out = String::new();
        let mut sorted = self.findings.clone();
        sorted.sort_by_key(|f| f.severity.rank());

        let crit = sorted.iter().filter(|f| matches!(f.severity, Severity::Critical)).count();
        let high = sorted.iter().filter(|f| matches!(f.severity, Severity::High)).count();
        let med  = sorted.iter().filter(|f| matches!(f.severity, Severity::Medium)).count();
        let low  = sorted.iter().filter(|f| matches!(f.severity, Severity::Low)).count();
        let info = sorted.iter().filter(|f| matches!(f.severity, Severity::Info)).count();

        out.push_str(&format!("# ZTL-AI Vulnerability Scan Report\n\n"));
        out.push_str(&format!("**System:** {}  \n", Self::sh("uname -n | tr -d '\\n'")));
        out.push_str(&format!("**Kernel:** {}  \n", Self::sh("uname -r | tr -d '\\n'")));
        out.push_str(&format!("**Date:** {}  \n\n", Self::sh("date -u '+%Y-%m-%d %H:%M UTC' | tr -d '\\n'")));
        out.push_str(&format!("| Severity | Count |\n|----------|-------|\n"));
        out.push_str(&format!("| 🔴 Critical | {} |\n", crit));
        out.push_str(&format!("| 🟠 High     | {} |\n", high));
        out.push_str(&format!("| 🟡 Medium   | {} |\n", med));
        out.push_str(&format!("| 🔵 Low      | {} |\n", low));
        out.push_str(&format!("| ⚪ Info     | {} |\n\n", info));

        for f in &sorted {
            if matches!(f.severity, Severity::Info) { continue; }
            let cve = f.cve.as_ref().map(|c| format!(" `({})`", c)).unwrap_or_default();
            out.push_str(&format!("### [{}] {}{}\n", f.severity.label(), f.title, cve));
            if !f.evidence.is_empty() { out.push_str(&format!("**Evidence:** `{}`\n", f.evidence)); }
            if !f.remediation.is_empty() { out.push_str(&format!("**Fix:** {}\n", f.remediation)); }
            out.push_str("\n");
        }
        out
    }

    pub fn summary_line(&self) -> String {
        let crit = self.findings.iter().filter(|f| matches!(f.severity, Severity::Critical)).count();
        let high = self.findings.iter().filter(|f| matches!(f.severity, Severity::High)).count();
        let med  = self.findings.iter().filter(|f| matches!(f.severity, Severity::Medium)).count();
        format!("Vulnerability scan: {} critical | {} high | {} medium | {} total",
            crit, high, med, self.findings.len())
    }
}
