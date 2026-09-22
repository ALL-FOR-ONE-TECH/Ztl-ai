//! Vuln findings → 5 numeric features for training.
//!
//! These fill EnvironmentFeatures reserved slots 47–51, so the existing
//! 52-feature layout is untouched (no reorder, model indices stable).
//! All features normalized to 0.0–1.0.

use crate::vulnscan::{Finding, Severity};

/// The 14 ATT&CK tactics in the battery, fixed order = numeric id.
pub const TACTICS: &[&str] = &[
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
];

/// Map a tactic name to its numeric id (0–13). Unknown → stable hash fallback.
pub fn tactic_num(tactic: &str) -> f32 {
    for (i, t) in TACTICS.iter().enumerate() {
        if t.eq_ignore_ascii_case(tactic) {
            return i as f32;
        }
    }
    let mut h: u32 = 0;
    for b in tactic.bytes() {
        h = h.wrapping_mul(31).wrapping_add(b as u32);
    }
    (h % 14) as f32
}

#[derive(Debug, Clone, Default)]
pub struct VulnFeatures {
    /// slot 47: severity mass = crit*4 + high*2 + med, /25
    pub severity_mass: f32,
    /// slot 48: kernel exposure (kptr, dmesg, nftables, userns, bpf, perf), /6
    pub kernel_exposure: f32,
    /// slot 49: privesc surface (suid, caps, docker, nopasswd), /4
    pub privesc_surface: f32,
    /// slot 50: network exposure (ssh weak, open listeners), /3
    pub network_exposure: f32,
    /// slot 51: applicable kernel CVEs (Critical VULN-*), /5
    pub cve_applicable: f32,
}

impl VulnFeatures {
    /// Derive from a finished vulnerability scan. Only non-Info findings count.
    pub fn from_findings(findings: &[Finding]) -> Self {
        let active = |id_prefix: &str| -> bool {
            findings.iter().any(|f| {
                f.id.starts_with(id_prefix) && !matches!(f.severity, Severity::Info)
            })
        };
        let crit = findings.iter().filter(|f| matches!(f.severity, Severity::Critical)).count() as f32;
        let high = findings.iter().filter(|f| matches!(f.severity, Severity::High)).count() as f32;
        let med = findings.iter().filter(|f| matches!(f.severity, Severity::Medium)).count() as f32;

        let kernel_hits = [
            "CONF-kptr", "CONF-dmesg", "CONF-CONFIG_NF_TABLES",
            "CONF-CONFIG_USER_NS", "CONF-CONFIG_BPF_SYSCALL", "CONF-perf",
        ].iter().filter(|id| active(id)).count() as f32;

        let privesc_hits = ["SUID-001", "CAP-001", "DOCKER-001", "SUDO-001"]
            .iter().filter(|id| active(id)).count() as f32;

        let mut net_hits = 0.0;
        if active("SSH-001") || active("SSH-002") { net_hits += 1.0; }
        net_hits += findings.iter()
            .filter(|f| f.id.starts_with("SVC-") && !matches!(f.severity, Severity::Info))
            .count() as f32;

        let cve_hits = findings.iter()
            .filter(|f| f.id.starts_with("VULN-") && matches!(f.severity, Severity::Critical))
            .count() as f32;

        Self {
            severity_mass: ((crit * 4.0 + high * 2.0 + med) / 25.0).min(1.0),
            kernel_exposure: (kernel_hits / 6.0).min(1.0),
            privesc_surface: (privesc_hits / 4.0).min(1.0),
            network_exposure: (net_hits / 3.0).min(1.0),
            cve_applicable: (cve_hits / 5.0).min(1.0),
        }
    }

    /// The 5 values in reserved-slot order (47–51).
    pub fn to_array(&self) -> [f32; 5] {
        [
            self.severity_mass,
            self.kernel_exposure,
            self.privesc_surface,
            self.network_exposure,
            self.cve_applicable,
        ]
    }
}
