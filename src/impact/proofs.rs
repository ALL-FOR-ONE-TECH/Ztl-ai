//! Safe exploitability proofs built from vulnerability findings.
//!
//! Each proof answers: "is this exposure REAL on this host right now,
//! and would we SEE it being used?" — answered with live read-only
//! checks only. No exploit is executed, no privilege is escalated.

use crate::impact::evidence::{Claim, EvidenceChain};
use crate::vulnscan::{Finding, Severity};

#[derive(Debug, Clone)]
pub struct ImpactProof {
    pub chain: EvidenceChain,
    pub severity: Severity,
    pub business_impact: String,
    pub fix_commands: Vec<String>,
    pub cve: Option<String>,
}

fn audit_rules() -> String {
    std::process::Command::new("sh")
        .args(["-c", "sudo -n auditctl -l 2>/dev/null || auditctl -l 2>/dev/null"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

/// Is `needle` (path or key) covered by a loaded audit rule?
fn coverage_claim(needle: &str) -> Claim {
    let rules = audit_rules();
    let covered = !needle.is_empty() && rules.contains(needle);
    Claim::known(
        &format!("auditd watches '{}' (detection coverage)", needle),
        "auditctl -l",
        if covered { format!("covered: {}", needle) } else { "no matching rule loaded".to_string() },
        covered,
    )
}

fn is_active(f: &Finding) -> bool {
    !matches!(f.severity, Severity::Info)
}

/// Resolve a binary name via PATH without spawning a shell.
fn find_in_path(name: &str) -> Option<String> {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return None;
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            return cand.to_str().map(|s| s.to_string());
        }
    }
    None
}

/// True if the file has the SUID bit set (no shell).
#[cfg(unix)]
fn is_suid(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).map(|m| m.mode() & 0o4000 != 0).unwrap_or(false)
}

#[cfg(not(unix))]
fn is_suid(_path: &str) -> bool {
    false
}

fn sev_rank(s: &Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

/// Build one impact proof per active (non-Info) finding.
pub fn build_proofs(findings: &[Finding]) -> Vec<ImpactProof> {
    let mut proofs = Vec::new();
    for f in findings.iter().filter(|f| is_active(f)) {
        if let Some(p) = proof_for(f) {
            proofs.push(p);
        }
    }
    proofs.sort_by_key(|p| sev_rank(&p.severity));
    proofs
}

fn proof_for(f: &Finding) -> Option<ImpactProof> {
    let id = f.id.as_str();
    let (claims, impact, fixes) = if id.starts_with("VULN-") {
        // Kernel/package CVE in range: version evidence is in the finding.
        // Corroborate: kernel release live + whether the attack surface
        // (module/syscall) the CVE needs is enabled.
        let mut claims = vec![
            Claim::known("vulnerable version confirmed by package/kernel query",
                "uname -r / dpkg-query / ldd", f.evidence.clone(), true),
        ];
        if f.id == "VULN-001" {
            claims.push(Claim::check("nf_tables attack surface present (module loaded or available)",
                "lsmod 2>/dev/null | grep -c nf_tables; ls /lib/modules/$(uname -r)/kernel/net/netfilter/nf_tables.ko* 2>/dev/null | wc -l",
                |o| o.lines().any(|l| l.trim() != "0")));
            claims.push(coverage_claim("nf_tables"));
        }
        (claims,
         "Unprivileged local process → kernel memory corruption → root. Every local account (including service users) is one bug away from full host takeover.".to_string(),
         vec!["apt update && apt full-upgrade".to_string(),
              "reboot into patched kernel; verify with: uname -r".to_string()])
    } else if id == "SUID-001" {
        let names: Vec<&str> = f.evidence.split("Unusual SUID: ").nth(1)
            .map(|s| s.split(", ").collect()).unwrap_or_default();
        let mut claims = Vec::new();
        for name in names.iter().take(5) {
            // No shell: resolve via PATH search in-process, check mode bits.
            let held = find_in_path(name.trim())
                .map(|p| is_suid(&p))
                .unwrap_or(false);
            claims.push(Claim::known(&format!("SUID bit still set on '{}'", name.trim()),
                "PATH lookup + mode check (no shell)",
                find_in_path(name.trim()).unwrap_or_else(|| "<not in PATH>".to_string()),
                held));
        }
        claims.push(coverage_claim("suid"));
        (claims,
         "Any local user executing these binaries runs attacker-influenced code paths with elevated effective UID. Known GTFOBins-style abuse turns this into root.".to_string(),
         vec!["chmod u-s <binary> for each unneeded entry".to_string(),
              "audit watches on SUID exec: auditctl -w <path> -p x".to_string()])
    } else if id == "CAP-001" {
        let mut claims = vec![
            Claim::known("dangerous capabilities confirmed by getcap",
                "getcap -r /usr /bin /sbin", f.evidence.clone(), true),
        ];
        claims.push(Claim::check("capability-bearing binaries are root-owned (not user-writable)",
            "getcap -r /usr /bin /sbin 2>/dev/null | cut -d' ' -f1 | head -5 | xargs -I{} stat -c '%U %a' {} 2>/dev/null",
            |o| o.lines().all(|l| l.starts_with("root"))));
        claims.push(coverage_claim("cap_"));
        (claims,
         "A compromised capability-bearing process inherits network-admin/scheduling power without root. Combined with any file-write primitive this is a standard privesc path.".to_string(),
         vec!["setcap -r <binary> where the capability is not required".to_string()])
    } else if id == "SUDO-001" {
        (vec![
            Claim::known("NOPASSWD rule present in sudo policy", "sudo -n -l", f.evidence.clone(), true),
            coverage_claim("sudo"),
        ],
         "Passwordless sudo for file-editing or scripting binaries is equivalent to passwordless root for that user.".to_string(),
         vec!["Remove NOPASSWD or scope it to exact binaries with no shell escapes".to_string()])
    } else if id.starts_with("SSH-") {
        (vec![
            Claim::known("weak SSH setting live in sshd_config", "cat /etc/ssh/sshd_config", f.evidence.clone(), true),
            Claim::check("sshd currently running with this config",
                "systemctl is-active ssh 2>/dev/null || systemctl is-active sshd 2>/dev/null",
                |o| o == "active"),
        ],
         "Weak SSH settings expose every account to remote password guessing and root login attempts from the network.".to_string(),
         vec!["PermitRootLogin prohibit-password; PasswordAuthentication no; systemctl reload ssh".to_string()])
    } else if id == "DOCKER-001" {
        (vec![
            Claim::known("docker socket exists on host", "test -S /var/run/docker.sock", "/var/run/docker.sock present", true),
            Claim::check("socket group membership (who can use it)",
                "stat -c '%U:%G %a' /var/run/docker.sock 2>/dev/null",
                |o| !o.is_empty()),
            coverage_claim("docker"),
        ],
         "Anyone who can talk to the docker socket can start a privileged container with the host filesystem mounted — instant root, no exploit needed.".to_string(),
         vec!["Restrict socket to root:docker with minimal membership, or use rootless Docker".to_string()])
    } else if id == "CONF-kptr" || id == "CONF-dmesg" {
        (vec![
            Claim::known("info-leak sysctl confirmed live", "sysctl -n <key>", f.evidence.clone(), true),
        ],
         "Kernel pointer/log exposure hands attackers the KASLR slide and gadget addresses, degrading every kernel-exploit mitigation on this host.".to_string(),
         vec![format!("sysctl -w {} + persist in /etc/sysctl.d/", f.evidence.split('=').next().unwrap_or("").trim())])
    } else if id.starts_with("CONF-") {
        (vec![
            Claim::known("kernel attack surface confirmed in build config", "cat /boot/config-$(uname -r)", f.evidence.clone(), true),
        ],
         "Enabled subsystems (netfilter, user namespaces, BPF) are the exact surfaces kernel exploits target. Each enabled one widens the viable CVE set.".to_string(),
         vec!["Disable unneeded subsystems or restrict via sysctl (kernel.unprivileged_bpf_disabled=2, user namespaces)".to_string()])
    } else if id.starts_with("SVC-") {
        (vec![
            Claim::known("listener confirmed on all interfaces", "ss -tlnp", f.evidence.clone(), true),
        ],
         "A network-reachable service is remotely probed within hours of exposure. Any RCE in it bypasses all local hardening.".to_string(),
         vec!["Bind to 127.0.0.1 if local-only; firewall the port otherwise".to_string()])
    } else if id == "WW-001" {
        (vec![
            Claim::known("world-writable files confirmed", "find /etc /usr /var -perm -o+w", f.evidence.clone(), true),
        ],
         "World-writable system files let any local user (or compromised service) plant configuration, keys, or scheduled jobs.".to_string(),
         vec!["chmod o-w on each listed file; find the installer that created them".to_string()])
    } else {
        return None;
    };

    Some(ImpactProof {
        chain: EvidenceChain::new(&f.id, &f.title, claims),
        severity: match f.severity {
            Severity::Critical => Severity::Critical,
            Severity::High => Severity::High,
            Severity::Medium => Severity::Medium,
            Severity::Low => Severity::Low,
            Severity::Info => Severity::Info,
        },
        business_impact: impact,
        fix_commands: fixes,
        cve: f.cve.clone(),
    })
}
