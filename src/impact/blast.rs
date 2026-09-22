//! Blast-radius map — read-only reach analysis from a foothold.
//!
//! Answers: "if an attacker lands as an unprivileged user here, what can
//! they REACH?" — using permissions and metadata only. Never reads secret
//! contents, never authenticates anywhere, never sends packets.

use serde::{Deserialize, Serialize};

fn sh(cmd: &str) -> String {
    std::process::Command::new("sh").args(["-c", cmd])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BlastRadius {
    /// Local privilege-escalation surface (counts + top entries)
    pub privesc_paths: Vec<String>,
    /// SSH trust metadata (hostnames only, no keys)
    pub ssh_trust_hosts: Vec<String>,
    pub ssh_key_files: usize,
    /// Network shares mounted (nfs/cifs/smb)
    pub mounted_shares: Vec<String>,
    /// Services reachable from the network
    pub exposed_services: Vec<String>,
    /// Sensitive files readable by non-root (paths only, never contents)
    pub world_readable_secrets: Vec<String>,
    /// Users with interactive shells
    pub interactive_users: Vec<String>,
}

pub fn map_blast_radius() -> BlastRadius {
    // SUID + caps + sudo + docker = local privesc surface
    let mut privesc_paths = Vec::new();
    let suid_n: usize = sh("find /usr/bin /bin /usr/sbin /sbin -perm -4000 -type f 2>/dev/null | wc -l")
        .trim().parse().unwrap_or(0);
    privesc_paths.push(format!("{} SUID binaries (each a potential privesc gadget)", suid_n));
    let caps = sh("getcap -r /usr /bin /sbin 2>/dev/null | grep -ci cap_");
    privesc_paths.push(format!("{} files with Linux capabilities", caps.trim()));
    if sh("sudo -n -l 2>&1 | grep -c NOPASSWD").trim() != "0" {
        privesc_paths.push("NOPASSWD sudo rules present (passwordless elevation)".to_string());
    }
    if std::path::Path::new("/var/run/docker.sock").exists() {
        privesc_paths.push("docker socket present (container-breakout → root)".to_string());
    }

    // SSH trust: hostnames from known_hosts (metadata only), key counts
    let mut ssh_trust_hosts = Vec::new();
    for f in ["/root/.ssh/known_hosts", "/etc/ssh/ssh_known_hosts"] {
        let out = sh(&format!("cut -d' ' -f1 {} 2>/dev/null | cut -d',' -f1 | sort -u | head -20", f));
        for h in out.lines().filter(|l| !l.starts_with('|') && !l.is_empty()) {
            if !ssh_trust_hosts.contains(&h.to_string()) {
                ssh_trust_hosts.push(h.to_string());
            }
        }
    }
    let ssh_key_files: usize = sh("ls /root/.ssh/id_* /home/*/.ssh/id_* 2>/dev/null | wc -l")
        .trim().parse().unwrap_or(0);

    // Mounted network shares
    let mut mounted_shares = Vec::new();
    for line in sh("grep -E ' nfs | cifs | smb' /proc/mounts 2>/dev/null").lines() {
        if let Some(mnt) = line.split_whitespace().nth(1) {
            mounted_shares.push(mnt.to_string());
        }
    }

    // Exposed services
    let mut exposed_services = Vec::new();
    for line in sh("ss -tln 2>/dev/null | grep LISTEN").lines() {
        if line.contains("0.0.0.0:") || line.contains("*:") || line.contains(":::") {
            if let Some(addr) = line.split_whitespace().nth(3) {
                if !addr.starts_with("127.") && !addr.starts_with("::1") && !addr.starts_with("[::1]") {
                    exposed_services.push(addr.to_string());
                }
            }
        }
    }

    // Sensitive files with lax permissions (paths only — never cat).
    // Excludes the public CA trust store (/etc/ssl) — those are public certs.
    let mut world_readable_secrets = Vec::new();
    for line in sh("find /etc /root /home -maxdepth 4 -not -path '/etc/ssl/*' \\( -name '*history' -o -name '*.pem' -o -name '*.key' -o -name 'credentials*' -o -name '*.kdbx' \\) -perm -o+r 2>/dev/null | head -15").lines() {
        if !line.is_empty() {
            world_readable_secrets.push(line.to_string());
        }
    }

    // Interactive users
    let mut interactive_users = Vec::new();
    for line in sh("grep -E ':/bin/(ba)?sh$' /etc/passwd 2>/dev/null | cut -d: -f1").lines() {
        if !line.is_empty() {
            interactive_users.push(line.to_string());
        }
    }

    BlastRadius {
        privesc_paths, ssh_trust_hosts, ssh_key_files, mounted_shares,
        exposed_services, world_readable_secrets, interactive_users,
    }
}
