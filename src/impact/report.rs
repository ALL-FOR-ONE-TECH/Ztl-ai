//! Executive impact report — the document a CISO pays for.
//!
//! Finding → live evidence chain (with tamper hash) → verdict → business
//! impact → exact fix commands. Plus blast-radius summary and a risk score.

use crate::impact::blast::BlastRadius;
use crate::impact::evidence::Verdict;
use crate::impact::proofs::ImpactProof;
use crate::vulnscan::Severity;

fn sh(cmd: &str) -> String {
    std::process::Command::new("sh").args(["-c", cmd])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn sev_icon(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "🔴",
        Severity::High => "🟠",
        Severity::Medium => "🟡",
        Severity::Low => "🔵",
        Severity::Info => "⚪",
    }
}

fn sev_label(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

/// 0–100 risk score: weighted confirmed exposures.
pub fn risk_score(proofs: &[ImpactProof]) -> f32 {
    let mut score: f32 = 0.0;
    for p in proofs {
        let w = match p.severity {
            Severity::Critical => 25.0,
            Severity::High => 12.0,
            Severity::Medium => 5.0,
            Severity::Low => 1.5,
            Severity::Info => 0.0,
        };
        let conf = match p.chain.verdict {
            Verdict::Confirmed => 1.0,
            Verdict::Partial => 0.5,
            Verdict::Clear => 0.0,
        };
        score += w * conf;
    }
    score.min(100.0)
}

pub fn executive_report(proofs: &[ImpactProof], blast: &BlastRadius) -> String {
    let mut out = String::new();
    let confirmed = proofs.iter().filter(|p| p.chain.verdict == Verdict::Confirmed).count();
    let partial = proofs.iter().filter(|p| p.chain.verdict == Verdict::Partial).count();
    let score = risk_score(proofs);

    out.push_str("# ZTL-AI Impact & Exploitability Report\n\n");
    out.push_str(&format!("**Host:** {}  \n", sh("uname -n | tr -d '\\n'")));
    out.push_str(&format!("**Kernel:** {}  \n", sh("uname -r | tr -d '\\n'")));
    out.push_str(&format!("**Date:** {}  \n\n", sh("date -u '+%Y-%m-%d %H:%M UTC' | tr -d '\\n'")));
    out.push_str("All claims below were verified live on the host with read-only checks. ");
    out.push_str("No exploit was executed, no privilege escalated, no data exfiltrated.\n\n");

    out.push_str(&format!("## Executive summary\n\n**Risk score: {:.0}/100** — {} CONFIRMED exposures, {} PARTIAL, {} total findings assessed.\n\n",
        score, confirmed, partial, proofs.len()));

    // Blast radius
    out.push_str("## Blast radius (read-only reach analysis)\n\n");
    out.push_str("If an attacker lands as an unprivileged user, they can reach:\n\n");
    for p in &blast.privesc_paths {
        out.push_str(&format!("- Local privesc surface: {}\n", p));
    }
    if !blast.exposed_services.is_empty() {
        out.push_str(&format!("- Network-reachable services: {}\n", blast.exposed_services.join(", ")));
    }
    if !blast.ssh_trust_hosts.is_empty() {
        out.push_str(&format!("- SSH trust extends to: {} ({} private keys on disk)\n",
            blast.ssh_trust_hosts.join(", "), blast.ssh_key_files));
    }
    if !blast.mounted_shares.is_empty() {
        out.push_str(&format!("- Mounted network shares: {}\n", blast.mounted_shares.join(", ")));
    }
    if !blast.world_readable_secrets.is_empty() {
        out.push_str(&format!("- World-readable secret-adjacent files: {}\n", blast.world_readable_secrets.join(", ")));
    }
    out.push_str(&format!("- Interactive users: {}\n\n",
        if blast.interactive_users.is_empty() { "none found".to_string() } else { blast.interactive_users.join(", ") }));

    // Findings
    out.push_str("## Findings with evidence\n\n");
    for p in proofs {
        let cve = p.cve.as_ref().map(|c| format!(" `({})`", c)).unwrap_or_default();
        out.push_str(&format!("### {} [{}] {}{} — {}\n",
            sev_icon(&p.severity), sev_label(&p.severity), p.chain.title, cve,
            p.chain.verdict.label()));
        out.push_str(&format!("Chain hash: `{}`\n\n", &p.chain.chain_hash[..16.min(p.chain.chain_hash.len())]));
        for c in &p.chain.claims {
            out.push_str(&format!("- [{}] {} — `{}`\n",
                if c.holds { "x" } else { " " }, c.statement, c.observed));
        }
        out.push_str(&format!("\n**Business impact:** {}\n\n", p.business_impact));
        out.push_str("**Fix:**\n");
        for fx in &p.fix_commands {
            out.push_str(&format!("```\n{}\n```\n", fx));
        }
        out.push('\n');
    }
    out
}
