//! Evidence chains — verifiable claims with tamper-evident hashes.
//!
//! A claim is a statement + the exact read-only check that backs it +
//! what was observed. The chain hash (blake3 over all claims) lets a
//! report consumer verify nothing was edited after collection.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Confirmed,
    Partial,
    Clear,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Confirmed => "CONFIRMED",
            Verdict::Partial => "PARTIAL",
            Verdict::Clear => "CLEAR",
        }
    }
}

/// One verifiable claim: statement + read-only check + observation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim {
    pub statement: String,
    pub check: String,
    pub observed: String,
    pub holds: bool,
}

impl Claim {
    /// Run a read-only shell check; `holds` = predicate on trimmed stdout.
    /// SAFETY: only read-only commands are passed in (stat, sysctl -n,
    /// ss, getcap, grep, cat of configs). No writes, no execution of
    /// untrusted binaries.
    pub fn check(statement: &str, cmd: &str, holds_if: impl Fn(&str) -> bool) -> Self {
        let observed = std::process::Command::new("sh")
            .args(["-c", cmd])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let holds = holds_if(&observed);
        Self {
            statement: statement.to_string(),
            check: cmd.to_string(),
            observed: observed.chars().take(400).collect(),
            holds,
        }
    }

    /// A claim with pre-known observation (no new command needed).
    pub fn known(statement: &str, check: &str, observed: impl Into<String>, holds: bool) -> Self {
        Self {
            statement: statement.to_string(),
            check: check.to_string(),
            observed: observed.into().chars().take(400).collect(),
            holds,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceChain {
    pub finding_id: String,
    pub title: String,
    pub claims: Vec<Claim>,
    pub verdict: Verdict,
    pub chain_hash: String,
}

impl EvidenceChain {
    pub fn new(finding_id: &str, title: &str, claims: Vec<Claim>) -> Self {
        // Detection-coverage claims describe monitoring, not exposure —
        // they are recorded for transparency but excluded from the verdict.
        let exposure: Vec<&Claim> = claims.iter()
            .filter(|c| !c.statement.contains("(detection coverage)"))
            .collect();
        let verdict = if exposure.is_empty() {
            Verdict::Clear
        } else if exposure.iter().all(|c| c.holds) {
            Verdict::Confirmed
        } else if exposure.iter().any(|c| c.holds) {
            Verdict::Partial
        } else {
            Verdict::Clear
        };
        let mut hasher_input = String::new();
        hasher_input.push_str(finding_id);
        for c in &claims {
            hasher_input.push_str(&c.statement);
            hasher_input.push_str(&c.observed);
            hasher_input.push(if c.holds { '1' } else { '0' });
        }
        let chain_hash = blake3::hash(hasher_input.as_bytes()).to_hex().to_string();
        Self { finding_id: finding_id.to_string(), title: title.to_string(), claims, verdict, chain_hash }
    }
}
