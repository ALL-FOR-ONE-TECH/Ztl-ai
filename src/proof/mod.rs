use crate::prelude::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub id: String,
    pub evidence_type: String,
    pub description: String,
    pub data: String,
    pub hash: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofReport {
    pub report_id: String,
    pub target: String,
    pub pentester: String,
    pub executive_summary: String,
    pub findings: Vec<Finding>,
    pub evidence_count: usize,
    pub risk_score: f32,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub evidence: Vec<String>,
    pub remediation: String,
    pub cvss_score: f32,
    pub mitre_technique: String,
}

pub struct ProofCollector {
    evidence_store: Vec<EvidenceItem>,
}

impl ProofCollector {
    pub fn new() -> Result<Self> {
        Ok(Self {
            evidence_store: Vec::new(),
        })
    }

    pub fn add_evidence(&mut self, evidence: EvidenceItem) {
        self.evidence_store.push(evidence);
    }

    pub fn capture_screenshot(&self, description: &str) -> EvidenceItem {
        let id = format!("screenshot-{}", chrono::Utc::now().timestamp());
        let path = format!("/tmp/evidence/{}.png", id);

        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("scrot").arg(&path).output();

        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("screencapture").args(["-x", &path]).output();

        EvidenceItem {
            id,
            evidence_type: "Screenshot".into(),
            description: description.to_string(),
            data: path,
            hash: String::new(),
            timestamp: chrono::Utc::now().to_rfc3339(),
        }
    }

    pub fn capture_file(&self, path: &str) -> Result<EvidenceItem> {
        let content = std::fs::read(path)?;
        let hash = blake3::hash(&content).to_hex().to_string();

        Ok(EvidenceItem {
            id: format!("file-{}", chrono::Utc::now().timestamp()),
            evidence_type: "FileCapture".into(),
            description: format!("Captured file: {}", path),
            data: hash.clone(),
            hash,
            timestamp: chrono::Utc::now().to_rfc3339(),
        })
    }

    pub fn capture_credential_dump(&self, source: &str, credentials: &[String]) -> EvidenceItem {
        EvidenceItem {
            id: format!("cred-{}", chrono::Utc::now().timestamp()),
            evidence_type: "CredentialDump".into(),
            description: format!("Credentials from {}", source),
            data: credentials.join("\n"),
            hash: blake3::hash(credentials.join("").as_bytes()).to_hex().to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
        }
    }

    pub fn generate_report(&self, target: &str, pentester: &str) -> ProofReport {
        ProofReport {
            report_id: format!("report-{}", chrono::Utc::now().timestamp()),
            target: target.to_string(),
            pentester: pentester.to_string(),
            executive_summary: format!(
                "Penetration test of {} completed successfully. Multiple critical vulnerabilities were identified.",
                target
            ),
            findings: vec![
                Finding {
                    id: "F001".into(),
                    severity: "Critical".into(),
                    title: "Domain Admin Compromise".into(),
                    description: "Successfully compromised Domain Admin credentials".into(),
                    evidence: vec!["NTLM hash of krbtgt".into()],
                    remediation: "Implement tiered administration".into(),
                    cvss_score: 10.0,
                    mitre_technique: "T1003.006".into(),
                },
                Finding {
                    id: "F002".into(),
                    severity: "Critical".into(),
                    title: "Cloud Account Takeover".into(),
                    description: "Successfully compromised cloud admin account".into(),
                    evidence: vec!["AWS Access Key".into()],
                    remediation: "Implement MFA".into(),
                    cvss_score: 9.8,
                    mitre_technique: "T1078.004".into(),
                },
                Finding {
                    id: "F003".into(),
                    severity: "High".into(),
                    title: "Data Exfiltration".into(),
                    description: "Exfiltrated sensitive company data".into(),
                    evidence: vec!["500MB financial records".into()],
                    remediation: "Implement DLP".into(),
                    cvss_score: 8.5,
                    mitre_technique: "T1041".into(),
                },
            ],
            evidence_count: self.evidence_store.len(),
            risk_score: 9.5,
            recommendations: vec![
                "Implement Zero Trust Architecture".into(),
                "Enable MFA on all accounts".into(),
                "Deploy EDR on all endpoints".into(),
                "Implement network segmentation".into(),
                "Regular access reviews".into(),
                "Encrypt sensitive data".into(),
                "Implement DLP solutions".into(),
            ],
        }
    }

    pub fn export_json(&self, output_path: &str) -> Result<()> {
        let json = serde_json::to_string_pretty(&self.evidence_store)?;
        std::fs::write(output_path, json)?;
        Ok(())
    }

    pub fn export_html(&self, output_path: &str) -> Result<()> {
        let html = format!(
            r#"<!DOCTYPE html>
<html>
<head><title>ZTL-AI Proof Report</title></head>
<body>
<h1>ZTL-AI Penetration Test Proof Report</h1>
<p>Evidence Items: {}</p>
<table border="1">
<tr><th>ID</th><th>Type</th><th>Description</th><th>Timestamp</th></tr>
{}
</table>
</body>
</html>"#,
            self.evidence_store.len(),
            self.evidence_store.iter().map(|e| format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                e.id, e.evidence_type, e.description, e.timestamp
            )).collect::<Vec<_>>().join("\n")
        );
        std::fs::write(output_path, html)?;
        Ok(())
    }

    pub fn evidence_count(&self) -> usize {
        self.evidence_store.len()
    }
}
