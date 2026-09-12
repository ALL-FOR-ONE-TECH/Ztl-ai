//! NLP Log Analyzer - Parse syslog for stealth monitoring

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NLPLogAnalyzer {
    patterns: Vec<LogPattern>,
    stats: LogStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogPattern {
    name: String,
    keywords: Vec<String>,
    threat_level: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LogStats {
    total_entries: usize,
    entries_by_service: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub total_entries: usize,
    pub suspicious_patterns: Vec<String>,
    pub summary: String,
}

impl NLPLogAnalyzer {
    pub fn new() -> Self {
        let patterns = vec![
            LogPattern { name: "SSH Brute Force".into(), keywords: vec!["Failed password".into(), "invalid user".into()], threat_level: "Suspicious".into() },
            LogPattern { name: "Privilege Escalation".into(), keywords: vec!["sudo".into(), "COMMAND=".into()], threat_level: "Suspicious".into() },
            LogPattern { name: "Process Injection".into(), keywords: vec!["ptrace".into(), "PTRACE".into()], threat_level: "Malicious".into() },
        ];
        
        Self { patterns, stats: LogStats::default() }
    }
    
    pub fn analyze_batch(&mut self, logs: &[String]) -> AnalysisResult {
        let mut suspicious = Vec::new();
        
        for log in logs {
            self.stats.total_entries += 1;
            
            for pattern in &self.patterns {
                if pattern.keywords.iter().any(|k| log.contains(k.as_str())) {
                    suspicious.push(format!("{}: {}", pattern.name, pattern.threat_level));
                }
            }
        }
        
        AnalysisResult {
            total_entries: self.stats.total_entries,
            suspicious_patterns: suspicious,
            summary: format!("Analyzed {} entries", self.stats.total_entries),
        }
    }
}

impl Default for NLPLogAnalyzer {
    fn default() -> Self { Self::new() }
}