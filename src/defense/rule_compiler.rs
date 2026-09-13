//! Detection Rule Compiler - Converts ML findings to Sigma/YARA/Elastic rules (stub)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use chrono;

// ── Rule Types ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RuleFormat {
    Sigma,
    Yara,
    Elastic,
    Splunk,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RuleSeverity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRule {
    pub id: String,
    pub title: String,
    pub description: String,
    pub author: String,
    pub created: String,
    pub modified: String,
    pub version: String,
    pub severity: RuleSeverity,
    pub tags: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub format: RuleFormat,
    pub content: String,
    pub references: Vec<String>,
    pub false_positives: Vec<String>,
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCompilerConfig {
    pub output_dir: PathBuf,
    pub formats: Vec<RuleFormat>,
    pub min_confidence: f32,
    pub include_mitre: bool,
    pub include_false_positives: bool,
    pub rule_prefix: String,
    pub author: String,
    pub organization: String,
}

impl Default for RuleCompilerConfig {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::from("/tmp/ztl_rules"),
            formats: vec![RuleFormat::Sigma, RuleFormat::Yara, RuleFormat::Elastic, RuleFormat::Splunk],
            min_confidence: 0.7,
            include_mitre: true,
            include_false_positives: true,
            rule_prefix: "ZTL-AI".into(),
            author: "ZTL-AI Arena".into(),
            organization: "ZTL-AI".into(),
        }
    }
}

pub struct RuleCompiler {
    config: RuleCompilerConfig,
    compiled_rules: HashMap<RuleFormat, Vec<DetectionRule>>,
}

impl RuleCompiler {
    pub fn new(config: RuleCompilerConfig) -> Result<Self, String> {
        fs::create_dir_all(&config.output_dir).map_err(|e| e.to_string())?;
        Ok(Self {
            config,
            compiled_rules: HashMap::new(),
        })
    }

    pub fn compile_from_arena(&mut self, _stats: &crate::arena::ArenaStats) -> Result<Vec<DetectionRule>, String> {
        Ok(Vec::new())
    }

    pub fn get_rules(&self, format: RuleFormat) -> Vec<DetectionRule> {
        self.compiled_rules.get(&format).cloned().unwrap_or_default()
    }

    pub fn get_all_rules(&self) -> Vec<DetectionRule> {
        self.compiled_rules.values().flatten().cloned().collect()
    }
}