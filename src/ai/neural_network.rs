//! Neural Network - Threat Classification

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeuralNetwork {
    weights: Vec<Vec<f32>>,
    biases: Vec<f32>,
    threat_labels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatClassification {
    pub category: ThreatCategory,
    pub confidence: f32,
    pub severity: Severity,
    pub recommended_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ThreatCategory {
    Benign,
    Reconnaissance,
    InitialAccess,
    Execution,
    Persistence,
    PrivilegeEscalation,
    DefenseEvasion,
    CredentialAccess,
    Discovery,
    LateralMovement,
    Collection,
    Exfiltration,
    CommandAndControl,
    Impact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl NeuralNetwork {
    pub fn new(input_size: usize, output_size: usize) -> Self {
        let mut weights = Vec::new();
        let mut rng_state = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        
        for _ in 0..output_size {
            let mut row = Vec::new();
            for _ in 0..input_size {
                rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                row.push(((rng_state >> 33) as f32 / u32::MAX as f32 * 2.0 - 1.0));
            }
            weights.push(row);
        }
        
        Self {
            weights,
            biases: vec![0.0; output_size],
            threat_labels: vec![
                "Benign".into(), "Reconnaissance".into(), "InitialAccess".into(),
                "Execution".into(), "Persistence".into(), "PrivilegeEscalation".into(),
                "DefenseEvasion".into(), "CredentialAccess".into(), "Discovery".into(),
                "LateralMovement".into(), "Collection".into(), "Exfiltration".into(),
                "CommandAndControl".into(), "Impact".into(),
            ],
        }
    }
    
    pub fn forward(&self, input: &[f32]) -> Vec<f32> {
        let mut output = Vec::new();
        
        for (i, weight_row) in self.weights.iter().enumerate() {
            let mut sum = self.biases[i];
            for (j, &w) in weight_row.iter().enumerate() {
                if j < input.len() {
                    sum += w * input[j];
                }
            }
            output.push(sum.max(0.0)); // ReLU
        }
        
        // Softmax
        let max_val = output.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
        let exp_sum: f32 = output.iter().map(|&x| (x - max_val).exp()).sum();
        for val in output.iter_mut() {
            *val = (*val - max_val).exp() / exp_sum;
        }
        
        output
    }
    
    pub fn classify(&self, features: &[f32]) -> ThreatClassification {
        let output = self.forward(features);
        
        let (max_idx, &max_conf) = output.iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
            .unwrap_or((0, &0.0));
        
        let category = match max_idx {
            0 => ThreatCategory::Benign,
            1 => ThreatCategory::Reconnaissance,
            2 => ThreatCategory::InitialAccess,
            3 => ThreatCategory::Execution,
            4 => ThreatCategory::Persistence,
            5 => ThreatCategory::PrivilegeEscalation,
            6 => ThreatCategory::DefenseEvasion,
            7 => ThreatCategory::CredentialAccess,
            8 => ThreatCategory::Discovery,
            9 => ThreatCategory::LateralMovement,
            10 => ThreatCategory::Collection,
            11 => ThreatCategory::Exfiltration,
            12 => ThreatCategory::CommandAndControl,
            _ => ThreatCategory::Impact,
        };
        
        let severity = match max_conf {
            c if c > 0.9 => Severity::Critical,
            c if c > 0.7 => Severity::High,
            c if c > 0.5 => Severity::Medium,
            c if c > 0.3 => Severity::Low,
            _ => Severity::Info,
        };
        
        ThreatClassification {
            category,
            confidence: max_conf,
            severity,
            recommended_action: "Analyze and respond".into(),
        }
    }

    pub fn train(&mut self, input: &[f32], target: &[f32], learning_rate: f32) -> f32 {
        // Simple gradient descent training
        let output = self.forward(input);
        
        // Compute gradients (cross-entropy loss derivative)
        let mut output_grad = Vec::new();
        for (i, (&out, &tgt)) in output.iter().zip(target.iter()).enumerate() {
            output_grad.push(out - tgt); // Cross-entropy gradient
        }
        
        // Compute forward pass for each weight row without borrowing self
        let mut forward_results = Vec::new();
        for weight_row in &self.weights {
            let mut input_for_forward = vec![0.0; weight_row.len()];
            for j in 0..weight_row.len() {
                if j < input.len() {
                    input_for_forward[j] = input[j];
                }
            }
            forward_results.push(self.forward(&input_for_forward));
        }
        
        // Update weights and biases
        for (i, weight_row) in self.weights.iter_mut().enumerate() {
            if i < output_grad.len() {
                let grad = output_grad[i];
                if i < forward_results.len() {
                    for j in 0..weight_row.len() {
                        if j < forward_results[i].len() {
                            weight_row[j] -= learning_rate * grad * forward_results[i][j].max(0.0);
                        }
                    }
                }
                self.biases[i] -= learning_rate * output_grad[i];
            }
        }
        
        // Cross-entropy loss
        let loss: f32 = output.iter().zip(target.iter())
            .map(|(&out, &tgt)| -tgt * (out + 1e-7).ln())
            .sum();
        loss
    }

    pub fn save(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}