//! Isolation Forest - Anomaly Detection

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationForest {
    threshold: f32,
    baseline_mean: Vec<f32>,
    baseline_std: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyResult {
    pub score: f32,
    pub is_anomaly: bool,
    pub severity: AnomalySeverity,
    pub contributing_features: Vec<(String, f32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AnomalySeverity {
    Normal,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralProfile {
    pub name: String,
    pub features: HashMap<String, f32>,
}

impl IsolationForest {
    pub fn new(num_features: usize) -> Self {
        Self {
            threshold: 0.5,
            baseline_mean: vec![0.0; num_features],
            baseline_std: vec![1.0; num_features],
        }
    }
    
    pub fn train(&mut self, data: &[Vec<f32>]) {
        if data.is_empty() { return; }
        let num_features = data[0].len();
        
        for i in 0..num_features {
            let values: Vec<f32> = data.iter().map(|row| row[i]).collect();
            let mean = values.iter().sum::<f32>() / values.len() as f32;
            let variance = values.iter().map(|&x| (x - mean).powi(2)).sum::<f32>() / values.len() as f32;
            
            self.baseline_mean[i] = mean;
            self.baseline_std[i] = variance.sqrt().max(0.001);
        }
    }
    
    pub fn anomaly_score(&self, point: &[f32]) -> f32 {
        let mut score = 0.0;
        for (i, &val) in point.iter().enumerate() {
            if i < self.baseline_mean.len() {
                let z_score = (val - self.baseline_mean[i]).abs() / self.baseline_std[i];
                score += z_score;
            }
        }
        score / point.len() as f32
    }
    
    pub fn classify(&self, point: &[f32]) -> AnomalyResult {
        let score = self.anomaly_score(point);
        let is_anomaly = score > self.threshold;
        
        let severity = match score {
            s if s > 3.0 => AnomalySeverity::Critical,
            s if s > 2.0 => AnomalySeverity::High,
            s if s > 1.5 => AnomalySeverity::Medium,
            s if s > 1.0 => AnomalySeverity::Low,
            _ => AnomalySeverity::Normal,
        };
        
        AnomalyResult {
            score,
            is_anomaly,
            severity,
            contributing_features: Vec::new(),
        }
    }
}

impl BehavioralProfile {
    pub fn new(name: &str) -> Self {
        Self { name: name.into(), features: HashMap::new() }
    }
}

impl IsolationForest {
    pub fn update_threshold(&mut self, data: &[Vec<f32>]) {
        let scores: Vec<f32> = data.iter()
            .map(|point| self.anomaly_score(point))
            .collect();
        
        let mean_score = scores.iter().sum::<f32>() / scores.len() as f32;
        let std_score = (scores.iter().map(|&s| (s - mean_score).powi(2)).sum::<f32>() / scores.len() as f32).sqrt();
        
        // Adaptive threshold: mean + 2*std
        self.threshold = mean_score + 2.0 * std_score;
    }
}