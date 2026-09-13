//! Graph Neural Network - Attack Graph Modeling

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackGraphGNN {
    nodes: Vec<GNNNode>,
    edges: Vec<GNNEdge>,
    embedding_dim: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GNNNode {
    pub id: usize,
    pub name: String,
    pub compromised: bool,
    pub value: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GNNEdge {
    pub from: usize,
    pub to: usize,
    pub weight: f32,
}

impl AttackGraphGNN {
    pub fn new(embedding_dim: usize) -> Self {
        Self {
            nodes: Vec::new(),
            edges: Vec::new(),
            embedding_dim,
        }
    }
    
    pub fn add_node(&mut self, name: &str, value: f32) -> usize {
        let id = self.nodes.len();
        self.nodes.push(GNNNode { id, name: name.into(), compromised: false, value });
        id
    }
    
    pub fn add_edge(&mut self, from: usize, to: usize, weight: f32) {
        self.edges.push(GNNEdge { from, to, weight });
    }
    
    pub fn predict_attack_success(&self, from: usize, to: usize) -> f32 {
        self.edges.iter()
            .find(|e| e.from == from && e.to == to)
            .map(|e| e.weight)
            .unwrap_or(0.5)
    }
    
    pub fn optimal_path(&self, start: usize, target: usize) -> Vec<usize> {
        let mut path = vec![start];
        let mut current = start;
        
        while current != target {
            if let Some(next) = self.edges.iter()
                .filter(|e| e.from == current && !path.contains(&e.to))
                .max_by(|a, b| a.weight.partial_cmp(&b.weight).unwrap_or(std::cmp::Ordering::Equal))
                .map(|e| e.to)
            {
                path.push(next);
                current = next;
            } else {
                break;
            }
        }
        
        path
    }
    
    pub fn generate_report(&self) -> String {
        let mut report = format!("Attack Graph: {} nodes, {} edges\n", self.nodes.len(), self.edges.len());
        
        let mut sorted_nodes = self.nodes.clone();
        sorted_nodes.sort_by(|a, b| b.value.partial_cmp(&a.value).unwrap_or(std::cmp::Ordering::Equal));
        
        report.push_str("High-Value Targets:\n");
        for node in sorted_nodes.iter().take(5) {
            report.push_str(&format!("  {} (value: {:.2})\n", node.name, node.value));
        }
        
        report
    }
    
    pub fn message_passing(&mut self) {
        // Simple message passing: update node values based on neighbors
        let mut new_values = vec![0.0; self.nodes.len()];
        
        for node in &self.nodes {
            let mut sum = node.value;
            let mut count = 1;
            
            for edge in &self.edges {
                if edge.from == node.id {
                    if edge.to < self.nodes.len() {
                        sum += self.nodes[edge.to].value * edge.weight;
                        count += 1;
                    }
                }
                if edge.to == node.id {
                    if edge.from < self.nodes.len() {
                        sum += self.nodes[edge.from].value * edge.weight;
                        count += 1;
                    }
                }
            }
            
            new_values[node.id] = sum / count as f32;
        }
        
        // Update node values
        for (i, node) in self.nodes.iter_mut().enumerate() {
            node.value = new_values[i];
        }
    }
}