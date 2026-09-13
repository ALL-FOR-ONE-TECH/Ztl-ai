//! Reinforcement Learning - Q-Learning for Attack Optimization

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub enum AttackAction {
    PortScan, ServiceEnum, UserEnum, PasswordSpray,
    PowerShellExec, WmiExec, ScheduledTask, ServiceCreate,
    RegistryRunKey, ServicePersist, WmiEventSubscription,
    TokenImpersonation, PotatoAttack, SudoAbuse, KernelExploit,
    ProcessInjection, DllSideLoading, Timestomping, LogClear,
    LsassDump, SamDump, Kerberoasting, PassTheHash,
    NetworkDiscovery, DomainEnum, GroupEnum,
    PsExec, WmiLateral, RdpLateral, SshLateral,
    FtpExfil, DnsExfil, HttpExfil, CloudExfil,
}

#[derive(Debug, Clone, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttackState {
    pub privilege_level: u8,
    pub network_position: u8,
    pub compromised_hosts: usize,
    pub credentials: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QLearningAgent {
    q_table: HashMap<(AttackState, AttackAction), f32>,
    learning_rate: f32,
    discount_factor: f32,
    epsilon: f32,
}

impl QLearningAgent {
    pub fn new() -> Self {
        Self {
            q_table: HashMap::new(),
            learning_rate: 0.1,
            discount_factor: 0.95,
            epsilon: 0.1,
        }
    }
    
    pub fn save(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
    
    pub fn get_q(&self, state: &AttackState, action: &AttackAction) -> f32 {
        self.q_table.get(&(state.clone(), action.clone())).copied().unwrap_or(0.0)
    }
    
    pub fn choose_action(&self, state: &AttackState, actions: &[AttackAction]) -> AttackAction {
        let mut rng_state = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let random = (rng_state >> 33) as f32 / u32::MAX as f32;
        
        if random < self.epsilon {
            let idx = (rng_state >> 33) as usize % actions.len();
            actions[idx].clone()
        } else {
            actions.iter()
                .max_by(|a, b| self.get_q(state, a).partial_cmp(&self.get_q(state, b)).unwrap_or(std::cmp::Ordering::Equal))
                .cloned()
                .unwrap_or_else(|| actions[0].clone())
        }
    }
    
    pub fn update(&mut self, state: &AttackState, action: &AttackAction, reward: f32, next_state: &AttackState) {
        let current_q = self.get_q(state, action);
        let max_next_q = [AttackAction::PortScan, AttackAction::PsExec].iter()
            .map(|a| self.get_q(next_state, a))
            .fold(f32::NEG_INFINITY, f32::max);
        
        let new_q = current_q + self.learning_rate * (reward + self.discount_factor * max_next_q - current_q);
        self.q_table.insert((state.clone(), action.clone()), new_q);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewardShaper {
    pub success_weight: f32,
    pub stealth_weight: f32,
    pub detection_penalty: f32,
}

impl RewardShaper {
    pub fn new() -> Self {
        Self {
            success_weight: 1.0,
            stealth_weight: 0.8,
            detection_penalty: -2.0,
        }
    }
    
    pub fn calculate_reward(&self, success: bool, detected: bool, stealth_score: f32) -> f32 {
        let mut reward = 0.0;
        if success { reward += self.success_weight; }
        reward += self.stealth_weight * stealth_score;
        if detected { reward += self.detection_penalty; }
        reward
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackGraph {
    nodes: Vec<String>,
    edges: Vec<(usize, usize)>,
}

impl AttackGraph {
    pub fn new() -> Self {
        Self { nodes: Vec::new(), edges: Vec::new() }
    }
    
    pub fn add_node(&mut self, name: &str) -> usize {
        let id = self.nodes.len();
        self.nodes.push(name.into());
        id
    }
    
    pub fn add_edge(&mut self, from: usize, to: usize) {
        self.edges.push((from, to));
    }
}