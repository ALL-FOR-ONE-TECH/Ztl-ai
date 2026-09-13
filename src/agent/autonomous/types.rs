use crate::prelude::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentObjective {
    pub target: TargetSpec,
    pub objective_type: ObjectiveType,
    pub constraints: Vec<String>,
    pub max_time: u64,
    pub max_noise: f32,
    pub proof_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ObjectiveType {
    DomainDominance,
    CloudAccountTakeover,
    DataExfiltration,
    PrivilegeEscalation,
    PersistenceEstablishment,
    LateralMovement,
    EmployeeCompromise,
    ServerCompromise,
    SupplyChainCompromise,
    FullPenTest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TargetSpec {
    Enterprise(EnterpriseTarget),
    Employee(EmployeeTarget),
    Cloud(CloudTarget),
    Network(NetworkTarget),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterpriseTarget {
    pub domain: String,
    pub dc_ips: Vec<String>,
    pub network_ranges: Vec<String>,
    pub employee_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmployeeTarget {
    pub employee_id: String,
    pub name: String,
    pub department: String,
    pub role: String,
    pub device_type: String,
    pub os: String,
    pub company_laptop: bool,
    pub remote_access: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudTarget {
    pub provider: String,
    pub account_id: String,
    pub region: String,
    pub services: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkTarget {
    pub ip_ranges: Vec<String>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AttackPhase {
    Reconnaissance,
    Scanning,
    Enumeration,
    VulnerabilityAnalysis,
    Exploitation,
    PostExploitation,
    LateralMovement,
    PrivilegeEscalation,
    DataExfiltration,
    Persistence,
    CoveringTracks,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentState {
    pub current_phase: AttackPhase,
    pub discovered_hosts: Vec<DiscoveredHost>,
    pub credentials: Vec<HarvestedCredential>,
    pub access_level: String,
    pub lateral_paths: Vec<String>,
    pub persistence_points: Vec<String>,
    pub evidence: Vec<Evidence>,
    pub noise_level: f32,
    pub round: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredHost {
    pub ip: String,
    pub hostname: Option<String>,
    pub os: Option<String>,
    pub services: Vec<String>,
    pub vulnerabilities: Vec<String>,
    pub exploitability: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarvestedCredential {
    pub username: String,
    pub domain: String,
    pub hash_type: String,
    pub hash_value: String,
    pub plaintext: Option<String>,
    pub source: String,
    pub access_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub evidence_type: String,
    pub description: String,
    pub data: String,
    pub timestamp: String,
    pub hash: String,
}

impl AgentState {
    pub fn new() -> Self {
        Self {
            current_phase: AttackPhase::Reconnaissance,
            discovered_hosts: Vec::new(),
            credentials: Vec::new(),
            access_level: "User".into(),
            lateral_paths: Vec::new(),
            persistence_points: Vec::new(),
            evidence: Vec::new(),
            noise_level: 0.0,
            round: 0,
        }
    }
}
