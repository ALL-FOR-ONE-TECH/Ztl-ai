//! Enterprise System Mapper - identifies enterprise infrastructure, AD, cloud, CI/CD

use crate::features::vector::EnvironmentFeatures;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterpriseMap {
    pub active_directory: ADProfile,
    pub cloud_providers: Vec<CloudProfile>,
    pub identity_providers: Vec<IdPProfile>,
    pub endpoint_management: Vec<EMDProfile>,
    pub network_infrastructure: NetworkInfra,
    pub security_controls: SecurityControls,
    pub logging_monitoring: LoggingMonitoring,
    pub backup_dr: BackupDR,
    pub ci_cd_pipelines: Vec<CICDPipeline>,
    pub container_orchestration: ContainerOrchestration,
    pub secrets_management: SecretsManagement,
    pub privileged_access: PAMProfile,
    pub vulnerability_management: VulnManagement,
    pub compliance_frameworks: Vec<ComplianceFramework>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ADProfile {
    pub present: bool,
    pub domain: String,
    pub forest: String,
    pub domain_controllers: Vec<String>,
    pub functional_level: ADFunctionalLevel,
    pub trusts: Vec<ADTrust>,
    pub gpos: Vec<GPO>,
    pub tiered_admin: bool,
    pub protected_users: bool,
    pub authentication_policy: AuthPolicy,
    pub kerberos_armoring: bool,
    pub pac_validation: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ADFunctionalLevel { Win2008R2, Win2012, Win2012R2, Win2016, Win2019, Win2022 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ADTrust {
    pub target_domain: String,
    pub trust_type: TrustType,
    pub direction: TrustDirection,
    pub transitive: bool,
    pub selective_auth: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustType { ParentChild, TreeRoot, External, Forest, Realm }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustDirection { Inbound, Outbound, Bidirectional }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GPO {
    pub name: String,
    pub id: String,
    pub scope: GPOScope,
    pub settings: Vec<String>,
    pub enforced: bool,
    pub blocked_inheritance: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GPOScope { Domain, Site, OU, Local }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthPolicy { NTLM, Kerberos, KerberosOnly, SmartCard, Certificate, MFARequired }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudProfile {
    pub provider: CloudProvider,
    pub account_id: String,
    pub regions: Vec<String>,
    pub services: Vec<CloudService>,
    pub iam_roles: Vec<IAMRole>,
    pub vpc_config: VPCConfig,
    pub security_groups: Vec<SecurityGroup>,
    pub iam_policies: Vec<IAMPolicy>,
    pub cloudtrail: bool,
    pub config: bool,
    pub guardduty: bool,
    pub security_hub: bool,
    pub inspector: bool,
    pub macie: bool,
    pub detective: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudProvider { AWS, Azure, GCP, Oracle, Alibaba, DigitalOcean, Linode, Vultr, OnPrem, Hybrid }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudService {
    pub name: String,
    pub type_: ServiceType,
    pub region: String,
    pub endpoints: Vec<String>,
    pub iam_roles: Vec<String>,
    pub encryption: EncryptionConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceType { Compute, Storage, Database, Network, Security, Analytics, ML, IoT, Serverless, Container, Messaging, Identity }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IAMRole {
    pub arn: String,
    pub name: String,
    pub assume_role_policy: String,
    pub attached_policies: Vec<String>,
    pub inline_policies: Vec<String>,
    pub max_session_duration: u32,
    pub permissions_boundary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VPCConfig {
    pub vpc_id: String,
    pub cidr_block: String,
    pub subnets: Vec<Subnet>,
    pub route_tables: Vec<RouteTable>,
    pub nat_gateways: Vec<NATGateway>,
    pub vpc_endpoints: Vec<VPCEndpoint>,
    pub peering_connections: Vec<VPCPeering>,
    pub transit_gateways: Vec<TransitGateway>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subnet { pub id: String, pub cidr: String, pub az: String, pub public: bool, pub route_table: String }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteTable { pub id: String, pub routes: Vec<Route> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Route { pub destination: String, pub target: String, pub target_type: RouteTargetType }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteTargetType { IGW, NAT, VPCEndpoint, Peering, TransitGateway, Local }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NATGateway { pub id: String, pub subnet: String, pub eip: String }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VPCEndpoint { pub id: String, pub service: String, pub type_: EndpointType, public: bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndpointType { Interface, Gateway }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VPCPeering { pub id: String, pub peer_vpc: String, pub status: String }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitGateway { pub id: String, pub attachments: Vec<TGWAttachment> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TGWAttachment { pub vpc: String, pub subnet: String, pub status: String }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityGroup {
    pub id: String,
    pub name: String,
    pub vpc_id: String,
    pub rules: Vec<SGRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SGRule {
    pub direction: Direction,
    pub protocol: String,
    pub port_range: (u16, u16),
    pub cidr: String,
    pub sg_id: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction { Ingress, Egress }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IAMPolicy {
    pub arn: String,
    pub name: String,
    pub version: String,
    pub statements: Vec<PolicyStatement>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyStatement {
    pub effect: Effect,
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    pub conditions: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect { Allow, Deny }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionConfig {
    pub at_rest: bool,
    pub in_transit: bool,
    pub kms_key_id: Option<String>,
    pub customer_managed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdPProfile {
    pub provider: IdPProvider,
    pub tenant_id: String,
    pub domain: String,
    pub sso_enabled: bool,
    pub mfa_enforced: bool,
    pub conditional_access: bool,
    pub passthrough_auth: bool,
    pub federation: Vec<FederationTrust>,
    pub app_registrations: Vec<AppRegistration>,
    pub service_principals: Vec<ServicePrincipal>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdPProvider { AzureAD, Okta, PingIdentity, Auth0, OneLogin, JumpCloud, Keycloak, ADFS, GoogleWorkspace, Custom }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationTrust {
    pub partner: String,
    pub protocol: FederationProtocol,
    pub claims_mapping: Vec<ClaimMapping>,
    pub token_signing_cert: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FederationProtocol { SAML2, OIDC, WS_Federation, WS_Trust }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimMapping { pub source: String, pub target: String, pub transform: String }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRegistration {
    pub app_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub required_permissions: Vec<String>,
    pub client_secret: bool,
    pub cert_credentials: bool,
    pub implicit_grant: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicePrincipal {
    pub object_id: String,
    pub app_id: String,
    pub display_name: String,
    pub owner: String,
    pub credentials: Vec<SPCredential>,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SPCredential { pub type_: CredType, pub key_id: String, pub expiry: u64 }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredType { Password, Certificate, Federated, ManagedIdentity }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EMDProfile {
    pub vendor: EMDVendor,
    pub version: String,
    pub enrolled_devices: u32,
    com_platforms: Vec<Platform>,
    pub policies: Vec<EMDPolicy>,
    pub conditional_access: bool,
    pub app_protection: bool,
    pub device_health: bool,
    pub jailbreak_detection: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EMDVendor { Intune, Jamf, WorkspaceONE, MobileIron, Meraki, Kandji, Mosyle, Hexnode, Custom }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Platform { Windows, MacOS, Linux, iOS, Android, ChromeOS }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EMDPolicy {
    pub name: String,
    pub platform: Platform,
    pub compliance: Vec<String>,
    pub configuration: Vec<String>,
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInfra {
    pub domains: Vec<String>,
    pub dns_servers: Vec<String>,
    pub dhcp_servers: Vec<String>,
    pub proxies: Vec<ProxyConfig>,
    pub firewalls: Vec<FirewallConfig>,
    pub ids_ips: Vec<IDSIPSConfig>,
    pub network_segmentation: bool,
    pub zero_trust: bool,
    pub sase: bool,
    pub sdp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub address: String,
    pub port: u16,
    pub auth: ProxyAuth,
    pub bypass_list: Vec<String>,
    pub tls_inspection: bool,
    pub pac_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyAuth { None, Basic, NTLM, Kerberos, Certificate }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallConfig {
    pub vendor: String,
    pub model: String,
    pub version: String,
    pub rules: Vec<FWRule>,
    pub ids_ips_enabled: bool,
    pub ssl_inspection: bool,
    pub app_control: bool,
    pub reputation: bool,
    pub sandbox: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FWRule {
    pub action: FWAction,
    pub source: String,
    pub destination: String,
    pub port: String,
    pub protocol: String,
    pub application: Option<String>,
    pub user: Option<String>,
    pub schedule: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FWAction { Allow, Deny, Drop, Reject, Log }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IDSIPSConfig {
    pub vendor: String,
    pub mode: IDSMode,
    pub signatures: u32,
    pub custom_rules: u32,
    pub ssl_inspection: bool,
    pub threat_intel_feeds: Vec<String>,
    pub ml_detection: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IDSMode { Inline, Tap, Span, Mirror }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityControls {
    pub dlp: DLPConfig,
    pub casb: CASBConfig,
    pub epp: EPPConfig,
    pub edr: EDRConfig,
    pub xdr: XDRConfig,
    pub sim: SIMConfig,
    pub soar: SOARConfig,
    pub threat_intel: ThreatIntelConfig,
    pub vulnerability_scanner: Vec<ScannerConfig>,
    pub pen_test_platform: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DLPConfig { pub enabled: bool, vendor: String, policies: u32, endpoints: bool, network: bool, cloud: bool, email: bool }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CASBConfig { pub enabled: bool, vendor: String, discovered_apps: u32, sanctioned: u32, unsanctioned: u32, risk_score: f32 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EPPConfig { pub vendor: String, version: String, features: Vec<String>, coverage: f32 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EDRConfig { pub vendor: String, version: String, coverage: f32, response_time_sec: u32 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XDRConfig { pub enabled: bool, vendor: String, data_sources: Vec<String>, correlation_rules: u32 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SIMConfig { pub enabled: bool, vendor: String, eps: u32, retention_days: u32, correlation_rules: u32 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SOARConfig { pub enabled: bool, vendor: String, playbooks: u32, integrations: u32, avg_response_sec: u32 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelConfig { pub feeds: Vec<String>, platforms: Vec<String>, enrichment: bool, scoring: bool, sharing: bool }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerConfig { pub vendor: String, type_: ScannerType, schedule: String, credentials: bool, authenticated: bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScannerType { Network, WebApp, Container, Code, Cloud, Database, Wireless, Physical }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingMonitoring {
    pub sim: bool,
    pub log_sources: Vec<LogSource>,
    pub retention_days: u32,
    pub hot_storage_days: u32,
    pub cold_storage_days: u32,
    pub alert_rules: u32,
    pub dashboards: u32,
    pub ml_anomaly_detection: bool,
    pub ueba: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogSource { pub name: String, pub type_: LogType, format: String, eps: u32, retention: u32, parsed: bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogType { WindowsEvent, Syslog, CEF, LEEF, JSON, CSV, Custom, CloudTrail, CloudWatch, AuditD, Journald, K8sAudit, ContainerRuntime, Firewall, Proxy, VPN, IDS, IPS, WAF, DLP, CASB, EDR, EPP, AD, DNS, DHCP, ProxyAuth, VPNAuth, Wireless, Database, Application, Custom }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupDR {
    pub backup_solution: String,
    pub frequency: BackupFrequency,
    pub retention: RetentionPolicy,
    pub encryption: bool,
    pub immutable: bool,
    pub air_gap: bool,
    pub rto_hours: u32,
    pub rpo_hours: u32,
    pub tested: bool,
    pub last_test: u64,
    pub dr_site: DRSiteType,
    pub replication: ReplicationType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupFrequency { Continuous, Hourly, Daily, Weekly, Monthly }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionPolicy { pub daily: u32, pub weekly: u32, pub monthly: u32, pub yearly: u32 }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DRSiteType { None, Cold, Warm, Hot, ActiveActive }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplicationType { None, Async, Sync, SnapMirror, MetroCluster }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CICDPipeline {
    pub name: String,
    pub platform: CICDPlatform,
    pub repositories: Vec<String>,
    pub stages: Vec<PipelineStage>,
    pub secrets: Vec<String>,
    pub runners: Vec<RunnerConfig>,
    pub artifacts: Vec<String>,
    pub deployment_targets: Vec<String>,
    pub approval_gates: bool,
    pub security_scans: Vec<ScanType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CICDPlatform { GitHubActions, GitLabCI, Jenkins, AzureDevOps, CircleCI, TravisCI, TeamCity, Bamboo, Drone, ArgoCD, Flux, Tekton, Spinnaker, Harness, Codefresh, Buildkite, BitbucketPipelines, AWSCodePipeline, GCPCloudBuild, AzurePipelines, Custom }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineStage { pub name: String, pub jobs: Vec<JobConfig>, pub dependencies: Vec<String>, pub conditions: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobConfig { pub name: String, pub runner: String, pub steps: Vec<StepConfig>, pub env: HashMap<String, String>, pub timeout: u32 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepConfig { pub name: String, pub type_: StepType, pub command: String, pub env: HashMap<String, String>, pub secrets: Vec<String>, pub artifacts: Vec<String> }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepType { Script, Action, Template, Deploy, Test, Scan, Build, Package, Release, Notify, Approval, Manual }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerConfig { pub name: String, pub type_: RunnerType, pub labels: Vec<String>, pub os: String, pub architecture: String, pub gpu: bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunnerType { Hosted, SelfHosted, Container, Kubernetes, VM, BareMetal }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanType { SAST, DAST, SCA, Container, IaC, Secret, License, Dependency, License }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerOrchestration {
    pub platform: K8sPlatform,
    pub version: String,
    pub clusters: Vec<K8sCluster>,
    pub cni: String,
    pub csi: String,
    pub ingress: String,
    pub service_mesh: Option<String>,
    pub admission_controllers: Vec<String>,
    pub policies: Vec<PolicyConfig>,
    pub rbac: RBACConfig,
    pub secrets_management: K8sSecretsConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum K8sPlatform { EKS, AKS, GKE, OpenShift, Rancher, Tanzu, RKE, K3s, K0s, MicroK8s, Kind, Minikube, Custom }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sCluster {
    pub name: String,
    pub endpoint: String,
    pub ca_cert: String,
    pub version: String,
    pub nodes: Vec<K8sNode>,
    pub namespaces: Vec<String>,
    pub workloads: Vec<K8sWorkload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sNode {
    pub name: String,
    pub role: NodeRole,
    pub instance_type: String,
    pub cpu: u32,
    pub memory_gb: u32,
    pub pods: u32,
    pub taints: Vec<String>,
    pub labels: HashMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeRole { ControlPlane, Worker, Infra, Master, Edge }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sWorkload {
    pub namespace: String,
    pub kind: WorkloadKind,
    pub name: String,
    pub replicas: u32,
    pub image: String,
    pub resources: ResourceConfig,
    pub security_context: SecurityContext,
    pub service_account: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkloadKind { Deployment, StatefulSet, DaemonSet, Job, CronJob, Pod, ReplicaSet }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceConfig { pub cpu_request: String, pub cpu_limit: String, pub memory_request: String, pub memory_limit: String }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityContext { pub privileged: bool, run_as_user: Option<u64>, run_as_group: Option<u64>, fs_group: Option<u64>, run_as_non_root: bool, read_only_root_fs: bool, allow_privilege_escalation: bool, capabilities: CapConfig, seccomp: String, se_linux: SELinuxConfig, windows: WindowsConfig }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapConfig { pub add: Vec<String>, pub drop: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SELinuxConfig { pub level: String, role: String, type_: String, user: String }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsConfig { pub run_as_user: String, gmsa_credential: String, host_process: bool }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig { pub name: String, type_: PolicyType, spec: String }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyType { NetworkPolicy, PodSecurityPolicy, AdmissionControl, Kyverno, OPA, Gatekeeper, Calico, Cilium }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RBACConfig { pub roles: u32, bindings: u32, cluster_roles: u32, cluster_bindings: u32, subjects: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sSecretsConfig { pub encryption: bool, provider: String, rotation: bool, external_secrets: bool, vault_integration: bool }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretsManagement {
    pub vault: VaultConfig,
    pub aws_secrets_manager: bool,
    pub azure_key_vault: bool,
    pub gcp_secret_manager: bool,
    pub kubernetes_secrets: bool,
    pub doppler: bool,
    pub onepassword: bool,
    pub bitwarden: bool,
    pub lastpass: bool,
    pub keepass: bool,
    pub rotation_policy: RotationPolicy,
    pub audit_logging: bool,
    pub dynamic_secrets: bool,
    pub just_in_time: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig { pub address: String, namespace: String, auth_methods: Vec<String>, seal_type: SealType, ha: bool, performance_replication: bool, dr_replication: bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SealType { Shamir, AutoUnseal, Transit, HSM }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationPolicy { pub interval_days: u32, grace_period_days: u32, notification: bool, emergency_rotation: bool }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PAMProfile {
    pub solution: PAMVendor,
    pub version: String,
    pub privileged_accounts: u32,
    pub session_recording: bool,
    pub session_monitoring: bool,
    pub just_in_time: bool,
    pub credential_rotation: bool,
    pub password_complexity: PasswordPolicy,
    pub mfa_enforced: bool,
    pub emergency_access: bool,
    pub break_glass: bool,
    pub approval_workflow: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PAMVendor { CyberArk, Thycotic, BeyondTrust, HashiCorp, AzurePAM, AWSIAM, GCPIdentity, Centrify, ManageEngine, Devolutions, Custom }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordPolicy { min_length: u8, complexity: bool, history: u32, max_age_days: u32, lockout_threshold: u32, lockout_duration_min: u32 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnManagement {
    pub scanner: String,
    pub scan_frequency: String,
    pub sla: SLAPolicy,
    pub patch_management: PatchPolicy,
    pub exception_process: bool,
    pub risk_scoring: RiskScoring,
    pub threat_intel_integration: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SLAPolicy { critical_hours: u32, high_hours: u32, medium_days: u32, low_days: u32 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchPolicy { auto_patch: bool, test_before_deploy: bool, maintenance_window: String, reboot_policy: String, rollback: bool }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskScoring { cvss_threshold: f32, exploitability_weight: f32, asset_criticality_weight: f32, threat_intel_weight: f32 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComplianceFramework { SOX, HIPAA, PCI_DSS, GDPR, CCPA, NIST_800_53, NIST_800_171, ISO_27001, ISO_27002, CIS_Controls, MITRE_ATTACK, FedRAMP, StateRAMP, CMMC, PCI_DSS_v4 }

pub struct EnterpriseMapper;

impl EnterpriseMapper {
    pub fn new() -> Self { Self }
    
    pub fn map_environment(&self, env: &EnvironmentFeatures) -> EnterpriseMap {
        EnterpriseMap {
            active_directory: ADProfile {
                present: env.os_type == 0 || env.os_type == 3, // Windows
                domain: "corp.example.com".into(),
                forest: "example.com".into(),
                domain_controllers: vec!["dc01.corp.example.com".into(), "dc02.corp.example.com".into()],
                functional_level: ADFunctionalLevel::Win2016,
                trusts: vec![],
                gpos: vec![GPO { name: "Default Domain Policy".into(), id: "{31B2F340-016D-11D2-945F-00C04FB984F9}".into(), scope: GPOScope::Domain, settings: vec!["PasswordPolicy".into(), "AccountLockout".into()], enforced: true, blocked_inheritance: false }],
                tiered_admin: true,
                protected_users: true,
                authentication_policy: AuthPolicy::KerberosOnly,
                kerberos_armoring: true,
                pac_validation: true,
            },
            cloud_providers: vec![
                CloudProfile {
                    provider: CloudProvider::AWS,
                    account_id: "123456789012".into(),
                    regions: vec!["us-east-1".into(), "us-west-2".into()],
                    services: vec![CloudService { name: "EC2".into(), type_: ServiceType::Compute, region: "us-east-1".into(), endpoints: vec!["ec2.us-east-1.amazonaws.com".into()], iam_roles: vec![], encryption: EncryptionConfig { at_rest: true, in_transit: true, kms_key_id: Some("alias/aws/ebs".into()), customer_managed: false } }],
                    iam_roles: vec![IAMRole { arn: "arn:aws:iam::123456789012:role/EC2InstanceRole".into(), name: "EC2InstanceRole".into(), assume_role_policy: "".into(), attached_policies: vec!["AmazonSSMManagedInstanceCore".into()], inline_policies: vec![], max_session_duration: 3600, permissions_boundary: None }],
                    vpc_config: VPCConfig { vpc_id: "vpc-12345".into(), cidr_block: "10.0.0.0/16".into(), subnets: vec![], route_tables: vec![], nat_gateways: vec![], vpc_endpoints: vec![], peering_connections: vec![], transit_gateways: vec![] },
                    security_groups: vec![],
                    iam_policies: vec![],
                    cloudtrail: true,
                    config: true,
                    guardduty: true,
                    security_hub: true,
                    inspector: true,
                    macie: false,
                    detective: false,
                }
            ],
            identity_providers: vec![IdPProvider { provider: IdPProvider::AzureAD, tenant_id: "tenant-id".into(), domain: "example.com".into(), sso_enabled: true, mfa_enforced: true, conditional_access: true, passthrough_auth: false, federation: vec![], app_registrations: vec![], service_principals: vec![] }],
            endpoint_management: vec![EMDProfile { vendor: EMDVendor::Intune, version: "2401".into(), enrolled_devices: 5000, com_platforms: vec![Platform::Windows, Platform::MacOS, Platform::Linux], policies: vec![], conditional_access: true, app_protection: true, device_health: true, jailbreak_detection: true }],
            network_infrastructure: NetworkInfra { domains: vec!["corp.example.com".into()], dns_servers: vec!["10.0.0.10".into()], dhcp_servers: vec!["10.0.0.11".into()], proxies: vec![ProxyConfig { address: "proxy.corp.example.com".into(), port: 8080, auth: ProxyAuth::NTLM, bypass_list: vec!["*.example.com".into()], tls_inspection: true, pac_url: Some("http://proxy.corp.example.com/proxy.pac".into()) }], firewalls: vec![FirewallConfig { vendor: "Palo Alto".into(), model: "PA-5250".into(), version: "10.2".into(), rules: vec![], ids_ips_enabled: true, ssl_inspection: true, app_control: true, reputation: true, sandbox: true }], ids_ips: vec![IDSIPSConfig { vendor: "Palo Alto".into(), mode: IDSMode::Inline, signatures: 50000, custom_rules: 100, ssl_inspection: true, threat_intel_feeds: vec![], ml_detection: true }], network_segmentation: true, zero_trust: true, sase: false, sdp: false },
            security_controls: SecurityControls { dlp: DLPConfig { enabled: true, vendor: "Forcepoint".into(), policies: 50, endpoints: true, network: true, cloud: true, email: true }, casb: CASBConfig { enabled: true, vendor: "Netskope".into(), discovered_apps: 200, sanctioned: 50, unsanctioned: 150, risk_score: 7.5 }, epp: EPPConfig { vendor: "CrowdStrike".into(), version: "7.14".into(), features: vec!["NGFW".into(), "EDR".into()], coverage: 0.95 }, edr: EDRConfig { vendor: "CrowdStrike".into(), version: "7.14".into(), coverage: 0.95, response_time_sec: 300 }, xdr: XDRConfig { enabled: true, vendor: "CrowdStrike".into(), data_sources: vec!["endpoint".into(), "network".into(), "cloud".into(), "identity".into()], correlation_rules: 500 }, sim: SIMConfig { enabled: true, vendor: "Splunk".into(), eps: 50000, retention_days: 90, correlation_rules: 1000 }, soar: SOARConfig { enabled: true, vendor: "Phantom".into(), playbooks: 200, integrations: 150, avg_response_sec: 180 }, threat_intel: ThreatIntelConfig { feeds: vec!["MISP".into(), "AlienVault".into()], platforms: vec!["TIP".into()], enrichment: true, scoring: true, sharing: true }, vulnerability_scanner: vec![ScannerConfig { vendor: "Qualys".into(), type_: ScannerType::Network, schedule: "weekly".into(), credentials: true, authenticated: true }], pen_test_platform: vec!["Cobalt Strike".into(), "Metasploit".into(), "Sliver".into(), "C2".into()] },
            logging_monitoring: LoggingMonitoring { sim: true, log_sources: vec![LogSource { name: "Windows Security".into(), type_: LogType::WindowsEvent, format: "EVTX".into(), eps: 10000, retention: 90, parsed: true }], retention_days: 365, hot_storage_days: 30, cold_storage_days: 365, alert_rules: 500, dashboards: 100, ml_anomaly_detection: true, ueba: true },
            backup_dr: BackupDR { backup_solution: "Veeam".into(), frequency: BackupFrequency::Daily, retention: RetentionPolicy { daily: 7, weekly: 4, monthly: 12, yearly: 7 }, encryption: true, immutable: true, air_gap: true, rto_hours: 4, rpo_hours: 1, tested: true, last_test: 0, dr_site: DRSiteType::Warm, replication: ReplicationType::Async },
            ci_cd_pipelines: vec![CICDPipeline { name: "main".into(), platform: CICDPlatform::GitHubActions, repositories: vec!["org/repo".into()], stages: vec![PipelineStage { name: "build".into(), jobs: vec![JobConfig { name: "compile".into(), runner: "ubuntu-latest".into(), steps: vec![StepConfig { name: "build".into(), type_: StepType::Script, command: "make build".into(), env: HashMap::new(), secrets: vec![], artifacts: vec!["binary".into()] }], env: HashMap::new(), timeout: 3600 }], dependencies: vec![], conditions: vec![] }], secrets: vec!["AWS_KEY".into()], runners: vec![RunnerConfig { name: "github-hosted".into(), type_: RunnerType::Hosted, labels: vec!["ubuntu-latest".into()], os: "linux".into(), architecture: "x64".into(), gpu: false }], artifacts: vec!["binary".into()], deployment_targets: vec!["k8s-prod".into()], approval_gates: true, security_scans: vec![ScanType::SAST, ScanType::SCA, ScanType::Container, ScanType::Secret] }],
            container_orchestration: ContainerOrchestration { platform: K8sPlatform::EKS, version: "1.28".into(), clusters: vec![K8sCluster { name: "prod".into(), endpoint: "https://prod.eks.amazonaws.com".into(), ca_cert: "".into(), version: "1.28".into(), nodes: vec![], namespaces: vec!["default".into(), "kube-system".into(), "monitoring".into()], workloads: vec![] }], cni: "aws-vpc".into(), csi: "ebs".into(), ingress: "alb".into(), service_mesh: Some("istio".into()), admission_controllers: vec!["PodSecurity".into(), "OPA".into()], policies: vec![PolicyConfig { name: "restricted".into(), type_: PolicyType::PodSecurityPolicy, spec: "restricted".into() }], rbac: RBACConfig { roles: 50, bindings: 200, cluster_roles: 20, cluster_bindings: 100, subjects: vec!["system:serviceaccount:kube-system:default".into()] }, secrets_management: K8sSecretsConfig { encryption: true, provider: "aws-kms".into(), rotation: true, external_secrets: true, vault_integration: true } },
            secrets_management: SecretsManagement { vault: VaultConfig { address: "https://vault.example.com".into(), namespace: "".into(), auth_methods: vec!["ldap".into(), "aws-iam".into()], seal_type: SealType::AutoUnseal, ha: true, performance_replication: false, dr_replication: true }, aws_secrets_manager: true, azure_key_vault: false, gcp_secret_manager: false, kubernetes_secrets: true, doppler: false, onepassword: false, bitwarden: false, lastpass: false, keepass: false, rotation_policy: RotationPolicy { interval_days: 90, grace_period_days: 7, notification: true, emergency_rotation: true }, audit_logging: true, dynamic_secrets: true, just_in_time: true },
            privileged_access: PAMProfile { solution: PAMVendor::CyberArk, version: "12.6".into(), privileged_accounts: 500, session_recording: true, session_monitoring: true, just_in_time: true, credential_rotation: true, password_complexity: PasswordPolicy { min_length: 16, complexity: true, history: 24, max_age_days: 90, lockout_threshold: 5, lockout_duration_min: 30 }, mfa_enforced: true, emergency_access: true, break_glass: true, approval_workflow: true },
            vulnerability_management: VulnManagement { scanner: "Qualys".into(), scan_frequency: "weekly".into(), sla: SLAPolicy { critical_hours: 24, high_hours: 72, medium_days: 30, low_days: 90 }, patch_management: PatchPolicy { auto_patch: false, test_before_deploy: true, maintenance_window: "Sun 02:00-06:00".into(), reboot_policy: "deferred".into(), rollback: true }, exception_process: true, risk_scoring: RiskScoring { cvss_threshold: 7.0, exploitability_weight: 0.4, asset_criticality_weight: 0.3, threat_intel_weight: 0.3 }, threat_intel_integration: true },
            compliance_frameworks: vec![ComplianceFramework::NIST_800_53, ComplianceFramework::ISO_27001, ComplianceFramework::CIS_Controls, ComplianceFramework::MITRE_ATTACK],
        }
    }
}