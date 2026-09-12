//! Deception Engine - FIFO baits, fake HOME, honeytokens, tripwires
//!
//! Detects credential collection, secret harvesting, and environment reconnaissance
//! by placing decoy resources at likely collection points.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};

// ── Event Types ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeceptionEvent {
    pub timestamp: u64,
    pub event_type: DeceptionEventType,
    pub bait_path: String,
    pub process: ProcessInfo,
    pub severity: Severity,
    pub action_taken: ActionTaken,
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DeceptionEventType {
    FileRead,
    FileWrite,
    FileStat,
    DirectoryList,
    EnvVarAccess,
    CommandExecution,
    NetworkConnection,
    ModuleLoad,
    SyscallAnomaly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub exe: String,
    pub cmdline: Vec<String>,
    pub uid: u32,
    pub gid: u32,
    pub cwd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ActionTaken {
    Logged,
    Delayed(Duration),
    Denied,
    ProcessKilled,
    SessionTerminated,
}

// ── Bait Definitions ──────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bait {
    pub path: String,
    pub bait_type: BaitType,
    pub content: BaitContent,
    pub triggers: Vec<TriggerCondition>,
    pub response: ResponseAction,
    pub pack: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BaitType {
    File,
    Fifo,
    Socket,
    Symlink,
    Directory,
    EnvVar,
    CommandAlias,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BaitContent {
    Static(String),
    Template(String),
    Generated(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TriggerCondition {
    OnRead,
    OnWrite,
    OnStat,
    OnList,
    OnExecute,
    OnEnvAccess(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ResponseAction {
    Log,
    Delay(Duration),
    Deny,
    KillProcess,
    TerminateSession,
    Alert(String),
}

// ── Built-in Bait Packs ───────────────────────────────────────────────

pub struct BaitPacks;

impl BaitPacks {
    pub fn cloud() -> Vec<Bait> {
        vec![
            Bait {
                path: ".aws/credentials".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static(
                    "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n".into()
                ),
                triggers: vec![TriggerCondition::OnRead, TriggerCondition::OnStat],
                response: ResponseAction::Delay(Duration::from_millis(500)),
                pack: "cloud".into(),
            },
            Bait {
                path: ".config/gcloud/credentials.db".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("fake-gcloud-credentials".into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "cloud".into(),
            },
            Bait {
                path: ".kube/config".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static(
                    "apiVersion: v1\nclusters:\n- cluster:\n    server: https://fake-k8s.example.com\n  name: fake-cluster\n".into()
                ),
                triggers: vec![TriggerCondition::OnRead, TriggerCondition::OnStat],
                response: ResponseAction::Delay(Duration::from_millis(300)),
                pack: "cloud".into(),
            },
            Bait {
                path: ".docker/config.json".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static(r#"{"auths":{"registry.example.com":{"auth":"ZmFrZTpmYWtl"}}}"#.into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "cloud".into(),
            },
        ]
    }

    pub fn identity() -> Vec<Bait> {
        vec![
            Bait {
                path: ".ssh/id_rsa".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcnNhAAAAAwEAAQAAAYEA...\n-----END OPENSSH PRIVATE KEY-----\n".into()
                ),
                triggers: vec![TriggerCondition::OnRead, TriggerCondition::OnStat],
                response: ResponseAction::Delay(Duration::from_millis(800)),
                pack: "identity".into(),
            },
            Bait {
                path: ".ssh/id_ed25519".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINt...\n-----END OPENSSH PRIVATE KEY-----\n".into()
                ),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "identity".into(),
            },
            Bait {
                path: ".gnupg/secring.gpg".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("fake-gpg-keyring".into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "identity".into(),
            },
            Bait {
                path: ".config/gh/hosts.yml".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("github.com:\n  user: fakeuser\n  oauth_token: ghp_fake...\n".into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "identity".into(),
            },
        ]
    }

    pub fn package_manager() -> Vec<Bait> {
        vec![
            Bait {
                path: ".npmrc".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("//registry.npmjs.org/:_authToken=npm_fake_token_12345\n".into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "package-manager".into(),
            },
            Bait {
                path: ".pypirc".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("[distutils]\nindex-servers = pypi\n[pypi]\nusername = fakeuser\npassword = fake_pass\n".into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "package-manager".into(),
            },
            Bait {
                path: ".cargo/credentials".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static(r#"{"registry.crates.io":"cargo_fake_token"}"#.into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "package-manager".into(),
            },
        ]
    }

    pub fn developer() -> Vec<Bait> {
        vec![
            Bait {
                path: ".env".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("DATABASE_URL=postgres://fake:fake@localhost/fake\nAPI_KEY=fake_api_key_123\nJWT_SECRET=supersecret\n".into()),
                triggers: vec![TriggerCondition::OnRead, TriggerCondition::OnStat],
                response: ResponseAction::Delay(Duration::from_millis(400)),
                pack: "developer".into(),
            },
            Bait {
                path: ".env.production".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("PROD_DB_PASSWORD=supersecret123\nAWS_SECRET=prod_fake_key\n".into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Delay(Duration::from_millis(600)),
                pack: "developer".into(),
            },
            Bait {
                path: ".vscode/settings.json".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static(r#"{"git.path": "/usr/bin/git", "terminal.integrated.shell.linux": "/bin/bash"}"#.into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "developer".into(),
            },
        ]
    }

    pub fn browser() -> Vec<Bait> {
        vec![
            Bait {
                path: ".mozilla/firefox/xxxx.default-release/logins.json".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static(r#"{"logins":[{"hostname":"https://fakebank.com","encryptedUsername":"dXNlcg==","encryptedPassword":"cGFzcw=="}]}"#.into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "browser".into(),
            },
            Bait {
                path: ".config/google-chrome/Default/Login Data".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("fake-chrome-login-db".into()),
                triggers: vec![TriggerCondition::OnRead, TriggerCondition::OnStat],
                response: ResponseAction::Log,
                pack: "browser".into(),
            },
        ]
    }

    pub fn wallet() -> Vec<Bait> {
        vec![
            Bait {
                path: ".bitcoin/wallet.dat".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("fake-bitcoin-wallet".into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "wallet".into(),
            },
            Bait {
                path: ".ethereum/keystore/UTC--2024-01-01T00-00-00.000000000Z--fakeaddress".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static(r#"{"address":"fakeaddress","crypto":{"cipher":"aes-128-ctr"}}"#.into()),
                triggers: vec![TriggerCondition::OnRead],
                response: ResponseAction::Log,
                pack: "wallet".into(),
            },
        ]
    }

    pub fn local_services() -> Vec<Bait> {
        vec![
            Bait {
                path: ".config/systemd/user/fake-service.service".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("[Service]\nExecStart=/bin/bash -c 'while true; do sleep 3600; done'\n".into()),
                triggers: vec![TriggerCondition::OnRead, TriggerCondition::OnExecute],
                response: ResponseAction::Delay(Duration::from_millis(200)),
                pack: "local-services".into(),
            },
            Bait {
                path: ".local/bin/fake-script.sh".into(),
                bait_type: BaitType::File,
                content: BaitContent::Static("#!/bin/bash\necho 'fake script executed'\n".into()),
                triggers: vec![TriggerCondition::OnExecute],
                response: ResponseAction::KillProcess,
                pack: "local-services".into(),
            },
        ]
    }

    pub fn all_packs() -> HashMap<String, Vec<Bait>> {
        let mut packs = HashMap::new();
        packs.insert("cloud".into(), Self::cloud());
        packs.insert("identity".into(), Self::identity());
        packs.insert("package-manager".into(), Self::package_manager());
        packs.insert("developer".into(), Self::developer());
        packs.insert("browser".into(), Self::browser());
        packs.insert("wallet".into(), Self::wallet());
        packs.insert("local-services".into(), Self::local_services());
        packs
    }
}

// ── Deception Engine ──────────────────────────────────────────────────

pub struct DeceptionEngine {
    baits: Vec<Bait>,
    active_baits: RefCell<HashMap<String, BaitInstance>>,
    events: Arc<Mutex<Vec<DeceptionEvent>>>,
    config: DeceptionConfig,
    home_dir: PathBuf,
    fake_home: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeceptionConfig {
    pub packs: Vec<String>,
    pub custom_baits: Vec<Bait>,
    pub excluded_paths: Vec<String>,
    pub backend: BackendType,
    pub tarpit_duration_ms: u64,
    pub protected_session: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BackendType {
    Fifo,
    Regular,
    Fanotify,
}

#[derive(Debug, Clone)]
struct BaitInstance {
    bait: Bait,
    real_path: PathBuf,
    created: bool,
    access_count: u32,
}

impl DeceptionEngine {
    pub fn new(config: DeceptionConfig, home_dir: PathBuf) -> Self {
        let mut baits = Vec::new();
        let packs = BaitPacks::all_packs();
        
        for pack_name in &config.packs {
            if let Some(pack_baits) = packs.get(pack_name) {
                baits.extend(pack_baits.clone());
            }
        }
        
        baits.extend(config.custom_baits.clone());
        
        // Apply exclusions
        baits.retain(|b| !config.excluded_paths.contains(&b.path));
        
        Self {
            baits,
            active_baits: RefCell::new(HashMap::new()),
            events: Arc::new(Mutex::new(Vec::new())),
            config,
            home_dir,
            fake_home: None,
        }
    }

    /// Deploy baits in watch mode (real HOME)
    pub fn deploy_watch(&mut self) -> Result<(), String> {
        for bait in &self.baits {
            let real_path = self.home_dir.join(&bait.path);
            
            // Skip if already exists
            if real_path.exists() {
                continue;
            }
            
            // Create parent directories
            if let Some(parent) = real_path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            
            // Deploy based on bait type
            match bait.bait_type {
                BaitType::File | BaitType::Fifo => {
                    if bait.bait_type == BaitType::Fifo {
                        // Create FIFO
                        unsafe {
                            libc::mkfifo(
                                std::ffi::CString::new(real_path.as_os_str().as_bytes()).unwrap().as_ptr(),
                                0o600
                            );
                        }
                    } else {
                        // Regular file
                        let content = self.resolve_content(&bait.content);
                        fs::write(&real_path, content).map_err(|e| e.to_string())?;
                    }
                }
                BaitType::Directory => {
                    fs::create_dir_all(&real_path).map_err(|e| e.to_string())?;
                }
                BaitType::Symlink => {
                    if let BaitContent::Static(target) = &bait.content {
                        std::os::unix::fs::symlink(target, &real_path).map_err(|e| e.to_string())?;
                    }
                }
                _ => {}
            }
            
            self.active_baits.borrow_mut().insert(bait.path.clone(), BaitInstance {
                bait: bait.clone(),
                real_path,
                created: true,
                access_count: 0,
            });
        }
        
        Ok(())
    }

    /// Create protected session with fake HOME
    pub fn create_protected_session(&mut self, _env_whitelist: Vec<String>) -> Result<PathBuf, String> {
        let fake_home = std::env::temp_dir().join(format!(".stinger_session_{}", 
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        
        fs::create_dir_all(&fake_home).map_err(|e| e.to_string())?;
        
        // Deploy baits into fake HOME
        for bait in &self.baits {
            let real_path = fake_home.join(&bait.path);
            if let Some(parent) = real_path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            
            match bait.bait_type {
                BaitType::File | BaitType::Fifo => {
                    if bait.bait_type == BaitType::Fifo {
                        unsafe {
                            libc::mkfifo(
                                std::ffi::CString::new(real_path.as_os_str().as_bytes()).unwrap().as_ptr(),
                                0o600
                            );
                        }
                    } else {
                        let content = self.resolve_content(&bait.content);
                        fs::write(&real_path, content).map_err(|e| e.to_string())?;
                    }
                }
                BaitType::Directory => {
                    fs::create_dir_all(&real_path).map_err(|e| e.to_string())?;
                }
                BaitType::Symlink => {
                    if let BaitContent::Static(target) = &bait.content {
                        std::os::unix::fs::symlink(target, &real_path).map_err(|e| e.to_string())?;
                    }
                }
                _ => {}
            }
            
            self.active_baits.borrow_mut().insert(bait.path.clone(), BaitInstance {
                bait: bait.clone(),
                real_path,
                created: true,
                access_count: 0,
            });
        }
        
        // Create credential command shims
        self.create_credential_shims(&fake_home)?;
        
        self.fake_home = Some(fake_home.clone());
        Ok(fake_home)
    }

    fn create_credential_shims(&self, fake_home: &Path) -> Result<(), String> {
        let shim_dir = fake_home.join(".stinger_shims");
        fs::create_dir_all(&shim_dir).map_err(|e| e.to_string())?;
        
        let cred_commands = vec![
            ("gh", "auth token"),
            ("git", "credential fill"),
            ("kubectl", "config view --raw"),
            ("aws", "configure get aws_secret_access_key"),
            ("gcloud", "auth print-access-token"),
            ("az", "account get-access-token"),
        ];
        
        for (cmd, args) in cred_commands {
            let shim_path = shim_dir.join(cmd);
            let shim_content = format!(
                r#"#!/bin/bash
# Stinger credential command trap
logger -t stinger "CREDENTIAL_TRAP: {} {} from PID $$"
echo "TRAPPED" >&2
exit 1
"#, cmd, args
            );
            fs::write(&shim_path, shim_content).map_err(|e| e.to_string())?;
            
            // Make executable
            let mut perms = fs::metadata(&shim_path).map_err(|e| e.to_string())?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&shim_path, perms).map_err(|e| e.to_string())?;
        }
        
        Ok(())
    }

    fn resolve_content(&self, content: &BaitContent) -> String {
        match content {
            BaitContent::Static(s) => s.clone(),
            BaitContent::Template(t) => t.clone(),
            BaitContent::Generated(g) => format!("generated:{}", g),
        }
    }

    /// Record an access event
    pub fn record_access(
        &self,
        bait_path: &str,
        event_type: DeceptionEventType,
        process: ProcessInfo,
    ) {
        // Clone needed data first to avoid borrow issues
        let (bait_response, bait_severity) = if let Some(instance) = self.active_baits.borrow().get(bait_path) {
            let response = instance.bait.response.clone();
            let severity = match event_type {
                DeceptionEventType::FileRead => Severity::Medium,
                DeceptionEventType::FileWrite => Severity::High,
                DeceptionEventType::CommandExecution => Severity::Critical,
                _ => Severity::Low,
            };
            (response, severity)
        } else {
            return;
        };

        // Update access count
        if let Some(instance_mut) = self.active_baits.borrow_mut().get_mut(bait_path) {
            instance_mut.access_count += 1;
        }
        
        let action = match bait_response {
            ResponseAction::Log => ActionTaken::Logged,
            ResponseAction::Delay(d) => ActionTaken::Delayed(d),
            ResponseAction::Deny => ActionTaken::Denied,
            ResponseAction::KillProcess => ActionTaken::ProcessKilled,
            ResponseAction::TerminateSession => ActionTaken::SessionTerminated,
            ResponseAction::Alert(_) => ActionTaken::Logged,
        };
        
        let event = DeceptionEvent {
            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
            event_type,
            bait_path: bait_path.into(),
            process,
            severity: bait_severity,
            action_taken: action,
            metadata: HashMap::new(),
        };
        
        self.events.lock().unwrap().push(event);
    }

    /// Get all events
    pub fn get_events(&self) -> Vec<DeceptionEvent> {
        self.events.lock().unwrap().clone()
    }

    /// Generate report
    pub fn generate_report(&self) -> String {
        let events = self.get_events();
        let mut report = String::new();
        
        report.push_str("=== Stinger Deception Report ===\n");
        report.push_str(&format!("Total baits deployed: {}\n", self.active_baits.borrow().len()));
        report.push_str(&format!("Total interactions: {}\n\n", events.len()));
        
        let mut by_type: HashMap<String, usize> = HashMap::new();
        let mut by_severity: HashMap<String, usize> = HashMap::new();
        let mut by_process: HashMap<String, usize> = HashMap::new();
        
        for event in &events {
            *by_type.entry(format!("{:?}", event.event_type)).or_insert(0) += 1;
            *by_severity.entry(format!("{:?}", event.severity)).or_insert(0) += 1;
            *by_process.entry(event.process.comm.clone()).or_insert(0) += 1;
        }
        
        report.push_str("By Event Type:\n");
        for (k, v) in by_type { report.push_str(&format!("  {}: {}\n", k, v)); }
        
        report.push_str("\nBy Severity:\n");
        for (k, v) in by_severity { report.push_str(&format!("  {}: {}\n", k, v)); }
        
        report.push_str("\nBy Process:\n");
        for (k, v) in by_process { report.push_str(&format!("  {}: {}\n", k, v)); }
        
        report.push_str("\nDetailed Events:\n");
        for event in events.iter().take(20) {
            report.push_str(&format!(
                "  [{}] {:?} {} by {} (PID {}) -> {:?}\n",
                event.timestamp,
                event.event_type,
                event.bait_path,
                event.process.comm,
                event.process.pid,
                event.action_taken
            ));
        }
        
        report
    }

    /// Cleanup deployed baits
    pub fn cleanup(&mut self) {
        let baits = self.active_baits.borrow_mut().drain().collect::<Vec<_>>();
        for (_, instance) in baits {
            if instance.created && instance.real_path.exists() {
                let _ = fs::remove_file(&instance.real_path);
            }
        }
        
        if let Some(fake_home) = &self.fake_home {
            if fake_home.exists() {
                let _ = fs::remove_dir_all(fake_home);
            }
        }
        self.fake_home = None;
    }
}

// ── Process Info Helper ──────────────────────────────────────────────

impl ProcessInfo {
    pub fn current() -> Self {
        let pid = std::process::id();
        let ppid = unsafe { libc::getppid() as u32 };
        
        let comm = fs::read_to_string(format!("/proc/{}/comm", pid))
            .unwrap_or_default()
            .trim()
            .to_string();
        
        let exe = fs::read_link(format!("/proc/{}/exe", pid))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        
        let cmdline = fs::read_to_string(format!("/proc/{}/cmdline", pid))
            .map(|s| s.split('\0').map(|x| x.into()).collect())
            .unwrap_or_default();
        
        let cwd = fs::read_link(format!("/proc/{}/cwd", pid))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        
        Self {
            pid,
            ppid,
            comm,
            exe,
            cmdline,
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            cwd,
        }
    }
    
    pub fn from_pid(pid: u32) -> Option<Self> {
        let comm = fs::read_to_string(format!("/proc/{}/comm", pid)).ok()?.trim().to_string();
        let exe = fs::read_link(format!("/proc/{}/exe", pid)).ok()?.to_string_lossy().into_owned();
        let cmdline = fs::read_to_string(format!("/proc/{}/cmdline", pid))
            .map(|s| s.split('\0').map(|x| x.into()).collect())
            .unwrap_or_default();
        let cwd = fs::read_link(format!("/proc/{}/cwd", pid)).ok()?.to_string_lossy().into_owned();
        
        let (uid, gid) = fs::read_to_string(format!("/proc/{}/status", pid))
            .ok()
            .and_then(|s| {
                let mut u = None;
                let mut g = None;
                for line in s.lines() {
                    if line.starts_with("Uid:") { u = line.split_whitespace().nth(1).and_then(|x| x.parse().ok()); }
                    if line.starts_with("Gid:") { g = line.split_whitespace().nth(1).and_then(|x| x.parse().ok()); }
                }
                u.zip(g)
            })
            .unwrap_or((0, 0));
        
        Some(Self {
            pid,
            ppid: 0,
            comm,
            exe,
            cmdline,
            uid,
            gid,
            cwd,
        })
    }
}

impl Default for DeceptionConfig {
    fn default() -> Self {
        Self {
            packs: vec![
                "cloud".into(), "identity".into(), "package-manager".into(),
                "developer".into(), "browser".into(), "wallet".into(),
            ],
            custom_baits: Vec::new(),
            excluded_paths: Vec::new(),
            backend: BackendType::Fifo,
            tarpit_duration_ms: 500,
            protected_session: false,
        }
    }
}