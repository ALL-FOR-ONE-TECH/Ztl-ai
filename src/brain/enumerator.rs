//! Real System Enumerator - gathers actual OS/kernel/hardware/EDR/vuln data from this machine

use crate::features::vector::EnvironmentFeatures;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealSystemProfile {
    pub kernel: KernelDetails,
    pub hardware: HardwareDetails,
    pub os: OSDetails,
    pub edr_av: EDRAVDetails,
    pub services: Vec<ServiceInfo>,
    pub processes: Vec<ProcessInfo>,
    pub network: NetworkDetails,
    pub vulnerabilities: Vec<VulnFinding>,
    pub attack_surface: AttackSurface,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelDetails {
    pub version: String,
    pub release: String,
    pub arch: String,
    pub config: KernelConfig,
    pub modules: Vec<KernelModule>,
    pub sysctl: HashMap<String, String>,
    pub kptr_restrict: i32,
    pub dmesg_restrict: i32,
    pub lockdown: String,
    pub kpti: bool,
    pub spectre_mitigations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelConfig {
    pub config_path: String,
    pub configs: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelModule {
    pub name: String,
    pub size: u64,
    pub used_by: u32,
    pub status: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareDetails {
    pub cpu_model: String,
    pub cpu_cores: u32,
    pub cpu_flags: Vec<String>,
    pub memory_total: u64,
    pub memory_available: u64,
    pub has_smt: bool,
    pub has_virtualization: bool,
    pub firmware: FirmwareInfo,
    pub pci_devices: Vec<PCIDevice>,
    pub usb_devices: Vec<USBDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareInfo {
    pub vendor: String,
    pub version: String,
    pub date: String,
    pub type_: String, // BIOS/UEFI
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PCIDevice {
    pub bus: String,
    pub device: String,
    pub vendor_id: String,
    pub device_id: String,
    pub class: String,
    pub driver: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct USBDevice {
    pub bus: String,
    pub device: String,
    pub vendor_id: String,
    pub product_id: String,
    pub class: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OSDetails {
    pub name: String,
    pub version: String,
    pub id: String,
    pub id_like: String,
    pub pretty_name: String,
    pub codename: String,
    pub build_id: String,
    pub variant: Option<String>,
    pub variant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EDRAVDetails {
    pub detected: Vec<EDRProduct>,
    pub kernel_driver: bool,
    pub edr_processes: Vec<String>,
    pub edr_files: Vec<String>,
    pub edr_services: Vec<String>,
    pub edr_network: Vec<String>,
    pub av_signatures: Vec<String>,
    pub hips_active: bool,
    pub firewall_active: bool,
    pub auditd_active: bool,
    pub selinux_mode: String,
    pub apparmor_profiles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EDRProduct {
    pub name: String,
    pub vendor: String,
    pub version: Option<String>,
    pub process_names: Vec<String>,
    pub driver_name: Option<String>,
    pub confidence: f32,
    pub telemetry: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub status: String, // running/stopped/failed
    pub enabled: bool,
    pub pid: Option<u32>,
    pub user: String,
    pub command: String,
    pub memory_mb: u64,
    pub cpu_percent: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub cmdline: String,
    pub user: String,
    pub state: String,
    pub cpu_percent: f32,
    pub memory_mb: u64,
    pub threads: u32,
    pub open_files: u32,
    pub connections: u32,
    pub start_time: String,
    pub cgroup: Option<String>,
    pub namespace: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDetails {
    pub interfaces: Vec<NetworkInterface>,
    pub listening_ports: Vec<ListeningPort>,
    pub established_connections: Vec<Connection>,
    pub routing_table: Vec<Route>,
    pub dns_servers: Vec<String>,
    pub firewall_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub index: u32,
    pub mac: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub mtu: u32,
    pub flags: Vec<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPort {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Route {
    pub destination: String,
    pub gateway: String,
    pub interface: String,
    pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnFinding {
    pub cve_id: String,
    pub title: String,
    pub severity: String,
    pub cvss: f32,
    pub affected_component: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub exploit_available: bool,
    pub exploit_maturity: String, // poc, weaponized, high, functional
    pub local_check: String,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackSurface {
    pub suid_binaries: Vec<String>,
    pub sgid_binaries: Vec<String>,
    pub capabilities_binaries: Vec<String>,
    pub writable_paths: Vec<String>,
    pub world_writable_dirs: Vec<String>,
    pub cron_jobs: Vec<String>,
    pub systemd_timers: Vec<String>,
    pub sudo_rules: Vec<String>,
    pub ssh_keys: Vec<String>,
    pub container_runtimes: Vec<String>,
    pub kernel_exploits: Vec<String>,
    pub exposed_services: Vec<String>,
}

pub struct SystemEnumerator;

impl SystemEnumerator {
    pub fn new() -> Self { Self }

    pub fn enumerate(&self) -> RealSystemProfile {
        RealSystemProfile {
            kernel: self.enumerate_kernel(),
            hardware: self.enumerate_hardware(),
            os: self.enumerate_os(),
            edr_av: self.enumerate_edr_av(),
            services: self.enumerate_services(),
            processes: self.enumerate_processes(),
            network: self.enumerate_network(),
            vulnerabilities: self.enumerate_vulnerabilities(),
            attack_surface: self.analyze_attack_surface(),
        }
    }

    fn enumerate_kernel(&self) -> KernelDetails {
        let version = fs::read_to_string("/proc/version").unwrap_or_default();
        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let arch = fs::read_to_string("/proc/sys/kernel/ostype").unwrap_or_default();

        let kptr_restrict = fs::read_to_string("/proc/sys/kernel/kptr_restrict")
            .unwrap_or("0".into()).trim().parse().unwrap_or(0);
        let dmesg_restrict = fs::read_to_string("/proc/sys/kernel/dmesg_restrict")
            .unwrap_or("0".into()).trim().parse().unwrap_or(0);

        let lockdown = fs::read_to_string("/sys/kernel/security/lockdown")
            .unwrap_or("none".into()).trim().to_string();

        let kpti = fs::read_to_string("/sys/kernel/debug/x86/pti_enabled")
            .or_else(|_| fs::read_to_string("/proc/cpuinfo"))
            .map(|s| s.contains("pti") || s.contains("kpti"))
            .unwrap_or(false);

        let mut spectre = Vec::new();
        if let Ok(mitigations) = fs::read_dir("/sys/devices/system/cpu/vulnerabilities") {
            for entry in mitigations.flatten() {
                if let Ok(content) = fs::read_to_string(entry.path()) {
                    if !content.trim().contains("Not affected") && !content.trim().contains("Vulnerable") {
                        spectre.push(format!("{}: {}", entry.file_name().to_string_lossy(), content.trim()));
                    }
                }
            }
        }

        let modules = self.get_kernel_modules();
        let sysctl = self.get_sysctl_values();
        let config = self.get_kernel_config();

        KernelDetails {
            version,
            release: release.trim().to_string(),
            arch: arch.trim().to_string(),
            config,
            modules,
            sysctl,
            kptr_restrict,
            dmesg_restrict,
            lockdown,
            kpti,
            spectre_mitigations: spectre,
        }
    }

    fn get_kernel_modules(&self) -> Vec<KernelModule> {
        let mut modules = Vec::new();
        if let Ok(output) = Command::new("lsmod").output() {
            let out = String::from_utf8_lossy(&output.stdout);
            for line in out.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    modules.push(KernelModule {
                        name: parts[0].into(),
                        size: parts[1].parse().unwrap_or(0),
                        used_by: parts[2].parse().unwrap_or(0),
                        status: if parts.len() > 3 { parts[3..].join(" ") } else { "Live".into() },
                        path: self.find_module_path(parts[0]),
                    });
                }
            }
        }
        modules
    }

    fn find_module_path(&self, name: &str) -> Option<String> {
        let paths = ["/lib/modules", "/usr/lib/modules"];
        for base in paths {
            if let Ok(entries) = fs::read_dir(base) {
                for entry in entries.flatten() {
                    if entry.path().join(format!("{}.ko", name)).exists() 
                        || entry.path().join(format!("{}.ko.xz", name)).exists()
                        || entry.path().join(format!("{}.ko.zst", name)).exists() {
                        return Some(entry.path().join(format!("{}.ko", name)).to_string_lossy().into());
                    }
                }
            }
        }
        None
    }

    fn get_sysctl_values(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let keys = [
            "kernel.kptr_restrict", "kernel.dmesg_restrict", "kernel.perf_event_paranoid",
            "kernel.yama.ptrace_scope", "vm.mmap_min_addr", "net.ipv4.ip_forward",
            "net.ipv4.conf.all.send_redirects", "net.ipv4.conf.all.accept_redirects",
            "fs.protected_hardlinks", "fs.protected_symlinks", "fs.suid_dumpable",
        ];
        for key in keys {
            if let Ok(output) = Command::new("sysctl").arg("-n").arg(key).output() {
                let val = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !val.is_empty() {
                    map.insert(key.into(), val);
                }
            }
        }
        map
    }

    fn get_kernel_config(&self) -> KernelConfig {
        let mut configs = HashMap::new();
        let config_paths = [
            "/proc/config.gz",
            "/boot/config-$(uname -r)",
            "/usr/src/linux/.config",
        ];
        
        for path in config_paths {
            let expanded = path.replace("$(uname -r)", &self.get_kernel_release());
            if expanded.ends_with(".gz") {
                if let Ok(output) = Command::new("zcat").arg(&expanded).output() {
                    let content = String::from_utf8_lossy(&output.stdout);
                    for line in content.lines() {
                        if line.starts_with("CONFIG_") && (line.contains("=y") || line.contains("=m")) {
                            if let Some(eq) = line.find('=') {
                                configs.insert(line[..eq].into(), line[eq+1..].into());
                            }
                        }
                    }
                    break;
                }
            } else if expanded.starts_with('/') && fs::metadata(&expanded).is_ok() {
                if let Ok(content) = fs::read_to_string(&expanded) {
                    for line in content.lines() {
                        if line.starts_with("CONFIG_") && (line.contains("=y") || line.contains("=m")) {
                            if let Some(eq) = line.find('=') {
                                configs.insert(line[..eq].into(), line[eq+1..].into());
                            }
                        }
                    }
                    break;
                }
            }
        }
        KernelConfig { config_path: "auto-detected".into(), configs }
    }

    fn get_kernel_release(&self) -> String {
        fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string()
    }

    fn enumerate_hardware(&self) -> HardwareDetails {
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        
        let cpu_model = cpuinfo.lines()
            .find(|l| l.starts_with("model name"))
            .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
            .unwrap_or("Unknown".into());
        
        let cpu_cores = cpuinfo.lines().filter(|l| l.starts_with("processor")).count() as u32;
        
        let cpu_flags = cpuinfo.lines()
            .find(|l| l.starts_with("flags"))
            .map(|l| l.split(':').nth(1).unwrap_or("").split_whitespace().map(|s| s.into()).collect())
            .unwrap_or_default();

        let memory_total = meminfo.lines()
            .find(|l| l.starts_with("MemTotal:"))
            .map(|l| l.split_whitespace().nth(1).unwrap_or("0").parse().unwrap_or(0))
            .unwrap_or(0) * 1024;
        
        let memory_available = meminfo.lines()
            .find(|l| l.starts_with("MemAvailable:"))
            .map(|l| l.split_whitespace().nth(1).unwrap_or("0").parse().unwrap_or(0))
            .unwrap_or(0) * 1024;

        let has_smt = cpu_cores > 1 && cpuinfo.lines().any(|l| l.contains("smt") || l.contains("ht"));
        let has_virtualization = cpuinfo.contains("vmx") || cpuinfo.contains("svm");

        HardwareDetails {
            cpu_model,
            cpu_cores,
            cpu_flags,
            memory_total,
            memory_available,
            has_smt,
            has_virtualization,
            firmware: self.get_firmware_info(),
            pci_devices: self.get_pci_devices(),
            usb_devices: self.get_usb_devices(),
        }
    }

    fn get_firmware_info(&self) -> FirmwareInfo {
        let vendor = fs::read_to_string("/sys/class/dmi/id/board_vendor").unwrap_or_default().trim().to_string();
        let version = fs::read_to_string("/sys/class/dmi/id/bios_version").unwrap_or_default().trim().to_string();
        let date = fs::read_to_string("/sys/class/dmi/id/bios_date").unwrap_or_default().trim().to_string();
        let type_ = if fs::metadata("/sys/firmware/efi").is_ok() { "UEFI" } else { "BIOS" };
        FirmwareInfo { vendor, version, date, type_: type_.into() }
    }

    fn get_pci_devices(&self) -> Vec<PCIDevice> {
        let mut devices = Vec::new();
        if let Ok(output) = Command::new("lspci").args(&["-nn", "-v"]).output() {
            let out = String::from_utf8_lossy(&output.stdout);
            let mut current: Option<PCIDevice> = None;
            for line in out.lines() {
                if line.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) && line.contains(':') && line.contains('[') {
                    if let Some(d) = current.take() { devices.push(d); }
                    let parts: Vec<&str> = line.splitn(3, ' ').collect();
                    if parts.len() >= 3 {
                        let ids = parts[2].trim_matches(|c| c == '[' || c == ']');
                        let id_parts: Vec<&str> = ids.split(':').collect();
                        current = Some(PCIDevice {
                            bus: parts[0].into(),
                            device: "".into(),
                            vendor_id: id_parts.get(0).unwrap_or(&"").to_string(),
                            device_id: id_parts.get(1).unwrap_or(&"").to_string(),
                            class: parts[1].trim_end_matches(':').into(),
                            driver: None,
                        });
                    }
                } else if line.contains("Kernel driver in use:") {
                    if let Some(ref mut d) = current {
                        d.driver = Some(line.split(':').nth(1).unwrap_or("").trim().into());
                    }
                }
            }
            if let Some(d) = current { devices.push(d); }
        }
        devices
    }

    fn get_usb_devices(&self) -> Vec<USBDevice> {
        let mut devices = Vec::new();
        if let Ok(output) = Command::new("lsusb").args(&["-v"]).output() {
            let out = String::from_utf8_lossy(&output.stdout);
            let mut current: Option<USBDevice> = None;
            for line in out.lines() {
                if line.starts_with("Bus ") && line.contains("ID ") {
                    if let Some(d) = current.take() { devices.push(d); }
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    let id_idx = parts.iter().position(|p| *p == "ID").unwrap_or(0);
                    let ids = parts.get(id_idx + 1).unwrap_or(&"0000:0000");
                    let id_parts: Vec<&str> = ids.split(':').collect();
                    current = Some(USBDevice {
                        bus: parts.get(1).unwrap_or(&"").trim_end_matches(':').into(),
                        device: parts.get(3).unwrap_or(&"").trim_end_matches(':').into(),
                        vendor_id: id_parts.get(0).unwrap_or(&"").to_string(),
                        product_id: id_parts.get(1).unwrap_or(&"").to_string(),
                        class: "".into(),
                        manufacturer: None,
                        product: None,
                    });
                } else if line.contains("iManufacturer") {
                    if let Some(ref mut d) = current {
                        d.manufacturer = Some(line.split_whitespace().nth(1).unwrap_or("").into());
                    }
                } else if line.contains("iProduct") {
                    if let Some(ref mut d) = current {
                        d.product = Some(line.split_whitespace().nth(1).unwrap_or("").into());
                    }
                } else if line.contains("bDeviceClass") {
                    if let Some(ref mut d) = current {
                        d.class = line.split_whitespace().nth(1).unwrap_or("").into();
                    }
                }
            }
            if let Some(d) = current { devices.push(d); }
        }
        devices
    }

    fn enumerate_os(&self) -> OSDetails {
        let mut os = OSDetails {
            name: "Linux".into(),
            version: "".into(),
            id: "".into(),
            id_like: "".into(),
            pretty_name: "".into(),
            codename: "".into(),
            build_id: "".into(),
            variant: None,
            variant_id: None,
        };
        if let Ok(content) = fs::read_to_string("/etc/os-release") {
            for line in content.lines() {
                if let Some(eq) = line.find('=') {
                    let key = &line[..eq];
                    let val = line[eq+1..].trim_matches('"');
                    match key {
                        "NAME" => os.name = val.into(),
                        "VERSION" => os.version = val.into(),
                        "ID" => os.id = val.into(),
                        "ID_LIKE" => os.id_like = val.into(),
                        "PRETTY_NAME" => os.pretty_name = val.into(),
                        "VERSION_CODENAME" => os.codename = val.into(),
                        "BUILD_ID" => os.build_id = val.into(),
                        "VARIANT" => os.variant = Some(val.into()),
                        "VARIANT_ID" => os.variant_id = Some(val.into()),
                        _ => {}
                    }
                }
            }
        }
        os
    }

    fn enumerate_edr_av(&self) -> EDRAVDetails {
        let mut detected = Vec::new();
        let mut edr_processes = Vec::new();
        let mut edr_files = Vec::new();
        let mut edr_services = Vec::new();

        // Known EDR/AV process names
        let edr_signatures = [
            ("CrowdStrike Falcon", "falcon-sensor", vec!["falcon-sensor", "falcond"], vec!["/opt/CrowdStrike"], vec!["falcon-sensor"]),
            ("SentinelOne", "sentinelone", vec!["sentinel-agent", "sentinelctl"], vec!["/opt/sentinelone"], vec!["sentinelone"]),
            ("Microsoft Defender", "wdav", vec!["wdavdaemon", "msmpeng", "mde"], vec!["/opt/microsoft/mdatp"], vec!["mdatp"]),
            ("Carbon Black", "cb", vec!["cbagent", "cbsensor"], vec!["/opt/carbonblack"], vec!["cbagent"]),
            ("Cortex XDR", "cortex", vec!["cytool", "cyserver"], vec!["/opt/traps"], vec!["cytool"]),
            ("Elastic Defend", "elastic", vec!["elastic-agent", "elastic-defend"], vec!["/opt/Elastic"], vec!["elastic-agent"]),
            ("Trend Micro", "trend", vec!["ds_agent", "amsp"], vec!["/opt/ds_agent"], vec!["ds_agent"]),
            ("Sophos", "sophos", vec!["savd", "savscan"], vec!["/opt/sophos-av"], vec!["savd"]),
            ("ClamAV", "clamav", vec!["clamd", "freshclam"], vec!["/usr/bin/clamd"], vec!["clamav-daemon"]),
        ];

        // Check running processes
        if let Ok(output) = Command::new("ps").args(&["aux"]).output() {
            let procs = String::from_utf8_lossy(&output.stdout);
            for (name, proc_name, procs_list, files, services) in edr_signatures {
                let mut found_procs = Vec::new();
                for p in procs_list {
                    if procs.contains(p) {
                        found_procs.push(p.to_string());
                        edr_processes.push(p.to_string());
                    }
                }
                for f in files {
                    if fs::metadata(f).is_ok() {
                        edr_files.push(f.to_string());
                    }
                }
                for s in services {
                    if let Ok(svc_out) = Command::new("systemctl").args(&["is-active", s]).output() {
                        if String::from_utf8_lossy(&svc_out.stdout).trim() == "active" {
                            edr_services.push(s.to_string());
                        }
                    }
                }
                let has_procs = !found_procs.is_empty();
                if has_procs || !edr_files.is_empty() {
                    detected.push(EDRProduct {
                        name: name.into(),
                        vendor: name.split_whitespace().next().unwrap_or("").into(),
                        version: None,
                        process_names: found_procs,
                        driver_name: None,
                        confidence: if has_procs { 0.9 } else { 0.6 },
                        telemetry: true,
                    });
                }
            }
        }

        // Check for kernel drivers
        let kernel_driver = self.check_edr_kernel_drivers();

        // Check security modules
        let (selinux_mode, apparmor_profiles) = self.check_lsm();

        // Check firewall
        let firewall_active = self.check_firewall();

        // Check auditd
        let auditd_active = self.check_auditd();

        EDRAVDetails {
            detected,
            kernel_driver,
            edr_processes,
            edr_files,
            edr_services,
            edr_network: Vec::new(),
            av_signatures: Vec::new(),
            hips_active: false,
            firewall_active,
            auditd_active,
            selinux_mode,
            apparmor_profiles,
        }
    }

    fn check_edr_kernel_drivers(&self) -> bool {
        let edr_drivers = ["falcon", "sentinel", "wdav", "cb", "cylance", "cortex", "elastic"];
        if let Ok(output) = Command::new("lsmod").output() {
            let mods = String::from_utf8_lossy(&output.stdout).to_lowercase();
            for d in edr_drivers {
                if mods.contains(d) {
                    return true;
                }
            }
        }
        false
    }

    fn check_lsm(&self) -> (String, Vec<String>) {
        let selinux = fs::read_to_string("/sys/fs/selinux/enforce")
            .map(|s| if s.trim() == "1" { "Enforcing" } else { "Permissive" }.into())
            .unwrap_or("Disabled".into());
        
        let mut apparmor = Vec::new();
        if let Ok(entries) = fs::read_dir("/sys/kernel/security/apparmor/profiles") {
            for entry in entries.flatten() {
                if let Ok(content) = fs::read_to_string(entry.path()) {
                    for line in content.lines() {
                        if line.contains("profile ") {
                            apparmor.push(line.trim().into());
                        }
                    }
                }
            }
        }
        (selinux, apparmor)
    }

    fn check_firewall(&self) -> bool {
        Command::new("iptables").args(&["-L", "-n"]).output().is_ok()
            || Command::new("nft").args(&["list", "ruleset"]).output().is_ok()
            || Command::new("ufw").args(&["status"]).output().map(|o| String::from_utf8_lossy(&o.stdout).contains("active")).unwrap_or(false)
    }

    fn check_auditd(&self) -> bool {
        Command::new("systemctl").args(&["is-active", "auditd"]).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
            .unwrap_or(false)
    }

    fn enumerate_services(&self) -> Vec<ServiceInfo> {
        let mut services = Vec::new();
        if let Ok(output) = Command::new("systemctl").args(&["list-units", "--type=service", "--state=running", "--no-legend"]).output() {
            let out = String::from_utf8_lossy(&output.stdout);
            for line in out.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let name = parts[0];
                    let status = parts[2];
                    let _desc = parts[3..].join(" ");
                    
                    let pid = self.get_service_pid(name);
                    let (cmd, mem, cpu) = if let Some(p) = pid {
                        self.get_process_details(p)
                    } else { ("".into(), 0, 0.0) };
                    
                    let enabled = Command::new("systemctl").args(&["is-enabled", name]).output()
                        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "enabled")
                        .unwrap_or(false);
                    
                    services.push(ServiceInfo {
                        name: name.into(),
                        display_name: name.into(),
                        status: status.into(),
                        enabled,
                        pid,
                        user: "root".into(),
                        command: cmd,
                        memory_mb: mem,
                        cpu_percent: cpu,
                    });
                }
            }
        }
        services
    }

    fn get_service_pid(&self, service: &str) -> Option<u32> {
        if let Ok(output) = Command::new("systemctl").args(&["show", "--property=MainPID", service]).output() {
            let out = String::from_utf8_lossy(&output.stdout);
            if let Some(eq) = out.find('=') {
                let pid_str = out[eq+1..].trim();
                if pid_str != "0" {
                    return pid_str.parse().ok();
                }
            }
        }
        None
    }

    fn get_process_details(&self, pid: u32) -> (String, u64, f32) {
        let cmd = fs::read_to_string(format!("/proc/{}/cmdline", pid))
            .unwrap_or_default().replace('\0', " ");
        let mem = fs::read_to_string(format!("/proc/{}/statm", pid))
            .unwrap_or_default()
            .split_whitespace()
            .nth(0)
            .and_then(|s| s.parse::<u64>().ok())
            .map(|p| p * 4) // pages to KB
            .unwrap_or(0) / 1024; // KB to MB
        
        let cpu = 0.0; // Would need /proc/stat delta for real CPU%
        
        (cmd, mem, cpu)
    }

    fn enumerate_processes(&self) -> Vec<ProcessInfo> {
        let mut processes = Vec::new();
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Ok(pid) = name.parse::<u32>() {
                    if let Ok(stat) = fs::read_to_string(format!("/proc/{}/stat", pid)) {
                        let parts: Vec<&str> = stat.split_whitespace().collect();
                        if parts.len() > 22 {
                            let comm = parts[1].trim_matches('(').trim_matches(')');
                            let state = parts[2];
                            let ppid = parts[3].parse().unwrap_or(0);
                            let threads = parts[19].parse().unwrap_or(0);
                            let starttime = parts[21].parse::<u64>().unwrap_or(0);
                            
                            let cmdline = fs::read_to_string(format!("/proc/{}/cmdline", pid))
                                .unwrap_or_default().replace('\0', " ");
                            
                            let status = fs::read_to_string(format!("/proc/{}/status", pid))
                                .unwrap_or_default();
                            let mut uid = 0;
                            let mut vmrss = 0;
                            for line in status.lines() {
                                if line.starts_with("Uid:") {
                                    uid = line.split_whitespace().nth(1).unwrap_or("0").parse().unwrap_or(0);
                                } else if line.starts_with("VmRSS:") {
                                    vmrss = line.split_whitespace().nth(1).unwrap_or("0").parse().unwrap_or(0);
                                }
                            }
                            
                            let user = self.uid_to_user(uid);
                            
                            let ns = self.get_namespaces(pid);
                            
                            processes.push(ProcessInfo {
                                pid,
                                ppid,
                                name: comm.into(),
                                cmdline,
                                user,
                                state: state.into(),
                                cpu_percent: 0.0,
                                memory_mb: vmrss / 1024,
                                threads,
                                open_files: self.count_open_files(pid),
                                connections: 0,
                                start_time: format!("{}", starttime),
                                cgroup: self.get_cgroup(pid),
                                namespace: ns,
                            });
                        }
                    }
                }
            }
        }
        processes
    }

    fn uid_to_user(&self, uid: u32) -> String {
        if let Ok(content) = fs::read_to_string("/etc/passwd") {
            for line in content.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 3 {
                    if parts[2].parse::<u32>().unwrap_or(0) == uid {
                        return parts[0].into();
                    }
                }
            }
        }
        format!("uid{}", uid)
    }

    fn count_open_files(&self, pid: u32) -> u32 {
        fs::read_dir(format!("/proc/{}/fd", pid))
            .map(|d| d.count() as u32)
            .unwrap_or(0)
    }

    fn get_cgroup(&self, pid: u32) -> Option<String> {
        fs::read_to_string(format!("/proc/{}/cgroup", pid))
            .ok()
            .and_then(|s| s.lines().next().map(|l| l.into()))
    }

    fn get_namespaces(&self, pid: u32) -> HashMap<String, String> {
        let mut ns = HashMap::new();
        let ns_types = ["cgroup", "ipc", "mnt", "net", "pid", "pid_for_children", "time", "time_for_children", "user", "uts"];
        for nst in ns_types {
            if let Ok(target) = fs::read_link(format!("/proc/{}/ns/{}", pid, nst)) {
                ns.insert(nst.into(), target.to_string_lossy().into());
            }
        }
        ns
    }

    fn enumerate_network(&self) -> NetworkDetails {
        let mut interfaces = Vec::new();
        if let Ok(output) = Command::new("ip").args(&["-j", "addr", "show"]).output() {
            let out = String::from_utf8_lossy(&output.stdout);
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&out) {
                if let Some(arr) = json.as_array() {
                    for iface in arr {
                        let name: String = iface["ifname"].as_str().unwrap_or("").into();
                        let index = iface["ifindex"].as_u64().unwrap_or(0) as u32;
                        let mac: String = iface["address"].as_str().unwrap_or("").into();
                        let mtu = iface["mtu"].as_u64().unwrap_or(1500) as u32;
                        let flags = iface["flags"].as_array()
                            .map(|a| a.iter().filter_map(|v| v.as_str()).map(|s| s.to_string()).collect())
                            .unwrap_or_default();
                        
                        let mut ipv4 = Vec::new();
                        let mut ipv6 = Vec::new();
                        if let Some(addr_info) = iface["addr_info"].as_array() {
                            for addr in addr_info {
                                let family = addr["family"].as_str().unwrap_or("");
                                let local = addr["local"].as_str().unwrap_or("");
                                if family == "inet" { ipv4.push(local.to_string()); }
                                else if family == "inet6" { ipv6.push(local.to_string()); }
                            }
                        }
                        
                        // Get stats
                        let (rx, tx) = self.get_interface_stats(&name);
                        
                        interfaces.push(NetworkInterface {
                            name, index, mac, ipv4, ipv6, mtu, flags, rx_bytes: rx, tx_bytes: tx,
                        });
                    }
                }
            }
        }

        let listening_ports = self.get_listening_ports();
        let established = self.get_established_connections();
        let routes = self.get_routes();
        let dns = self.get_dns_servers();
        let firewall = self.get_firewall_rules();

        NetworkDetails {
            interfaces,
            listening_ports,
            established_connections: established,
            routing_table: routes,
            dns_servers: dns,
            firewall_rules: firewall,
        }
    }

    fn get_interface_stats(&self, name: &str) -> (u64, u64) {
        let rx = fs::read_to_string(format!("/sys/class/net/{}/statistics/rx_bytes", name))
            .unwrap_or("0".into()).trim().parse().unwrap_or(0);
        let tx = fs::read_to_string(format!("/sys/class/net/{}/statistics/tx_bytes", name))
            .unwrap_or("0".into()).trim().parse().unwrap_or(0);
        (rx, tx)
    }

    fn get_listening_ports(&self) -> Vec<ListeningPort> {
        let mut ports = Vec::new();
        if let Ok(output) = Command::new("ss").args(&["-tulnp", "-J"]).output() {
            let out = String::from_utf8_lossy(&output.stdout);
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&out) {
                if let Some(arr) = json.as_array() {
                    for sock in arr {
                        let protocol = if sock["type"].as_str() == Some("SOCK_STREAM") { "tcp" } else { "udp" };
                        let local = sock["local_address"].as_str().unwrap_or("");
                        let local_port = sock["local_port"].as_u64().unwrap_or(0) as u16;
                        let pid = sock["pid"].as_u64().map(|p| p as u32);
                        let process = sock["process_name"].as_str().map(|s| s.into());
                        
                        let local_addr = local.split(':').next().unwrap_or("").into();
                        
                        ports.push(ListeningPort {
                            protocol: protocol.into(),
                            local_addr,
                            local_port,
                            pid,
                            process_name: process,
                        });
                    }
                }
            }
        }
        ports
    }

    fn get_established_connections(&self) -> Vec<Connection> {
        let mut conns = Vec::new();
        if let Ok(output) = Command::new("ss").args(&["-tunp", "-J", "state", "established"]).output() {
            let out = String::from_utf8_lossy(&output.stdout);
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&out) {
                if let Some(arr) = json.as_array() {
                    for sock in arr {
                        let protocol = if sock["type"].as_str() == Some("SOCK_STREAM") { "tcp" } else { "udp" };
                        let local = sock["local_address"].as_str().unwrap_or("");
                        let remote = sock["remote_address"].as_str().unwrap_or("");
                        let local_port = sock["local_port"].as_u64().unwrap_or(0) as u16;
                        let remote_port = sock["remote_port"].as_u64().unwrap_or(0) as u16;
                        let state = sock["state"].as_str().unwrap_or("").into();
                        let pid = sock["pid"].as_u64().map(|p| p as u32);
                        let process = sock["process_name"].as_str().map(|s| s.into());
                        
                        let local_addr = local.split(':').next().unwrap_or("").into();
                        let remote_addr = remote.split(':').next().unwrap_or("").into();
                        
                        conns.push(Connection {
                            protocol: protocol.into(),
                            local_addr, local_port, remote_addr, remote_port,
                            state, pid, process_name: process,
                        });
                    }
                }
            }
        }
        conns
    }

    fn get_routes(&self) -> Vec<Route> {
        let mut routes = Vec::new();
        if let Ok(output) = Command::new("ip").args(&["-j", "route", "show"]).output() {
            let out = String::from_utf8_lossy(&output.stdout);
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&out) {
                if let Some(arr) = json.as_array() {
                    for r in arr {
                        routes.push(Route {
                            destination: r["dst"].as_str().unwrap_or("default").into(),
                            gateway: r["gateway"].as_str().unwrap_or("").into(),
                            interface: r["dev"].as_str().unwrap_or("").into(),
                            metric: r["metric"].as_u64().unwrap_or(0) as u32,
                        });
                    }
                }
            }
        }
        routes
    }

    fn get_dns_servers(&self) -> Vec<String> {
        fs::read_to_string("/etc/resolv.conf")
            .map(|c| c.lines().filter_map(|l| l.strip_prefix("nameserver ").map(|s| s.trim().into())).collect())
            .unwrap_or_default()
    }

    fn get_firewall_rules(&self) -> Vec<String> {
        let mut rules = Vec::new();
        if let Ok(output) = Command::new("iptables").args(&["-S"]).output() {
            rules.extend(String::from_utf8_lossy(&output.stdout).lines().map(|s| s.into()));
        }
        if let Ok(output) = Command::new("nft").args(&["list", "ruleset"]).output() {
            rules.extend(String::from_utf8_lossy(&output.stdout).lines().map(|s| s.into()));
        }
        rules
    }

    fn enumerate_vulnerabilities(&self) -> Vec<VulnFinding> {
        let mut vulns = Vec::new();
        
        // Check kernel version against known CVEs
        let kernel_release = self.get_kernel_release();
        let kernel_version = self.parse_kernel_version(&kernel_release);
        
        // Known exploitable kernel CVEs for ARM64/Linux
        let kernel_cves = [
            ("CVE-2021-4034", "PwnKit polkit pkexec", 7.8, "polkit", "0.105", Some("0.106"), true, "weaponized"),
            ("CVE-2022-0847", "Dirty Pipe", 7.8, "kernel", "5.8", Some("5.16.11"), true, "weaponized"),
            ("CVE-2023-0386", "Overlord (nftables)", 7.8, "kernel", "5.14", Some("6.1.11"), true, "functional"),
            ("CVE-2023-32233", "Netfilter use-after-free", 7.8, "kernel", "5.15", Some("6.2.1"), true, "poc"),
            ("CVE-2024-1086", "Netfilter nf_tables", 7.8, "kernel", "6.1", Some("6.7.0"), true, "functional"),
        ];
        
        for (cve, title, cvss, component, affected, fixed, exploit, maturity) in kernel_cves {
            if self.version_vulnerable(&kernel_version, affected) {
                vulns.push(VulnFinding {
                    cve_id: cve.into(),
                    title: title.into(),
                    severity: "HIGH".into(),
                    cvss,
                    affected_component: component.into(),
                    installed_version: kernel_release.clone(),
                    fixed_version: fixed.map(|s| s.into()),
                    exploit_available: exploit,
                    exploit_maturity: maturity.into(),
                    local_check: format!("Kernel version {} vulnerable to {}", kernel_release, cve),
                    references: vec![format!("https://cve.mitre.org/cgi-bin/cvename.cgi?name={}", cve)],
                });
            }
        }

        // Check for vulnerable packages via dpkg/rpm - with timeout
        vulns.extend(self.check_package_vulns());
        
        vulns
    }

    fn parse_kernel_version(&self, release: &str) -> (u32, u32, u32) {
        let parts: Vec<&str> = release.split('.').collect();
        let major = parts.get(0).and_then(|s| s.parse().ok()).unwrap_or(0);
        let minor = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let patch = parts.get(2).and_then(|s| s.split('-').next().and_then(|s| s.parse().ok())).unwrap_or(0);
        (major, minor, patch)
    }

    fn version_vulnerable(&self, current: &(u32, u32, u32), affected: &str) -> bool {
        let affected_parts: Vec<&str> = affected.split('.').collect();
        let a_major = affected_parts.get(0).and_then(|s| s.parse().ok()).unwrap_or(0);
        let a_minor = affected_parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let a_patch = affected_parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        
        // Simple: current >= affected means potentially vulnerable (before fix)
        current.0 > a_major || (current.0 == a_major && (current.1 > a_minor || (current.1 == a_minor && current.2 >= a_patch)))
    }

    fn check_package_vulns(&self) -> Vec<VulnFinding> {
        let mut vulns = Vec::new();
        
        // Check for known vulnerable packages
        let vulnerable_packages = [
            ("sudo", "1.8.31", "CVE-2021-3156", "Heap overflow in sudo", 7.8),
            ("polkit", "0.106", "CVE-2021-4034", "PwnKit", 7.8),
            ("systemd", "249", "CVE-2021-3391", "systemd-tmpfiles", 7.8),
            ("glibc", "2.34", "CVE-2021-33574", "mq_notify", 7.8),
        ];
        
        for (pkg, min_version, cve, title, cvss) in vulnerable_packages {
            if let Ok(output) = Command::new("dpkg").args(&["-l", pkg]).output() {
                let out = String::from_utf8_lossy(&output.stdout);
                for line in out.lines() {
                    if line.starts_with("ii") {
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if parts.len() >= 3 {
                            let installed = parts[2];
                            if self.version_cmp(installed, min_version) < 0 {
                                vulns.push(VulnFinding {
                                    cve_id: cve.into(),
                                    title: title.into(),
                                    severity: "HIGH".into(),
                                    cvss,
                                    affected_component: pkg.into(),
                                    installed_version: installed.into(),
                                    fixed_version: Some(min_version.into()),
                                    exploit_available: true,
                                    exploit_maturity: "weaponized".into(),
                                    local_check: format!("dpkg -l {}", pkg),
                                    references: vec![format!("https://cve.mitre.org/cgi-bin/cvename.cgi?name={}", cve)],
                                });
                            }
                        }
                    }
                }
            }
        }
        vulns
    }

    fn version_cmp(&self, a: &str, b: &str) -> i32 {
        let a_parts: Vec<u32> = a.split('.').filter_map(|s| s.parse().ok()).collect();
        let b_parts: Vec<u32> = b.split('.').filter_map(|s| s.parse().ok()).collect();
        for i in 0..a_parts.len().max(b_parts.len()) {
            let a_val = a_parts.get(i).copied().unwrap_or(0);
            let b_val = b_parts.get(i).copied().unwrap_or(0);
            if a_val < b_val { return -1; }
            if a_val > b_val { return 1; }
        }
        0
    }

    fn analyze_attack_surface(&self) -> AttackSurface {
        let mut surface = AttackSurface {
            suid_binaries: Vec::new(),
            sgid_binaries: Vec::new(),
            capabilities_binaries: Vec::new(),
            writable_paths: Vec::new(),
            world_writable_dirs: Vec::new(),
            cron_jobs: Vec::new(),
            systemd_timers: Vec::new(),
            sudo_rules: Vec::new(),
            ssh_keys: Vec::new(),
            container_runtimes: Vec::new(),
            kernel_exploits: Vec::new(),
            exposed_services: Vec::new(),
        };

        // SUID/SGID binaries - limit search to common binary paths
        let search_paths = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"];
        for path in search_paths {
            if let Ok(output) = Command::new("find").args(&[path, "-perm", "-4000", "-type", "f"]).output() {
                surface.suid_binaries.extend(String::from_utf8_lossy(&output.stdout).lines().map(|s| s.into()));
            }
            if let Ok(output) = Command::new("find").args(&[path, "-perm", "-2000", "-type", "f"]).output() {
                surface.sgid_binaries.extend(String::from_utf8_lossy(&output.stdout).lines().map(|s| s.into()));
            }
        }

        // Capabilities - limit search
        for path in search_paths {
            if let Ok(output) = Command::new("getcap").args(&["-r", path]).output() {
                surface.capabilities_binaries.extend(String::from_utf8_lossy(&output.stdout).lines().map(|s| s.into()));
            }
        }

        // World writable - limit search
        let writable_paths = ["/tmp", "/var/tmp", "/home", "/root", "/opt", "/var/www", "/var/log"];
        for path in writable_paths {
            if let Ok(output) = Command::new("find").args(&[path, "-perm", "-0002", "-type", "d"]).output() {
                surface.world_writable_dirs.extend(String::from_utf8_lossy(&output.stdout).lines().map(|s| s.into()));
            }
        }

        // Cron jobs
        for cron_dir in ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly"] {
            if let Ok(entries) = fs::read_dir(cron_dir) {
                for entry in entries.flatten() {
                    surface.cron_jobs.push(entry.path().to_string_lossy().into());
                }
            }
        }
        if let Ok(content) = fs::read_to_string("/etc/crontab") {
            surface.cron_jobs.push(content);
        }

        // Systemd timers
        if let Ok(output) = Command::new("systemctl").args(&["list-timers", "--all", "--no-legend"]).output() {
            surface.systemd_timers = String::from_utf8_lossy(&output.stdout).lines().map(|s| s.into()).collect();
        }

        // Sudo rules
        if let Ok(output) = Command::new("sudo").args(&["-l"]).output() {
            surface.sudo_rules = String::from_utf8_lossy(&output.stdout).lines().map(|s| s.into()).collect();
        }

        // SSH keys
        for dir in ["/root/.ssh", "/home/*/.ssh"] {
            if let Ok(entries) = fs::read_dir(dir.replace("*", "")) {
                for entry in entries.flatten() {
                    if entry.file_name().to_string_lossy().ends_with(".pub") || entry.file_name().to_string_lossy() == "authorized_keys" {
                        surface.ssh_keys.push(entry.path().to_string_lossy().into());
                    }
                }
            }
        }

        // Container runtimes
        for runtime in ["docker", "containerd", "crio", "podman", "kubectl"] {
            if Command::new("which").arg(runtime).output().is_ok() {
                surface.container_runtimes.push(runtime.into());
            }
        }

        // Exposed services from listening ports
        for port in self.get_listening_ports() {
            if port.local_addr == "0.0.0.0" || port.local_addr == "::" || port.local_addr == ":::" {
                surface.exposed_services.push(format!("{}:{}", port.protocol, port.local_port));
            }
        }

        surface
    }
}

impl Default for SystemEnumerator {
    fn default() -> Self { Self::new() }
}