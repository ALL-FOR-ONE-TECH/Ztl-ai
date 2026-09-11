//! Kernel Structure Analyzer - models OS kernel internals for evasion planning

use crate::features::vector::EnvironmentFeatures;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverCaps {
    pub loaded: bool,
    pub dkom: bool,
    pub etw_patch: bool,
    pub edr_intercept: bool,
    pub syscall_unhook: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelMap {
    pub os_type: OSType,
    pub version: KernelVersion,
    pub architecture: Arch,
    pub memory_layout: MemoryLayout,
    pub syscall_table: SyscallTable,
    pub security_modules: Vec<SecurityModule>,
    pub hot_patches: Vec<HotPatch>,
    pub kptr_restrict: u8,
    pub dmesg_restrict: u8,
    pub module_signing: bool,
    pub lockdown_mode: LockdownMode,
    pub efi_vars: bool,
    pub kernel_page_table_isolation: bool,
    pub retpoline: bool,
    pub spectre_mitigations: SpectreMitigations,
    pub meltdown_mitigation: bool,
    pub l1tf_mitigation: bool,
    pub mds_mitigation: bool,
    pub tsx_async_abort: bool,
    pub srbds_mitigation: bool,
    pub mmio_stale_data: bool,
    pub driver_caps: DriverCaps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OSType {
    Linux { distro: LinuxDistro, major: u8, minor: u8 },
    Windows { build: u16, version: WinVersion },
    MacOS { major: u8, minor: u8, patch: u8 },
    FreeBSD { major: u8, minor: u8 },
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinuxDistro {
    Ubuntu, Debian, RHEL, CentOS, Fedora, Arch, Alpine, SUSE, Gentoo, Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WinVersion {
    Win10_1809, Win10_1909, Win10_20H2, Win10_21H2, Win10_22H2,
    Win11_21H2, Win11_22H2, Win11_23H2, Win11_24H2,
    Server2016, Server2019, Server2022, Server2025,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Arch { X86_64, AArch64, X86, ArmV7, RiscV64, LoongArch64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockdownMode { None, Integrity, Confidentiality }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpectreMitigations {
    pub spectre_v1: bool,
    pub spectre_v2: bool,
    pub spectre_v4: bool,
    pub retpoline: bool,
    pub ibrs: bool,
    pub ibpb: bool,
    pub stibp: bool,
    pub ssbd: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryLayout {
    pub kernel_base: u64,
    pub kernel_size: u64,
    pub module_region: (u64, u64),
    pub vmalloc_region: (u64, u64),
    pub vmemmap_region: (u64, u64),
    pub direct_map: (u64, u64),
    pub page_offset: u64,
    pub kaslr_offset: u64,
    pub kpti_enabled: bool,
    pub smap_smep: bool,
    pub pti_user_pages: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallTable {
    pub address: u64,
    pub count: u32,
    pub entries: Vec<SyscallEntry>,
    pub ia32_compat: bool,
    pub x32_abi: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallEntry {
    pub number: u32,
    pub name: String,
    pub address: u64,
    pub args: u8,
    pub hooked: bool,
    pub hook_target: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityModule {
    pub name: String,
    pub active: bool,
    pub enforce: bool,
    pub hooks: Vec<String>,
    pub policy_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotPatch {
    pub address: u64,
    pub size: u32,
    pub original_bytes: Vec<u8>,
    pub patch_bytes: Vec<u8>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelVersion {
    pub major: u8,
    pub minor: u8,
    pub patch: u16,
    pub abi: String,
    pub compile_time: u64,
    pub compiler: String,
    pub config_hash: String,
}

pub struct KernelAnalyzer {
    syscall_signatures: HashMap<String, Vec<u8>>,
    known_hooks: HashMap<String, Vec<u64>>,
    kaslr_entropy: HashMap<OSType, u8>,
}

impl KernelAnalyzer {
    pub fn new() -> Self {
        let mut sa = Self {
            syscall_signatures: HashMap::new(),
            known_hooks: HashMap::new(),
            kaslr_entropy: HashMap::new(),
        };
        sa.init_signatures();
        sa
    }

    fn init_signatures(&mut self) {
        // Linux syscall entry signatures
        self.syscall_signatures.insert("linux_entry".into(), vec![
            0x0f, 0x05, // syscall
            0x0f, 0x34, // sysenter
        ]);
        
        // Windows syscall signatures
        self.syscall_signatures.insert("windows_entry".into(), vec![
            0x0f, 0x05, // syscall
            0xcd, 0x2e, // int 2e (legacy)
        ]);

        // Known EDR hook patterns
        self.known_hooks.insert("cs_falcon".into(), vec![
            0x48, 0x8b, 0x05, // mov rax, [rip+...]
            0xff, 0x15,       // call [rip+...]
        ]);
    }

    pub fn analyze(&mut self, env: &crate::features::vector::EnvironmentFeatures) -> KernelMap {
        let os_type = self.detect_os_type(env);
        let version = self.detect_version(env);
        let arch = self.detect_arch(env);
        let version_for_syscalls = version.clone();
        
        KernelMap {
            os_type,
            version,
            architecture: arch,
            memory_layout: self.map_memory(env, &os_type, arch),
            syscall_table: self.map_syscalls(&os_type, &version_for_syscalls),
            security_modules: self.detect_security_modules(env, &os_type),
            hot_patches: self.detect_hot_patches(&os_type),
            kptr_restrict: self.read_kptr_restrict(&os_type),
            dmesg_restrict: self.read_dmesg_restrict(&os_type),
            module_signing: self.check_module_signing(&os_type),
            lockdown_mode: self.check_lockdown(&os_type),
            efi_vars: self.check_efi_vars(&os_type),
            kernel_page_table_isolation: self.check_kpti(&os_type),
            retpoline: self.check_retpoline(&os_type),
            spectre_mitigations: self.check_spectre(&os_type),
            meltdown_mitigation: self.check_meltdown(&os_type),
            l1tf_mitigation: self.check_l1tf(&os_type),
            mds_mitigation: self.check_mds(&os_type),
            tsx_async_abort: self.check_tsx(&os_type),
            srbds_mitigation: self.check_srbds(&os_type),
            mmio_stale_data: self.check_mmio(&os_type),
            driver_caps: DriverCaps {
                loaded: false,
                dkom: false,
                etw_patch: false,
                edr_intercept: false,
                syscall_unhook: false,
            },
        }
    }

    fn detect_os_type(&self, env: &crate::features::vector::EnvironmentFeatures) -> OSType {
        match env.os_type {
            0 | 3 => OSType::Windows { 
                build: env.os_build, 
                version: self.windows_version(env.os_major, env.os_build) 
            },
            1 | 4 => OSType::Linux { 
                distro: self.detect_linux_distro(env), 
                major: env.os_major, 
                minor: env.os_build as u8 
            },
            2 | 5 => OSType::MacOS { 
                major: env.os_major, 
                minor: env.os_build as u8, 
                patch: 0 
            },
            _ => OSType::Unknown,
        }
    }

    fn windows_version(&self, major: u8, build: u16) -> WinVersion {
        match (major, build) {
            (10, 17763) => WinVersion::Win10_1809,
            (10, 18363) => WinVersion::Win10_1909,
            (10, 19041) => WinVersion::Win10_20H2,
            (10, 19044) => WinVersion::Win10_21H2,
            (10, 19045) => WinVersion::Win10_22H2,
            (10, 22000) => WinVersion::Win11_21H2,
            (10, 22621) => WinVersion::Win11_22H2,
            (10, 22631) => WinVersion::Win11_23H2,
            (10, 26100) => WinVersion::Win11_24H2,
            (10, 14393) => WinVersion::Server2016,
            (10, 17763) => WinVersion::Server2019,
            (10, 20348) => WinVersion::Server2022,
            _ => WinVersion::Win10_22H2,
        }
    }

    fn detect_linux_distro(&self, _env: &crate::features::vector::EnvironmentFeatures) -> LinuxDistro {
        LinuxDistro::Custom // Would read /etc/os-release
    }

    fn detect_arch(&self, env: &crate::features::vector::EnvironmentFeatures) -> Arch {
        match env.cpu_arch {
            0 => Arch::X86_64,
            1 => Arch::AArch64,
            2 => Arch::X86,
            _ => Arch::X86_64,
        }
    }

    fn map_memory(&self, env: &crate::features::vector::EnvironmentFeatures, os: &OSType, arch: Arch) -> MemoryLayout {
        match os {
            OSType::Linux { .. } => MemoryLayout {
                kernel_base: 0xffffffff80000000,
                kernel_size: 0x8000000,
                module_region: (0xffffffffa0000000, 0xfffffffffff00000),
                vmalloc_region: (0xffffc90000000000, 0xffffe8ffffffffff),
                vmemmap_region: (0xffffea0000000000, 0xffffeaffffffffff),
                direct_map: (0xffff880000000000, 0xffffc8ffffffffff),
                page_offset: 0xffff880000000000,
                kaslr_offset: self.estimate_kaslr(arch),
                kpti_enabled: true,
                smap_smep: true,
                pti_user_pages: 0x1000,
            },
            OSType::Windows { .. } => MemoryLayout {
                kernel_base: 0xfffff80000000000,
                kernel_size: 0x10000000,
                module_region: (0xfffff88000000000, 0xfffff8ffffffffff),
                vmalloc_region: (0xfffff90000000000, 0xfffff9ffffffffff),
                vmemmap_region: (0xfffffa0000000000, 0xfffffaffffffffff),
                direct_map: (0xffff800000000000, 0xffff80ffffffffff),
                page_offset: 0xffff800000000000,
                kaslr_offset: 0,
                kpti_enabled: true,
                smap_smep: true,
                pti_user_pages: 0x1000,
            },
            _ => MemoryLayout::default(),
        }
    }

    fn estimate_kaslr(&self, arch: Arch) -> u64 {
        match arch {
            Arch::X86_64 => 0x1000000, // ~16MB entropy
            Arch::AArch64 => 0x200000, // ~2MB entropy
            _ => 0,
        }
    }

    fn map_syscalls(&self, os: &OSType, ver: &KernelVersion) -> SyscallTable {
        SyscallTable {
            address: match os {
                OSType::Linux { .. } => 0xffffffff81000000,
                OSType::Windows { .. } => 0xfffff80000000000,
                _ => 0,
            },
            count: match os {
                OSType::Linux { .. } => 450,
                OSType::Windows { .. } => 0x1000,
                _ => 0,
            },
            entries: vec![],
            ia32_compat: matches!(os, OSType::Linux { .. }),
            x32_abi: false,
        }
    }

    fn detect_security_modules(&self, env: &crate::features::vector::EnvironmentFeatures, os: &OSType) -> Vec<SecurityModule> {
        let mut modules = vec![];
        
        match os {
            OSType::Linux { .. } => {
                if env.selinux_mode > 0 {
                    modules.push(SecurityModule {
                        name: "SELinux".into(),
                        active: true,
                        enforce: env.selinux_mode == 2,
                        hooks: vec!["lsm_hooks".into()],
                        policy_hash: None,
                    });
                }
                if env.apparmor_active == 1 {
                    modules.push(SecurityModule {
                        name: "AppArmor".into(),
                        active: true,
                        enforce: true,
                        hooks: vec!["apparmor_hooks".into()],
                        policy_hash: None,
                    });
                }
            },
            OSType::Windows { .. } => {
                if env.wdac_active == 1 {
                    modules.push(SecurityModule {
                        name: "WDAC".into(),
                        active: true,
                        enforce: true,
                        hooks: vec!["ci_hooks".into()],
                        policy_hash: None,
                    });
                }
                if env.hvci_enabled == 1 {
                    modules.push(SecurityModule {
                        name: "HVCI".into(),
                        active: true,
                        enforce: true,
                        hooks: vec!["hvci_hooks".into()],
                        policy_hash: None,
                    });
                }
            },
            _ => {},
        }
        
        modules
    }

    fn detect_hot_patches(&self, os: &OSType) -> Vec<HotPatch> {
        vec![] // Would scan kernel memory
    }

    fn read_kptr_restrict(&self, os: &OSType) -> u8 {
        match os {
            OSType::Linux { .. } => 2, // Default restricted
            _ => 0,
        }
    }

    fn read_dmesg_restrict(&self, os: &OSType) -> u8 {
        match os {
            OSType::Linux { .. } => 1,
            _ => 0,
        }
    }

    fn check_module_signing(&self, os: &OSType) -> bool {
        matches!(os, OSType::Linux { .. })
    }

    fn check_lockdown(&self, os: &OSType) -> LockdownMode {
        match os {
            OSType::Linux { .. } => LockdownMode::Integrity,
            _ => LockdownMode::None,
        }
    }

    fn check_efi_vars(&self, os: &OSType) -> bool {
        matches!(os, OSType::Linux { .. } | OSType::Windows { .. })
    }

    fn check_kpti(&self, os: &OSType) -> bool {
        matches!(os, OSType::Linux { .. } | OSType::Windows { .. })
    }

    fn check_retpoline(&self, os: &OSType) -> bool {
        matches!(os, OSType::Linux { .. } | OSType::Windows { .. })
    }

    fn check_spectre(&self, os: &OSType) -> SpectreMitigations {
        SpectreMitigations {
            spectre_v1: true,
            spectre_v2: true,
            spectre_v4: true,
            retpoline: true,
            ibrs: true,
            ibpb: true,
            stibp: true,
            ssbd: true,
        }
    }

    fn check_meltdown(&self, _os: &OSType) -> bool { true }
    fn check_l1tf(&self, _os: &OSType) -> bool { true }
    fn check_mds(&self, _os: &OSType) -> bool { true }
    fn check_tsx(&self, _os: &OSType) -> bool { true }
    fn check_srbds(&self, _os: &OSType) -> bool { true }
    fn check_mmio(&self, _os: &OSType) -> bool { true }

    fn detect_version(&self, env: &crate::features::vector::EnvironmentFeatures) -> KernelVersion {
        KernelVersion {
            major: env.os_major,
            minor: env.os_build as u8,
            patch: 0,
            abi: "unknown".into(),
            compile_time: 0,
            compiler: "unknown".into(),
            config_hash: "".into(),
        }
    }
}

impl Default for MemoryLayout {
    fn default() -> Self {
        Self {
            kernel_base: 0,
            kernel_size: 0,
            module_region: (0, 0),
            vmalloc_region: (0, 0),
            vmemmap_region: (0, 0),
            direct_map: (0, 0),
            page_offset: 0,
            kaslr_offset: 0,
            kpti_enabled: false,
            smap_smep: false,
            pti_user_pages: 0,
        }
    }
}