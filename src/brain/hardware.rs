//! Hardware/Firmware Profiler - CPU, memory, devices, firmware analysis

use crate::features::vector::EnvironmentFeatures;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub cpu: CpuProfile,
    pub memory: MemoryProfile,
    pub firmware: FirmwareProfile,
    pub virtualization: VirtualizationProfile,
    pub side_channel: SideChannelProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuProfile {
    pub vendor: String,
    pub model: String,
    pub cores: u32,
    pub threads: u32,
    pub smt: bool,
    pub mitigations: CpuMitigations,
    pub rdrand: bool,
    pub rdseed: bool,
    pub tsx: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuMitigations {
    pub spectre_v1: bool,
    pub spectre_v2: bool,
    pub meltdown: bool,
    pub l1tf: bool,
    pub mds: bool,
    pub retbleed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryProfile {
    pub total_gb: u32,
    pub available_gb: u32,
    pub ecc: bool,
    pub encryption: MemoryEncryption,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryEncryption { None, Tme, Sme, Sev, SevSnP }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareProfile {
    pub bios_vendor: String,
    pub secure_boot: bool,
    pub measured_boot: bool,
    pub tpm_present: bool,
    pub firmware_lock: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualizationProfile {
    pub hypervisor: HypervisorType,
    pub nested: bool,
    pub pv_drivers: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HypervisorType { None, Kvm, Xen, HyperV, Vmware, VirtualBox, Qemu, Firecracker }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SideChannelProfile {
    pub spectre_v1: bool,
    pub spectre_v2: bool,
    pub meltdown: bool,
    pub l1tf: bool,
    pub mds: bool,
}

pub struct HardwareProfiler;

impl HardwareProfiler {
    pub fn new() -> Self { Self }

    pub fn profile(&self, env: &EnvironmentFeatures) -> HardwareProfile {
        HardwareProfile {
            cpu: CpuProfile {
                vendor: "unknown".into(),
                model: String::new(),
                cores: env.cpu_cores as u32,
                threads: env.cpu_cores as u32 * 2,
                smt: true,
                mitigations: CpuMitigations {
                    spectre_v1: true, spectre_v2: true, meltdown: true,
                    l1tf: true, mds: true, retbleed: true,
                },
                rdrand: true,
                rdseed: true,
                tsx: false,
            },
            memory: MemoryProfile {
                total_gb: env.ram_gb as u32,
                available_gb: env.ram_gb as u32 * 3 / 4,
                ecc: false,
                encryption: MemoryEncryption::None,
            },
            firmware: FirmwareProfile {
                bios_vendor: String::new(),
                secure_boot: false,
                measured_boot: false,
                tpm_present: false,
                firmware_lock: false,
            },
            virtualization: VirtualizationProfile {
                hypervisor: if env.hypervisor_bit == 1 { HypervisorType::Kvm } else { HypervisorType::None },
                nested: false,
                pv_drivers: env.hypervisor_bit == 1,
            },
            side_channel: SideChannelProfile {
                spectre_v1: true, spectre_v2: true,
                meltdown: true, l1tf: true, mds: true,
            },
        }
    }
}

impl Default for HardwareProfiler {
    fn default() -> Self { Self::new() }
}
