//! Hardware/Firmware Profiler - CPU, memory, devices, firmware analysis

use crate::features::vector::EnvironmentFeatures;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub cpu: CPUProfile,
    pub memory: MemoryProfile,
    pub firmware: FirmwareProfile,
    pub devices: Vec<DeviceProfile>,
    pub pcie_topology: PCITopology,
    pub usb_topology: USBTopology,
    pub network_adapters: Vec<NetworkAdapter>,
    pub storage_controllers: Vec<StorageController>,
    pub gpu_devices: Vec<GPUDevice>,
    pub trusted_platform: TPMProfile,
    pub secure_boot: SecureBootProfile,
    pub virtualization: VirtualizationProfile,
    pub side_channel_resistance: SideChannelProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CPUProfile {
    pub vendor: CPUVendor,
    pub model: String,
    pub family: u8,
    pub model_num: u8,
    pub stepping: u8,
    pub cores: u32,
    pub threads: u32,
    pub frequency_mhz: u32,
    pub max_frequency_mhz: u32,
    pub cache: CacheTopology,
    pub features: CPUFeatures,
    pub microcode_version: u32,
    pub microcode_latest: bool,
    pub smt_active: bool,
    pub smt_vulnerable: bool,
    pub tsx_available: bool,
    pub avx512: bool,
    pub amx: bool,
    pub pku: bool,
    pub cet: bool,
    pub hwp: bool,
    pub pstate_driver: String,
    pub thermal_zones: Vec<ThermalZone>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CPUVendor { Intel, AMD, ARM, VIA, Hygon, Zhaoxin, Unknown }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheTopology {
    pub l1d_kb: u32,
    pub l1i_kb: u32,
    pub l2_kb: u32,
    pub l3_kb: u32,
    pub l1d_assoc: u8,
    pub l1i_assoc: u8,
    pub l2_assoc: u8,
    pub l3_assoc: u8,
    pub line_size: u16,
    pub inclusive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CPUFeatures {
    pub sse: bool,
    pub sse2: bool,
    pub sse3: bool,
    pub ssse3: bool,
    pub sse4_1: bool,
    pub sse4_2: bool,
    pub avx: bool,
    pub avx2: bool,
    pub avx512f: bool,
    pub avx512_vl: bool,
    pub avx512_bw: bool,
    pub avx512_dq: bool,
    pub avx512_cd: bool,
    pub avx512_er: bool,
    pub avx512_pf: bool,
    pub avx512_4fmaps: bool,
    pub avx512_4vnniw: bool,
    pub avx512_vpopcntdq: bool,
    pub avx512_vbmi: bool,
    pub avx512_vbmi2: bool,
    pub avx512_bitalg: bool,
    pub avx512_vpclmulqdq: bool,
    pub avx512_bf16: bool,
    pub avx_vnni: bool,
    pub avx_ne_convert: bool,
    pub fma: bool,
    pub f16c: bool,
    pub rdrnd: bool,
    pub rdseed: bool,
    pub sha: bool,
    pub aes: bool,
    pub pclmul: bool,
    pub bmi1: bool,
    pub bmi2: bool,
    pub adx: bool,
    pub movbe: bool,
    pub popcnt: bool,
    pub lzcnt: bool,
    pub tsc: bool,
    pub invariant_tsc: bool,
    pub mwait: bool,
    pub hwp: bool,
    pub hwp_notify: bool,
    pub hwp_activity: bool,
    pub hwp_epp: bool,
    pub hwp_pkg_req: bool,
    pub mpx: bool,
    pub pku: bool,
    pub ospke: bool,
    pub cet: bool,
    pub shstk: bool,
    pub ibt: bool,
    pub amx_bf16: bool,
    pub amx_tile: bool,
    pub amx_int8: bool,
    pub sgx: bool,
    pub sgx2: bool,
    pub tdpx: bool,
    pub pconfig: bool,
    pub umip: bool,
    pub pku_user: bool,
    pub maw: bool,
    pub rdpid: bool,
    pub kl: bool,
    pub wide_kl: bool,
    pub hreset: bool,
    pub rdpru: bool,
    pub cldemote: bool,
    pub movdiri: bool,
    pub movdir64b: bool,
    pub enqcmd: bool,
    pub serialize: bool,
    pub tsldtrk: bool,
    pub perfmon_v2: bool,
    pub bhi: bool,
    pub vt: bool,
    pub vmx: bool,
    pub svm: bool,
    pub npt: bool,
    pub lbrv: bool,
    pub ept: bool,
    pub vpids: bool,
    pub flexpriority: bool,
    pub ept_ad: bool,
    pub fsgsbase: bool,
    pub tsc_adjust: bool,
    pub bmi1: bool,
    pub bmi2: bool,
    pub erms: bool,
    pub rtm: bool,
    pub hle: bool,
    pub rtdscp: bool,
    pub fxsr_opt: bool,
    pub pdpe1gb: bool,
    pub monitor: bool,
    pub dca: bool,
    pub pln: bool,
    pub dtes64: bool,
    pub vme: bool,
    pub ss: bool,
    pub htt: bool,
    pub tm: bool,
    pub tm2: bool,
    pub pbe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThermalZone {
    pub zone_id: u8,
    pub temp_c: i16,
    pub trip_points: Vec<TripPoint>,
    pub cooling_devices: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TripPoint {
    pub temp_c: i16,
    pub type: TripType,
    pub hysteresis: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TripType { Passive, Active, Critical, Hot }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryProfile {
    pub total_gb: u32,
    pub available_gb: u32,
    pub dimms: Vec<DIMM>,
    pub ecc: bool,
    pub encryption: MemoryEncryption,
    pub compression: MemoryCompression,
    pub page_dedup: bool,
    pub huge_pages: HugePageConfig,
    pub numa_topology: NUMATopology,
    pub cxl_devices: Vec<CXLDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DIMM {
    pub slot: u8,
    pub size_gb: u16,
    pub speed_mt: u16,
    pub manufacturer: String,
    pub part_number: String,
    pub serial: String,
    pub manufacture_date: String,
    pub rank: u8,
    pub width: u8,
    pub voltage_mv: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryEncryption { None, SME, SEV, SEV_ES, SEV_SNP, TME, MKTME }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryCompression { None, Zswap, Zram, Zstd, LZ4 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HugePageConfig {
    pub enabled: bool,
    pub size_2mb: u32,
    pub size_1gb: u32,
    pub free_2mb: u32,
    pub free_1gb: u32,
    pub reserved_2mb: u32,
    pub reserved_1gb: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NUMATopology {
    pub nodes: u8,
    pub node_cpus: Vec<Vec<u32>>,
    pub node_memory_gb: Vec<u32>,
    pub distances: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CXLDevice {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub memory_gb: u32,
    pub cache_gb: u32,
    pub type_: CXLType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CXLType { Type1, Type2, Type3 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareProfile {
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_date: String,
    pub bios_revision: String,
    pub uefi_spec: String,
    pub smbios_version: String,
    pub acpi_tables: Vec<ACPITable>,
    pub secure_boot: bool,
    pub secure_boot_mode: SecureBootMode,
    pub secure_boot_keys: SecureBootKeys,
    pub measured_boot: bool,
    pub tpm_present: bool,
    pub tpm_version: TPMVersion,
    pub tpm_pcr_banks: Vec<String>,
    pub rollback_protection: bool,
    pub firmware_lock: bool,
    pub write_protect: bool,
    pub recovery_mode: bool,
    pub capsule_update: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ACPITable {
    pub signature: String,
    pub length: u32,
    pub revision: u8,
    pub checksum: u8,
    pub oem_id: String,
    pub oem_table_id: String,
    pub oem_revision: u32,
    pub creator_id: String,
    pub creator_revision: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecureBootMode { Setup, User, Audit, Deployed }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureBootKeys {
    pub pk: Vec<String>,
    pub kek: Vec<String>,
    pub db: Vec<String>,
    pub dbx: Vec<String>,
    pub dbt: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TPMVersion { None, TPM12, TPM20 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureBootProfile {
    pub enabled: bool,
    pub mode: SecureBootMode,
    pub keys: SecureBootKeys,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub bus: String,
    pub address: String,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub driver: String,
    pub firmware_version: String,
    pub pcie_link: PCIeLink,
    pub power_state: PowerState,
    pub dma_capable: bool,
    pub iommu_group: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PCIeLink {
    pub generation: u8,
    pub lanes: u8,
    pub max_generation: u8,
    pub max_lanes: u8,
    pub speed_gts: f32,
    pub width: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerState { D0, D1, D2, D3hot, D3cold, Unknown }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PCITopology {
    pub root_complexes: Vec<RootComplex>,
    pub switches: Vec<PCISwitch>,
    pub endpoints: Vec<DeviceProfile>,
    pub msi_capable: bool,
    pub msix_capable: bool,
    pub ari_enabled: bool,
    pub atomics: bool,
    pub tph: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootComplex {
    pub segment: u16,
    pub bus: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub link: PCIeLink,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PCISwitch {
    pub upstream: PCIeLink,
    pub downstream: Vec<PCIeLink>,
    pub ports: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct USBTopology {
    pub controllers: Vec<USBController>,
    pub hubs: Vec<USBHub>,
    pub devices: Vec<USBDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct USBController {
    pub bus: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub speed: USBSpeed,
    pub ports: u8,
    pub driver: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum USBSpeed { Low, Full, High, SuperSpeed, SuperSpeedPlus, SuperSpeed20 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct USBHub {
    pub bus: u8,
    pub port: u8,
    pub ports: u8,
    pub speed: USBSpeed,
    pub power: HubPower,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HubPower { BusPowered, SelfPowered, Hybrid }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct USBDevice {
    pub bus: u8,
    pub address: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub speed: USBSpeed,
    pub configuration: u8,
    pub interfaces: Vec<USBInterface>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct USBInterface {
    pub number: u8,
    pub alt_setting: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub driver: String,
    pub endpoints: Vec<USBEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct USBEndpoint {
    pub address: u8,
    pub attributes: u8,
    pub max_packet_size: u16,
    pub interval: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAdapter {
    pub name: String,
    pub mac: [u8; 6],
    pub pci_addr: String,
    pub driver: String,
    pub firmware_version: String,
    pub speed: u64,
    pub duplex: Duplex,
    pub mtu: u32,
    pub features: NetFeatures,
    pub rings: RingConfig,
    pub xdp_capable: bool,
    pub af_xdp: bool,
    pub tc_offload: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Duplex { Half, Full, Unknown }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetFeatures {
    pub rx_csum: bool,
    pub tx_csum: bool,
    pub rx_hash: bool,
    pub tso: bool,
    pub gso: bool,
    pub gro: bool,
    pub lro: bool,
    pub rx_vlan: bool,
    pub tx_vlan: bool,
    pub ntuple: bool,
    pub rx_fcs: bool,
    pub rx_all: bool,
    pub hw_tc: bool,
    pub esp_hw: bool,
    pub esp_sw: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingConfig {
    pub rx_queues: u16,
    pub tx_queues: u16,
    pub rx_desc: u16,
    pub tx_desc: u16,
    pub combined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageController {
    pub name: String,
    pub pci_addr: String,
    pub driver: String,
    pub firmware: String,
    pub raid_levels: Vec<RAIDLevel>,
    pub volumes: Vec<Volume>,
    pub smart_capable: bool,
    pub nvme: bool,
    pub nvme_ns: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RAIDLevel { RAID0, RAID1, RAID5, RAID6, RAID10, RAID50, RAID60, JBOD }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Volume {
    pub id: String,
    pub size_gb: u64,
    pub raid_level: RAIDLevel,
    pub status: VolumeStatus,
    pub encryption: VolumeEncryption,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VolumeStatus { Online, Degraded, Rebuilding, Failed, Offline }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VolumeEncryption { None, Hardware, Software, SelfEncrypting }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GPUDevice {
    pub pci_addr: String,
    pub vendor_id: u16,
    pub device_id: u16,
    pub driver: String,
    pub firmware: String,
    pub memory_gb: u32,
    pub compute_capability: String,
    pub cuda_cores: u32,
    pub tensor_cores: u32,
    pub ray_tracing: bool,
    pub virtualization: GPUVirtualization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GPUVirtualization { None, SR_IOV, vGPU, MIG, MDEV }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TPMProfile {
    pub present: bool,
    pub version: TPMVersion,
    pub manufacturer: String,
    pub firmware_version: String,
    pub pcr_banks: Vec<String>,
    pub ek_cert: bool,
    pub aik_cert: bool,
    pub pcr_values: HashMap<u32, Vec<u8>>,
    pub nvram_locked: bool,
    pub dictionary_attack_lock: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureBootProfile {
    pub enabled: bool,
    pub mode: SecureBootMode,
    pub setup_mode: bool,
    pub pk: Vec<String>,
    pub kek: Vec<String>,
    pub db: Vec<String>,
    pub dbx: Vec<String>,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualizationProfile {
    pub hypervisor: HypervisorType,
    pub nested: bool,
    pub cpu_passthrough: bool,
    pub device_passthrough: Vec<String>,
    pub memory_balloon: bool,
    pub pv_drivers: bool,
    pub guest_agent: bool,
    pub snapshot_capable: bool,
    pub live_migration: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HypervisorType { None, KVM, Xen, HyperV, VMware, VirtualBox, Parallels, QEMU, Bhyve, Firecracker, CloudHypervisor }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SideChannelProfile {
    pub spectre_v1: bool,
    pub spectre_v2: bool,
    pub spectre_v4: bool,
    pub meltdown: bool,
    pub l1tf: bool,
    pub mds: bool,
    pub tsx_aa: bool,
    pub srbds: bool,
    pub mmio_stale: bool,
    pub retbleed: bool,
    pub branch_history: bool,
    pub spec_store_bypass: bool,
    pub fwdb: bool,
    pub srbds_mitigated: bool,
    pub mitigation_cost: MitigationCost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MitigationCost { None, Low, Medium, High, Severe }

pub struct HardwareProfiler;

impl HardwareProfiler {
    pub fn new() -> Self { Self }
    
    pub fn profile(&self, env: &EnvironmentFeatures) -> HardwareProfile {
        // Would query /proc/cpuinfo, dmidecode, lspci, etc.
        HardwareProfile {
            cpu: CPUProfile {
                vendor: CPUVendor::Intel,
                model: "Intel Xeon".into(),
                family: 6,
                model_num: 85,
                stepping: 4,
                cores: env.cpu_cores as u32,
                threads: env.cpu_cores as u32 * 2,
                frequency_mhz: 2400,
                max_frequency_mhz: 3200,
                cache: CacheTopology { l1d_kb: 32, l1i_kb: 32, l2_kb: 1024, l3_kb: 32768, l1d_assoc: 8, l1i_assoc: 8, l2_assoc: 16, l3_assoc: 16, line_size: 64, inclusive: true },
                features: CPUFeatures { sse: true, sse2: true, sse3: true, ssse3: true, sse4_1: true, sse4_2: true, avx: true, avx2: true, avx512f: true, ..Default::default() },
                microcode_version: 0x84,
                microcode_latest: true,
                smt_active: true,
                smt_vulnerable: true,
                tsx_available: true,
                avx512: true,
                amx: false,
                pku: true,
                cet: true,
                hwp: true,
                amx_bf16: false,
                amx_tile: false,
                amx_int8: false,
                sgx: false,
                sgx2: false,
                tdpx: false,
                pconfig: false,
                umip: true,
                pku_user: true,
                maw: false,
                rdpid: true,
                kl: false,
                wide_kl: false,
                hreset: false,
                rdpru: false,
                cldemote: false,
                movdiri: false,
                movdir64b: false,
                enqcmd: false,
                serialize: false,
                tsldtrk: false,
                perfmon_v2: false,
                bhi: false,
                vt: true,
                vmx: true,
                svm: false,
                npt: true,
                lbrv: true,
                ept: true,
                vpids: true,
                flexpriority: true,
                ept_ad: true,
                fsgsbase: true,
                tsc_adjust: true,
                bmi1: true,
                bmi2: true,
                erms: true,
                rtm: true,
                hle: false,
                rtdscp: true,
                fxsr_opt: true,
                pdpe1gb: true,
                monitor: true,
                dca: false,
                pln: false,
                dtes64: false,
                vme: false,
                ss: false,
                htt: true,
                tm: true,
                tm2: true,
                pbe: false,
                mpx: false,
                pku: true,
                ospke: true,
                cet: true,
                shstk: true,
                ibt: true,
                pku_user: true,
                maw: false,
                rdpid: true,
                kl: false,
                wide_kl: false,
                hreset: false,
                rdpru: false,
                cldemote: false,
                movdiri: false,
                movdir64b: false,
                enqcmd: false,
                serialize: false,
                tsldtrk: false,
                perfmon_v2: false,
                bhi: false,
                pbe: false,
                pln: false,
                dtes64: false,
                vme: false,
                ss: false,
                htt: true,
                tm: true,
                tm2: true,
                tsc: true,
                invariant_tsc: true,
                mwait: true,
                hwp: true,
                hwp_notify: true,
                hwp_activity: true,
                hwp_epp: true,
                hwp_pkg_req: false,
                avx: true,
                avx2: true,
                avx512f: true,
                avx512_vl: false,
                avx512_bw: false,
                avx512_dq: false,
                avx512_cd: false,
                avx512_er: false,
                avx512_pf: false,
                avx512_4fmaps: false,
                avx512_4vnniw: false,
                avx512_vpopcntdq: false,
                avx512_vbmi: false,
                avx512_vbmi2: false,
                avx512_bitalg: false,
                avx512_vpclmulqdq: false,
                avx512_bf16: false,
                avx_vnni: false,
                avx_ne_convert: false,
                fma: true,
                f16c: true,
                rdrnd: true,
                rdseed: true,
                sha: true,
                aes: true,
                pclmul: true,
                adx: true,
                movbe: true,
                popcnt: true,
                lzcnt: true,
                tsc: true,
                invariant_tsc: true,
                mwait: true,
                hwp: true,
                hwp_notify: true,
                hwp_activity: true,
                hwp_epp: true,
                hwp_pkg_req: false,
                fxsr_opt: true,
                pdpe1gb: true,
                dca: false,
                mpx: false,
                pku: true,
                ospke: true,
                cet: true,
                hwp: true,
                hwp_notify: true,
                hwp_activity: true,
                hwp_epp: true,
                hwp_pkg_req: false,
                ept: true,
                vpids: true,
                flexpriority: true,
                ept_ad: true,
                fsgsbase: true,
                tsc_adjust: true,
                bmi1: true,
                bmi2: true,
                erms: true,
                rtm: true,
                hle: false,
                rtdscp: true,
                fxsr_opt: true,
                pdpe1gb: true,
                dca: false,
                pln: false,
                dtes64: false,
                vme: false,
                ss: false,
                htt: true,
                tm: true,
                tm2: true,
                pbe: false,
                mp: true,
                wide_kl: false,
                hreset: false,
                rdpru: false,
                cldemote: false,
                movdiri: false,
                movdir64b: false,
                enqcmd: false,
                serialize: false,
                tsldtrk: false,
                perfmon_v2: false,
                bhi: false,
                sha: true,
                aes: true,
                pclmul: true,
                f16c: true,
                rdrnd: true,
                rdseed: true,
                umip: true,
                pku_user: true,
                maw: false,
                rdpid: true,
                kl: false,
                wide_kl: false,
                hreset: false,
                rdpru: false,
                cldemote: false,
                movdiri: false,
                movdir64b: false,
                enqcmd: false,
                serialize: false,
                tsldtrk: false,
                perfmon_v2: false,
                bhi: false,
            },
            memory: MemoryProfile {
                total_gb: env.ram_gb as u32,
                available_gb: env.ram_gb as u32 * 3 / 4,
                dimms: vec![],
                ecc: true,
                encryption: MemoryEncryption::None,
                compression: MemoryCompression::Zswap,
                page_dedup: true,
                huge_pages: HugePageConfig { enabled: true, size_2mb: 1024, size_1gb: 0, free_2mb: 512, free_1gb: 0, reserved_2mb: 0, reserved_1gb: 0 },
                compression: MemoryCompression::Zstd,
                numa_topology: NUMATopology { nodes: 2, node_cpus: vec![vec![0,1,2,3], vec![4,5,6,7]], node_memory_gb: vec![16,16], distances: vec![vec![10,20], vec![20,10]] },
                cxl_devices: vec![],
            },
            firmware: FirmwareProfile {
                bios_vendor: "Dell".into(),
                bios_version: "2.14.0".into(),
                bios_date: "2024-01-15".into(),
                bios_revision: "1.0".into(),
                uefi_spec: "2.10".into(),
                smbios_version: "3.4".into(),
                acpi_tables: vec![],
                secure_boot: true,
                secure_boot_mode: SecureBootMode::Deployed,
                secure_boot_keys: SecureBootKeys { pk: vec![], kek: vec![], db: vec![], dbx: vec![], dbt: vec![] },
                measured_boot: true,
                tpm_present: true,
                tpm_version: TPMVersion::TPM20,
                tpm_pcr_banks: vec!["sha256".into(), "sha384".into()],
                rollback_protection: true,
                firmware_lock: true,
                write_protect: true,
                recovery_mode: false,
                capsule_update: true,
            },
            devices: vec![],
            pcie_topology: PCITopology { root_complexes: vec![], switches: vec![], endpoints: vec![], msi_capable: true, msix_capable: true, ari_enabled: true, atomics: true, tph: true },
            usb_topology: USBTopology { controllers: vec![], hubs: vec![], devices: vec![] },
            network_adapters: vec![],
            storage_controllers: vec![],
            gpu_devices: vec![],
            trusted_platform: TPMProfile {
                present: true,
                version: TPMVersion::TPM20,
                manufacturer: "IFX".into(),
                firmware_version: "7.85".into(),
                pcr_banks: vec!["sha256".into()],
                ek_cert: true,
                aik_cert: true,
                pcr_values: HashMap::new(),
                nvram_locked: true,
                dictionary_attack_lock: true,
            },
            secure_boot: SecureBootProfile {
                enabled: true,
                mode: SecureBootMode::Deployed,
                setup_mode: false,
                pk: vec![],
                kek: vec![],
                db: vec![],
                dbx: vec![],
                verified: true,
            },
            virtualization: VirtualizationProfile {
                hypervisor: if env.hypervisor_bit == 1 { HypervisorType::KVM } else { HypervisorType::None },
                nested: false,
                cpu_passthrough: false,
                device_passthrough: vec![],
                memory_balloon: true,
                pv_drivers: true,
                guest_agent: true,
                snapshot_capable: true,
                live_migration: false,
            },
            side_channel_resistance: SideChannelProfile {
                spectre_v1: true,
                spectre_v2: true,
                spectre_v4: true,
                meltdown: true,
                l1tf: true,
                mds: true,
                tsx_aa: true,
                srbds: true,
                mmio_stale: true,
                retbleed: true,
                branch_history: true,
                spec_store_bypass: true,
                fwdb: true,
                srbds_mitigated: true,
                mitigation_cost: MitigationCost::Medium,
            },
        }
    }
}

impl Default for CPUFeatures {
    fn default() -> Self {
        Self {
            sse: false, sse2: false, sse3: false, ssse3: false, sse4_1: false, sse4_2: false,
            avx: false, avx2: false, avx512f: false, avx512_vl: false, avx512_bw: false,
            avx512_dq: false, avx512_cd: false, avx512_er: false, avx512_pf: false,
            avx512_4fmaps: false, avx512_4vnniw: false, avx512_vpopcntdq: false,
            avx512_vbmi: false, avx512_vbmi2: false, avx512_bitalg: false,
            avx512_vpclmulqdq: false, avx512_bf16: false, avx_vnni: false,
            avx_ne_convert: false, fma: false, f16c: false, rdrnd: false, rdseed: false,
            sha: false, aes: false, pclmul: false, bmi1: false, bmi2: false, adx: false,
            movbe: false, popcnt: false, lzcnt: false, tsc: false, invariant_tsc: false,
            mwait: false, hwp: false, hwp_notify: false, hwp_activity: false, hwp_epp: false,
            hwp_pkg_req: false, mpx: false, pku: false, ospke: false, cet: false,
            shstk: false, ibt: false, amx_bf16: false, amx_tile: false, amx_int8: false,
            sgx: false, sgx2: false, tdpx: false, pconfig: false, umip: false,
            pku_user: false, maw: false, rdpid: false, kl: false, wide_kl: false,
            hreset: false, rdpru: false, cldemote: false, movdiri: false,
            movdir64b: false, enqcmd: false, serialize: false, tsldtrk: false,
            perfmon_v2: false, bhi: false, vt: false, vmx: false, svm: false,
            npt: false, lbrv: false, ept: false, vpids: false, flexpriority: false,
            ept_ad: false, fsgsbase: false, tsc_adjust: false, bmi1: false, bmi2: false,
            erms: false, rtm: false, hle: false, rtdscp: false, fxsr_opt: false,
            pdpe1gb: false, monitor: false, dca: false, pln: false, dtes64: false,
            vme: false, ss: false, htt: false, tm: false, tm2: false, pbe: false,
            hwp: false, hwp_notify: false, hwp_activity: false, hwp_epp: false,
            hwp_pkg_req: false, avx: false, avx2: false, avx512f: false,
            avx512_vl: false, avx512_bw: false, avx512_dq: false, avx512_cd: false,
            avx512_er: false, avx512_pf: false, avx512_4fmaps: false,
            avx512_4vnniw: false, avx512_vpopcntdq: false, avx512_vbmi: false,
            avx512_vbmi2: false, avx512_bitalg: false, avx512_vpclmulqdq: false,
            avx512_bf16: false, avx_vnni: false, avx_ne_convert: false,
            fma: false, f16c: false, rdrnd: false, rdseed: false, sha: false,
            aes: false, pclmul: false, bmi1: false, bmi2: false, adx: false,
            movbe: false, popcnt: false, lzcnt: false, tsc: false, invariant_tsc: false,
            mwait: false, hwp: false, hwp_notify: false, hwp_activity: false,
            hwp_epp: false, hwp_pkg_req: false, mpx: false, pku: false,
            ospke: false, cet: false, shstk: false, ibt: false, amx_bf16: false,
            amx_tile: false, amx_int8: false, sgx: false, sgx2: false,
            tdpx: false, pconfig: false, umip: false, pku_user: false,
            maw: false, rdpid: false, kl: false, wide_kl: false, hreset: false,
            rdpru: false, cldemote: false, movdiri: false, movdir64b: false,
            enqcmd: false, serialize: false, tsldtrk: false, perfmon_v2: false,
            bhi: false, vt: false, vmx: false, svm: false, npt: false,
            lbrv: false, ept: false, vpids: false, flexpriority: false,
            ept_ad: false, fsgsbase: false, tsc_adjust: false, bmi1: false,
            bmi2: false, erms: false, rtm: false, hle: false, rtdscp: false,
            fxsr_opt: false, pdpe1gb: false, dca: false, pln: false,
            dtes64: false, vme: false, ss: false, htt: false, tm: false,
            tm2: false, pbe: false,
        }
    }
}