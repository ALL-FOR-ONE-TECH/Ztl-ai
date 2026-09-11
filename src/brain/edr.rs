//! EDR/AV Detection Surface Analyzer

use crate::features::vector::EnvironmentFeatures;
use crate::brain::kernel::KernelMap;
use crate::brain::hardware::HardwareProfile;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EDRDetectionSurface {
    pub detected_edrs: Vec<EddProfile>,
    pub detection_probabilities: HashMap<String, f32>,
    pub kernel_visibility: KernelVisibility,
    pub risk_score: f32,
    pub mitigation_knowledge: HashMap<String, EvasionKnowledge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EddProfile {
    pub vendor: EdrVendor,
    pub memory_scan: bool,
    pub network_filter: bool,
    pub kernel_driver: bool,
    pub aggressive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdrVendor {
    None_, Defender, CrowdStrike, SentinelOne, Elastic,
    Wazuh, Splunk, CarbonBlack, Cybereason, Trellix, Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelVisibility {
    pub syscall_monitoring: bool,
    pub syscall_filtering: bool,
    pub memory_scan: bool,
    pub ebpf_hook: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvasionKnowledge {
    pub technique: String,
    pub base_risk: f32,
    pub edr_multiplier: f32,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EDRState {
    pub current_level: f32,
    pub sentinel: bool,
    pub recent_alerts: u32,
}

pub struct EDRAnalyzer {
    base_database: HashMap<String, f32>,
}

impl EDRAnalyzer {
    pub fn new() -> Self {
        let mut base = HashMap::new();
        // Baseline detection rates per module (learned from engagement data)
        base.insert("interpreter_powershell".into(), 0.45);
        base.insert("interpreter_bash".into(), 0.15);
        base.insert("memory_only_exec".into(), 0.50);
        base.insert("hwbp_bypass".into(), 0.55);
        base.insert("sleep_obfuscation".into(), 0.50);
        base.insert("ghost_stack".into(), 0.60);
        base.insert("header_stomp".into(), 0.45);
        base.insert("indirect_syscall".into(), 0.55);
        base.insert("ppid_spoof".into(), 0.50);
        base.insert("dotnet_in_process".into(), 0.55);
        base.insert("bof_execution".into(), 0.55);
        base.insert("process_hollow".into(), 0.60);
        base.insert("timing_evasion".into(), 0.15);
        base.insert("signature_evasion".into(), 0.30);
        base.insert("behavior_camouflage".into(), 0.25);
        base.insert("token_theft".into(), 0.55);
        base.insert("pool_party".into(), 0.60);
        base.insert("registry_run".into(), 0.60);
        base.insert("wmi_subscription".into(), 0.35);
        base.insert("scheduled_task".into(), 0.60);
        base.insert("service_install".into(), 0.55);
        base.insert("systemd_user".into(), 0.15);
        base.insert("cron_at_reboot".into(), 0.25);
        base.insert("launchd_agent".into(), 0.30);
        base.insert("sandbox_prob".into(), 0.50);
        Self { base_database: base }
    }

    pub fn calculate_surface(
        &self,
        env: &EnvironmentFeatures,
        kernel: &KernelMap,
        hardware: &HardwareProfile,
    ) -> EDRDetectionSurface {
        let mut probs = self.base_database.clone();
        let multiplier = self.edr_multiplier(env.edr_vendor);
        for (_, p) in probs.iter_mut() {
            *p = (*p * multiplier).clamp(0.01, 0.99);
        }

        let mut risk = probs.values().sum::<f32>() / probs.len() as f32;
        if env.admin_privileges == 1 { risk += 0.05; }
        if env.edr_has_kernel_driver == 1 { risk += 0.10; }
        if env.edr_memory_scan == 1 { risk += 0.08; }

        let detected = self.detect_edrs(env);

        EDRDetectionSurface {
            detected_edrs: detected,
            detection_probabilities: probs,
            kernel_visibility: KernelVisibility {
                syscall_monitoring: kernel.security_modules.len() > 0,
                syscall_filtering: kernel.security_modules.len() > 0,
                memory_scan: env.edr_memory_scan == 1,
                ebpf_hook: kernel.driver_caps.loaded,
            },
            risk_score: risk.clamp(0.01, 0.99),
            mitigation_knowledge: self.mitigation_knowledge(),
        }
    }

    fn detect_edrs(&self, env: &EnvironmentFeatures) -> Vec<EddProfile> {
        if env.edr_vendor == 0 { return vec![]; }
        vec![EddProfile {
            vendor: self.to_vendor(env.edr_vendor),
            memory_scan: env.edr_memory_scan == 1,
            network_filter: env.edr_network_filter == 1,
            kernel_driver: env.edr_has_kernel_driver == 1,
            aggressive: env.edr_version_major >= 7,
        }]
    }

    fn edr_multiplier(&self, vendor: u8) -> f32 {
        match vendor {
            0 => 0.5,   // none
            1 => 0.8,   // defender
            2 => 1.4,   // crowdstrike
            3 => 1.25,  // sentinelone
            7 => 1.0,   // elastic
            _ => 0.9,
        }
    }

    fn to_vendor(&self, v: u8) -> EdrVendor {
        match v {
            1 => EdrVendor::Defender,
            2 => EdrVendor::CrowdStrike,
            3 => EdrVendor::SentinelOne,
            7 => EdrVendor::Elastic,
            _ => EdrVendor::Other,
        }
    }

    fn mitigation_knowledge(&self) -> HashMap<String, EvasionKnowledge> {
        let mut mk = HashMap::new();
        mk.insert("timing_evasion".into(), EvasionKnowledge {
            technique: "timing_evasion".into(),
            base_risk: 0.15,
            edr_multiplier: 0.8,
            notes: "Sleep jitter, RDTSC, long sleeps".into(),
        });
        mk.insert("memory_only_exec".into(), EvasionKnowledge {
            technique: "memory_only_exec".into(),
            base_risk: 0.50,
            edr_multiplier: 1.2,
            notes: "No-disk, memfd".into(),
        });
        mk.insert("ghost_stack".into(), EvasionKnowledge {
            technique: "ghost_stack".into(),
            base_risk: 0.60,
            edr_multiplier: 1.5,
            notes: "CS stack walking".into(),
        });
        mk
    }
}

impl Default for EDRAnalyzer {
    fn default() -> Self { Self::new() }
}

impl Default for EDRDetectionSurface {
    fn default() -> Self {
        Self {
            detected_edrs: vec![],
            detection_probabilities: HashMap::new(),
            kernel_visibility: KernelVisibility {
                syscall_monitoring: false,
                syscall_filtering: false,
                memory_scan: false,
                ebpf_hook: false,
            },
            risk_score: 0.5,
            mitigation_knowledge: HashMap::new(),
        }
    }
}