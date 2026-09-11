//! Beacon Phase Calculator - minimal compile-safe version

use crate::ai::decisions::{C2Profile, SleepConfig};
use crate::features::vector::EnvironmentFeatures;
use crate::brain::edr::EDRDetectionSurface;
use crate::brain::language::LanguageMatrix;
use crate::brain::enterprise::EnterpriseMap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconPlan {
    pub primary_profile: C2Profile,
    pub fallback_profiles: Vec<C2Profile>,
    pub sleep_config: SleepConfig,
    pub jitter_pct: u8,
    pub staging: bool,
    pub encryption: String,
    pub traffic_shaping: bool,
    pub opsec_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconPhase {
    pub phase: String,
    pub profile: C2Profile,
    pub sleep_config: SleepConfig,
    pub duration_sec: u64,
    pub health: String,
    pub risk: f32,
}

pub struct BeaconCalculator;

impl BeaconCalculator {
    pub fn new() -> Self { Self }

    pub fn calculate(
        &self,
        env: &EnvironmentFeatures,
        edr: &crate::brain::edr::EDRDetectionSurface,
        _lang: &crate::brain::language::LanguageMatrix,
        _ent: &EnterpriseMap,
    ) -> BeaconPlan {
        let primary = self.select_primary(env, edr);
        let fallbacks = self.fallbacks(&primary);
        let sleep = SleepConfig { base_ms: 45000, jitter_pct: 35, risk_backoff_threshold: 0.6 };

        BeaconPlan {
            primary_profile: primary,
            fallback_profiles: fallbacks,
            sleep_config: sleep,
            jitter_pct: 35,
            staging: true,
            encryption: "aes256gcm".into(),
            traffic_shaping: true,
            opsec_rules: vec![
                "avoid_direct_syscalls_if_kernel_driver".into(),
                "rotate_on_detection".into(),
                "increase_jitter_on_high_risk".into(),
            ],
        }
    }

    pub fn runtime_phase(&self, env: &EnvironmentFeatures, _edr_state: &crate::brain::edr::EDRState) -> BeaconPhase {
        BeaconPhase {
            phase: "active".into(),
            profile: self.select_primary(env, &crate::brain::edr::EDRDetectionSurface::default()),
            sleep_config: SleepConfig::default(),
            duration_sec: 3600,
            health: "healthy".into(),
            risk: 0.3,
        }
    }

    fn select_primary(&self, env: &EnvironmentFeatures, edr: &crate::brain::edr::EDRDetectionSurface) -> C2Profile {
        if env.tls_inspection == 1 { C2Profile::DnsOverHttps }
        else if env.proxy_detected == 1 { C2Profile::WindowsUpdateMimic }
        else if edr.detected_edrs.iter().any(|e| e.vendor == crate::brain::edr::EdrVendor::CrowdStrike) {
            C2Profile::TeamsMimic
        } else { C2Profile::GenericHttps }
    }

    fn fallbacks(&self, primary: &C2Profile) -> Vec<C2Profile> {
        vec![C2Profile::TeamsMimic, C2Profile::WindowsUpdateMimic, C2Profile::DnsOverHttps, C2Profile::GenericHttps]
            .into_iter().filter(|p| p != primary).collect()
    }
}

impl Default for BeaconCalculator {
    fn default() -> Self { Self::new() }
}

pub fn new() -> BeaconCalculator { BeaconCalculator::new() }