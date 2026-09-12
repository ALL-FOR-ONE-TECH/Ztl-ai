//! Strategic Brain - Unified Calculation & Analysis Engine
//!
//! Models OS kernels, hardware, EDR detection, enterprise systems,
//! computes optimal beacon phases, stealth installation strategies
//! across all languages/environments for server targets.

pub mod kernel;
pub mod hardware;
pub mod edr;
pub mod enterprise;
pub mod language;
pub mod beacon;
pub mod install;
pub mod calc;
pub mod enumerator;
pub mod attacker;
pub mod ebpf_tracer;
pub mod ptrace_inject;
pub mod c2_implant;
pub mod container_escape;
pub mod credential_dump;

use crate::features::vector::EnvironmentFeatures;
use crate::ai::decisions::{C2Profile, EvasionModule, SleepConfig};
use std::collections::HashMap;
use serde::{Deserialize, Serialize};

/// Master strategic brain - orchestrates all calculation domains
pub struct StrategicBrain {
    pub kernel_analyzer: kernel::KernelAnalyzer,
    pub hardware_profiler: hardware::HardwareProfiler,
    pub edr_analyzer: edr::EDRAnalyzer,
    pub enterprise_mapper: enterprise::EnterpriseMapper,
    pub language_env: language::LanguageEnvironment,
    pub beacon_calculator: beacon::BeaconCalculator,
    pub install_planner: install::InstallPlanner,
    pub calc_engine: calc::CalculationEngine,
}

impl StrategicBrain {
    pub fn new() -> Self {
        Self {
            kernel_analyzer: kernel::KernelAnalyzer::new(),
            hardware_profiler: hardware::HardwareProfiler::new(),
            edr_analyzer: edr::EDRAnalyzer::new(),
            enterprise_mapper: enterprise::EnterpriseMapper::new(),
            language_env: language::LanguageEnvironment::new(),
            beacon_calculator: beacon::BeaconCalculator::new(),
            install_planner: install::InstallPlanner::new(),
            calc_engine: calc::CalculationEngine::new(),
        }
    }

    /// Full strategic analysis - computes everything for a target
    pub fn analyze_target(&mut self, env: &EnvironmentFeatures) -> StrategicPlan {
        // 1. Kernel structure analysis
        let kernel_map = self.kernel_analyzer.analyze(env);
        
        // 2. Hardware/firmware profiling
        let hardware_profile = self.hardware_profiler.profile(env);
        
        // 3. EDR/AV detection surface calculation
        let edr_surface = self.edr_analyzer.calculate_surface(env, &kernel_map, &hardware_profile);
        
        // 4. Enterprise system mapping
        let enterprise_map = self.enterprise_mapper.map_environment(env);
        
        // 5. Language/environment capability matrix
        let lang_matrix = self.language_env.analyze(env, &enterprise_map);
        
        // 6. Beacon phase calculation (stealth + persistence + C2)
        let beacon_plan = self.beacon_calculator.calculate(
            env,
            &edr_surface,
            &lang_matrix,
            &enterprise_map,
        );
        
        // 7. Stealth installation strategy
        let install_plan = self.install_planner.plan(
            env,
            &kernel_map,
            &hardware_profile,
            &edr_surface,
            &beacon_plan,
            &lang_matrix,
        );
        
        // 8. Final calculation synthesis
        let synthesis = self.calc_engine.synthesize(
            &kernel_map,
            &hardware_profile,
            &edr_surface,
            &enterprise_map,
            &lang_matrix,
            &beacon_plan,
            &install_plan,
        );

        StrategicPlan {
            kernel_map,
            hardware_profile,
            edr_surface,
            enterprise_map,
            lang_matrix,
            beacon_plan,
            install_plan,
            synthesis,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        }
    }

    /// Quick beacon phase calculation for runtime decisions
    pub fn calculate_beacon_phase(&self, env: &EnvironmentFeatures, edr_state: &edr::EDRState) -> beacon::BeaconPhase {
        self.beacon_calculator.runtime_phase(env, edr_state)
    }

    /// Quick install vector selection
    pub fn select_install_vector(&self, env: &EnvironmentFeatures, target: install::TargetType) -> install::InstallVector {
        self.install_planner.select_vector(env, target)
    }
}

/// Complete strategic plan output
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategicPlan {
    pub kernel_map: kernel::KernelMap,
    pub hardware_profile: hardware::HardwareProfile,
    pub edr_surface: edr::EDRDetectionSurface,
    pub enterprise_map: enterprise::EnterpriseMap,
    pub lang_matrix: language::LanguageMatrix,
    pub beacon_plan: beacon::BeaconPlan,
    pub install_plan: install::InstallPlan,
    pub synthesis: calc::Synthesis,
    pub timestamp: u64,
}

/// Trait for calculators that can be chained
pub trait Calculator<I, O> {
    fn calculate(&mut self, input: I) -> O;
    fn name(&self) -> &'static str;
}

impl Default for StrategicBrain {
    fn default() -> Self {
        Self::new()
    }
}