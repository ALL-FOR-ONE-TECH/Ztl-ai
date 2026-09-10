//! Agent module implementations - actual evasion technique execution
//!
//! Each module implements a specific evasion technique with platform-specific code.

pub mod linux;
pub mod windows;
pub mod cross_platform;

use crate::ai::decisions::EvasionModule;
use crate::features::vector::EnvironmentFeatures;
use crate::controller::ExecutionResult;
use std::future::Future;
use std::pin::Pin;

/// Trait for evasion module execution
pub trait EvasionModuleImpl: Send + Sync {
    fn module_type(&self) -> EvasionModule;
    fn execute(&self, env: &EnvironmentFeatures) -> Pin<Box<dyn Future<Output = ExecutionResult> + Send>>;
    fn execute_with_kernel(&self, env: &EnvironmentFeatures, driver: &crate::kernel::driver::KernelDriver) -> Pin<Box<dyn Future<Output = ExecutionResult> + Send + '_>> {
        let env = env.clone();
        let driver = driver.clone();
        Box::pin(async move { self.execute(&env).await })
    }
    fn is_available(&self, env: &EnvironmentFeatures) -> bool;
    fn required_privileges(&self) -> PrivilegeLevel;
    fn noise_level(&self) -> NoiseLevel;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeLevel {
    User,
    Admin,
    System,
    Kernel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseLevel {
    Silent,
    Low,
    Medium,
    High,
    VeryHigh,
}

/// Module registry - maps modules to implementations
pub struct ModuleRegistry {
    modules: Vec<Box<dyn EvasionModuleImpl>>,
}

impl ModuleRegistry {
    pub fn new() -> Self {
        let mut modules: Vec<Box<dyn EvasionModuleImpl>> = Vec::new();
        
        // Cross-platform modules
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        modules.push(Box::new(linux::InterpreterBash));
        modules.push(Box::new(cross_platform::MemoryOnlyExec));
        modules.push(Box::new(cross_platform::TimingEvasion));
        modules.push(Box::new(cross_platform::SignatureEvasion));
        modules.push(Box::new(cross_platform::BehaviorCamouflage));
        
        #[cfg(target_os = "windows")]
        {
            modules.push(Box::new(windows::InterpreterPowerShell));
            modules.push(Box::new(windows::HWBPBypass));
            modules.push(Box::new(windows::SleepObfuscation));
            modules.push(Box::new(windows::GhostStack));
            modules.push(Box::new(windows::HeaderStomp));
            modules.push(Box::new(windows::IndirectSyscall));
            modules.push(Box::new(windows::PPIDSpoof));
            modules.push(Box::new(windows::DotnetInProcess));
            modules.push(Box::new(windows::BofExecution));
            modules.push(Box::new(windows::ProcessHollow));
            modules.push(Box::new(windows::TokenTheft));
            modules.push(Box::new(windows::PoolParty));
        }
        
        Self { modules }
    }
    
    pub fn get(&self, module: EvasionModule) -> Option<&dyn EvasionModuleImpl> {
        self.modules.iter().find(|m| m.module_type() == module).map(|m| m.as_ref())
    }
    
    pub fn available_modules(&self, env: &EnvironmentFeatures) -> Vec<EvasionModule> {
        self.modules.iter()
            .filter(|m| m.is_available(env))
            .map(|m| m.module_type())
            .collect()
    }
}

impl Default for ModuleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// Re-export for convenience
pub use linux::*;
pub use windows::*;
pub use cross_platform::*;