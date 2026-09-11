//! Language Environment Analyzer

use crate::features::vector::EnvironmentFeatures;
use crate::brain::enterprise::EnterpriseMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageMatrix {
    pub runtimes: Vec<RuntimeEntry>,
    pub high_level_paths: Vec<String>,
    pub native_paths: Vec<String>,
    pub compile_on_demand: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeEntry {
    pub name: String,
    pub version: String,
    pub present: bool,
    pub bridge: bool, // can execute native code (FFI/Nativescript/etc)
}

pub struct LanguageEnvironment;

impl LanguageEnvironment {
    pub fn new() -> Self { Self }

    pub fn analyze(&self, env: &EnvironmentFeatures, ent: &EnterpriseMap) -> LanguageMatrix {
        let mut runtimes = vec![];
        runtimes.push(RuntimeEntry { name: "python".into(), version: "3.x".into(), present: env.python_available == 1, bridge: true });
        runtimes.push(RuntimeEntry { name: "pwsh".into(), version: "7.x".into(), present: env.powershell_version > 0, bridge: false });
        runtimes.push(RuntimeEntry { name: "bash".into(), version: "5.x".into(), present: env.bash_available == 1, bridge: true });

        let mut high = vec![];
        let mut native = vec![];
        if env.bash_available == 1 { high.push("/bin/bash".into()); native.push("/bin/bash".into()); }
        if env.python_available == 1 { high.push("python3".into()); native.push("python3".into()); }

        LanguageMatrix {
            runtimes,
            high_level_paths: high,
            native_paths: native,
            compile_on_demand: ent.security_controls.edr_present,
        }
    }
}

impl Default for LanguageEnvironment {
    fn default() -> Self { Self::new() }
}