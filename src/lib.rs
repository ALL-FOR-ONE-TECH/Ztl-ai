//! ZTL-AI: Embedded AI Decision Engine
//!
//! Everything lives in the binary. No external API calls. No cloud.
//! A 52-feature environment vector feeds a GBDT (<80KB, embedded via
//! `include_bytes!`) and produces 7 simultaneous decisions in <0.1ms.
//!
//! # Architecture
//! ```text
//! probe() → EnvironmentFeatures (52 fields)
//!    ↓
//! GBDTModel::predict() → AIDecision (7 outputs)
//!    ↓
//! AIController::execute() → runs best module, records outcome
//!    ↓
//! OutcomeStore::record() → learns from success/failure
//!    ↓
//! next run: GBDT scores adjusted by historical outcomes
//! ```

pub mod features;
pub mod ai;
pub mod modules;
pub mod controller;
pub mod agent;
pub mod kernel;
pub mod brain;
pub mod defense;
pub mod arena;
pub mod exploit;
pub mod cloud;
pub mod pentest;
pub mod proof;
pub mod breach;
pub mod atomic;
pub mod agents;
pub mod vulnscan;
pub mod trainer;
pub mod impact;

pub mod prelude {
    pub use serde::{Serialize, Deserialize};
    pub use anyhow::{Result, anyhow};
    pub use chrono::{Utc, DateTime};
    pub use std::time::Duration;
}

pub use controller::{AIController, ModuleExecutor, ExecutionResult, AIError};
pub use features::vector::EnvironmentFeatures;
pub use features::apply_sim_overrides;
pub use ai::decisions::AIDecision;
pub use ai::feedback::{OutcomeStore, Outcome, OutcomeRecord};
pub use kernel::driver::{KernelDriver, DriverCapabilities, query_capabilities};
pub use defense::{DefenseMonitor, DefenseAlert, DefenseState, AttackerAction, AttackerActionType, AlertSeverity, AlertSource};

#[cfg(feature = "agent")]
pub use agent::executor::{AgentExecutor, run_agent};
