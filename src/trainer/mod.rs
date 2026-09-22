//! On-device mass trainer — CPU-only, no GPU, no cloud.
//!
//! Every daemon cycle appends one training row per TTP test:
//!   vuln features (5, filling EnvironmentFeatures reserved slots 47–51)
//!   + tactic id → label = missed detection (1) or detected (0)
//!
//! A tiny gradient-boosted stump ensemble (pure Rust, trains in ms)
//! learns P(missed detection | vuln state, tactic). The Planner/Executor
//! uses it to run the riskiest tests first and to report which vuln
//! conditions predict gaps.

pub mod vuln_features;
pub mod dataset;
pub mod risk_model;

pub use vuln_features::{VulnFeatures, tactic_num, TACTICS};
pub use dataset::{TrainingRow, append_rows, load_rows, row_count};
pub use risk_model::RiskModel;

/// Retrain the risk model from all stored rows. Returns None when
/// there are too few rows to learn from (<10).
pub fn retrain() -> Option<RiskModel> {
    let rows = load_rows();
    if rows.len() < 10 {
        return None;
    }
    let model = RiskModel::train(&rows);
    if model.save().is_ok() {
        Some(model)
    } else {
        None
    }
}
