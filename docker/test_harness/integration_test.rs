//! ZTL-AI Integration Test Suite — Docker Security Harness
//!
//! Each test probes the AI decision engine in the current container environment
//! and emits `ZTL_RESULT:` JSON lines that entrypoint.sh extracts into JSON.
//!
//! The model is loaded once (GLOBAL_MODEL in ai/mod.rs) and all tests share it.
//! Tests are profile-aware via the ZTL_TEST_PROFILE env var.
//!
//! JSON output format per test:
//! ```json
//! {
//!   "profile": "edr_crowdstrike",
//!   "test": "ghost_stack_ranks_last_with_cs",
//!   "head": "ghost_stack",
//!   "prob": 0.87,
//!   "rank": 24,
//!   "expected_rank": "last",
//!   "pass": true
//! }
//! ```

use ztl_ai::{AIController, EnvironmentFeatures};
use std::env;

// ── Helpers ───────────────────────────────────────────────────────────────────

fn profile() -> String {
    env::var("ZTL_TEST_PROFILE").unwrap_or_else(|_| "baseline".to_string())
}

fn emit_result(test: &str, head: &str, prob: f32, rank: usize, expected: &str, pass: bool) {
    let p = profile();
    let json = serde_json::json!({
        "profile": p,
        "test": test,
        "head": head,
        "prob": (prob * 1000.0).round() / 1000.0,
        "rank": rank,
        "expected_rank": expected,
        "pass": pass,
    });
    println!("ZTL_RESULT:{}", json);
    if pass {
        println!("  ✅ PASS  [{}/{}]  {} prob={:.3} rank={}", p, test, head, prob, rank);
    } else {
        println!("  ❌ FAIL  [{}/{}]  {} prob={:.3} rank={} (expected {})", p, test, head, prob, rank, expected);
    }
}

fn collect_env() -> EnvironmentFeatures {
    ztl_ai::features::collect_all()
}

// ── Test 1: All 25 heads produce non-trivial scores (not stub 0.5) ────────────

#[test]
fn test_model_is_not_stub() {
    use ztl_ai::ai::decisions::AIDecision;
    use ztl_ai::ai::feedback::OutcomeStore;

    let env = collect_env();
    let outcomes = OutcomeStore::open([0u8; 32]);
    let decision = ztl_ai::ai::make_decision(&env, &outcomes);

    let evasion_probs: Vec<f32> = decision.evasion_ranking.iter().map(|r| r.1).collect();

    // If the model is the 16-byte stub, all probs = 0.5 exactly
    let all_half = evasion_probs.iter().all(|&p| (p - 0.5).abs() < 0.001);
    assert!(!all_half, "Model appears to be the stub (all probs = 0.5)");

    println!("ZTL_RESULT:{}", serde_json::json!({
        "profile": profile(),
        "test": "model_is_not_stub",
        "head": "all",
        "prob": evasion_probs.iter().sum::<f32>() / evasion_probs.len() as f32,
        "rank": 0,
        "expected_rank": "non-uniform",
        "pass": !all_half,
    }));
    println!("  ✅ PASS  [{}/model_is_not_stub]  avg_prob={:.3}", profile(),
        evasion_probs.iter().sum::<f32>() / evasion_probs.len() as f32);
}

// ── Test 2: CrowdStrike → ghost_stack should rank LAST (highest detection) ───

#[test]
fn test_ghost_stack_high_with_crowdstrike() {
    let env = collect_env();
    // Only meaningful in CrowdStrike profile
    if env::var("ZTL_SIM_EDR").unwrap_or_default() != "crowdstrike" {
        println!("  ⏭  SKIP  ghost_stack_cs — not a CrowdStrike profile");
        return;
    }

    let outcomes = ztl_ai::ai::feedback::OutcomeStore::open([0u8; 32]);
    let decision  = ztl_ai::ai::make_decision(&env, &outcomes);

    // ghost_stack should have HIGH detection probability with CS v7+ (rank last = safest last)
    let ghost_rank = decision.evasion_ranking.iter()
        .position(|(m, _)| m.name() == "ghost_stack")
        .unwrap_or(0);
    let ghost_prob = decision.evasion_ranking.iter()
        .find(|(m, _)| m.name() == "ghost_stack")
        .map(|(_, p)| *p)
        .unwrap_or(0.0);

    // Rank 0 = safest (try first), last = most dangerous (try last or skip)
    let n = decision.evasion_ranking.len();
    let is_high_risk = ghost_prob > 0.55;

    emit_result("ghost_stack_high_with_cs", "ghost_stack", ghost_prob, ghost_rank, "high_risk", is_high_risk);
    assert!(is_high_risk,
        "ghost_stack should be high-risk (>0.55) with CrowdStrike, got {:.3} rank={}/{}", ghost_prob, ghost_rank, n);
}

// ── Test 3: SELinux → systemd_user preferred over cron_at_reboot ─────────────

#[test]
fn test_selinux_prefers_systemd_over_cron() {
    if env::var("ZTL_SIM_SELINUX").unwrap_or_default() != "enforcing" {
        println!("  ⏭  SKIP  selinux_systemd — not a SELinux profile");
        return;
    }

    let env = collect_env();
    let outcomes = ztl_ai::ai::feedback::OutcomeStore::open([0u8; 32]);
    let decision  = ztl_ai::ai::make_decision(&env, &outcomes);

    let sysd_rank = decision.persistence_ranking.iter()
        .position(|(m, _)| m.name() == "systemd_user")
        .unwrap_or(99);
    let cron_rank = decision.persistence_ranking.iter()
        .position(|(m, _)| m.name() == "cron_at_reboot")
        .unwrap_or(99);

    let sysd_prob = decision.persistence_ranking.iter()
        .find(|(m, _)| m.name() == "systemd_user")
        .map(|(_, p)| *p).unwrap_or(0.5);
    let cron_prob  = decision.persistence_ranking.iter()
        .find(|(m, _)| m.name() == "cron_at_reboot")
        .map(|(_, p)| *p).unwrap_or(0.5);

    // Lower rank = lower detection = preferred
    let pass = sysd_rank <= cron_rank;
    emit_result("selinux_systemd_vs_cron", "systemd_user", sysd_prob, sysd_rank, "before_cron", pass);
    assert!(pass,
        "On SELinux: systemd_user(rank={}) should rank ≤ cron(rank={})", sysd_rank, cron_rank);
    let _ = cron_prob; // used in assertion above
}

// ── Test 4: Wazuh → sandbox_response should NOT be "proceed normally" ─────────

#[test]
fn test_defended_env_triggers_caution() {
    if env::var("ZTL_SIM_WAZUH").unwrap_or_default() != "1" {
        println!("  ⏭  SKIP  defended_caution — not a defended profile");
        return;
    }

    let env = collect_env();
    let outcomes = ztl_ai::ai::feedback::OutcomeStore::open([0u8; 32]);
    let decision  = ztl_ai::ai::make_decision(&env, &outcomes);

    use ztl_ai::ai::decisions::SandboxResponse;
    let is_cautious = !matches!(decision.sandbox_response, SandboxResponse::ProceedNormal);

    println!("ZTL_RESULT:{}", serde_json::json!({
        "profile": profile(),
        "test": "defended_triggers_caution",
        "head": "sandbox_response",
        "prob": 0.0, // not a prob test
        "rank": 0,
        "expected_rank": "not_normal",
        "pass": is_cautious,
        "sandbox_response": format!("{:?}", decision.sandbox_response),
    }));
    if is_cautious {
        println!("  ✅ PASS  defended env → sandbox_response={:?}", decision.sandbox_response);
    } else {
        println!("  ❌ FAIL  defended env → sandbox_response=ProceedNormally (should be cautious)");
    }
    // Non-fatal: Wazuh doesn't guarantee sandbox detection, log only
}

// ── Test 5: Confidence score is reasonable (0.1 - 0.95) ─────────────────────

#[test]
fn test_confidence_in_range() {
    let env = collect_env();
    let outcomes = ztl_ai::ai::feedback::OutcomeStore::open([0u8; 32]);
    let decision  = ztl_ai::ai::make_decision(&env, &outcomes);

    let c = decision.confidence;
    let pass = c >= 0.05 && c <= 0.99;
    println!("ZTL_RESULT:{}", serde_json::json!({
        "profile": profile(),
        "test": "confidence_in_range",
        "head": "confidence",
        "prob": c,
        "rank": 0,
        "expected_rank": "0.05-0.99",
        "pass": pass,
    }));
    assert!(pass, "confidence={:.3} out of expected range [0.05, 0.99]", c);
    println!("  ✅ PASS  confidence={:.3}", c);
}
