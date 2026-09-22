//! Tiny gradient-boosted stump ensemble — pure Rust, CPU-only.
//!
//! Model: F(x) = f0 + lr * Σ stump(x);  P(missed) = sigmoid(F).
//! Features (6): [v47..v51 vuln features, tactic_num/14].
//! Trains 24 depth-1 stumps with squared loss on log-odds residuals.
//! On ~39 rows × 6 features this is microseconds — easily Pi-safe.
//!
//! Persisted as JSON at /var/lib/ztl-ai/risk_model.json
//! (fallback /tmp/ztl-risk-model.json).

use serde::{Deserialize, Serialize};
use crate::trainer::dataset::TrainingRow;

const N_ROUNDS: usize = 24;
const LR: f32 = 0.3;
const N_FEATS: usize = 6;

fn model_path() -> String {
    if std::fs::create_dir_all("/var/lib/ztl-ai").is_ok() {
        "/var/lib/ztl-ai/risk_model.json".to_string()
    } else {
        "/tmp/ztl-risk-model.json".to_string()
    }
}

pub fn model_path_public() -> String {
    model_path()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stump {
    pub feat: usize,
    pub thresh: f32,
    pub left: f32,
    pub right: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskModel {
    pub f0: f32,
    pub stumps: Vec<Stump>,
    pub rows_trained: usize,
    pub trained_ts: String,
}

impl RiskModel {
    fn feats(row: &TrainingRow) -> [f32; N_FEATS] {
        [
            row.v[0], row.v[1], row.v[2], row.v[3], row.v[4],
            (row.tactic_num / 14.0).clamp(0.0, 1.0),
        ]
    }

    /// Train on stored rows. Needs >= 10 rows; fewer → still trains but
    /// callers should treat it as unreliable (retrain() enforces the floor).
    pub fn train(rows: &[TrainingRow]) -> Self {
        let n = rows.len();
        let xs: Vec<[f32; N_FEATS]> = rows.iter().map(Self::feats).collect();
        let ys: Vec<f32> = rows.iter().map(|r| r.missed as f32).collect();

        let mean = ys.iter().sum::<f32>() / n.max(1) as f32;
        let mean = mean.clamp(0.02, 0.98);
        let mut f = vec![(mean / (1.0 - mean)).ln(); n];

        let mut stumps = Vec::with_capacity(N_ROUNDS);
        for _ in 0..N_ROUNDS {
            // residuals of squared loss on log-odds scale
            let resid: Vec<f32> = ys.iter().zip(f.iter()).map(|(y, fi)| y - sigmoid(*fi)).collect();
            let mut best: Option<Stump> = None;
            let mut best_gain = 0.0f32;

            for feat in 0..N_FEATS {
                // candidate thresholds: unique feature values (cap scan)
                let mut vals: Vec<f32> = xs.iter().map(|x| x[feat]).collect();
                vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                vals.dedup_by(|a, b| (*a - *b).abs() < 1e-6);
                if vals.len() < 2 {
                    continue;
                }
                let step = (vals.len() / 8).max(1); // cap threshold candidates
                let mut k = 0;
                while k + 1 < vals.len() {
                    let thresh = (vals[k] + vals[k + 1]) / 2.0;
                    let (mut sl, mut cl, mut sr, mut cr) = (0.0f32, 0usize, 0.0f32, 0usize);
                    for (x, r) in xs.iter().zip(resid.iter()) {
                        if x[feat] <= thresh { sl += r; cl += 1; } else { sr += r; cr += 1; }
                    }
                    if cl == 0 || cr == 0 {
                        k += step;
                        continue;
                    }
                    let gl = sl / cl as f32;
                    let gr = sr / cr as f32;
                    // gain = variance reduction
                    let mut sse = 0.0;
                    for (x, r) in xs.iter().zip(resid.iter()) {
                        let pred = if x[feat] <= thresh { gl } else { gr };
                        sse += (r - pred) * (r - pred);
                    }
                    let base: f32 = resid.iter().map(|r| r * r).sum();
                    let gain = base - sse;
                    if gain > best_gain {
                        best_gain = gain;
                        best = Some(Stump { feat, thresh, left: gl, right: gr });
                    }
                    k += step;
                }
            }

            match best {
                Some(s) if best_gain > 1e-9 => {
                    for (x, fi) in xs.iter().zip(f.iter_mut()) {
                        let leaf = if x[s.feat] <= s.thresh { s.left } else { s.right };
                        *fi += LR * leaf;
                    }
                    stumps.push(s);
                }
                _ => break, // no further split helps
            }
        }

        Self {
            f0: (mean / (1.0 - mean)).ln(),
            stumps,
            rows_trained: n,
            trained_ts: chrono::Utc::now().to_rfc3339(),
        }
    }

    /// P(missed detection) for a vuln state + tactic.
    pub fn predict_miss(&self, v: &[f32; 5], tactic_num: f32) -> f32 {
        let x = [v[0], v[1], v[2], v[3], v[4], (tactic_num / 14.0).clamp(0.0, 1.0)];
        let mut f = self.f0;
        for s in &self.stumps {
            let leaf = if x[s.feat] <= s.thresh { s.left } else { s.right };
            f += LR * leaf;
        }
        sigmoid(f)
    }

    pub fn save(&self) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        // Primary path may be root-owned (daemon); fall back to /tmp.
        if std::fs::write(model_path(), &json).is_ok() {
            return Ok(());
        }
        std::fs::write("/tmp/ztl-risk-model.json", json)
    }

    pub fn load() -> Option<Self> {
        for path in ["/var/lib/ztl-ai/risk_model.json", "/tmp/ztl-risk-model.json"] {
            if let Ok(data) = std::fs::read_to_string(path) {
                if let Ok(m) = serde_json::from_str::<Self>(&data) {
                    if !m.stumps.is_empty() || m.rows_trained >= 10 {
                        return Some(m);
                    }
                }
            }
        }
        None
    }

    pub fn stats_line(&self) -> String {
        format!(
            "risk model: {} stumps | trained on {} rows | {}",
            self.stumps.len(), self.rows_trained, self.trained_ts
        )
    }
}

#[inline]
fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}
