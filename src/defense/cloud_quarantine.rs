//! Cloud Quarantine Analyzer - Detects when cloud EDR quarantines our telemetry
//!
//! Monitors for cloud-side quarantine by EDR vendors (CrowdStrike, SentinelOne, Defender, etc.):
//! - Telemetry acknowledgment gaps (sent but no cloud ack)
//! - Delayed cloud responses (quarantine analysis latency)
//! - Acknowledgment sequence gaps (cloud drops specific events)
//! - API response anomalies (new headers, codes, quarantine flags)
//! - Local agent state changes (cloud quarantine status)
//! - Network timing anomalies (TLS delays, connection resets)
//! - Process telemetry gaps (specific events not acknowledged)
//! - TLS interception / certificate changes (cloud MITM)

use std::collections::{HashMap, VecDeque};
use std::net::TcpStream;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};

// ── Event Types ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudQuarantineEvent {
    pub timestamp: u64,
    pub event_type: CloudQuarantineEventType,
    pub severity: Severity,
    pub source: String,
    pub details: String,
    pub indicators: Vec<String>,
    pub mitre_technique: Option<String>,
    pub recommended_action: String,
    pub confidence: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CloudQuarantineEventType {
    TelemetryAckGap,
    CloudResponseDelay,
    AckSequenceGap,
    ApiResponseAnomaly,
    AgentStateChange,
    NetworkTimingAnomaly,
    ProcessTelemetryGap,
    TlsInterception,
    CertificateChange,
    CloudQuarantineFlag,
    AgentThrottling,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

// ── Telemetry Tracking ─────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryRecord {
    pub id: String,
    pub timestamp: u64,
    pub event_type: String,
    pub process_name: String,
    pub sent_at: u64,
    pub acked_at: Option<u64>,
    pub ack_latency_ms: Option<u64>,
    pub cloud_response_code: Option<u16>,
    pub cloud_headers: HashMap<String, String>,
    pub quarantined: bool,
    pub quarantine_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudEndpoint {
    pub name: String,
    pub url: String,
    pub expected_latency_ms: u64,
    pub cert_fingerprint: Option<String>,
    pub expected_headers: HashMap<String, String>,
}

// ── Configuration ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudQuarantineConfig {
    pub check_interval_secs: u64,
    pub ack_timeout_ms: u64,
    pub delay_threshold_ms: u64,
    pub sequence_gap_threshold: usize,
    pub enable_tls_check: bool,
    pub enable_agent_query: bool,
    pub enable_network_timing: bool,
    pub cloud_endpoints: Vec<CloudEndpoint>,
    pub known_edr_vendors: Vec<String>,
    pub telemetry_window_size: usize,
}

impl Default for CloudQuarantineConfig {
    fn default() -> Self {
        Self {
            check_interval_secs: 30,
            ack_timeout_ms: 5000,
            delay_threshold_ms: 2000,
            sequence_gap_threshold: 5,
            enable_tls_check: true,
            enable_agent_query: true,
            enable_network_timing: true,
            cloud_endpoints: vec![
                CloudEndpoint {
                    name: "CrowdStrike".into(),
                    url: "https://api.crowdstrike.com".into(),
                    expected_latency_ms: 500,
                    cert_fingerprint: None,
                    expected_headers: HashMap::new(),
                },
                CloudEndpoint {
                    name: "SentinelOne".into(),
                    url: "https://sentinelone.net".into(),
                    expected_latency_ms: 500,
                    cert_fingerprint: None,
                    expected_headers: HashMap::new(),
                },
                CloudEndpoint {
                    name: "Microsoft Defender".into(),
                    url: "https://wdataprod.windows.com".into(),
                    expected_latency_ms: 800,
                    cert_fingerprint: None,
                    expected_headers: HashMap::new(),
                },
            ],
            known_edr_vendors: vec![
                "falcon".into(),
                "sentinel".into(),
                "wdav".into(),
                "carbonblack".into(),
                "cylance".into(),
                "cortex".into(),
            ],
            telemetry_window_size: 1000,
        }
    }
}

// ── Cloud Quarantine Analyzer ──────────────────────────────────────────

pub struct CloudQuarantineAnalyzer {
    config: CloudQuarantineConfig,
    telemetry_log: Arc<Mutex<VecDeque<TelemetryRecord>>>,
    events: Arc<Mutex<Vec<CloudQuarantineEvent>>>,
    sequence_numbers: Arc<Mutex<HashMap<String, u64>>>,
    baseline_latencies: Arc<Mutex<HashMap<String, Vec<u64>>>>,
    last_agent_state: Arc<Mutex<HashMap<String, String>>>,
}

impl CloudQuarantineAnalyzer {
    pub fn new(config: CloudQuarantineConfig) -> Self {
        Self {
            config,
            telemetry_log: Arc::new(Mutex::new(VecDeque::new())),
            events: Arc::new(Mutex::new(Vec::new())),
            sequence_numbers: Arc::new(Mutex::new(HashMap::new())),
            baseline_latencies: Arc::new(Mutex::new(HashMap::new())),
            last_agent_state: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Record sent telemetry (call when ZTL-AI sends telemetry)
    pub fn record_sent(&self, record: TelemetryRecord) {
        let mut log = self.telemetry_log.lock().unwrap();
        log.push_back(record);
        if log.len() > self.config.telemetry_window_size {
            log.pop_front();
        }
    }

    /// Record cloud acknowledgment (call when cloud responds)
    pub fn record_ack(&self, telemetry_id: &str, response_code: u16, headers: HashMap<String, String>) {
        let mut log = self.telemetry_log.lock().unwrap();
        if let Some(record) = log.iter_mut().find(|r| r.id == telemetry_id) {
            record.acked_at = Some(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64);
            if let Some(sent) = Some(record.sent_at) {
                record.ack_latency_ms = Some(record.acked_at.unwrap() - sent);
            }
            record.cloud_response_code = Some(response_code);
            record.cloud_headers = headers.clone();
            
            // Check for quarantine flags in headers
            if let Some(q_flag) = headers.get("x-quarantine") {
                record.quarantined = q_flag == "true";
                record.quarantine_reason = headers.get("x-quarantine-reason").cloned();
            }
            
            // Update baseline latency
            if let Some(latency) = record.ack_latency_ms {
                let mut baselines = self.baseline_latencies.lock().unwrap();
                baselines.entry("default".into()).or_default().push(latency);
            }
        }
    }

    /// Run detection checks
    pub fn analyze(&self) -> Vec<CloudQuarantineEvent> {
        let mut new_events = Vec::new();

        // 1. Check for telemetry ack gaps
        new_events.extend(self.check_ack_gaps());

        // 2. Check for cloud response delays
        new_events.extend(self.check_response_delays());

        // 3. Check ack sequence gaps
        new_events.extend(self.check_sequence_gaps());

        // 4. Check API response anomalies
        new_events.extend(self.check_api_anomalies());

        // 5. Check agent state changes
        if self.config.enable_agent_query {
            new_events.extend(self.check_agent_state());
        }

        // 6. Check network timing
        if self.config.enable_network_timing {
            new_events.extend(self.check_network_timing());
        }

        // 7. Check process telemetry gaps
        new_events.extend(self.check_process_gaps());

        // 8. Check TLS interception
        if self.config.enable_tls_check {
            new_events.extend(self.check_tls_interception());
        }

        // Store events
        let mut events = self.events.lock().unwrap();
        events.extend(new_events.clone());
        
        // Trim old events
        if events.len() > 10000 {
            let drain_count = events.len() - 5000;
            events.drain(0..drain_count);
        }

        new_events
    }

    // ── 1. Telemetry Acknowledgment Gaps ────────────────────────────────

    fn check_ack_gaps(&self) -> Vec<CloudQuarantineEvent> {
        let mut events = Vec::new();
        let log = self.telemetry_log.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;

        for record in log.iter() {
            if record.acked_at.is_none() {
                let elapsed = now.saturating_sub(record.sent_at);
                if elapsed > self.config.ack_timeout_ms {
                    events.push(CloudQuarantineEvent {
                        timestamp: now,
                        event_type: CloudQuarantineEventType::TelemetryAckGap,
                        severity: Severity::High,
                        source: "CloudQuarantineAnalyzer".into(),
                        details: format!("Telemetry {} unacknowledged for {}ms (timeout {}ms)", 
                            record.id, elapsed, self.config.ack_timeout_ms),
                        indicators: vec![record.id.clone(), record.event_type.clone(), elapsed.to_string()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: "Cloud EDR may be quarantining telemetry. Switch to alternate channel.".into(),
                        confidence: 0.8,
                    });
                }
            }
        }
        events
    }

    // ── 2. Cloud Response Delays (Quarantine Analysis Latency) ──────────

    fn check_response_delays(&self) -> Vec<CloudQuarantineEvent> {
        let mut events = Vec::new();
        let log = self.telemetry_log.lock().unwrap();
        let baselines = self.baseline_latencies.lock().unwrap();

        if let Some(baseline) = baselines.get("default") {
            if baseline.len() > 10 {
                let avg_latency: u64 = baseline.iter().sum::<u64>() / baseline.len() as u64;
                let threshold = avg_latency + self.config.delay_threshold_ms;

                let log = self.telemetry_log.lock().unwrap();
                for record in log.iter() {
                    if let Some(latency) = record.ack_latency_ms {
                        if latency > threshold {
                            events.push(CloudQuarantineEvent {
                                timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                                event_type: CloudQuarantineEventType::CloudResponseDelay,
                                severity: Severity::Medium,
                                source: "CloudQuarantineAnalyzer".into(),
                                details: format!("Cloud response latency {}ms > baseline {}ms + threshold {}ms (possible quarantine analysis)", 
                                    latency, avg_latency, self.config.delay_threshold_ms),
                                indicators: vec![record.id.clone(), latency.to_string(), avg_latency.to_string()],
                                mitre_technique: Some("T1562.001".into()),
                                recommended_action: "Cloud EDR analyzing telemetry. Reduce telemetry volume, increase jitter.".into(),
                                confidence: 0.7,
                            });
                        }
                    }
                }
            }
        }
        events
    }

    // ── 3. Acknowledgment Sequence Gaps ─────────────────────────────────

    fn check_sequence_gaps(&self) -> Vec<CloudQuarantineEvent> {
        let mut events = Vec::new();
        let log = self.telemetry_log.lock().unwrap();
        let mut seq_map: HashMap<String, Vec<u64>> = HashMap::new();

        // Group by process/event type
        for record in log.iter() {
            if record.acked_at.is_some() {
                seq_map.entry(record.process_name.clone()).or_default().push(record.sent_at);
            }
        }

        for (process, timestamps) in seq_map {
            if timestamps.len() < 3 { continue; }
            let mut sorted = timestamps.clone();
            sorted.sort();
            
            let mut gaps = 0;
            for i in 1..sorted.len() {
                let gap = sorted[i].saturating_sub(sorted[i-1]);
                // If gap is unusually large for this process
                if gap > 10000 { // 10 seconds
                    gaps += 1;
                }
            }

            if gaps > self.config.sequence_gap_threshold {
                events.push(CloudQuarantineEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: CloudQuarantineEventType::AckSequenceGap,
                    severity: Severity::Medium,
                    source: "CloudQuarantineAnalyzer".into(),
                    details: format!("Process {} has {} acknowledgment gaps (cloud dropping events)", process, gaps),
                    indicators: vec![process, gaps.to_string()],
                    mitre_technique: Some("T1562.001".into()),
                    recommended_action: "Cloud EDR selectively quarantining events from this process.".into(),
                    confidence: 0.75,
                });
            }
        }
        events
    }

    // ── 4. API Response Anomalies ───────────────────────────────────────

    fn check_api_anomalies(&self) -> Vec<CloudQuarantineEvent> {
        let mut events = Vec::new();
        let log = self.telemetry_log.lock().unwrap();

        for record in log.iter() {
            // Check for quarantine headers
            if let Some(q_flag) = record.cloud_headers.get("x-quarantine") {
                if q_flag == "true" {
                    events.push(CloudQuarantineEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: CloudQuarantineEventType::CloudQuarantineFlag,
                        severity: Severity::Critical,
                        source: "CloudQuarantineAnalyzer".into(),
                        details: format!("Cloud EDR explicitly quarantined telemetry: {}", 
                            record.quarantine_reason.as_deref().unwrap_or("unknown reason")),
                        indicators: vec![record.id.clone(), q_flag.clone()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: "IMMEDIATE: Cloud EDR quarantined telemetry. Rotate channels, reduce footprint.".into(),
                        confidence: 0.95,
                    });
                }
            }

            // Check for new/unexpected headers
            for (key, value) in &record.cloud_headers {
                if key.starts_with("x-") && (key.contains("quarantine") || key.contains("threat") || key.contains("block")) {
                    events.push(CloudQuarantineEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: CloudQuarantineEventType::ApiResponseAnomaly,
                        severity: Severity::High,
                        source: "CloudQuarantineAnalyzer".into(),
                        details: format!("Suspicious cloud header: {} = {}", key, value),
                        indicators: vec![key.clone(), value.clone()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: "Cloud EDR signaling threat detection. Adapt immediately.".into(),
                        confidence: 0.85,
                    });
                }
            }

            // Check response codes
            if let Some(code) = record.cloud_response_code {
                if code == 429 || code == 403 || code == 503 {
                    events.push(CloudQuarantineEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: CloudQuarantineEventType::ApiResponseAnomaly,
                        severity: Severity::High,
                        source: "CloudQuarantineAnalyzer".into(),
                        details: format!("Cloud API returned {} (throttle/block/quarantine)", code),
                        indicators: vec![code.to_string()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: "Cloud API blocking/throttling. Back off, rotate channel.".into(),
                        confidence: 0.8,
                    });
                }
            }
        }
        events
    }

    // ── 5. Local Agent State Changes ────────────────────────────────────

    fn check_agent_state(&self) -> Vec<CloudQuarantineEvent> {
        let mut events = Vec::new();
        let mut last_state = self.last_agent_state.lock().unwrap();

        for vendor in &self.config.known_edr_vendors {
            let state = self.query_agent_state(vendor);
            let key = format!("{}-state", vendor);
            
            if let Some(prev) = last_state.get(&key) {
                if prev != &state {
                    // State changed
                    if state.contains("quarantine") || state.contains("blocked") || state.contains("threat") {
                        events.push(CloudQuarantineEvent {
                            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                            event_type: CloudQuarantineEventType::AgentStateChange,
                            severity: Severity::Critical,
                            source: vendor.clone(),
                            details: format!("EDR agent state changed: {} -> {}", prev, state),
                            indicators: vec![prev.clone(), state.clone()],
                            mitre_technique: Some("T1562.001".into()),
                            recommended_action: "Local EDR agent reports cloud quarantine. Immediate evasion required.".into(),
                            confidence: 0.9,
                        });
                    } else if state.contains("throttle") || state.contains("degraded") {
                        events.push(CloudQuarantineEvent {
                            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                            event_type: CloudQuarantineEventType::AgentThrottling,
                            severity: Severity::High,
                            source: vendor.clone(),
                            details: format!("EDR agent throttled/degraded: {}", state),
                            indicators: vec![state.clone()],
                            mitre_technique: Some("T1562.001".into()),
                            recommended_action: "EDR agent throttled by cloud. Reduce telemetry immediately.".into(),
                            confidence: 0.8,
                        });
                    }
                }
            }
            last_state.insert(key, state);
        }
        events
    }

    fn query_agent_state(&self, vendor: &str) -> String {
        match vendor {
            "falcon" => {
                // Falcon sensorctl or registry query
                Command::new("/opt/CrowdStrike/falconctl")
                    .args(&["-g", "--aid"])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_else(|_| "unknown".into())
            }
            "sentinel" => {
                Command::new("/opt/sentinelone/bin/sentinelctl")
                    .args(&["health"])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_else(|_| "unknown".into())
            }
            "wdav" => {
                // Windows Defender via PowerShell
                Command::new("powershell")
                    .args(&["-Command", "Get-MpComputerStatus | Select-Object -Property RealTimeProtectionEnabled,AMServiceEnabled"])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_else(|_| "unknown".into())
            }
            _ => "unknown".into(),
        }
    }

    // ── 6. Network Timing Anomalies ────────────────────────────────────

    fn check_network_timing(&self) -> Vec<CloudQuarantineEvent> {
        let mut events = Vec::new();

        for endpoint in &self.config.cloud_endpoints {
            let start = Instant::now();
            let result = TcpStream::connect(&endpoint.url.replace("https://", "").replace("http://", ""));
            let elapsed = start.elapsed().as_millis() as u64;

            if let Err(e) = result {
                events.push(CloudQuarantineEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: CloudQuarantineEventType::NetworkTimingAnomaly,
                    severity: Severity::High,
                    source: endpoint.name.clone(),
                    details: format!("Cloud endpoint connection failed: {}", e),
                    indicators: vec![endpoint.name.clone(), endpoint.url.clone()],
                    mitre_technique: Some("T1562.001".into()),
                    recommended_action: "Cloud endpoint unreachable. Possible network quarantine.".into(),
                    confidence: 0.7,
                });
            } else if elapsed > endpoint.expected_latency_ms * 3 {
                events.push(CloudQuarantineEvent {
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    event_type: CloudQuarantineEventType::NetworkTimingAnomaly,
                    severity: Severity::Medium,
                    source: endpoint.name.clone(),
                    details: format!("Cloud endpoint latency {}ms > 3x expected {}ms", elapsed, endpoint.expected_latency_ms),
                    indicators: vec![endpoint.name.clone(), elapsed.to_string()],
                    mitre_technique: Some("T1562.001".into()),
                    recommended_action: "Cloud endpoint latency spike. Possible quarantine inspection.".into(),
                    confidence: 0.6,
                });
            }
        }
        events
    }

    // ── 7. Process Telemetry Gaps ──────────────────────────────────────

    fn check_process_gaps(&self) -> Vec<CloudQuarantineEvent> {
        let mut events = Vec::new();
        let log = self.telemetry_log.lock().unwrap();

        // Group by process
        let mut process_stats: HashMap<String, (usize, usize)> = HashMap::new(); // (sent, acked)
        for record in log.iter() {
            let entry = process_stats.entry(record.process_name.clone()).or_insert((0, 0));
            entry.0 += 1;
            if record.acked_at.is_some() {
                entry.1 += 1;
            }
        }

        for (process, (sent, acked)) in process_stats {
            if sent > 10 {
                let ack_rate = acked as f32 / sent as f32;
                if ack_rate < 0.5 {
                    events.push(CloudQuarantineEvent {
                        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        event_type: CloudQuarantineEventType::ProcessTelemetryGap,
                        severity: Severity::High,
                        source: "CloudQuarantineAnalyzer".into(),
                        details: format!("Process {} telemetry ack rate {:.1}% (sent {}, acked {})", process, ack_rate * 100.0, sent, acked),
                        indicators: vec![process, sent.to_string(), acked.to_string()],
                        mitre_technique: Some("T1562.001".into()),
                        recommended_action: "Cloud EDR dropping telemetry from this process. Stop or obfuscate.".into(),
                        confidence: 0.8,
                    });
                }
            }
        }
        events
    }

    // ── 8. TLS Interception / Certificate Changes ──────────────────────

    fn check_tls_interception(&self) -> Vec<CloudQuarantineEvent> {
        let mut events = Vec::new();

        for endpoint in &self.config.cloud_endpoints {
            // Check certificate fingerprint
            if let Some(expected_fp) = &endpoint.cert_fingerprint {
                let current_fp = self.get_cert_fingerprint(&endpoint.url);
                if let Some(fp) = current_fp {
                    if fp != *expected_fp {
                        events.push(CloudQuarantineEvent {
                            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                            event_type: CloudQuarantineEventType::CertificateChange,
                            severity: Severity::Critical,
                            source: endpoint.name.clone(),
                            details: format!("TLS certificate fingerprint changed for {}: {} -> {}", endpoint.name, expected_fp, fp),
                            indicators: vec![expected_fp.clone(), fp],
                            mitre_technique: Some("T1553.002".into()),
                            recommended_action: "TLS certificate changed - possible MITM by cloud EDR for inspection.".into(),
                            confidence: 0.85,
                        });
                    }
                }
            }

            // Check for TLS interception indicators
            // (would need deeper TLS analysis in production)
        }
        events
    }

    fn get_cert_fingerprint(&self, url: &str) -> Option<String> {
        // Simplified - in production use openssl or rustls
        let cleaned = url.replace("https://", "").replace("http://", "");
        let host = cleaned.split('/').next()?;
        let connect_str = format!("{}:443", host);
        let output = Command::new("openssl")
            .args(&["s_client", "-connect", &connect_str, "-showcerts"])
            .output()
            .ok()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Extract fingerprint from output (simplified)
        for line in stdout.lines() {
            if line.contains("SHA256 Fingerprint") {
                return line.split('=').nth(1).map(|s| s.trim().to_string());
            }
        }
        None
    }

    // ── Helpers ────────────────────────────────────────────────────────

    pub fn get_events(&self) -> Vec<CloudQuarantineEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn clear_events(&self) {
        self.events.lock().unwrap().clear();
    }

    pub fn generate_report(&self) -> String {
        let events = self.events.lock().unwrap();
        let mut report = String::new();
        report.push_str("=== Cloud Quarantine Analysis Report ===\n");
        report.push_str(&format!("Total events: {}\n\n", events.len()));

        let mut by_type: HashMap<String, usize> = HashMap::new();
        let mut by_severity: HashMap<String, usize> = HashMap::new();

        for event in events.iter() {
            *by_type.entry(format!("{:?}", event.event_type)).or_insert(0) += 1;
            *by_severity.entry(format!("{:?}", event.severity)).or_insert(0) += 1;
        }

        report.push_str("By Event Type:\n");
        for (k, v) in by_type { report.push_str(&format!("  {}: {}\n", k, v)); }

        report.push_str("\nBy Severity:\n");
        for (k, v) in by_severity { report.push_str(&format!("  {}: {}\n", k, v)); }

        report.push_str("\nRecent Events:\n");
        for event in events.iter().rev().take(20) {
            report.push_str(&format!(
                "  [{}] {:?} [{:?}] {} (conf: {:.0}%)\n",
                event.timestamp,
                event.event_type,
                event.severity,
                event.details,
                event.confidence * 100.0
            ));
        }

        report
    }
}