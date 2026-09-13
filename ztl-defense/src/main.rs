//! ZTL-Defense - Blue Team AI Defense Agent
//!
//! Monitors system for attacker activity, detects threats, and learns from failures.

use ztl_ai::defense::{DefenseMonitor, DefenseAlert, AlertSeverity, AlertSource};
use ztl_ai::features::vector::EnvironmentFeatures;
use clap::Parser;
use std::sync::Arc;
use tokio::sync::Mutex;
use std::time::Duration;
use chrono::Utc;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "ztl-defense", version, about = "ZTL-AI Blue Team Defense Agent")]
struct Args {
    /// Run in daemon mode
    #[arg(short, long)]
    daemon: bool,

    /// Output alerts as JSON
    #[arg(short, long)]
    json: bool,

    /// Duration to run in seconds (0 = infinite)
    #[arg(short, long, default_value = "0")]
    duration: u64,

    /// Learning mode - adapt to new threats
    #[arg(short, long)]
    learn: bool,

    /// Alert threshold (0-4)
    #[arg(short, long, default_value = "1")]
    threshold: u8,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));
    
    let args = Args::parse();
    let min_severity = severity_from_u8(args.threshold);

    println!("[defense] Starting ZTL-Defense Agent");
    println!("[defense] Mode: {}", if args.daemon { "daemon" } else { "interactive" });
    println!("[defense] Learning: {}", args.learn);
    println!("[defense] Alert threshold: {:?}", min_severity);

    let monitor = Arc::new(Mutex::new(DefenseMonitor::new()));
    monitor.lock().await.start().await;

    // Spawn alert printer
    let json_output = args.json;
    let monitor_clone = monitor.clone();
    let alert_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let alerts = monitor_clone.lock().await.get_alerts();
            for alert in alerts {
                if alert.severity as u8 >= min_severity as u8 {
                    if json_output {
                        println!("{}", serde_json::to_string(&alert).unwrap());
                    } else {
                        print_alert(&alert);
                    }
                }
            }
        }
    });

    // Spawn periodic status reporter
    let monitor_clone = monitor.clone();
    let status_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let state = monitor_clone.lock().await.get_state().await;
            log::info!("[defense] Status: {} alerts, {} processes tracked, {} rules active",
                state.alerts.len(),
                state.process_baseline.len(),
                state.detection_rules.iter().filter(|r| r.enabled).count());
        }
    });

    // Run for specified duration or until interrupted
    if args.duration > 0 {
        tokio::time::sleep(Duration::from_secs(args.duration)).await;
        println!("[defense] Duration elapsed, shutting down...");
    } else {
        // Wait for Ctrl+C
        tokio::signal::ctrl_c().await?;
        println!("\n[defense] Shutdown signal received");
    }

    monitor.lock().await.stop().await;
    alert_handle.abort();
    status_handle.abort();

    println!("[defense] ZTL-Defense stopped");
    Ok(())
}

fn print_alert(alert: &DefenseAlert) {
    let timestamp = chrono::DateTime::<chrono::Utc>::from_timestamp(alert.timestamp as i64, 0)
        .map(|dt| dt.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| alert.timestamp.to_string());
    
    let severity_str = match alert.severity {
        AlertSeverity::Info => "INFO",
        AlertSeverity::Low => "LOW",
        AlertSeverity::Medium => "MED",
        AlertSeverity::High => "HIGH",
        AlertSeverity::Critical => "CRIT",
    };

    println!("[{}] [{}] [{:?}] {} (confidence: {:.0}%)", 
        timestamp, severity_str, alert.source, alert.description, alert.confidence * 100.0);
    
    if !alert.indicators.is_empty() {
        println!("    Indicators: {}", alert.indicators.join(", "));
    }
    if let Some(technique) = &alert.mitre_technique {
        println!("    MITRE: {}", technique);
    }
}

fn severity_from_u8(v: u8) -> AlertSeverity {
    match v {
        0 => AlertSeverity::Info,
        1 => AlertSeverity::Low,
        2 => AlertSeverity::Medium,
        3 => AlertSeverity::High,
        _ => AlertSeverity::Critical,
    }
}