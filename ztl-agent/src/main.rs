//! ZTL-Agent - Main entry point for the penetration testing agent

use ztl_ai::{AgentExecutor, run_agent, ModuleExecutor};
use std::env;
use env_logger;

fn parse_license_key() -> [u8; 32] {
    // In production: derive from hardware ID, config file, or command line
    // For now: use a fixed key for testing
    let args: Vec<String> = env::args().collect();
    
    if args.len() > 1 {
        // Parse hex string from command line
        let hex = &args[1];
        let mut key = [0u8; 32];
        if hex.len() == 64 {
            for i in 0..32 {
                key[i] = u8::from_str_radix(&hex[i*2..i*2+2], 16).unwrap_or(0);
            }
            key
        } else {
            eprintln!("Invalid license key format (expected 64 hex chars)");
            std::process::exit(1);
        }
    } else {
        // Default test key
        [0x42u8; 32]
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    // Initialize logging
    env_logger::init_from_env(
        env_logger::Env::default().filter_or("RUST_LOG", "info")
    );
    
    let license_key = parse_license_key();
    
    log::info!("[ztl-agent] Starting ZTL-Agent v0.1.0");
    log::info!("[ztl-agent] Rust version: {}", option_env!("RUSTC_VERSION").unwrap_or("unknown"));
    
    if let Err(e) = run_agent(license_key).await {
        log::error!("[ztl-agent] Fatal error: {}", e);
        std::process::exit(1);
    }
    
    log::info!("[ztl-agent] Shutdown complete");
}