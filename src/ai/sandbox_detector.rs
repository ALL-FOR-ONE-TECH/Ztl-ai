//! ML Sandbox Detection - Anti-Analysis

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxDetection {
    pub is_sandbox: bool,
    pub confidence: f32,
    pub sandbox_type: SandboxType,
    pub indicators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SandboxType {
    Unknown,
    VirtualMachine,
    Container,
    Emulator,
    AnalysisEnvironment,
}

pub fn detect_sandbox() -> SandboxDetection {
    let mut indicators = Vec::new();
    let mut score: f32 = 0.0;
    
    // Check for VM artifacts
    if std::fs::exists("/proc/scsi/scsi").unwrap_or(false) {
        if let Ok(content) = std::fs::read_to_string("/proc/scsi/scsi") {
            if content.contains("VMware") || content.contains("VirtualBox") {
                indicators.push("VM hardware detected".into());
                score += 0.3;
            }
        }
    }
    
    // Check CPU info
    if let Ok(content) = std::fs::read_to_string("/proc/cpuinfo") {
        if content.contains("QEMU") || content.contains("KVM") || content.contains("VirtualBox") {
            indicators.push("VM CPU detected".into());
            score += 0.3;
        }
    }
    
    // Check DMI
    if let Ok(content) = std::fs::read_to_string("/sys/class/dmi/id/product_name") {
        let name = content.trim().to_lowercase();
        if name.contains("virtual") || name.contains("vm") || name.contains("kvm") {
            indicators.push("VM DMI info".into());
            score += 0.3;
        }
    }
    
    // Check for analysis tools
    let sandbox_procs = ["wireshark", "tcpdump", "procmon", "gdb", "strace"];
    if let Ok(output) = std::process::Command::new("ps").args(&["aux"]).output() {
        let procs = String::from_utf8_lossy(&output.stdout).to_lowercase();
        for proc in &sandbox_procs {
            if procs.contains(proc) {
                indicators.push(format!("Analysis tool: {}", proc));
                score += 0.2;
            }
        }
    }
    
    let is_sandbox = score > 0.5;
    let sandbox_type = if indicators.iter().any(|i| i.contains("VM")) {
        SandboxType::VirtualMachine
    } else if indicators.iter().any(|i| i.contains("Analysis")) {
        SandboxType::AnalysisEnvironment
    } else {
        SandboxType::Unknown
    };
    
    SandboxDetection {
        is_sandbox,
        confidence: score.min(1.0_f32),
        sandbox_type,
        indicators,
    }
}