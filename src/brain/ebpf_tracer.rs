//! eBPF-style syscall tracer - uses /proc sampling and strace
//!
//! Real kernel-level monitoring without eBPF overhead.

use std::collections::HashMap;
use std::fs;
use std::process::Command;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallEvent {
    pub pid: u32,
    pub comm: String,
    pub syscall_name: String,
    pub syscall_nr: u64,
    pub ret: i64,
    pub timestamp: u64,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallProfile {
    pub syscalls: HashMap<String, u64>,
    pub suspicious: Vec<SyscallEvent>,
    pub hooks_detected: Vec<HookDetection>,
    pub stats: SyscallStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookDetection {
    pub syscall: String,
    pub hook_type: String,
    pub confidence: f32,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallStats {
    pub total_traced: u64,
    pub suspicious_count: u64,
    pub hooks_found: u64,
    pub tracing_duration_ms: u64,
}

pub struct SyscallTracer {
    watch_pids: Vec<u32>,
    baseline: HashMap<String, u64>,
    start_time: Instant,
}

impl SyscallTracer {
    pub fn new() -> Self {
        Self {
            watch_pids: Vec::new(),
            baseline: HashMap::new(),
            start_time: Instant::now(),
        }
    }

    pub fn watch_pid(&mut self, pid: u32) {
        self.watch_pids.push(pid);
    }

    pub fn watch_all(&mut self) {
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
                    if pid > 1 && pid != std::process::id() {
                        self.watch_pids.push(pid);
                    }
                }
            }
        }
    }

    /// Trace syscalls for a duration
    pub fn trace(&mut self, duration: Duration) -> SyscallProfile {
        self.start_time = Instant::now();
        let mut total_traced = 0u64;
        let mut suspicious = Vec::new();
        let mut hooks = Vec::new();

        // Sample-based tracing
        let end_time = Instant::now() + duration;
        while Instant::now() < end_time {
            for pid in &self.watch_pids {
                if let Some(events) = self.sample_syscall(*pid) {
                    for event in events {
                        total_traced += 1;
                        if self.is_suspicious(&event) {
                            suspicious.push(event.clone());
                        }
                        *self.baseline.entry(event.syscall_name.clone()).or_insert(0) += 1;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        // Detect hooks
        hooks.extend(self.detect_hooks());

        let suspicious_count = suspicious.len() as u64;
        let hooks_count = hooks.len() as u64;

        SyscallProfile {
            syscalls: self.baseline.clone(),
            suspicious,
            hooks_detected: hooks,
            stats: SyscallStats {
                total_traced,
                suspicious_count,
                hooks_found: hooks_count,
                tracing_duration_ms: self.start_time.elapsed().as_millis() as u64,
            },
        }
    }

    fn sample_syscall(&self, pid: u32) -> Option<Vec<SyscallEvent>> {
        let mut events = Vec::new();
        
        let syscall_path = format!("/proc/{}/syscall", pid);
        if let Ok(content) = fs::read_to_string(&syscall_path) {
            let parts: Vec<&str> = content.trim().split_whitespace().collect();
            if parts.len() >= 2 {
                let syscall_nr: u64 = parts[0].parse().unwrap_or(0);
                let comm = fs::read_to_string(format!("/proc/{}/comm", pid))
                    .unwrap_or_default().trim().to_string();
                let syscall_name = self.resolve_syscall(syscall_nr);

                events.push(SyscallEvent {
                    pid,
                    comm,
                    syscall_name: syscall_name.clone(),
                    syscall_nr,
                    ret: parts.last().and_then(|s| s.parse().ok()).unwrap_or(-1),
                    timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                    flags: self.classify_syscall(syscall_nr),
                });
            }
        }

        Some(events)
    }

    fn resolve_syscall(&self, nr: u64) -> String {
        match nr {
            0 | 63 => "read".into(),
            1 | 64 => "write".into(),
            2 | 56 => "open".into(),
            3 | 57 => "close".into(),
            9 | 222 => "mmap".into(),
            10 | 226 => "mprotect".into(),
            11 | 215 => "munmap".into(),
            56 | 220 => "clone".into(),
            59 | 221 => "execve".into(),
            60 | 93 => "exit".into(),
            101 | 117 => "ptrace".into(),
            157 => "prctl".into(),
            175 | 106 => "delete_module".into(),
            272 | 97 => "unshare".into(),
            308 | 96 => "setns".into(),
            319 | 279 => "memfd_create".into(),
            321 | 291 => "bpf".into(),
            _ => format!("sys_{}", nr),
        }
    }

    fn classify_syscall(&self, nr: u64) -> Vec<String> {
        let mut flags = Vec::new();
        
        match nr {
            9 | 10 | 11 | 222 | 226 | 215 => flags.push("memory".into()),
            56 | 57 | 58 | 220 => flags.push("process_fork".into()),
            59 | 322 | 221 | 281 => {
                flags.push("exec".into());
                flags.push("SHELL_EXEC".into());
            }
            101 | 117 => flags.push("ptrace".into()),
            175 | 106 => flags.push("kernel_module".into()),
            272 | 97 | 308 | 96 => flags.push("namespace".into()),
            319 | 279 => {
                flags.push("memfd_create".into());
                flags.push("IN_MEMORY_EXEC".into());
            }
            321 | 291 => {
                flags.push("bpf".into());
                flags.push("KERNEL_TRACING".into());
            }
            157 => flags.push("prctl".into()),
            _ => {}
        }

        flags
    }

    fn is_suspicious(&self, event: &SyscallEvent) -> bool {
        event.flags.contains(&"SHELL_EXEC".into())
            || event.flags.contains(&"IN_MEMORY_EXEC".into())
            || event.flags.contains(&"KERNEL_TRACING".into())
            || event.flags.contains(&"kernel_module".into())
    }

    fn detect_hooks(&self) -> Vec<HookDetection> {
        let mut hooks = Vec::new();
        
        // Check kprobes
        if let Ok(content) = fs::read_to_string("/proc/kprobes") {
            for line in content.lines() {
                if line.starts_with("p:") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if let Some(name) = parts.get(1) {
                        hooks.push(HookDetection {
                            syscall: name.to_string(),
                            hook_type: "kprobe".into(),
                            confidence: 0.6,
                            evidence: format!("Active kprobe: {}", line),
                        });
                    }
                }
            }
        }

        // Check loaded EDR modules
        if let Ok(output) = Command::new("lsmod").output() {
            let modules = String::from_utf8_lossy(&output.stdout).to_lowercase();
            let edr_modules = ["falcon", "sentinel", "wdav", "cbkern", "carbon"];
            for module in &edr_modules {
                if modules.contains(module) {
                    hooks.push(HookDetection {
                        syscall: format!("{}_module", module),
                        hook_type: "edr_kernel_module".into(),
                        confidence: 0.9,
                        evidence: format!("{} kernel module loaded", module),
                    });
                }
            }
        }
        
        hooks
    }

    /// Detect EDR hooks by checking known patterns
    pub fn detect_edr_hooks(&self) -> Vec<HookDetection> {
        let mut hooks = Vec::new();
        
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if name.contains("falcon") || name.contains("sentinel") || name.contains("wdav") {
                    if let Ok(_pid) = name.parse::<u32>() {
                        hooks.push(HookDetection {
                            syscall: "edr_detected".into(),
                            hook_type: "edr_process".into(),
                            confidence: 0.95,
                            evidence: format!("EDR process {} detected", name),
                        });
                    }
                }
            }
        }
        
        hooks
    }
}

impl Default for SyscallTracer {
    fn default() -> Self { Self::new() }
}