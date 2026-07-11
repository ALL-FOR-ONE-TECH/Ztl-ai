//! Linux eBPF driver stub — feature-gated, Linux only.
//!
//! This module provides a userspace shim that loads an eBPF program via
//! the `bpf(2)` syscall. The actual eBPF bytecode would live in
//! `src/agent/driver/ebpf/prog.o` and be compiled from C or Rust (aya).
//!
//! # Current state: STUB ONLY
//! The `load()` function probes whether unprivileged eBPF is allowed
//! (Linux 5.8+, CAP_BPF or CAP_SYS_ADMIN) and returns capabilities.
//! No actual eBPF program is loaded yet.
//!
//! # Real driver path (future)
//! 1. Write the eBPF program using `aya` (pure Rust eBPF framework)
//! 2. Compile: `cargo build --target bpf-unknown-none`
//! 3. Embed the `.o` file via `include_bytes!`
//! 4. Load with `aya::Bpf::load()` and attach to `tracepoint/syscalls/sys_enter_*`

use super::DriverCapabilities;
use std::fs;

/// Attempt to load the eBPF stub program.
///
/// Returns `true` if the kernel allows eBPF program loading (CAP_BPF check).
/// The actual program is not loaded — stub probes capability only.
pub fn load() -> bool {
    // Check if unprivileged eBPF is allowed:
    // /proc/sys/kernel/unprivileged_bpf_disabled = 0 → allowed
    // /proc/sys/kernel/unprivileged_bpf_disabled = 1 → root/CAP_BPF required
    // /proc/sys/kernel/unprivileged_bpf_disabled = 2 → permanently disabled
    let bpf_policy = fs::read_to_string("/proc/sys/kernel/unprivileged_bpf_disabled")
        .unwrap_or_else(|_| "2".to_string());
    let policy_val: u8 = bpf_policy.trim().parse().unwrap_or(2);

    // Check effective UID (0 = root = CAP_BPF available regardless of policy)
    let euid = unsafe { libc::geteuid() };
    let can_load_bpf = euid == 0 || policy_val == 0;

    if can_load_bpf {
        log::info!("[ebpf_stub] eBPF capability confirmed (euid={}, policy={})", euid, policy_val);
        log::debug!("[ebpf_stub] stub: real program load skipped — awaiting aya integration");
    } else {
        log::warn!("[ebpf_stub] eBPF blocked: euid={} policy={} — falling back to userland", euid, policy_val);
    }

    can_load_bpf
}

/// Unload the eBPF program (close the fd).
/// Stub: no-op, logs intent.
pub fn unload() {
    log::info!("[ebpf_stub] eBPF program unloaded (stub)");
}

/// Query capabilities from the eBPF stub.
pub fn query() -> DriverCapabilities {
    let attached = load();
    DriverCapabilities {
        loaded:              attached,
        etw_patch_available: false,   // ETW is Windows-only
        dkom_available:      false,   // eBPF doesn't do DKOM directly
        ebpf_attached:       attached,
    }
}
