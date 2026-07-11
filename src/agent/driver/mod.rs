//! Kernel Driver Scaffold — src/agent/driver/mod.rs
//!
//! Provides a feature-gated module tree for kernel-mode integration.
//!
//! # Windows (KMDF-style)
//! Enabled by: `cargo build --features kernel-driver`
//! The `kmdf_stub` module provides the WDF entry-point hooks that a real
//! KMDF driver would implement. These stubs let the AI controller call into
//! kernel space once the full driver DLL/KO is loaded.
//!
//! # Linux (eBPF)
//! Enabled by: `cargo build --features kernel-driver` on Linux
//! The `ebpf_stub` module provides a userspace shim for loading an eBPF
//! program via the `bpf(2)` syscall. The actual eBPF bytecode is injected
//! at build time from `src/agent/driver/ebpf/`.
//!
//! Both stubs use `no_std`-compatible types where possible so they can
//! later be extracted into a separate `#![no_std]` crate for kernel builds.

#[cfg(all(target_os = "windows", feature = "kernel-driver"))]
pub mod kmdf_stub;

#[cfg(all(target_os = "linux", feature = "kernel-driver"))]
pub mod ebpf_stub;

/// Driver capability report — returned to the AI controller so it can adjust
/// decision weights (e.g. if kernel-level ETW patching is available).
#[derive(Debug, Clone, Default)]
pub struct DriverCapabilities {
    /// Driver is loaded and operational in the kernel.
    pub loaded: bool,
    /// Kernel-mode ETW provider patching is available.
    pub etw_patch_available: bool,
    /// DKOM (Direct Kernel Object Manipulation) is available.
    pub dkom_available: bool,
    /// eBPF program is attached (Linux only).
    pub ebpf_attached: bool,
}

/// Query the driver status. Returns default (all false) when not compiled in
/// or when the driver failed to load.
pub fn query_capabilities() -> DriverCapabilities {
    #[cfg(all(target_os = "windows", feature = "kernel-driver"))]
    {
        return kmdf_stub::query();
    }
    #[cfg(all(target_os = "linux", feature = "kernel-driver"))]
    {
        return ebpf_stub::query();
    }
    #[allow(unreachable_code)]
    DriverCapabilities::default()
}
