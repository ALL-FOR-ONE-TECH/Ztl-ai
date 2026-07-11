//! KMDF (Kernel-Mode Driver Framework) stub — Windows only, feature-gated.
//!
//! This module scaffolds the WDF entry points that a real signed KMDF driver
//! would implement. The stubs here run in USERSPACE and simulate the interface
//! so the AI controller can be wired up before the actual kernel driver is signed.
//!
//! # Real driver path (future)
//! 1. Compile `src/agent/driver/kmdf/` as a separate `#![no_std]` crate
//! 2. Sign with EV code-signing certificate (required for Windows 11 HVCI)
//! 3. Load via `NtLoadDriver` or BYOVD technique
//! 4. This stub switches to IPC with the loaded driver via named pipe/IOCTL
//!
//! # Current state: STUB ONLY
//! All functions return simulated data. No actual kernel interaction.

use super::DriverCapabilities;

/// Simulated driver state — tracks what a loaded KMDF driver would expose.
static DRIVER_STATE: std::sync::OnceLock<KmdfDriverState> = std::sync::OnceLock::new();

struct KmdfDriverState {
    loaded:              bool,
    etw_patch_available: bool,
    dkom_available:      bool,
}

/// WDF DriverEntry equivalent — initialize the driver state.
///
/// In a real KMDF driver: `DRIVER_INITIALIZE DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)`
/// Here: sets up the stub state so the AI controller can query capabilities.
pub fn driver_entry() -> bool {
    DRIVER_STATE.get_or_init(|| {
        log::info!("[kmdf_stub] DriverEntry: initialising KMDF scaffold (stub)");
        // Probe: are we running as SYSTEM? (would indicate we have a real driver)
        let is_system = unsafe { check_system_token() };
        KmdfDriverState {
            loaded:              is_system,
            etw_patch_available: is_system, // only if kernel access confirmed
            dkom_available:      false,      // requires signed kernel module
        }
    });
    DRIVER_STATE.get().map(|s| s.loaded).unwrap_or(false)
}

/// WDF EvtDeviceAdd equivalent — register device object.
///
/// In a real KMDF driver: creates a WDFDEVICE control device for IOCTL.
/// Here: no-op stub that logs intent.
pub fn evt_device_add(device_name: &str) -> bool {
    log::debug!("[kmdf_stub] EvtDeviceAdd: device='{}' (stub, no-op)", device_name);
    true
}

/// WDF EvtDriverUnload equivalent — clean up on driver unload.
///
/// In real KMDF: releases all WDFOBJECT handles.
/// Here: clears the stub state log entry.
pub fn evt_driver_unload() {
    log::info!("[kmdf_stub] EvtDriverUnload: driver unloading (stub)");
}

/// Dispatch an IOCTL to the kernel driver.
///
/// Real implementation: `DeviceIoControl()` → kernel IRP dispatch table.
/// Stub: returns `Err` with a clear message so callers fall back gracefully.
pub fn dispatch_ioctl(ioctl_code: u32, _input: &[u8]) -> Result<Vec<u8>, &'static str> {
    log::warn!("[kmdf_stub] dispatch_ioctl(0x{:08X}): stub — no kernel driver loaded", ioctl_code);
    Err("kmdf driver not loaded — stub mode only")
}

/// Query current capabilities from the driver state.
pub fn query() -> DriverCapabilities {
    driver_entry(); // ensure initialised
    match DRIVER_STATE.get() {
        Some(s) => DriverCapabilities {
            loaded:              s.loaded,
            etw_patch_available: s.etw_patch_available,
            dkom_available:      s.dkom_available,
            ebpf_attached:       false,
        },
        None => DriverCapabilities::default(),
    }
}

// ── Low-level helpers (Windows-only) ─────────────────────────────────────────

/// Check if the current token is SYSTEM (S-1-5-18).
/// Used to detect if we were loaded by a KMDF driver or privilege escalation.
#[cfg(target_os = "windows")]
unsafe fn check_system_token() -> bool {
    use winapi::um::processthreadsapi::OpenProcessToken;
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::winnt::{TOKEN_QUERY, TOKEN_USER, HANDLE};
    use winapi::shared::minwindef::FALSE;

    let mut token: HANDLE = std::ptr::null_mut();
    let proc = winapi::um::processthreadsapi::GetCurrentProcess();
    if OpenProcessToken(proc, TOKEN_QUERY, &mut token) == FALSE {
        return false;
    }
    // A real check would call GetTokenInformation + compare SID to S-1-5-18.
    // Stub: just checks if we can open the token (non-null = basic access).
    let result = !token.is_null();
    CloseHandle(token);
    result
}

#[cfg(not(target_os = "windows"))]
unsafe fn check_system_token() -> bool {
    false
}
