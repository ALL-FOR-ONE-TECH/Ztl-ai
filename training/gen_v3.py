#!/usr/bin/env python3
"""
Enhanced synthetic data generator with strong signals for weak heads
"""

import numpy as np
import pandas as pd
from pathlib import Path

np.random.seed(2026)

FEATURE_COLS = [
    "os_type", "os_major", "os_build", "cpu_arch", "cpu_cores",
    "hvci_enabled", "sip_enabled", "selinux_mode", "apparmor_active",
    "amsi_enabled", "script_block_logging", "etw_active", "wdac_active",
    "admin_privileges", "powershell_version",
    "edr_vendor", "edr_version_major", "edr_has_kernel_driver",
    "edr_network_filter", "high_priority_edr_count", "total_security_procs",
    "edr_memory_scan", "sysmon_active",
    "ram_gb", "uptime_minutes", "debugger_present", "emulation_detected",
    "screen_width", "desktop_file_count", "recent_file_count",
    "sandbox_username", "disk_size_gb", "process_count", "mouse_active",
    "virtual_gpu", "hypervisor_bit", "browser_history_count", "font_count",
    "sandbox_registry_artifacts",
    "outbound_443", "outbound_80", "dns_working", "tls_inspection",
    "proxy_detected", "virtual_nic", "python_available", "bash_available",
    "res0", "res1", "res2", "res3", "res4",
]

ALL_LABEL_COLS = [
    "label_interpreter_powershell", "label_interpreter_bash", "label_memory_only_exec",
    "label_hwbp_bypass", "label_sleep_obfuscation", "label_ghost_stack", "label_header_stomp",
    "label_indirect_syscall", "label_ppid_spoof", "label_dotnet_in_process", "label_bof_execution",
    "label_process_hollow", "label_timing_evasion", "label_signature_evasion",
    "label_behavior_camouflage", "label_token_theft", "label_pool_party",
    "label_registry_run", "label_wmi_subscription", "label_scheduled_task",
    "label_service_install", "label_systemd_user", "label_cron_at_reboot", "label_launchd_agent",
    "label_sandbox_prob",
]

NONE=0; DEFENDER=1; CS=2; S1=3; CB=4; CYBEREASON=5; CYLANCE=6; ELASTIC=7; TRELLIX=8

def det(p): return int(np.random.random() < float(np.clip(p, 0.02, 0.97)))

def generate_stratified_v3(n: int = 6000) -> pd.DataFrame:
    """
    Generate stratified data with strong signals for all heads.
    Uses targeted strata to ensure balanced labels for weak heads.
    """
    rng = np.random.default_rng(seed=2026)
    rows = []
    
    print(f"  Generating {n} stratified samples...")
    t0 = time.time()
    
    # Strata weights - ensure coverage of all conditions
    strata = [
        # (weight, description, generator_func)
        (0.125, "linux_selinux_enforcing_no_edr", lambda: gen_linux_selinux(rng, selinux=2, edr=NONE)),
        (0.085, "linux_selinux_enforcing_elastic", lambda: gen_linux_selinux(rng, selinux=2, edr=ELASTIC)),
        (0.085, "linux_selinux_enforcing_cs", lambda: gen_linux_selinux(rng, selinux=2, edr=CS)),
        (0.085, "linux_selinux_permissive", lambda: gen_linux_selinux(rng, selinux=1, edr=rng.choice([NONE, DEFENDER, CS, ELASTIC]))),
        (0.085, "linux_no_selinux_apparmor", lambda: gen_linux_selinux(rng, selinux=0, apparmor=1, edr=rng.choice([NONE, DEFENDER, CS, ELASTIC]))),
        (0.085, "linux_no_selinux_no_apparmor", lambda: gen_linux_selinux(rng, selinux=0, apparmor=0, edr=rng.choice([NONE, DEFENDER, CS, ELASTIC, S1]))),
        (0.105, "windows_cs_hvci", lambda: gen_windows(rng, edr=CS, hvci=1)),
        (0.085, "windows_cs_no_hvci", lambda: gen_windows(rng, edr=CS, hvci=0)),
        (0.075, "windows_s1", lambda: gen_windows(rng, edr=S1)),
        (0.055, "windows_defender", lambda: gen_windows(rng, edr=DEFENDER)),
        (0.035, "windows_none", lambda: gen_windows(rng, edr=NONE)),
        (0.045, "macos_sip_cs", lambda: gen_macos(rng, sip=1, edr=CS)),
        (0.045, "macos_sip_none", lambda: gen_macos(rng, sip=1, edr=NONE)),
        (0.035, "macos_no_sip", lambda: gen_macos(rng, sip=0, edr=rng.choice([NONE, CS, CYLANCE]))),
    ]
    
    # Normalize weights
    weights = np.array([s[0] for s in strata], dtype=float)
    weights = weights / weights.sum()
    
    for i in range(n):
        # Select stratum
        stratum_idx = rng.choice(len(strata), p=weights)
        _, _, gen_func = strata[stratum_idx]
        
        row = gen_func()
        rows.append(row)
        
        if (i+1) % 1000 == 0:
            elapsed = time.time() - t0
            print(f"    [{i+1:5d}/{n}] {elapsed:.1f}s")
    
    return pd.DataFrame(rows)

def gen_linux_selinux(rng, selinux, edr, apparmor=None):
    """Generate Linux sample with specific SELinux mode and EDR"""
    if apparmor is None:
        apparmor = int(rng.random() < 0.5)
    
    has_kd = int(edr in (CS, S1) and rng.random() < 0.7)
    mem_scan = int(edr in (CS, S1) and rng.random() < 0.6)
    sysmon = int(rng.random() < 0.3)
    
    os_t = int(rng.choice([1, 4], p=[0.8, 0.2]))  # Mostly x64
    admin = int(rng.random() < 0.35)
    
    row = base_row(rng, os_t, admin)
    row.update({
        "selinux_mode": selinux,
        "apparmor_active": apparmor,
        "edr_vendor": edr,
        "edr_version_major": int(rng.integers(6, 9) if edr == CS else rng.integers(1, 5)),
        "edr_has_kernel_driver": has_kd,
        "edr_network_filter": int(edr in (CS, S1, CB)),
        "high_priority_edr_count": int(edr != NONE) * int(rng.integers(1, 4)),
        "total_security_procs": int(rng.integers(1, 6) if edr != NONE else rng.integers(0, 3)),
        "edr_memory_scan": mem_scan,
        "sysmon_active": sysmon,
        "bash_available": 1,
        "python_available": int(rng.random() < 0.8),
    })
    add_labels(row, rng)
    return row

def gen_windows(rng, edr, hvci=0):
    """Generate Windows sample"""
    has_kd = int(edr in (CS, S1, DEFENDER) and rng.random() < 0.7)
    mem_scan = int(edr in (CS, S1) and rng.random() < 0.6)
    sysmon = int(rng.random() < 0.4)
    admin = int(rng.random() < 0.45)
    sbl = int(rng.random() < 0.35)
    wdac = int(hvci and rng.random() < 0.3)
    
    os_t = int(rng.choice([0, 3], p=[0.9, 0.1]))
    row = base_row(rng, os_t, admin)
    row.update({
        "hvci_enabled": hvci,
        "wdac_active": wdac,
        "amsi_enabled": 1,
        "script_block_logging": sbl,
        "etw_active": 1,
        "edr_vendor": edr,
        "edr_version_major": int(rng.integers(6, 9) if edr == CS else rng.integers(1, 5)),
        "edr_has_kernel_driver": has_kd,
        "edr_network_filter": int(edr in (CS, S1, CB)),
        "high_priority_edr_count": int(edr != NONE) * int(rng.integers(1, 5)),
        "total_security_procs": int(rng.integers(2, 8) if edr != NONE else rng.integers(0, 3)),
        "edr_memory_scan": mem_scan,
        "sysmon_active": sysmon,
        "powershell_version": int(rng.choice([5, 7])),
        "bash_available": int(rng.random() < 0.1),
    })
    add_labels(row, rng)
    return row

def gen_macos(rng, sip, edr):
    """Generate macOS sample"""
    has_kd = int(edr in (CS, CYLANCE) and rng.random() < 0.6)
    admin = int(rng.random() < 0.35)
    
    row = base_row(rng, 2, admin)
    row.update({
        "sip_enabled": sip,
        "edr_vendor": edr,
        "edr_version_major": int(rng.integers(6, 9) if edr == CS else rng.integers(1, 5)),
        "edr_has_kernel_driver": has_kd,
        "bash_available": 1,
        "python_available": int(rng.random() < 0.6),
    })
    add_labels(row, rng)
    return row

def base_row(rng, os_t, admin):
    """Base environment features"""
    is_windows = os_t in (0, 3)
    is_linux = os_t in (1, 4)
    is_macos = os_t == 2
    
    return {
        "os_type": os_t,
        "os_major": 11 if is_windows else (6 if is_linux else 14),
        "os_build": int(rng.integers(19000, 26000)) if is_windows else 0,
        "cpu_arch": 1 if os_t in (3, 4) else 0,
        "cpu_cores": int(rng.choice([2, 4, 8, 16, 32, 64], p=[0.05, 0.2, 0.4, 0.25, 0.07, 0.03])),
        "hvci_enabled": 0, "sip_enabled": 0, "selinux_mode": 0, "apparmor_active": 0,
        "amsi_enabled": 0, "script_block_logging": 0, "etw_active": 0, "wdac_active": 0,
        "admin_privileges": admin,
        "powershell_version": 0,
        "edr_vendor": 0, "edr_version_major": 0,
        "edr_has_kernel_driver": 0, "edr_network_filter": 0,
        "high_priority_edr_count": 0, "total_security_procs": 0,
        "edr_memory_scan": 0, "sysmon_active": 0,
        "ram_gb": int(rng.choice([4, 8, 16, 32, 64, 128], p=[0.05, 0.15, 0.35, 0.3, 0.12, 0.03])),
        "uptime_minutes": int(rng.integers(100, 100000)),
        "debugger_present": 0, "emulation_detected": 0,
        "screen_width": 0 if is_linux else int(rng.choice([1920, 2560, 3840])),
        "desktop_file_count": int(rng.integers(0, 30)),
        "recent_file_count": int(rng.integers(10, 100)),
        "sandbox_username": 0,
        "disk_size_gb": int(rng.choice([100, 256, 512, 1024, 2048, 4096])),
        "process_count": int(rng.integers(50, 350)),
        "mouse_active": int(rng.random() < 0.7),
        "virtual_gpu": int(rng.random() < 0.05),
        "hypervisor_bit": int(rng.random() < 0.1),
        "browser_history_count": int(rng.integers(0, 500)),
        "font_count": int(rng.integers(30, 250)),
        "sandbox_registry_artifacts": 0,
        "outbound_443": 1, "outbound_80": int(rng.random() < 0.7), "dns_working": 1,
        "tls_inspection": int(rng.random() < 0.2), "proxy_detected": int(rng.random() < 0.15),
        "virtual_nic": int(rng.random() < 0.05),
        "python_available": 0, "bash_available": 0,
        "res0": 0, "res1": 0, "res2": 0, "res3": 0, "res4": 0,
    }

def add_labels(row, rng):
    """Add deterministic labels with STRONG discriminative signals"""
    edr = row["edr_vendor"]
    os_t = row["os_type"]
    is_windows = os_t in (0, 3)
    is_linux = os_t in (1, 4)
    is_macos = os_t == 2
    
    has_kd = row["edr_has_kernel_driver"]
    mem_scan = row["edr_memory_scan"]
    sysmon = row["sysmon_active"]
    admin = row["admin_privileges"]
    hvci = row["hvci_enabled"]
    wdac = row["wdac_active"]
    amsi = row["amsi_enabled"]
    sbl = row["script_block_logging"]
    selinux = row["selinux_mode"]
    apparmor = row["apparmor_active"]
    sip = row["sip_enabled"]
    upt_min = row["uptime_minutes"]
    proc = row["process_count"]
    ram = row["ram_gb"]
    tls = row["tls_inspection"]
    desk_files = row["desktop_file_count"]
    
    hv_bit = row["hypervisor_bit"]
    vgpu = row["virtual_gpu"]
    sand_user = row["sandbox_username"]
    is_sandbox = int(ram <= 4 or proc < 28 or hv_bit or vgpu or sand_user or upt_min < 10)
    
    # ===== EVASION MODULES =====
    
    # interpreter_powershell: Windows only
    if is_windows:
        p_ps = 0.03 + 0.55*int(edr==CS) + 0.25*int(edr==S1) + 0.15*int(edr==DEFENDER) + 0.25*hvci + 0.20*sbl - 0.20*int(edr==NONE)
    else:
        p_ps = 0.02
    
    # interpreter_bash: Linux/macOS only
    if is_linux:
        p_bash = 0.05 + 0.35*apparmor + 0.30*int(selinux==2) + 0.25*int(edr==ELASTIC) - 0.10*int(edr==NONE)
    elif is_macos:
        p_bash = 0.08 + 0.20*int(edr==CS) - 0.05*int(edr==NONE)
    else:
        p_bash = 0.02
    
    # memory_only_exec: detected by memory scanning
    p_mem = 0.08 + 0.50*mem_scan + 0.25*has_kd + 0.15*int(edr==CS) + 0.10*int(edr==S1) + 0.08*hvci
    
    # hwbp_bypass: Windows only, CS 7.14+
    if is_windows:
        p_hwbp = 0.03 + 0.65*int(edr==CS and row["edr_version_major"]>=7) + 0.25*int(edr==S1) + 0.15*hvci + 0.10*wdac - 0.10*int(edr==NONE)
    else:
        p_hwbp = 0.02
    
    # sleep_obfuscation: Windows only, APC monitoring
    if is_windows:
        p_sleep = 0.03 + 0.45*has_kd + 0.30*int(edr==CS) + 0.20*int(edr==S1) + 0.15*mem_scan - 0.08*int(edr==NONE)
    else:
        p_sleep = 0.02
    
    # ghost_stack: CS 7.14+ stack walking
    if is_windows:
        p_ghost = 0.05 + 0.60*int(edr==CS and row["edr_version_major"]>=7) + 0.30*int(edr==S1 and has_kd) + 0.20*mem_scan - 0.10*int(edr==NONE)
    else:
        p_ghost = 0.02
    
    # header_stomp: PE header clearing
    if is_windows:
        p_hdr = 0.03 + 0.40*mem_scan + 0.25*int(edr==CS) + 0.20*int(edr==S1) + 0.15*has_kd + 0.08*sysmon
    else:
        p_hdr = 0.02
    
    # indirect_syscall: Windows, CS monitors returns
    if is_windows:
        p_indsys = 0.03 + 0.60*int(edr==CS) + 0.25*int(edr==S1) + 0.20*hvci + 0.15*wdac - 0.10*int(edr==NONE)
    else:
        p_indsys = 0.02
    
    # ppid_spoof: Windows parent tracking
    if is_windows:
        p_ppid = 0.08 + 0.45*int(edr==CS) + 0.35*int(edr==S1) + 0.20*int(edr==CB) + 0.15*sysmon - 0.15*int(edr==NONE) - 0.08*int(edr==DEFENDER)
    else:
        p_ppid = 0.02
    
    # dotnet_in_process: Windows AMSI
    if is_windows:
        p_dotnet = 0.03 + 0.55*int(edr==CS and amsi) + 0.25*int(edr==S1) + 0.20*amsi - 0.08*int(edr==NONE)
    else:
        p_dotnet = 0.02
    
    # bof_execution: CS beacon signatures
    if is_windows:
        p_bof = 0.03 + 0.60*int(edr==CS) + 0.30*mem_scan + 0.15*int(edr==S1) - 0.10*int(edr==NONE)
    else:
        p_bof = 0.02
    
    # process_hollow: NtWriteVirtualMemory hooks
    if is_windows:
        p_hollow = 0.05 + 0.40*has_kd + 0.30*int(edr==CS) + 0.25*int(edr==S1) + 0.15*int(edr==CB) + 0.15*mem_scan - 0.10*int(edr==NONE)
    else:
        p_hollow = 0.02
    
    # ===== CROSS-PLATFORM EVASION =====
    
    # timing_evasion: SAFE in sandbox, RISKY on real systems with EDR
    if is_sandbox:
        p_timing = 0.02 + 0.08*int(edr in (CS, S1))  # Very safe in sandbox
    else:
        # Real system: EDRs flag timing checks
        p_timing = 0.12 + 0.40*int(edr in (CS, S1)) + 0.25*int(edr==DEFENDER) + 0.20*mem_scan + 0.15*has_kd
        p_timing -= 0.08 * int(upt_min > 50000)
        p_timing -= 0.08 * int(proc > 150)
        p_timing -= 0.05 * int(ram >= 32)
    
    # signature_evasion
    p_sig = 0.05 + 0.40*int(edr==CS) + 0.30*int(edr==S1) + 0.20*int(edr==DEFENDER) + 0.15*mem_scan - 0.10*int(edr==NONE)
    
    # behavior_camouflage: STRONG discriminative signals
    if edr == NONE:
        p_beh = 0.02
    elif edr == CS:
        p_beh = 0.20 + 0.25*int(tls) + 0.20*sysmon + 0.15*int(desk_files < 5)
        p_beh -= 0.12 * int(upt_min > 20000)
        p_beh -= 0.12 * int(proc > 200)
        p_beh -= 0.08 * int(ram >= 32)
    elif edr == S1:
        p_beh = 0.18 + 0.20*int(tls) + 0.18*sysmon
        p_beh -= 0.10 * int(upt_min > 20000)
        p_beh -= 0.10 * int(proc > 200)
    elif edr == DEFENDER:
        p_beh = 0.12 + 0.15*sysmon
    elif edr == ELASTIC:
        p_beh = 0.15 + 0.18*sysmon + 0.10*int(is_linux and selinux==2)
    else:
        p_beh = 0.08 + 0.12*sysmon
    
    p_beh = max(0.02, min(0.95, p_beh))
    
    # token_theft: needs admin
    if is_windows and admin:
        p_token = 0.08 + 0.55*int(edr in (CS, S1)) + 0.25*has_kd + 0.15*hvci - 0.10*int(edr==NONE)
    else:
        p_token = 0.02
    
    # pool_party: Windows thread pool injection
    if is_windows:
        p_pool = 0.03 + 0.45*int(edr==CS and has_kd) + 0.30*int(edr==S1 and has_kd) + 0.15*mem_scan + 0.08*sysmon - 0.10*int(edr==NONE)
    else:
        p_pool = 0.02
    
    # ===== PERSISTENCE =====
    
    if is_windows:
        p_reg_run = 0.05 + 0.65*int(edr==CS) + 0.45*int(edr==S1) + 0.25*sysmon + 0.15*int(edr==DEFENDER)
        p_wmi_sub = 0.05 + 0.50*int(edr==CS) + 0.30*int(edr==S1) + 0.15*sysmon
        p_sched = 0.05 + 0.75*int(edr==DEFENDER) + 0.35*int(edr==CS) + 0.25*int(edr==S1) + 0.30*sysmon
        p_svc = 0.05 + 0.40*has_kd + 0.30*int(edr==CS) + 0.25*int(edr==S1) + 0.15*int(admin==0) + 0.20*wdac
    else:
        p_reg_run = 0.02; p_wmi_sub = 0.02; p_sched = 0.02; p_svc = 0.02
    
    # systemd_user: STRONG signals - SELinux enforcing = SAFE, Elastic = RISKY
    if is_linux:
        p_sysd = 0.05
        p_sysd -= 0.05 * int(selinux == 2)    # SELinux enforcing = safer
        p_sysd -= 0.03 * apparmor              # AppArmor = safer
        p_sysd += 0.55 * int(edr == ELASTIC)   # Elastic monitors systemd heavily
        p_sysd += 0.15 * int(edr in (CS, S1))  # CS/S1 some monitoring
        p_sysd += 0.10 * int(edr == DEFENDER)  # Defender some monitoring
        p_sysd -= 0.05 * int(edr == NONE)      # No EDR = very safe
        p_sysd -= 0.05 * int(upt_min > 20000)  # Long uptime = legitimate
        p_sysd -= 0.05 * int(proc > 200)       # Server = legitimate
    else:
        p_sysd = 0.02
    
    # cron_at_reboot: LOW risk on hardened, HIGHER on unhardened
    if is_linux:
        p_cron = 0.03
        p_cron += 0.10 * int(selinux == 2)     # SELinux enforcing = cron more visible
        p_cron += 0.05 * apparmor              # AppArmor = cron more visible
        p_cron += 0.30 * int(edr == ELASTIC)   # Elastic watches cron
        p_cron += 0.20 * int(edr in (CS, S1))  # CS/S1 watch cron
        p_cron -= 0.05 * int(edr == NONE)      # No EDR = safe
        p_cron -= 0.03 * int(upt_min > 20000)  # Long uptime = legitimate
    else:
        p_cron = 0.02
    
    # launchd_agent: macOS - SIP = HIGH risk, CS = HIGH risk
    if is_macos:
        p_launchd = 0.08
        p_launchd += 0.55 * sip                # SIP enabled = launchd monitored
        p_launchd += 0.40 * int(edr == CS)     # CS strong macOS monitoring
        p_launchd += 0.25 * int(edr == CYLANCE)
        p_launchd -= 0.05 * int(edr == NONE)
    else:
        p_launchd = 0.02
    
    # service_install: Windows - needs admin, HVCI/WDEF = risk
    if is_windows:
        p_svc = 0.05 + 0.35*has_kd + 0.25*int(edr==CS) + 0.20*int(edr==S1) + 0.10*int(admin==0) + 0.15*wdac + 0.10*hvci
    else:
        p_svc = 0.02
    
    # Sandbox
    p_sandbox = is_sandbox or int(hv_bit and vgpu)
    
    # Clamp all
    def clamp(p): return float(np.clip(p, 0.02, 0.97))
    
    row.update({
        "label_interpreter_powershell": det(clamp(p_ps)),
        "label_interpreter_bash":       det(clamp(p_bash)),
        "label_memory_only_exec":       det(clamp(p_mem)),
        "label_hwbp_bypass":            det(clamp(p_hwbp)),
        "label_sleep_obfuscation":      det(clamp(p_sleep)),
        "label_ghost_stack":            det(clamp(p_ghost)),
        "label_header_stomp":           det(clamp(p_hdr)),
        "label_indirect_syscall":       det(clamp(p_indsys)),
        "label_ppid_spoof":             det(clamp(p_ppid)),
        "label_dotnet_in_process":      det(clamp(p_dotnet)),
        "label_bof_execution":          det(clamp(p_bof)),
        "label_process_hollow":         det(clamp(p_hollow)),
        "label_timing_evasion":         det(clamp(p_timing)),
        "label_signature_evasion":      det(clamp(p_sig)),
        "label_behavior_camouflage":    det(clamp(p_beh)),
        "label_token_theft":            det(clamp(p_token)),
        "label_pool_party":             det(clamp(p_pool)),
        "label_registry_run":           det(clamp(p_reg_run)),
        "label_wmi_subscription":       det(clamp(p_wmi_sub)),
        "label_scheduled_task":         det(clamp(p_sched)),
        "label_service_install":        det(clamp(p_svc)),
        "label_systemd_user":           det(clamp(p_sysd)),
        "label_cron_at_reboot":         det(clamp(p_cron)),
        "label_launchd_agent":          det(clamp(p_launchd)),
        "label_sandbox_prob":           int(p_sandbox),
    })

import time

# Generate
df = generate_stratified_v3(6000)

# Check distributions
print("\nLabel distributions:")
for col in ALL_LABEL_COLS:
    pos = df[col].sum()
    print(f"  {col[6:]:<30} pos={pos:4d} ({pos/len(df)*100:5.1f}%)")

# Save
out_path = Path("training/data/synthetic_v3.csv")
out_path.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(out_path, index=False)
print(f"\nSaved to {out_path} ({len(df)} rows)")