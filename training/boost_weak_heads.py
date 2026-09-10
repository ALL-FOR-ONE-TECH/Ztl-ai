#!/usr/bin/env python3
"""
Boost weak heads with targeted server engagement data
Focus: systemd_user, cron_at_reboot, timing_evasion, behavior_camouflage, interpreter_bash, launchd_agent, service_install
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

EDR_NONE=0; EDR_DEFENDER=1; EDR_CS=2; EDR_S1=3; EDR_CB=4; EDR_CYLANCE=6; EDR_ELASTIC=7

def det(p): return int(np.random.random() < float(np.clip(p, 0.02, 0.97)))

rows = []

print("Generating targeted samples for weak heads...")

# 1. systemd_user - Linux systemd persistence (target AUC 0.90+)
# Key factors: SELinux enforcing, AppArmor, Elastic EDR, no admin, high uptime
for _ in range(800):
    env = {c: 0 for c in FEATURE_COLS}
    env.update({
        "os_type": 1, "os_major": 6, "cpu_arch": 0, "cpu_cores": np.random.choice([4,8,16]),
        "selinux_mode": np.random.choice([0,2], p=[0.3,0.7]),  # Heavy on enforcing
        "apparmor_active": int(np.random.random() < 0.6),
        "edr_vendor": np.random.choice([EDR_NONE, EDR_ELASTIC, EDR_CS], p=[0.4, 0.4, 0.2]),
        "edr_has_kernel_driver": int(np.random.random() < 0.3),
        "edr_network_filter": int(np.random.random() < 0.2),
        "admin_privileges": int(np.random.random() < 0.3),  # Often non-root
        "python_available": 1, "bash_available": 1,
        "ram_gb": np.random.choice([8,16,32,64]), "uptime_minutes": np.random.randint(1000, 50000),
        "process_count": np.random.randint(100, 300), "outbound_443": 1, "dns_working": 1,
    })
    
    # systemd_user: LOW detection on Linux with SELinux, higher with Elastic
    p_sysd = 0.05 + 0.20*int(env["selinux_mode"]==2) + 0.15*env["apparmor_active"] + 0.35*int(env["edr_vendor"]==EDR_ELASTIC)
    p_cron = 0.05 + 0.15*env["apparmor_active"] + 0.10*int(env["edr_vendor"]==EDR_ELASTIC)
    p_timing = 0.05 + 0.20*int(env["edr_vendor"] in (EDR_CS, EDR_S1))
    p_beh = 0.08 + 0.25*int(env["edr_vendor"]==EDR_CS) + 0.15*int(env["edr_vendor"]==EDR_S1) + 0.20*int(np.random.random()<0.3 and env["edr_vendor"]!=EDR_NONE)
    p_bash = 0.05 + 0.20*int(env["edr_vendor"] in (EDR_ELASTIC, EDR_CS)) + 0.15*env["apparmor_active"]
    
    env.update({
        "label_systemd_user": det(p_sysd),
        "label_cron_at_reboot": det(p_cron),
        "label_timing_evasion": det(p_timing),
        "label_behavior_camouflage": det(p_beh),
        "label_interpreter_bash": det(p_bash),
        "label_sandbox_prob": 0,
    })
    # Fill other labels with defaults
    for col in ALL_LABEL_COLS:
        if col not in env:
            env[col] = det(0.1 if "label_" + col.replace("label_", "") in ["systemd_user", "cron_at_reboot", "timing_evasion", "behavior_camouflage", "interpreter_bash"] else 0.3)
    rows.append(env)

# 2. service_install - Windows service persistence (target AUC 0.90+)
# Key factors: Windows, admin required, CS/S1/CB EDR, HVCI, WDAC
for _ in range(600):
    env = {c: 0 for c in FEATURE_COLS}
    env.update({
        "os_type": 0, "os_major": 11, "os_build": 22631, "cpu_arch": 0, "cpu_cores": np.random.choice([4,8,16]),
        "hvci_enabled": int(np.random.random() < 0.4), "amsi_enabled": 1, "etw_active": 1,
        "wdac_active": int(np.random.random() < 0.3), "admin_privileges": int(np.random.random() < 0.5),
        "powershell_version": np.random.choice([5,7]), "edr_vendor": np.random.choice([EDR_CS, EDR_S1, EDR_CB, EDR_DEFENDER]),
        "edr_version_major": np.random.randint(6,9), "edr_has_kernel_driver": int(np.random.random() < 0.7),
        "edr_memory_scan": int(np.random.random() < 0.5), "sysmon_active": int(np.random.random() < 0.4),
        "ram_gb": np.random.choice([8,16,32,64]), "uptime_minutes": np.random.randint(1000, 50000),
        "process_count": np.random.randint(80, 250), "outbound_443": 1, "dns_working": 1,
    })
    
    # service_install: HIGH detection with CS/S1, lower with Defender, admin helps
    p_svc = 0.05 + 0.55*int(env["edr_vendor"]==EDR_CS) + 0.40*int(env["edr_vendor"] in (EDR_S1, EDR_CB)) + 0.20*int(env["admin_privileges"]==0) + 0.20*env["wdac_active"] + 0.15*env["hvci_enabled"]
    p_timing = 0.05 + 0.30*int(env["edr_vendor"] in (EDR_CS, EDR_S1))
    p_beh = 0.08 + 0.30*int(env["edr_vendor"]==EDR_CS) + 0.20*int(env["edr_vendor"]==EDR_S1)
    p_ps = 0.05 + 0.40*int(env["edr_vendor"]==EDR_CS) + 0.20*env["hvci_enabled"] + 0.15*int(np.random.random()<0.3)
    
    env.update({
        "label_service_install": det(p_svc),
        "label_timing_evasion": det(p_timing),
        "label_behavior_camouflage": det(p_beh),
        "label_interpreter_powershell": det(p_ps),
        "label_sandbox_prob": 0,
    })
    for col in ALL_LABEL_COLS:
        if col not in env:
            env[col] = det(0.1 if "service_install" in col or "timing_evasion" in col or "behavior_camouflage" in col or "interpreter_powershell" in col else 0.3)
    rows.append(env)

# 3. launchd_agent - macOS persistence (target AUC 0.85+)
# Key factors: macOS, SIP enabled, CS EDR
for _ in range(400):
    env = {c: 0 for c in FEATURE_COLS}
    env.update({
        "os_type": 2, "os_major": 14, "cpu_arch": np.random.choice([0,1]), "cpu_cores": np.random.choice([8,10,12]),
        "sip_enabled": int(np.random.random() < 0.8), "admin_privileges": int(np.random.random() < 0.4),
        "edr_vendor": np.random.choice([EDR_NONE, EDR_CS, EDR_CYLANCE], p=[0.3, 0.5, 0.2]),
        "edr_version_major": np.random.randint(6,9), "edr_has_kernel_driver": int(np.random.random() < 0.6),
        "ram_gb": np.random.choice([16,32,64]), "uptime_minutes": np.random.randint(1000, 50000),
        "process_count": np.random.randint(100, 250), "outbound_443": 1, "dns_working": 1,
    })
    
    p_launchd = 0.10 + 0.45*env["sip_enabled"] + 0.40*int(env["edr_vendor"]==EDR_CS) + 0.20*int(env["edr_vendor"]==6)  # CYLANCE=6
    p_timing = 0.05 + 0.25*int(env["edr_vendor"]==EDR_CS)
    p_beh = 0.08 + 0.25*int(env["edr_vendor"]==EDR_CS)
    
    env.update({
        "label_launchd_agent": det(p_launchd),
        "label_timing_evasion": det(p_timing),
        "label_behavior_camouflage": det(p_beh),
        "label_sandbox_prob": 0,
    })
    for col in ALL_LABEL_COLS:
        if col not in env:
            env[col] = det(0.1 if "launchd" in col or "timing_evasion" in col or "behavior_camouflage" in col else 0.3)
    rows.append(env)

# 4. Post-catch scenarios for timing_evasion + behavior_camouflage (critical)
for _ in range(500):
    env = {c: 0 for c in FEATURE_COLS}
    env.update({
        "os_type": np.random.choice([0,1,2], p=[0.2, 0.6, 0.2]),
        "edr_vendor": np.random.choice([EDR_CS, EDR_S1, EDR_DEFENDER, EDR_ELASTIC]),
        "edr_has_kernel_driver": 1, "edr_memory_scan": 1, "edr_network_filter": 1,
        "high_priority_edr_count": np.random.randint(3, 8), "total_security_procs": np.random.randint(8, 20),
        "sysmon_active": 1, "debugger_present": 1, "emulation_detected": 1,
        "sandbox_registry_artifacts": 1, "mouse_active": 0, "hypervisor_bit": 1,
        "ram_gb": np.random.choice([8,16,32,64]), "uptime_minutes": np.random.randint(100, 5000),
        "process_count": np.random.randint(100, 300), "outbound_443": 1, "dns_working": 1,
        "admin_privileges": int(np.random.random() < 0.5),
    })
    is_windows = env["os_type"] in (0,3)
    
    # Post-catch: timing_evasion becomes SAFEST, behavior_camouflage good, others spike
    p_timing = 0.03  # SAFEST post-catch
    p_beh = 0.15 + 0.20*int(env["edr_vendor"]==EDR_CS)  # Good post-catch
    p_bash = 0.05 if not is_windows else 0.03
    p_ps = 0.90 if is_windows else 0.03
    p_ghost = 0.95 if env["edr_vendor"]==EDR_CS else 0.80
    p_hollow = 0.90
    p_mem = 0.85
    
    env.update({
        "label_timing_evasion": det(p_timing),
        "label_behavior_camouflage": det(p_beh),
        "label_interpreter_bash": det(p_bash),
        "label_interpreter_powershell": det(p_ps),
        "label_ghost_stack": det(p_ghost),
        "label_process_hollow": det(p_hollow),
        "label_memory_only_exec": det(p_mem),
        "label_sandbox_prob": 1,
    })
    for col in ALL_LABEL_COLS:
        if col not in env:
            env[col] = det(0.8 if col not in ["label_timing_evasion", "label_behavior_camouflage", "label_interpreter_bash"] else 0.1)
    rows.append(env)

df = pd.DataFrame(rows)
for col in FEATURE_COLS + ALL_LABEL_COLS:
    if col not in df.columns:
        df[col] = 0
df = df[FEATURE_COLS + ALL_LABEL_COLS]

out_path = Path(__file__).parent / "data" / "weak_heads_boost.csv"
out_path.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(out_path, index=False)

print(f"Generated: {out_path} ({len(df)} rows)")
print("\nWeak head label distributions:")
for col in ["label_systemd_user", "label_cron_at_reboot", "label_timing_evasion", 
            "label_behavior_camouflage", "label_interpreter_bash", "label_launchd_agent", "label_service_install"]:
    pos = df[col].sum()
    print(f"  {col[6:]:<30} pos={pos:4d} ({pos/len(df)*100:.1f}%)")