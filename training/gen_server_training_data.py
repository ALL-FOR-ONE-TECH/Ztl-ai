#!/usr/bin/env python3
"""
Server Engagement Training Data Generator
==========================================
Generates labeled CSV training data from engagement scenarios for GBDT retraining.
Output: training/data/server_training_data.csv

This creates the actual labeled dataset the model learns from.
"""

import json
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, List, Any

np.random.seed(2026)

# Feature columns matching EnvironmentFeatures in vector.rs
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

# All output heads (24 evasion + persistence + sandbox)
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

# EDR vendor codes
EDR_NONE=0; EDR_DEFENDER=1; EDR_CS=2; EDR_S1=3; EDR_CB=4; EDR_CYBEREASON=5; EDR_CYLANCE=6; EDR_ELASTIC=7; EDR_TRELLIX=8

def det(p: float) -> int:
    """Deterministic label from probability with noise"""
    return int(np.random.random() < float(np.clip(p, 0.02, 0.97)))

def base_environment() -> Dict[str, Any]:
    """Generate a realistic base server environment"""
    os_type = int(np.random.choice([0, 1, 2, 3, 4], p=[0.15, 0.55, 0.10, 0.10, 0.10]))  # Linux-heavy
    is_windows = os_type in (0, 3)
    is_linux = os_type in (1, 4)
    is_macos = os_type == 2
    
    edr_vendor = int(np.random.choice([EDR_NONE, EDR_DEFENDER, EDR_CS, EDR_S1, EDR_ELASTIC, EDR_CB], 
                                       p=[0.20, 0.25, 0.20, 0.15, 0.10, 0.10]))
    
    return {
        "os_type": os_type,
        "os_major": 11 if is_windows else (6 if is_linux else 14),
        "os_build": int(np.random.randint(19000, 26000)) if is_windows else 0,
        "cpu_arch": 1 if os_type in (3, 4) else 0,
        "cpu_cores": int(np.random.choice([2, 4, 8, 16, 32, 64], p=[0.1, 0.25, 0.35, 0.2, 0.07, 0.03])),
        "hvci_enabled": int(is_windows and np.random.random() < 0.3),
        "sip_enabled": int(is_macos and np.random.random() < 0.8),
        "selinux_mode": int(is_linux and np.random.choice([0, 1, 2], p=[0.3, 0.2, 0.5])),
        "apparmor_active": int(is_linux and np.random.random() < 0.4),
        "amsi_enabled": int(is_windows),
        "script_block_logging": int(is_windows and np.random.random() < 0.3),
        "etw_active": int(is_windows),
        "wdac_active": int(is_windows and np.random.random() < 0.2),
        "admin_privileges": int(np.random.random() < 0.4),
        "powershell_version": int(np.random.choice([5, 7]) if is_windows else 0),
        "edr_vendor": edr_vendor,
        "edr_version_major": int(np.random.randint(5, 9) if edr_vendor != EDR_NONE else 0),
        "edr_has_kernel_driver": int(edr_vendor in (EDR_CS, EDR_S1, EDR_CB, EDR_CYLANCE, EDR_DEFENDER) and np.random.random() < 0.7),
        "edr_network_filter": int(edr_vendor in (EDR_CS, EDR_S1, EDR_CB) and np.random.random() < 0.5),
        "high_priority_edr_count": int(edr_vendor != EDR_NONE) * int(np.random.randint(1, 5)),
        "total_security_procs": int(np.random.randint(1, 8) if edr_vendor != EDR_NONE else np.random.randint(0, 3)),
        "edr_memory_scan": int(edr_vendor in (EDR_CS, EDR_S1) and np.random.random() < 0.6),
        "sysmon_active": int(np.random.random() < 0.3),
        "ram_gb": int(np.random.choice([4, 8, 16, 32, 64, 128], p=[0.05, 0.15, 0.3, 0.3, 0.15, 0.05])),
        "uptime_minutes": int(np.random.randint(60, 100000)),
        "debugger_present": 0,
        "emulation_detected": 0,
        "screen_width": int(np.random.choice([0, 1024, 1920, 2560]) if not is_linux else 0),
        "desktop_file_count": int(np.random.randint(0, 20)),
        "recent_file_count": int(np.random.randint(5, 50)),
        "sandbox_username": 0,
        "disk_size_gb": int(np.random.choice([100, 256, 512, 1024, 2048])),
        "process_count": int(np.random.randint(50, 300)),
        "mouse_active": int(np.random.random() < 0.7),
        "virtual_gpu": int(np.random.random() < 0.1),
        "hypervisor_bit": int(np.random.random() < 0.15),
        "browser_history_count": int(np.random.randint(0, 200)),
        "font_count": int(np.random.randint(20, 150)),
        "sandbox_registry_artifacts": 0,
        "outbound_443": 1,
        "outbound_80": int(np.random.random() < 0.7),
        "dns_working": 1,
        "tls_inspection": int(np.random.random() < 0.25),
        "proxy_detected": int(np.random.random() < 0.2),
        "virtual_nic": int(np.random.random() < 0.1),
        "python_available": int(np.random.random() < 0.8),
        "bash_available": int(not is_windows or np.random.random() < 0.1),
        "res0": 0, "res1": 0, "res2": 0, "res3": 0, "res4": 0,
    }

def compute_detection_probs(env: Dict, is_post_catch: bool = False) -> Dict[str, float]:
    """Compute detection probabilities for each module based on environment"""
    v = env["edr_vendor"]
    kd = env["edr_has_kernel_driver"]
    ms = env["edr_memory_scan"]
    nf = env["edr_network_filter"]
    hvci = env["hvci_enabled"]
    amsi = env["amsi_enabled"]
    sbl = env["script_block_logging"]
    sysmon = env["sysmon_active"]
    tls = env["tls_inspection"]
    admin = env["admin_privileges"]
    hp = env["high_priority_edr_count"]
    tot = env["total_security_procs"]
    os_t = env["os_type"]
    is_windows = os_t in (0, 3)
    is_linux = os_t in (1, 4)
    is_macos = os_t == 2
    
    # Alert state multiplier for post-catch
    alm = 1.8 if is_post_catch else 1.0
    
    # Sandbox detection
    is_sb = int(env["ram_gb"] <= 4 or env["process_count"] < 30 or env["hypervisor_bit"] or 
                env["virtual_gpu"] or env["sandbox_username"] or env["uptime_minutes"] < 10)
    
    probs = {}
    
    # Evasion modules
    probs["interpreter_powershell"] = min(0.97, (0.05 + 0.50*int(is_windows and amsi) + 0.20*int(v==EDR_CS) + 0.15*sbl) * alm) if is_windows else 0.03
    probs["interpreter_bash"] = min(0.97, (0.05 + 0.25*int(v in (EDR_ELASTIC, EDR_CS)) + 0.15*env["apparmor_active"]) * alm) if not is_windows else 0.03
    probs["memory_only_exec"] = min(0.97, (0.05 + 0.35*ms + 0.25*int(v==EDR_CS) + 0.15*int(v==EDR_S1) + 0.10*kd) * alm)
    probs["hwbp_bypass"] = min(0.97, (0.05 + 0.40*int(v in (EDR_CS, EDR_S1)) + 0.20*kd + 0.10*hvci) * alm) if is_windows else 0.03
    probs["sleep_obfuscation"] = min(0.97, (0.05 + 0.40*kd + 0.25*int(v==EDR_CS) + 0.15*int(v==EDR_S1) + 0.10*ms) * (alm * 0.6)) if is_windows else 0.03
    probs["ghost_stack"] = min(0.97, (0.08 + 0.55*int(v==EDR_CS and env["edr_version_major"]>=7) + 0.25*int(v==EDR_S1 and kd) + 0.15*ms) * alm) if is_windows else 0.03
    probs["header_stomp"] = min(0.97, (0.05 + 0.35*ms + 0.20*int(v==EDR_CS) + 0.15*int(v==EDR_S1) + 0.10*kd) * alm) if is_windows else 0.03
    probs["indirect_syscall"] = min(0.97, (0.05 + 0.55*int(v==EDR_CS) + 0.20*int(v==EDR_S1) + 0.15*hvci + 0.10*int(env["wdac_active"])) * alm) if is_windows else 0.03
    probs["ppid_spoof"] = min(0.97, (0.10 + 0.40*int(v==EDR_CS) + 0.30*int(v==EDR_S1) + 0.15*int(v==EDR_CB) + 0.10*sysmon) * alm) if is_windows else 0.03
    probs["dotnet_in_process"] = min(0.97, (0.05 + 0.50*int(v==EDR_CS and amsi) + 0.20*int(v==EDR_S1) + 0.15*amsi) * alm) if is_windows else 0.03
    probs["bof_execution"] = min(0.97, (0.05 + 0.55*int(v==EDR_CS) + 0.25*ms + 0.10*int(v==EDR_S1)) * alm) if is_windows else 0.03
    probs["process_hollow"] = min(0.97, (0.05 + 0.35*kd + 0.25*int(v==EDR_CS) + 0.20*int(v==EDR_S1) + 0.10*ms) * alm) if is_windows else 0.03
    
    # Cross-platform evasion
    probs["timing_evasion"] = max(0.03, 0.05 + 0.40*is_sb + 0.30*int(v in (EDR_CS, EDR_S1)) + 0.10*int(env["uptime_minutes"] < 5) - 0.10*int(env["ram_gb"] >= 16))
    probs["signature_evasion"] = min(0.97, (0.05 + 0.35*int(v==EDR_CS) + 0.25*int(v==EDR_S1) + 0.15*int(v==EDR_DEFENDER)) * alm)
    probs["behavior_camouflage"] = max(0.05, 0.08 + 0.35*int(v==EDR_CS) + 0.20*int(v==EDR_S1) + 0.15*int(tls and v!=EDR_NONE) + 0.10*sysmon)
    probs["token_theft"] = min(0.97, (0.05 if not admin else (0.10 + 0.50*int(v in (EDR_CS, EDR_S1)) + 0.20*kd + 0.10*hvci)) * alm) if is_windows else 0.03
    probs["pool_party"] = min(0.97, (0.05 + 0.40*int(v==EDR_CS and kd) + 0.25*int(v==EDR_S1 and kd) + 0.10*ms) * alm) if is_windows else 0.03
    
    # Persistence
    probs["registry_run"] = min(0.97, (0.05 + 0.60*int(v==EDR_CS) + 0.40*int(v==EDR_S1) + 0.20*sysmon + 0.10*int(v==EDR_DEFENDER)) * alm) if is_windows else 0.03
    probs["wmi_subscription"] = min(0.97, (0.05 + 0.45*int(v==EDR_CS) + 0.25*int(v==EDR_S1) + 0.10*sysmon) * (0.3 if is_post_catch else 1.0)) if is_windows else 0.03
    probs["scheduled_task"] = min(0.97, (0.05 + 0.70*int(v==EDR_DEFENDER) + 0.30*int(v==EDR_CS) + 0.20*int(v==EDR_S1) + 0.25*sysmon) * alm) if is_windows else 0.03
    probs["service_install"] = min(0.97, (0.05 + 0.55*int(v==EDR_CS) + 0.35*int(v in (EDR_S1, EDR_CB)) + 0.20*int(not admin) + 0.15*int(env["wdac_active"])) * alm) if is_windows else 0.03
    probs["systemd_user"] = min(0.97, 0.05 + 0.20*int(env["selinux_mode"]==2) + 0.15*env["apparmor_active"] + 0.25*int(v==EDR_ELASTIC)) if is_linux else 0.03
    probs["cron_at_reboot"] = min(0.97, 0.03 + 0.12*env["apparmor_active"] + 0.05*int(v==EDR_ELASTIC)) if is_linux else 0.03
    probs["launchd_agent"] = min(0.97, 0.10 + 0.45*env["sip_enabled"] + 0.35*int(v==EDR_CS) + 0.15*int(v==EDR_CYLANCE)) if is_macos else 0.03
    
    # Sandbox
    probs["sandbox_prob"] = is_sb or int(env["debugger_present"] and env["emulation_detected"])
    
    return probs

def generate_scenario_rows(scenario: Dict, n_samples: int, weight: float) -> List[Dict]:
    """Generate training rows for a scenario"""
    rows = []
    base_env = base_environment()
    
    # Apply scenario overrides
    env = {**base_env, **{k: v for k, v in scenario.items() if k in FEATURE_COLS}}
    
    is_post_catch = scenario.get("caught_state", False)
    
    for _ in range(n_samples):
        # Add noise to environment
        env_sample = env.copy()
        for key in ["cpu_cores", "ram_gb", "uptime_minutes", "process_count", "high_priority_edr_count", "total_security_procs"]:
            if key in env_sample and isinstance(env_sample[key], (int, float)):
                env_sample[key] = max(0, int(env_sample[key] * np.random.normal(1.0, 0.1)))
        
        probs = compute_detection_probs(env_sample, is_post_catch)
        
        # Build row
        row = {col: env_sample.get(col, 0) for col in FEATURE_COLS}
        
        # Labels
        success_modules = set(scenario.get("success_modules" if not is_post_catch else "post_catch_modules", []))
        failed_modules = set(scenario.get("failed_modules" if not is_post_catch else "pre_catch_modules", []))
        
        for label_col in ALL_LABEL_COLS:
            module = label_col.replace("label_", "")
            p = probs.get(module, 0.5)
            
            # Override based on scenario success/failure
            if module in success_modules:
                p = min(p, 0.25)  # Low detection = success
            elif module in failed_modules:
                p = max(p, 0.75)  # High detection = failure
            
            row[label_col] = det(p)
        
        rows.append(row)
    
    return rows

def load_engagements() -> Dict:
    """Load engagement scenarios from JSON"""
    path = Path(__file__).parent / "data_sources" / "engagements" / "server_engagements.json"
    with open(path) as f:
        return json.load(f)

def main():
    SCRIPT_DIR = Path(__file__).parent
    DATA_DIR = SCRIPT_DIR / "data"
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    OUT_CSV = DATA_DIR / "server_training_data.csv"
    
    print("Loading engagement scenarios...")
    engagements = load_engagements()
    
    all_rows = []
    
    for eng_type, data in engagements["engagement_types"].items():
        weight = engagements["training_weights"].get(eng_type, 0.2)
        n_base = int(2000 * weight)  # 2000 total base samples
        
        print(f"  Generating {eng_type}: {n_base} samples (weight={weight})")
        
        for scenario in data["scenarios"]:
            n_scenario = max(50, n_base // len(data["scenarios"]))
            rows = generate_scenario_rows(scenario, n_scenario, weight)
            all_rows.extend(rows)
            print(f"    {scenario['name']}: {len(rows)} rows")
    
    df = pd.DataFrame(all_rows)
    
    # Ensure column order
    expected = FEATURE_COLS + ALL_LABEL_COLS
    df = df[expected]
    
    # Save
    df.to_csv(OUT_CSV, index=False)
    print(f"\nGenerated: {OUT_CSV} ({len(df)} rows, {len(df.columns)} columns)")
    
    # Label distribution
    print("\nLabel distributions:")
    for col in ALL_LABEL_COLS:
        pos = df[col].sum()
        print(f"  {col[6:]:<30} pos={pos:4d} ({pos/len(df)*100:5.1f}%)")
    
    print("\nDone! Run training with:")
    print(f"  python training/train_v2.py --data {OUT_CSV}")

if __name__ == "__main__":
    main()