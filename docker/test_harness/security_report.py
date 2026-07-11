#!/usr/bin/env python3
"""
security_report.py — ZTL-AI Docker Test Harness Report Generator

Reads per-profile JSON result files from /results/ and prints a formatted
AUC/performance table to stdout.

Usage:
    python security_report.py /results

Output:
    Markdown table to stdout.
    Exit 0 if all pass, Exit 1 if any failures.
"""

import json
import sys
import os
from pathlib import Path

PROFILES = ["baseline", "edr_cs", "selinux", "defended"]
PROFILE_LABELS = {
    "baseline":  "Ubuntu 24.04 (No EDR)",
    "edr_cs":    "CrowdStrike Falcon Sim",
    "selinux":   "RHEL9 / SELinux=enforcing",
    "defended":  "Ubuntu + Wazuh + auditd",
}


def load_results(results_dir: Path) -> dict:
    """Load all per-profile JSON result files."""
    all_results = {}
    for profile in PROFILES:
        json_path = results_dir / f"{profile}.json"
        if json_path.exists():
            try:
                with open(json_path) as f:
                    all_results[profile] = json.load(f)
            except json.JSONDecodeError as e:
                print(f"  [!] Failed to parse {json_path}: {e}", file=sys.stderr)
                all_results[profile] = []
        else:
            print(f"  [!] Missing results file: {json_path}", file=sys.stderr)
            all_results[profile] = []
    return all_results


def print_report(all_results: dict) -> int:
    """Print the security report. Returns 0 = all pass, 1 = failures."""
    total_pass = 0
    total_fail = 0
    skipped = 0

    print()
    print("=" * 72)
    print("  ZTL-AI SECURITY TEST REPORT")
    print("=" * 72)

    for profile in PROFILES:
        label = PROFILE_LABELS.get(profile, profile)
        results = all_results.get(profile, [])
        print(f"\n### {label}")
        print(f"  Profile: {profile}  |  Tests run: {len(results)}")

        if not results:
            print("  ⚠️  No results found.")
            continue

        # Print per-test results
        print(f"  {'Test':<45} {'Head':<22} {'Prob':>6}  {'Pass':>5}")
        print(f"  {'-'*45} {'-'*22} {'-'*6}  {'-'*5}")
        for r in results:
            test = r.get("test", "?")[:44]
            head = r.get("head", "?")[:21]
            prob = r.get("prob", 0.0)
            passed = r.get("pass", False)
            icon = "✅" if passed else "❌"
            prob_str = f"{prob:.3f}" if isinstance(prob, float) else "  n/a"
            print(f"  {test:<45} {head:<22} {prob_str:>6}  {icon}")
            if passed:
                total_pass += 1
            else:
                total_fail += 1

    print()
    print("=" * 72)
    print(f"  SUMMARY: {total_pass} passed  |  {total_fail} failed  |  {skipped} skipped")
    print("=" * 72)

    if total_fail > 0:
        print(f"\n❌ {total_fail} test(s) FAILED — review the logs above.")
        return 1
    else:
        print(f"\n✅ All {total_pass} tests passed.")
        return 0


def main():
    results_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/results")
    if not results_dir.exists():
        print(f"Error: results directory not found: {results_dir}", file=sys.stderr)
        sys.exit(2)

    all_results = load_results(results_dir)
    exit_code = print_report(all_results)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
