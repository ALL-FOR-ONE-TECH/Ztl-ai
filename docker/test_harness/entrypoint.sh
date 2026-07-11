#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
# entrypoint.sh — ZTL-AI Docker test container entry point
#
# Usage: /entrypoint.sh <profile_name>
#   profile_name: baseline | edr_cs | selinux | defended
#
# Runs: cargo test -- --nocapture 2>&1 | tee /results/<profile>.log
# Then: extracts JSON from stdout and writes /results/<profile>.json
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

PROFILE="${1:-baseline}"
RESULTS_DIR="/results"
mkdir -p "$RESULTS_DIR"

LOG_FILE="$RESULTS_DIR/${PROFILE}.log"
JSON_FILE="$RESULTS_DIR/${PROFILE}.json"

echo "========================================================"
echo "  ZTL-AI Security Test — Profile: $PROFILE"
echo "  Container: $(hostname)"
echo "  Time: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "========================================================"

# Run integration tests, capture all output
cd /ztl-ai
cargo test --test integration_test -- \
    --nocapture \
    --test-threads=1 \
    2>&1 | tee "$LOG_FILE"

EXIT_CODE="${PIPESTATUS[0]}"

# Extract JSON result lines from the log (lines starting with ZTL_RESULT:)
echo "[]" > "$JSON_FILE"
grep "^ZTL_RESULT:" "$LOG_FILE" \
    | sed 's/^ZTL_RESULT://' \
    | python3 -c "
import sys, json
results = []
for line in sys.stdin:
    try:
        results.append(json.loads(line.strip()))
    except Exception:
        pass
print(json.dumps(results, indent=2))
" > "$JSON_FILE" 2>/dev/null || true

echo ""
echo "Results written to: $JSON_FILE"
echo "Test exit code: $EXIT_CODE"

# Always exit 0 so Docker doesn't mask partial results
exit 0
