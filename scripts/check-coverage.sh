#!/bin/bash
set -euo pipefail

MIN_COVERAGE=75

echo "Running coverage check (minimum: ${MIN_COVERAGE}% for core modules)..."
echo ""

# Run coverage and capture output
COVERAGE_OUTPUT=$(cargo llvm-cov --summary-only 2>&1)

# Function to extract line coverage % for a given file
get_line_coverage() {
    local file="$1"
    echo "$COVERAGE_OUTPUT" | grep "$file" | awk '{for(i=1;i<=NF;i++) if($i ~ /%/) last=$i} END{print last}' | sed 's/%//'
}

echo "=== Core Business Logic Coverage ==="

FAILED=0
MODULES=(
    "spec/agent.rs"
    "spec/budget.rs"
    "spec/compose.rs"
    "spec/name.rs"
    "network/metering.rs"
    "network/broker/admission.rs"
    "network/broker/attribution.rs"
    "runtime/isolation.rs"
    "runtime/healthcheck.rs"
    "runtime/broker_session.rs"
    "state/paths.rs"
)

for module in "${MODULES[@]}"; do
    cov=$(get_line_coverage "$module")
    if [ -z "$cov" ] || [ "$cov" = "-" ]; then
        echo "  $module: N/A (no executable lines)"
        continue
    fi
    cov_int=$(echo "$cov" | cut -d. -f1)
    if [ "$cov_int" -lt "$MIN_COVERAGE" ]; then
        echo "  FAIL $module: ${cov}% (< ${MIN_COVERAGE}%)"
        FAILED=1
    else
        echo "  OK   $module: ${cov}%"
    fi
done

echo ""
echo "Note: backends that need root, KVM or docker (runtime/backend/*) are covered by the e2e scripts, not here."
echo ""

if [ "$FAILED" -eq 0 ]; then
    echo "PASS: All core modules meet ${MIN_COVERAGE}% line coverage threshold"
    exit 0
else
    echo "FAIL: One or more core modules below ${MIN_COVERAGE}% coverage threshold"
    exit 1
fi
