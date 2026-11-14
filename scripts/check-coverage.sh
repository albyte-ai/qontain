#!/usr/bin/env bash
# Fail unless each core module has at least MIN_COVERAGE% line coverage.
# Needs cargo-llvm-cov.
# Usage: scripts/check-coverage.sh
set -euo pipefail

MIN_COVERAGE=80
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

echo "Running coverage check (minimum: ${MIN_COVERAGE}% for core modules)..."
echo ""

if ! summary=$(cargo llvm-cov --summary-only 2>&1); then
  printf '%s\n' "$summary" >&2
  echo "FAIL: cargo llvm-cov failed" >&2
  exit 1
fi

# The last percentage on the module's row: line coverage, since the summary
# has no branch columns without --branch.
line_coverage() { # module
  printf '%s\n' "$summary" | awk -v module="$1" '
    $1 == module || substr($1, length($1) - length(module)) == "/" module {
      for (i = 1; i <= NF; i++) if ($i ~ /%/) last = $i
    }
    END { sub(/%/, "", last); print last }'
}

echo "=== Core Business Logic Coverage ==="
failed=0
for module in "${MODULES[@]}"; do
  cov=$(line_coverage "$module")
  if [ -z "$cov" ] || [ "$cov" = "-" ]; then
    echo "  $module: N/A (no executable lines)"
    continue
  fi
  if [ "${cov%%.*}" -lt "$MIN_COVERAGE" ]; then
    echo "  FAIL $module: ${cov}% (< ${MIN_COVERAGE}%)"
    failed=1
  else
    echo "  OK   $module: ${cov}%"
  fi
done

echo ""
echo "Note: backends that need root, KVM or docker (runtime/backend/*) are covered by the e2e scripts, not here."
echo ""

if [ "$failed" -ne 0 ]; then
  echo "FAIL: One or more core modules below ${MIN_COVERAGE}% coverage threshold"
  exit 1
fi
echo "PASS: All core modules meet ${MIN_COVERAGE}% line coverage threshold"
