#!/usr/bin/env bash
# Run the governance demo and show its flight recorder.
# Usage: examples/governance-demo/run.sh [path/to/qontain]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
qontain=${1:-qontain}
log=$(mktemp)

python3 "$here/tools.py" 19300 &
tools=$!
compose=
cleanup() {
  [ -n "$compose" ] && { kill -INT "$compose" && wait "$compose"; } 2> /dev/null || true
  { kill "$tools" && wait "$tools"; } 2> /dev/null || true
  rm -f "$log"
}
trap cleanup EXIT

QONTAIN_TOOL_SEARCH=http://127.0.0.1:19300 \
  "$qontain" compose up -f "$here/qontain-compose.yaml" > "$log" 2>&1 &
compose=$!
tail -f "$log" & tailer=$!
for _ in $(seq 180); do
  grep -q '\[researcher\] done' "$log" && break
  kill -0 "$compose" 2> /dev/null || break
  sleep 1
done
sleep 1
{ kill "$tailer" && wait "$tailer"; } 2> /dev/null || true

run=$(sed -n 's/.*Flight recorder: \(run-[0-9a-f]*\).*/\1/p' "$log" | head -1)
echo
echo "--- flight recorder: qontain events $run"
"$qontain" events "$run"
