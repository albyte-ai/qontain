#!/usr/bin/env bash
# Broker load test: build the harness (examples/broker_load.rs), run it, and
# compare the report with a baseline. No root needed. See README.md here.
#
#   scripts/load/broker-load.sh                      default levels, compare with baseline.json
#   scripts/load/broker-load.sh --soak --duration 6h soak: also fail on RSS or fd growth
#   scripts/load/broker-load.sh --record-baseline    overwrite baseline.json from this host
#
# Options of the harness (`broker_load run --help`) pass through, e.g.
# --agents 8 --concurrency 1,8,64 --duration 30s --mode json,sse.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."
baseline=$here/baseline.json
out=""
compare=1
record=0
soak=0
compare_args=()
harness=()
die() { printf 'error: %s\n' "$*" >&2; exit 2; }
needs_value() { # option remaining-arg-count
  [ "$2" -ge 2 ] || die "$1 needs a value"
}
while [ $# -gt 0 ]; do
  case "$1" in
    --baseline) needs_value "$1" $#; baseline=$2; shift 2 ;;
    --out) needs_value "$1" $#; out=$2; shift 2 ;;
    --no-compare) compare=0; shift ;;
    --record-baseline) record=1; compare=0; shift ;;
    --threshold|--latency-floor-ms|--rss-floor-kb) needs_value "$1" $#; compare_args+=("$1" "$2"); shift 2 ;;
    --any-host) compare_args+=("$1"); shift ;;
    --soak) soak=1; harness+=("$1"); shift ;;
    *) harness+=("$1"); shift ;;
  esac
done
# The levels baseline.json was recorded with, unless given.
given() { # option
  local arg
  for arg in ${harness[@]+"${harness[@]}"}; do
    case "$arg" in "$1" | "$1"=*) return 0 ;; esac
  done
  return 1
}
default() { # option value
  given "$1" || harness+=("$1" "$2")
}
default --agents 4
if [ "$soak" = 1 ]; then
  default --concurrency 8
  default --duration 1h
  default --mode sse
else
  default --concurrency 1,4,16
  default --duration 5s
  default --mode json,sse
fi

cargo build --release --locked --quiet --example broker_load
bin=target/release/examples/broker_load
if [ "$record" = 1 ]; then
  out=$baseline
  harness+=(--note "Host-specific baseline: latency and RSS depend on the CPU, kernel and load of the host it was recorded on (see host). Compare only against runs on the same host class; rerecord with scripts/load/broker-load.sh --record-baseline.")
fi
out=${out:-$(mktemp "${TMPDIR:-/tmp}/broker-load.XXXXXX")}

"$bin" run "${harness[@]}" --out "$out" > /dev/null
echo "report: $out"
if [ "$record" = 1 ]; then
  echo "recorded $baseline; it is specific to this host (see host in the file)"
fi
if [ "$compare" = 1 ] && [ "$soak" = 0 ]; then
  if [ -f "$baseline" ]; then
    "$bin" compare --baseline "$baseline" --report "$out" ${compare_args[@]+"${compare_args[@]}"}
  else
    echo "no baseline at $baseline; nothing to compare"
  fi
fi
