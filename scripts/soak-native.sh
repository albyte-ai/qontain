#!/usr/bin/env bash
# Sandbox churn soak: start and stop native-sandbox agents over and over and
# check that nothing leaks: veths, iptables rules, cgroups, uid leases, name
# locks, layer and view staging under /run/qontain, and agent records.
# Needs root, iptables and a qontain built with the default features.
# Usage: sudo scripts/soak-native.sh [path/to/qontain] [cycles] [agents-per-cycle]
set -euo pipefail

# The base image agents run; CI points it at a mirror of Docker Hub's, whose
# anonymous pull limit shared runners hit.
alpine_image=${QONTAIN_TEST_ALPINE_IMAGE:-alpine:3.22}

DEFAULT_CYCLES=100
DEFAULT_PARALLEL=4
CENSUS_EVERY=10
MAX_FAILURES=5

die() { printf 'error: %s\n' "$*" >&2; exit 2; }

qontain=$(realpath "${1:-target/release/qontain}")
cycles=${2:-$DEFAULT_CYCLES}
parallel=${3:-$DEFAULT_PARALLEL}
[ -x "$qontain" ] || die "qontain binary not found: $qontain"
[ "$(id -u)" = 0 ] || die "run as root (sudo)"
command -v iptables > /dev/null || die "needs iptables"
case "$cycles$parallel" in
  *[!0-9]* | "") die "cycles and agents-per-cycle must be numbers" ;;
esac

work=$(mktemp -d)
chmod 755 "$work"
cleanup() {
  for i in $(seq "$parallel"); do "$qontain" stop "churn-$i" > /dev/null 2>&1 || true; done
  rm -rf "$work"
}
trap cleanup EXIT

cat > "$work/agent.sh" <<'EOF'
#!/bin/sh
trap 'exit 0' TERM
echo churn-ready
if wget -q -T 5 -O- "$QONTAIN_BROKER/healthz" > /dev/null 2>&1; then echo broker=ok; fi
while :; do sleep 1; done
EOF
chmod 755 "$work/agent.sh"
cat > "$work/churn.yaml" <<EOF
name: churn
version: "0.1"
runtime:
  base: $alpine_image
  isolation: container
  resources:
    memory: 128m
    cpus: 0.5
model: none
volumes:
  - $work:/probe:ro
entrypoint: /probe/agent.sh
EOF

# Lock files that are still locked: a live (or leaked) lease or name.
locked() { # dir
  local n=0 f
  [ -d "$1" ] || { echo 0; return; }
  for f in "$1"/*; do
    [ -e "$f" ] || continue
    flock -n "$f" true 2> /dev/null || n=$((n + 1))
  done
  echo "$n"
}
entries() { # dir
  if [ -d "$1" ]; then find "$1" -mindepth 1 -maxdepth 1 | wc -l; else echo 0; fi
}
census() {
  echo "veths=$(ip -br link | grep -c '^qv' || true)"
  echo "iptables=$(iptables -S | grep -c 10.200. || true)"
  echo "nat=$(iptables -t nat -S | grep -c 10.200. || true)"
  echo "cgroups=$(entries /sys/fs/cgroup/qontain)"
  echo "id_leases_locked=$(locked /run/qontain/id-leases)"
  echo "names_locked=$(locked /run/qontain/names)"
  echo "layers=$(entries /run/qontain/layers)"
  echo "views=$(entries /run/qontain/views)"
  echo "agents=$("$qontain" ps 2> /dev/null | grep -c churn- || true)"
  echo "processes=$(pgrep -fc 'run --name churn-' || true)"
}

census > "$work/before"
echo "before: $(tr '\n' ' ' < "$work/before")"
failures=0
started=$(date +%s)
for cycle in $(seq "$cycles"); do
  for i in $(seq "$parallel"); do
    "$qontain" run -d --file "$work/churn.yaml" --name "churn-$i" churn > "$work/start-$i" 2>&1 &
  done
  wait
  for i in $(seq "$parallel"); do
    log=$(sed -n 's/.*log \(.*\))$/\1/p' "$work/start-$i")
    for _ in $(seq 30); do grep -q churn-ready "$log" 2> /dev/null && break; sleep 1; done
    if ! grep -q broker=ok "$log" 2> /dev/null; then
      sleep 2
      grep -q broker=ok "$log" 2> /dev/null || {
        echo "FAIL cycle $cycle: churn-$i did not start or reach its broker: $(cat "$work/start-$i")"
        failures=$((failures + 1))
      }
    fi
  done
  for i in $(seq "$parallel"); do "$qontain" stop "churn-$i" > /dev/null 2>&1 & done
  wait
  for _ in $(seq 20); do pgrep -f 'run --name churn-' > /dev/null || break; sleep 1; done
  if [ $((cycle % CENSUS_EVERY)) = 0 ] || [ "$cycle" = "$cycles" ]; then
    census > "$work/now"
    if ! diff -q "$work/before" "$work/now" > /dev/null; then
      echo "FAIL after cycle $cycle, leftovers changed:"
      diff "$work/before" "$work/now" | sed -n 's/^> /  now /p'
      failures=$((failures + 1))
    else
      echo "ok   cycle $cycle/$cycles: no leftovers ($(( $(date +%s) - started ))s)"
    fi
  fi
  [ "$failures" -gt "$MAX_FAILURES" ] && break
done

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed; work files are in $work" >&2
  trap - EXIT
  exit 1
fi
echo "all checks passed: $cycles cycles x $parallel agents, nothing leaked"
