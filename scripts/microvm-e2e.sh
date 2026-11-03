#!/usr/bin/env bash
# End-to-end check of microVM and native isolation on a KVM host.
# Needs root, /dev/kvm, libkrun, iptables and a qontain built with
# `--features krun`.
# Usage: sudo scripts/microvm-e2e.sh [path/to/qontain]
set -euo pipefail

qontain=${1:-target/release/qontain}
[ -x "$qontain" ] || { echo "qontain binary not found: $qontain" >&2; exit 2; }
[ -c /dev/kvm ] || { echo "/dev/kvm not available" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"

cat > "$work/probe.sh" <<'EOF'
#!/bin/sh
echo "kernel=$(uname -r)"
echo "uid=$(id -u)"
if timeout 8 nc -z -w 5 1.1.1.1 443; then echo "egress=reached"; else echo "egress=blocked"; fi
sleep "${HOLD_SECS:-0}"
EOF
chmod 755 "$work/probe.sh"

qontainfile() { # name isolation outbound
  cat > "$work/$1.yaml" <<EOF
name: $1
version: "0.1"
runtime:
  base: alpine:3.22
  isolation: $2
  resources:
    memory: 512m
    cpus: 1.0
model: none
volumes:
  - $work:/probe
permissions:
  network:
    outbound: $3
env:
  HOLD_SECS: "${4:-0}"
entrypoint: /probe/probe.sh
EOF
}

run_agent() { # name -> output file
  timeout 120 "$qontain" run --file "$work/$1.yaml" "$1" > "$work/$1.out" 2>&1 || true
}

failures=0
expect() { # name key value
  if grep -qx "$2=$3" "$work/$1.out"; then
    echo "ok   $1: $2=$3"
  else
    echo "FAIL $1: expected $2=$3, got: $(grep "^$2=" "$work/$1.out" || echo none)"
    failures=$((failures + 1))
  fi
}

host_kernel=$(uname -r)

qontainfile vm-deny microvm '[]'
qontainfile vm-allow microvm '["1.1.1.1"]'
qontainfile native-deny container '[]'
for agent in vm-deny vm-allow native-deny; do run_agent "$agent"; done

for agent in vm-deny vm-allow; do
  if grep -q "^kernel=$host_kernel$" "$work/$agent.out"; then
    echo "FAIL $agent: ran on the host kernel, not in a microVM"
    failures=$((failures + 1))
  else
    echo "ok   $agent: guest kernel $(sed -n 's/^kernel=//p' "$work/$agent.out")"
  fi
done
expect vm-deny egress blocked
expect vm-allow egress reached
expect native-deny kernel "$host_kernel"
expect native-deny uid 1000
expect native-deny egress blocked

# Two agents started concurrently by separate qontain processes must get
# distinct subnets and both keep working.
qontainfile vm-a microvm '["1.1.1.1"]' 5
qontainfile vm-b microvm '["1.1.1.1"]' 5
run_agent vm-a & run_agent vm-b & wait
expect vm-a egress reached
expect vm-b egress reached

# Detached agents keep running after `run -d` returns, and `stop` reaches
# them: a native agent's SIGTERM trap runs, and the microVM agent exits.
cat > "$work/trap.sh" <<'EOF'
#!/bin/sh
trap 'echo got-term; exit 0' TERM
echo trap-ready
while :; do sleep 1; done
EOF
chmod 755 "$work/trap.sh"
for pair in "bg-native container" "bg-vm microvm"; do
  set -- $pair
  qontainfile "$1" "$2" '[]'
  sed -i "s|entrypoint: /probe/probe.sh|entrypoint: /probe/trap.sh|" "$work/$1.yaml"
  "$qontain" run -d --file "$work/$1.yaml" --name "$1" "$1" > "$work/$1.start" 2>&1 || true
  log=$(sed -n 's/.*log \(.*\))$/\1/p' "$work/$1.start")
  for _ in $(seq 30); do grep -q trap-ready "$log" 2>/dev/null && break; sleep 1; done
  if grep -q trap-ready "$log" 2>/dev/null; then
    echo "ok   $1: still running after run -d returned"
  else
    echo "FAIL $1: not running after run -d: $(cat "$work/$1.start")"
    failures=$((failures + 1))
  fi
  "$qontain" stop "$1" > /dev/null 2>&1 || true
  for _ in $(seq 20); do pgrep -f "run $1 --name $1" > /dev/null || break; sleep 1; done
  if pgrep -f "run $1 --name $1" > /dev/null; then
    echo "FAIL $1: background process still alive after stop"
    failures=$((failures + 1))
  else
    echo "ok   $1: background process exited after stop"
  fi
  if [ "$2" = container ]; then
    if grep -q got-term "$log"; then
      echo "ok   $1: SIGTERM reached the agent"
    else
      echo "FAIL $1: agent never saw SIGTERM"
      failures=$((failures + 1))
    fi
  fi
done

leftovers=$(( $(ip -br link | grep -c '^qv' || true) \
  + $(iptables -S | grep -c 10.200. || true) \
  + $(iptables -t nat -S | grep -c 10.200. || true) ))
if [ "$leftovers" -eq 0 ]; then
  echo "ok   no leftover veths or iptables rules"
else
  echo "FAIL $leftovers leftover veths/iptables rules"
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed; agent output is in $work" >&2
  trap - EXIT
  exit 1
fi
echo "all checks passed"
