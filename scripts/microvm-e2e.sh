#!/usr/bin/env bash
# End-to-end check of microVM and native isolation on a KVM host.
# Needs root, /dev/kvm, libkrun, iptables and a qontain built with
# `--features krun`.
# Usage: sudo scripts/microvm-e2e.sh [path/to/qontain]
set -euo pipefail

# The base image agents run; CI points it at a mirror of Docker Hub's, whose
# anonymous pull limit shared runners hit.
alpine_image=${QONTAIN_TEST_ALPINE_IMAGE:-alpine:3.22}

DETACHED_AGENTS="bg-native bg-vm pub-vm pub-native crash"

die() { printf 'error: %s\n' "$*" >&2; exit 2; }

qontain=${1:-target/release/qontain}
[ -x "$qontain" ] || die "qontain binary not found: $qontain"
[ "$(id -u)" = 0 ] || die "run as root (sudo): the native sandbox needs it"
[ -c /dev/kvm ] || die "/dev/kvm not available"

# Agent addresses come from QONTAIN_SUBNET (a /16); its .0.1 is the broker.
subnet=${QONTAIN_SUBNET:-10.200.0.0/16}
subnet_prefix=$(echo "$subnet" | cut -d. -f1-2)
broker_ip="$subnet_prefix.0.1"
export QONTAIN_SUBNET="$subnet"

work=$(mktemp -d)
cleanup() {
  for agent in $DETACHED_AGENTS; do "$qontain" stop "$agent" > /dev/null 2>&1 || true; done
  rm -rf "$work"
}
trap cleanup EXIT
chmod 755 "$work"

cat > "$work/probe.sh" <<'EOF'
#!/bin/sh
echo "kernel=$(uname -r)"
echo "uid=$(id -u)"
if timeout 8 nc -z -w 5 1.1.1.1 443; then echo "egress=reached"; else echo "egress=blocked"; fi
sleep "${HOLD_SECS:-0}"
EOF
chmod 755 "$work/probe.sh"

qontainfile() { # name isolation direct-egress-allowlist
  cat > "$work/$1.yaml" <<EOF
name: $1
version: "0.1"
runtime:
  base: $alpine_image
  isolation: $2
  resources:
    memory: 512m
    cpus: 1.0
model: none
volumes:
  - $work:/probe:ro
permissions:
  network:
    direct: $3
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
# Vsock-only VMs (the macOS model, QONTAIN_MICROVM_NETWORK=vsock) have no
# network device, so even allowlisted direct egress stays blocked.
vm_allowed=reached
[ "${QONTAIN_MICROVM_NETWORK:-}" = vsock ] && vm_allowed=blocked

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
expect vm-allow egress "$vm_allowed"
expect native-deny kernel "$host_kernel"
expect native-deny uid 1000
expect native-deny egress blocked

# Two agents started concurrently by separate qontain processes must get
# distinct subnets and both keep working.
qontainfile vm-a microvm '["1.1.1.1"]' 5
qontainfile vm-b microvm '["1.1.1.1"]' 5
run_agent vm-a & run_agent vm-b & wait
expect vm-a egress "$vm_allowed"
expect vm-b egress "$vm_allowed"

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
  # shellcheck disable=SC2086 # pair is "name isolation", split on purpose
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
  for _ in $(seq 20); do pgrep -f "run --name $1 " > /dev/null || break; sleep 1; done
  if pgrep -f "run --name $1 " > /dev/null; then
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

# Published ports listen on 127.0.0.1 only, and agents cannot reach host
# services other than the broker.
host_ip=$(hostname -I | awk '{print $1}')
cat > "$work/serve.sh" <<'EOF'
#!/bin/sh
( while :; do echo pong | nc -l -p 8080; done ) &
for target in "$HOST_IP" "$BROKER_IP"; do
  if timeout 6 nc -z -w 4 "$target" 22; then echo "ssh_$target=reached"; else echo "ssh_$target=blocked"; fi
done
echo serving
sleep 60
EOF
chmod 755 "$work/serve.sh"
probe_port() { # port -> reply text or "refused"
  python3 - "$1" "$2" <<'PYEOF'
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4)
    s.sendall(b"ping\n")
    print(s.recv(16).decode().strip() or "empty")
except OSError:
    print("refused")
PYEOF
}
port=18180
for pair in "pub-vm microvm" "pub-native container"; do
  # shellcheck disable=SC2086 # pair is "name isolation", split on purpose
  set -- $pair
  port=$((port + 1))
  qontainfile "$1" "$2" '[]'
  sed -i "s|entrypoint: /probe/probe.sh|entrypoint: /probe/serve.sh|" "$work/$1.yaml"
  sed -i "s|^  HOLD_SECS: .*|&\n  HOST_IP: \"$host_ip\"\n  BROKER_IP: \"$broker_ip\"|" "$work/$1.yaml"
  "$qontain" run -d --file "$work/$1.yaml" --name "$1" -p "$port:8080" "$1" > "$work/$1.start" 2>&1 || true
  log=$(sed -n 's/.*log \(.*\))$/\1/p' "$work/$1.start")
  for _ in $(seq 40); do grep -q serving "$log" 2>/dev/null && break; sleep 1; done
  reply=$(probe_port 127.0.0.1 "$port")
  if [ "$reply" = pong ]; then echo "ok   $1: port $port answers on 127.0.0.1"; else echo "FAIL $1: 127.0.0.1:$port gave $reply"; failures=$((failures + 1)); fi
  reply=$(probe_port "$host_ip" "$port")
  if [ "$reply" = refused ]; then echo "ok   $1: port $port refused on $host_ip"; else echo "FAIL $1: $host_ip:$port gave $reply"; failures=$((failures + 1)); fi
  for target in "$host_ip" "$broker_ip"; do
    if grep -qx "ssh_$target=blocked" "$log"; then echo "ok   $1: host ssh on $target blocked from the agent"
    else echo "FAIL $1: host ssh on $target: $(grep "^ssh_$target=" "$log" || echo none)"; failures=$((failures + 1)); fi
  done
  "$qontain" stop "$1" > /dev/null 2>&1 || true
  for _ in $(seq 20); do pgrep -f "run --name $1 " > /dev/null || break; sleep 1; done
done

# A holder process killed outright leaves its iptables rules behind. The
# next agent given that subnet must still reach its own broker.
qontainfile crash container '[]'
sed -i "s|entrypoint: /probe/probe.sh|entrypoint: /probe/trap.sh|" "$work/crash.yaml"
"$qontain" run -d --file "$work/crash.yaml" --name crash crash > "$work/crash.start" 2>&1 || true
log=$(sed -n 's/.*log \(.*\))$/\1/p' "$work/crash.start")
for _ in $(seq 30); do grep -q trap-ready "$log" 2>/dev/null && break; sleep 1; done
pkill -KILL -f "run --name crash " || true
for _ in $(seq 20); do ip -br link | grep -q '^qv' || break; sleep 1; done
stale=$(( $(iptables -S | grep -cF "$subnet_prefix." || true) + $(iptables -t nat -S | grep -cF "$subnet_prefix." || true) ))
cat > "$work/after.sh" <<'EOF'
#!/bin/sh
echo "broker_health=$(wget -q -T 5 -O- "$QONTAIN_BROKER/healthz" 2>&1)"
EOF
chmod 755 "$work/after.sh"
qontainfile after container '[]'
sed -i "s|entrypoint: /probe/probe.sh|entrypoint: /probe/after.sh|" "$work/after.yaml"
run_agent after
if [ "$stale" -gt 0 ] && grep -qx "broker_health=ok" "$work/after.out"; then
  echo "ok   after a crash left $stale rules, the next agent still reaches its broker"
else
  echo "FAIL crash recovery: stale=$stale, $(grep broker_health "$work/after.out" || echo 'no broker_health line')"
  failures=$((failures + 1))
fi

leftovers=$(( $(ip -br link | grep -c '^qv' || true) \
  + $(iptables -S | grep -cF "$subnet_prefix." || true) \
  + $(iptables -t nat -S | grep -cF "$subnet_prefix." || true) ))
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
