#!/usr/bin/env bash
# End-to-end check of the docker backend's network lockdown on Linux.
# Needs root, a running Docker daemon, and qontain built with
# `--features docker`.
# Usage: sudo scripts/docker-e2e.sh [path/to/qontain]
set -euo pipefail

# The base image agents run; CI points it at a mirror of Docker Hub's, whose
# anonymous pull limit shared runners hit.
alpine_image=${QONTAIN_TEST_ALPINE_IMAGE:-alpine:3.22}

TOOL_PORT=19501
PUBLISHED_PORT=18611
RUN_TIMEOUT_SECS=90
START_TIMEOUT_SECS=60
# INPUT rules qontain installs for one agent's bridge, its reject last.
BRIDGE_RULES=3

die() { printf 'error: %s\n' "$*" >&2; exit 2; }

qontain=$(realpath "${1:-target/release/qontain}")
[ "$(id -u)" = 0 ] || die "run as root: the host firewall needs iptables"
docker info > /dev/null 2>&1 || die "docker daemon not reachable"

work=$(mktemp -d)
chmod 755 "$work"
tool_port=$TOOL_PORT
pids=()
cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do { kill "$pid" && wait "$pid"; } 2> /dev/null || true; done
  "$qontain" stop dock > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

python3 - "$tool_port" > /dev/null 2>&1 << 'EOF' &
import http.server, sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"{}")
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
EOF
pids+=($!)

host_ip=$(hostname -I | awk '{print $1}')
cat > "$work/probe.sh" << 'EOF'
#!/bin/sh
st() { out=$(wget -q -O- ${2:+--post-data="$2"} "$1" 2>&1); c=$(echo "$out" | sed -n 's/.*HTTP\/1\.[01] \([0-9][0-9][0-9]\).*/\1/p' | head -1); echo "${c:-200}"; }
echo "tool1=$(st "$QONTAIN_BROKER/tools/lookup" '{}')"
echo "tool2=$(st "$QONTAIN_BROKER/tools/lookup" '{}')"
echo "denied=$(st "$QONTAIN_BROKER/egress/example.com/x")"
echo "allowed=$(st "$QONTAIN_BROKER/egress/api.anthropic.com/v1/messages" '{}')"
if timeout 6 nc -z -w 4 1.1.1.1 443; then echo direct=reached; else echo direct=blocked; fi
gateway=${QONTAIN_BROKER#http://}; gateway=${gateway%%:*}
if timeout 6 nc -z -w 4 "$gateway" 22; then echo host_ssh=reached; else echo host_ssh=blocked; fi
if timeout 6 nc -z -w 4 "$HOST_IP" 22; then echo host_ip_ssh=reached; else echo host_ip_ssh=blocked; fi
( while :; do echo pong | nc -l -p 8080; done ) &
echo serving
sleep 20
EOF
chmod 755 "$work/probe.sh"
cat > "$work/dock.yaml" << EOF
name: dock
version: "0.1"
runtime:
  base: $alpine_image
  isolation: container
model: none
volumes:
  - $work:/probe:ro
env:
  HOST_IP: "$host_ip"
tools: [lookup]
permissions:
  network:
    outbound: [api.anthropic.com]
budget:
  max_tool_calls: 1
entrypoint: /probe/probe.sh
EOF

QONTAIN_TOOL_LOOKUP="http://127.0.0.1:$tool_port" timeout "$RUN_TIMEOUT_SECS" "$qontain" run --file "$work/dock.yaml" \
  --name dock -p "$PUBLISHED_PORT:8080" dock > "$work/out" 2>&1 &
run_pid=$!
pids+=("$run_pid")
for _ in $(seq "$START_TIMEOUT_SECS"); do grep -q serving "$work/out" && break; sleep 1; done

failures=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failures=$((failures + 1)); }
probe_port() { # host -> reply or "refused"
  python3 - "$1" "$PUBLISHED_PORT" << 'PYEOF'
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4)
    s.sendall(b"ping\n")
    print(s.recv(16).decode().strip() or "empty")
except OSError:
    print("refused")
PYEOF
}
bridge_rules=$(iptables -S INPUT | grep -c -- '-i br-' || true)
if [ "$bridge_rules" -ge "$BRIDGE_RULES" ]; then
  pass "host firewall rules installed for the agent's bridge"
else
  fail "expected host firewall rules, found $bridge_rules"
fi
# Drift: the agent's catch-all reject, deleted behind qontain's back, is put
# back within a few seconds, below the agent's accepts.
reject=$(iptables -S INPUT | grep -- '-i br-' | grep -- '-j REJECT' | head -1 || true)
bridge=$(echo "$reject" | sed -n 's/.*-i \(br-[^ ]*\).*/\1/p')
if [ -n "$reject" ] && eval "iptables -D ${reject#-A }"; then
  restored=no
  for _ in $(seq 20); do
    if iptables -S INPUT | grep -qxF -- "$reject"; then restored=yes; break; fi
    sleep 0.5
  done
  last=$(iptables -S INPUT | grep -- "-i $bridge " | tail -1 || true)
  count=$(iptables -S INPUT | grep -c -- "-i $bridge " || true)
  if [ "$restored" = yes ] && [ "$last" = "$reject" ] && [ "$count" -eq "$BRIDGE_RULES" ]; then
    pass "a deleted host firewall rule is restored in place"
  else
    fail "deleted host firewall rule not restored in place (restored=$restored, $count rules)"
  fi
else
  fail "could not delete the agent's reject rule"
fi
if [ "$(probe_port 127.0.0.1)" = pong ]; then
  pass "published port answers on 127.0.0.1"
else
  fail "published port not answering on 127.0.0.1"
fi
if [ "$(probe_port "$host_ip")" = refused ]; then
  pass "published port refused on $host_ip"
else
  fail "published port reachable on $host_ip"
fi

wait "$run_pid" 2> /dev/null || true
expect() { # key value what
  if grep -qx "$1=$2" "$work/out"; then pass "$3"; else fail "$3: $(grep "^$1=" "$work/out" || echo none)"; fi
}
expect tool1 200 "first tool call allowed"
expect tool2 429 "tool budget enforced"
expect denied 403 "unlisted host denied"
expect allowed 401 "allowlisted host reached through the broker"
expect direct blocked "direct egress blocked"
expect host_ssh blocked "host ssh on the bridge gateway blocked"
expect host_ip_ssh blocked "host ssh on $host_ip blocked"

run_id=$(sed -n 's/.*Flight recorder: \(run-[0-9a-f]*\).*/\1/p' "$work/out" | head -1)
if [ -n "$run_id" ] && "$qontain" events "$run_id" > "$work/events" 2>&1 && grep -q example.com "$work/events"; then
  pass "flight recorder has the agent's events"
else
  fail "flight recorder has no events"
fi
left=$(( $(iptables -S INPUT | grep -c -- '-i br-' || true) + $(docker ps -aq --filter name=dock | wc -l) \
  + $(docker network ls -q --filter name=qontain-dock | wc -l) ))
if [ "$left" -eq 0 ]; then
  pass "no leftover rules, containers or networks"
else
  fail "$left leftovers"
fi

if [ "$failures" -ne 0 ]; then
  echo "--- output"; cat "$work/out"
  exit 1
fi
echo "all checks passed"
