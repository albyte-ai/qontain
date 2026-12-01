#!/usr/bin/env bash
# End-to-end check that a microVM agent's broker traffic is attributed,
# allowlisted, budgeted and recorded. Needs the same host as
# scripts/microvm-e2e.sh, plus outbound HTTPS to api.anthropic.com.
# Usage: sudo scripts/broker-e2e.sh [path/to/qontain]
set -euo pipefail
# A microVM boots slowly on a nested-virtualization CI runner, and the
# agent's last checks hold connections open for several seconds each.
AGENT_DONE_WAIT_SECS=300

# The base image agents run; CI points it at a mirror of Docker Hub's, whose
# anonymous pull limit shared runners hit.
alpine_image=${QONTAIN_TEST_ALPINE_IMAGE:-alpine:3.22}

die() { printf 'error: %s\n' "$*" >&2; exit 2; }

qontain=$(realpath "${1:-target/release/qontain}")
[ -x "$qontain" ] || die "qontain binary not found: $qontain"
[ "$(id -u)" = 0 ] || die "run as root (sudo): the native sandbox needs it"
[ -c /dev/kvm ] || die "/dev/kvm not available"

subnet_prefix=$(echo "${QONTAIN_SUBNET:-10.200.0.0/16}" | cut -d. -f1-2)

work=$(mktemp -d)
chmod 755 "$work"
tool_port=19201
pids=()
cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# Host-side tool backend the broker dispatches `lookup` calls to.
python3 - "$tool_port" > "$work/tool.log" 2>&1 <<'EOF' &
import http.server, sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        body = b'{"result":"looked-up"}'
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
EOF
pids+=($!)

cat > "$work/agent.sh" <<'EOF'
#!/bin/sh
broker=${QONTAIN_BROKER:-http://169.254.169.253}
status() { # url [post-data]
  if [ -n "$2" ]; then out=$(wget -q -O- --post-data="$2" "$1" 2>&1); else out=$(wget -q -O- "$1" 2>&1); fi
  code=$(echo "$out" | sed -n 's/.*HTTP\/1\.[01] \([0-9][0-9][0-9]\).*/\1/p' | head -1)
  echo "${code:-200}"
}
echo "kernel=$(uname -r)"
for i in 1 2 3; do echo "tool$i=$(status "$broker/tools/lookup" '{"q":"x"}')"; done
echo "egress_denied_host=$(status "$broker/egress/example.com/index.html")"
echo "egress_allowed_host=$(status "$broker/egress/api.anthropic.com/v1/messages" '{}')"
if timeout 8 nc -z -w 5 1.1.1.1 443; then echo "direct=reached"; else echo "direct=blocked"; fi
# Forward-proxy mode: what an HTTPS_PROXY client sends first, a CONNECT to
# the proxy named in the variable qontain sets.
proxy=${HTTPS_PROXY#http://}; proxy_host=${proxy%%:*}; proxy_port=80
case "$proxy" in *:*) proxy_port=${proxy##*:} ;; esac
connect() { # host:port -> the proxy's status code
  # Keep the request side open: busybox nc hangs up when its input ends,
  # before the broker has connected upstream and answered.
  { printf 'CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' "$1" "$1"; sleep 4; } \
    | timeout 10 nc "$proxy_host" "$proxy_port" 2> /dev/null | head -1 | cut -d' ' -f2
}
echo "proxy_env=${HTTPS_PROXY:+set}"
echo "proxy_allowed=$(connect api.anthropic.com:443)"
echo "proxy_denied=$(connect example.com:443)"
echo "agent-done"
EOF
chmod 755 "$work/agent.sh"

# A fixed name: budgets reset per run, so reruns must pass too.
agent=worker
cat > "$work/compose.yaml" <<EOF
agents:
  $agent:
    image: $alpine_image
    isolation: microvm
    entrypoint: /probe/agent.sh
    volumes:
      - $work:/probe:ro
    tools:
      - lookup
    outbound:
      - api.anthropic.com
    budget:
      max_tool_calls: 2
EOF

export QONTAIN_TOOL_LOOKUP="http://127.0.0.1:$tool_port"
"$qontain" compose up -f "$work/compose.yaml" > "$work/compose.out" 2>&1 &
compose_pid=$!
pids+=("$compose_pid")
for _ in $(seq "$AGENT_DONE_WAIT_SECS"); do
  grep -q agent-done "$work/compose.out" && break
  sleep 1
done
failures=0
# While the run is up: the broker answers on loopback only.
broker_port=$(sed -n 's/.*Egress broker on :\([0-9]*\).*/\1/p' "$work/compose.out" | head -1)
host_ip=$(hostname -I | awk '{print $1}')
broker_checks=()
if curl -s -m 3 "http://127.0.0.1:$broker_port/healthz" | grep -q ok; then
  broker_checks+=("ok   broker answers on 127.0.0.1:$broker_port")
else
  broker_checks+=("FAIL broker not answering on 127.0.0.1:$broker_port"); failures=$((failures + 1))
fi
if curl -s -m 3 "http://$host_ip:$broker_port/healthz" > /dev/null; then
  broker_checks+=("FAIL broker reachable on $host_ip:$broker_port"); failures=$((failures + 1))
else
  broker_checks+=("ok   broker refused on $host_ip:$broker_port")
fi
if ss -ltn | awk '{print $4}' | grep -qE "^(0\.0\.0\.0|\*|\[::\]):$broker_port$"; then
  broker_checks+=("FAIL broker has a wildcard listener"); failures=$((failures + 1))
else
  broker_checks+=("ok   broker has no wildcard listener")
fi

kill -INT "$compose_pid" 2>/dev/null || true
wait "$compose_pid" 2>/dev/null || true
printf '%s\n' "${broker_checks[@]}"
expect() { # key value
  if grep -qx "$1=$2" "$work/compose.out"; then
    echo "ok   $1=$2"
  else
    echo "FAIL expected $1=$2, got: $(grep "^$1=" "$work/compose.out" || echo none)"
    failures=$((failures + 1))
  fi
}

if grep -q "^kernel=$(uname -r)$" "$work/compose.out"; then
  echo "FAIL worker ran on the host kernel"
  failures=$((failures + 1))
else
  echo "ok   worker ran in a microVM ($(grep '^kernel=' "$work/compose.out" || echo 'kernel=none'))"
fi
expect tool1 200
expect tool2 200
expect tool3 429
expect egress_denied_host 403
expect egress_allowed_host 401
expect direct blocked
expect proxy_env set
expect proxy_allowed 200
expect proxy_denied 403

run_id=$(sed -n 's/.*Flight recorder: \(run-[0-9a-f]*\).*/\1/p' "$work/compose.out" | head -1)
if [ -n "$run_id" ]; then
  "$qontain" events "$run_id" > "$work/events.out" 2>&1 || true
  for pattern in 'tool' 'example.com' 'api.anthropic.com' 'tunnel'; do
    if grep -q "$pattern" "$work/events.out"; then
      echo "ok   flight recorder has $pattern events for $agent"
    else
      echo "FAIL flight recorder has no $pattern events"
      failures=$((failures + 1))
    fi
  done
else
  echo "FAIL no flight recorder run id in compose output"
  failures=$((failures + 1))
fi

# A single `qontain run` agent gets its own broker: the Qontainfile's
# tool budget, egress allowlist and the flight recorder apply without compose.
cat > "$work/solo.sh" <<'EOF'
#!/bin/sh
broker=${QONTAIN_BROKER:-http://169.254.169.253}
status() { # url [post-data]
  if [ -n "$2" ]; then out=$(wget -q -O- --post-data="$2" "$1" 2>&1); else out=$(wget -q -O- "$1" 2>&1); fi
  code=$(echo "$out" | sed -n 's/.*HTTP\/1\.[01] \([0-9][0-9][0-9]\).*/\1/p' | head -1)
  echo "${code:-200}"
}
echo "solo_tool1=$(status "$broker/tools/lookup" '{"q":"x"}')"
echo "solo_tool2=$(status "$broker/tools/lookup" '{"q":"x"}')"
echo "solo_denied=$(status "$broker/egress/example.com/index.html")"
echo "solo_allowed=$(status "$broker/egress/api.anthropic.com/v1/messages" '{}')"
echo "solo-done"
EOF
chmod 755 "$work/solo.sh"
cat > "$work/solo.yaml" <<EOF
name: solo
version: "0.1"
runtime:
  base: $alpine_image
  isolation: microvm
model: none
volumes:
  - $work:/probe:ro
tools: [lookup]
permissions:
  network:
    outbound: [api.anthropic.com]
budget:
  max_tool_calls: 1
entrypoint: /probe/solo.sh
EOF
timeout 120 "$qontain" run --file "$work/solo.yaml" --name solo solo > "$work/solo.out" 2>&1 || true
for check in "solo_tool1=200" "solo_tool2=429" "solo_denied=403" "solo_allowed=401"; do
  if grep -qx "$check" "$work/solo.out"; then
    echo "ok   qontain run: $check"
  else
    echo "FAIL qontain run: expected $check, got: $(grep "^${check%%=*}=" "$work/solo.out" || echo none)"
    failures=$((failures + 1))
  fi
done
solo_run=$(sed -n 's/.*Flight recorder: \(run-[0-9a-f]*\).*/\1/p' "$work/solo.out" | head -1)
if [ -n "$solo_run" ] && "$qontain" events "$solo_run" > "$work/solo-events.out" 2>&1 \
  && grep -q example.com "$work/solo-events.out"; then
  echo "ok   qontain run: flight recorder has the agent's events"
else
  echo "FAIL qontain run: no flight recorder events"
  failures=$((failures + 1))
fi

leftovers=$(( $(ip -br link | grep -c '^qv' || true) + $(iptables -S | grep -cF "$subnet_prefix." || true) + $(iptables -t nat -S | grep -cF "$subnet_prefix." || true) ))
if [ "$leftovers" -eq 0 ]; then echo "ok   no leftover veths or iptables rules"; else echo "FAIL $leftovers leftovers"; failures=$((failures + 1)); fi

if [ "$failures" -ne 0 ]; then
  echo "--- compose output"; cat "$work/compose.out"
  echo "--- events"; cat "$work/events.out" 2>/dev/null || true
  echo "--- qontain run"; cat "$work/solo.out" 2>/dev/null || true
  exit 1
fi
echo "all checks passed"
