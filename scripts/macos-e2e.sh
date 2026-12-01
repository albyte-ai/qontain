#!/usr/bin/env bash
# Build, sign and check qontain's microVM backend on an Apple Silicon Mac.
# Run as your normal user from the repository root; no sudo is needed.
#
#   scripts/macos-e2e.sh               install deps, build, sign, run checks
#   scripts/macos-e2e.sh --skip-setup  run checks against an existing build
#
# Setup installs libkrun and libkrunfw from Homebrew core and the
# aarch64-unknown-linux-musl Rust target, and builds and signs in place as
# scripts/build-from-source.sh does, without installing anything. On Linux the same checks run against
# vsock-only VMs, given QONTAIN and QONTAIN_GUEST, which is how this script is
# tested without a Mac; there the VMM runs in the native sandbox, so the
# script needs root, and it also checks that confinement.
set -euo pipefail

# The base image agents run; CI points it at a mirror of Docker Hub's, whose
# anonymous pull limit shared runners hit.
alpine_image=${QONTAIN_TEST_ALPINE_IMAGE:-alpine:3.22}

os=$(uname -s)
setup=1
case "${1:-}" in
  "") ;;
  --skip-setup) setup=0 ;;
  *) echo "usage: scripts/macos-e2e.sh [--skip-setup]" >&2; exit 2 ;;
esac

if [ "$os" = Darwin ]; then
  [ "$(uname -m)" = arm64 ] || { echo "needs Apple Silicon: libkrun supports macOS only on arm64" >&2; exit 2; }
  major=$(sw_vers -productVersion | cut -d. -f1)
  [ "$major" -ge 14 ] || { echo "needs macOS 14 or newer (found $(sw_vers -productVersion))" >&2; exit 2; }
  if [ "$setup" = 1 ]; then
    command -v brew > /dev/null || { echo "needs Homebrew: https://brew.sh" >&2; exit 2; }
    command -v rustup > /dev/null || { echo "needs rustup: https://rustup.rs" >&2; exit 2; }
    echo "--- installing libkrun and libkrunfw (Homebrew core)"
    brew install homebrew/core/libkrun
    rustup target add aarch64-unknown-linux-musl
    echo "--- building"
    cargo build --release --features krun
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
      cargo build --release -p qontain-guest --target aarch64-unknown-linux-musl
    cp target/aarch64-unknown-linux-musl/release/qontain-guest target/release/qontain-guest
    echo "--- signing with the hypervisor entitlement"
    codesign --force --sign - --entitlements packaging/macos/qontain.entitlements target/release/qontain
  fi
  qontain=${QONTAIN:-target/release/qontain}
  codesign -d --entitlements - "$qontain" 2>/dev/null | grep -q com.apple.security.hypervisor \
    || { echo "$qontain is not signed with com.apple.security.hypervisor" >&2; exit 2; }
  host_ip=$(ipconfig getifaddr en0 || ipconfig getifaddr en1 || true)
else
  : "${QONTAIN:?set QONTAIN to a qontain built with --features krun}"
  : "${QONTAIN_GUEST:?set QONTAIN_GUEST to the qontain-guest binary}"
  [ "$(id -u)" = 0 ] || { echo "on Linux, vsock VMs run their VMM in the native sandbox: run as root" >&2; exit 2; }
  export QONTAIN_MICROVM_NETWORK=vsock
  qontain=$QONTAIN
  host_ip=$(hostname -I | awk '{print $1}')
fi
qontain=$(cd "$(dirname "$qontain")" && pwd)/$(basename "$qontain")

work=$(mktemp -d)
chmod 755 "$work"
pids=()
cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do { kill "$pid" && wait "$pid"; } 2> /dev/null || true; done
  for agent in mac-bg mac-pub; do "$qontain" stop "$agent" > /dev/null 2>&1 || true; done
  wait 2> /dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

failures=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failures=$((failures + 1)); }
# macOS has no timeout(1).
with_timeout() { # seconds cmd...
  local secs=$1; shift
  "$@" & local pid=$!
  ( sleep "$secs"; kill "$pid" 2> /dev/null ) & local timer=$!
  wait "$pid" 2> /dev/null || true
  { kill "$timer" && wait "$timer"; } 2> /dev/null || true
}
wait_for() { # file pattern seconds
  for _ in $(seq "$3"); do grep -q "$2" "$1" 2> /dev/null && return 0; sleep 1; done
  return 1
}

cat > "$work/probe.sh" << 'EOF'
#!/bin/sh
echo "os=$(uname -s)"
echo "volume=$(cat /probe/marker)"
if timeout 8 nc -z -w 5 1.1.1.1 443; then echo "egress=reached"; else echo "egress=blocked"; fi
if [ -n "$HOST_IP" ] && timeout 6 nc -z -w 4 "$HOST_IP" 22; then echo "host=reached"; else echo "host=blocked"; fi
echo probe-done
EOF
cat > "$work/trap.sh" << 'EOF'
#!/bin/sh
echo trap-ready
while :; do sleep 1; done
EOF
cat > "$work/serve.sh" << 'EOF'
#!/bin/sh
( while :; do echo pong | nc -l -p 8080; done ) &
echo serving
sleep 120
EOF
chmod 755 "$work"/*.sh
echo marker-ok > "$work/marker"

qontainfile() { # name entrypoint
  cat > "$work/$1.yaml" << EOF
name: $1
version: "0.1"
runtime:
  base: $alpine_image
  isolation: microvm
  resources:
    memory: 512m
    cpus: 1.0
model: none
volumes:
  - $work:/probe:ro
permissions:
  network:
    direct: ["1.1.1.1"]
env:
  HOST_IP: "$host_ip"
entrypoint: /probe/$2
EOF
}

echo "--- isolation"
qontainfile mac-probe probe.sh
with_timeout 120 "$qontain" run --file "$work/mac-probe.yaml" mac-probe > "$work/probe.out" 2>&1
expect() { # key value what
  if grep -qx "$1=$2" "$work/probe.out"; then pass "$3"; else fail "$3: $(grep "^$1=" "$work/probe.out" || echo "no $1 line")"; fi
}
expect os Linux "agent runs in a Linux microVM"
expect volume marker-ok "volume is mounted in the guest"
expect egress blocked "direct egress is blocked, even to an allowlisted host"
if [ -n "$host_ip" ]; then expect host blocked "host $host_ip is unreachable from the guest"; fi

qontainfile mac-file probe.sh
sed -i.bak "s|- $work:/probe:ro|- $work/probe.sh:/probe.sh:ro|" "$work/mac-file.yaml" && rm -f "$work/mac-file.yaml.bak"
if "$qontain" run --file "$work/mac-file.yaml" mac-file > "$work/file.out" 2>&1; then
  fail "a file volume was accepted"
elif grep -q "is not a directory" "$work/file.out" && ! grep -q "Starting agent" "$work/file.out"; then
  pass "a file volume is refused before anything starts"
else
  fail "file volume: $(tr '\n' ' ' < "$work/file.out")"
fi

echo "--- published ports"
probe_port() { # host port -> reply or "refused"
  python3 - "$1" "$2" << 'PYEOF'
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4)
    s.sendall(b"ping\n")
    print(s.recv(16).decode().strip() or "empty")
except OSError:
    print("refused")
PYEOF
}
port=18190
qontainfile mac-pub serve.sh
"$qontain" run -d --file "$work/mac-pub.yaml" --name mac-pub -p "$port:8080" mac-pub > "$work/pub.start" 2>&1 || true
log=$(sed -n 's/.*log \(.*\))$/\1/p' "$work/pub.start")
wait_for "$log" serving 60 || true
reply=$(probe_port 127.0.0.1 "$port")
if [ "$reply" = pong ]; then pass "port $port answers on 127.0.0.1"; else fail "127.0.0.1:$port gave $reply"; fi
if [ -n "$host_ip" ]; then
  reply=$(probe_port "$host_ip" "$port")
  if [ "$reply" = refused ]; then pass "port $port refused on $host_ip"; else fail "$host_ip:$port gave $reply"; fi
fi
"$qontain" stop mac-pub > /dev/null 2>&1 || true

echo "--- lifecycle"
qontainfile mac-bg trap.sh
"$qontain" run -d --file "$work/mac-bg.yaml" --name mac-bg mac-bg > "$work/bg.start" 2>&1 || true
log=$(sed -n 's/.*log \(.*\))$/\1/p' "$work/bg.start")
if wait_for "$log" trap-ready 60; then pass "agent keeps running after run -d"; else fail "agent not running after run -d: $(cat "$work/bg.start")"; fi
if [ "$os" != Darwin ]; then
  # The VMM is the only process whose arguments name the hidden subcommand.
  vmm=$(pgrep -f -- "__krun-exec" | head -1 || true)
  uid=$( [ -n "$vmm" ] && ps -o uid= -p "$vmm" | tr -d ' ' || true)
  # Sandbox uids start at 0x40000000.
  if [ -n "$uid" ] && [ "$uid" -ge 1073741824 ]; then pass "the VMM runs as sandbox uid $uid, not root"; else fail "VMM uid: ${uid:-no VMM found}"; fi
  # The VMM's program is bound in at its host path, which may be under a
  # home directory; nothing else of the host's homes may be there.
  homes=$( [ -n "$vmm" ] && find "/proc/$vmm/root/home" "/proc/$vmm/root/root" -not -type d 2> /dev/null \
    | sed "s|^/proc/$vmm/root||" | grep -vxF "$(readlink "/proc/$vmm/exe")" || true)
  if [ -n "$vmm" ] && [ -d "/proc/$vmm/root/vm/root" ] && [ -z "$homes" ] && [ ! -e "/proc/$vmm/root/etc/passwd" ]; then
    pass "the VMM sees only its minimal root"
  else
    fail "the VMM's root: $(find "/proc/$vmm/root/" -mindepth 1 -maxdepth 1 -printf '%f ' 2> /dev/null) ${homes}"
  fi
  links=$( [ -n "$vmm" ] && tail -n +3 "/proc/$vmm/net/dev" | cut -d: -f1 | tr -d ' ' | tr '\n' ' ' || true)
  if [ "$links" = "lo " ]; then pass "the VMM has no network but loopback"; else fail "the VMM's network devices: ${links:-unknown}"; fi
  ro=$( [ -n "$vmm" ] && awk '$5 == "/vm/volumes/0" { print $6 }' "/proc/$vmm/mountinfo" || true)
  case "$ro" in
    ro,*|ro) pass "the read-only volume is mounted read-only on the host side" ;;
    *) fail "the read-only volume's host-side mount options: ${ro:-not mounted}" ;;
  esac
fi
"$qontain" stop mac-bg > /dev/null 2>&1 || true
stopped=0
for _ in $(seq 30); do pgrep -f "run --name mac-bg " > /dev/null || { stopped=1; break; }; sleep 1; done
if [ "$stopped" = 1 ]; then pass "stop ends the microVM"; else fail "microVM still running after stop"; fi

echo "--- broker"
tool_port=19291
python3 - "$tool_port" > "$work/tool.log" 2>&1 << 'EOF' &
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
cat > "$work/agent.sh" << 'EOF'
#!/bin/sh
status() { # url [post-data]
  if [ -n "$2" ]; then out=$(wget -q -O- --post-data="$2" "$1" 2>&1); else out=$(wget -q -O- "$1" 2>&1); fi
  code=$(echo "$out" | sed -n 's/.*HTTP\/1\.[01] \([0-9][0-9][0-9]\).*/\1/p' | head -1)
  echo "${code:-200}"
}
for i in 1 2 3; do echo "tool$i=$(status "$QONTAIN_BROKER/tools/lookup" '{"q":"x"}')"; done
echo "egress_denied_host=$(status "$QONTAIN_BROKER/egress/example.com/index.html")"
echo "egress_allowed_host=$(status "$QONTAIN_BROKER/egress/api.anthropic.com/v1/messages" '{}')"
echo "agent-done"
EOF
chmod 755 "$work/agent.sh"
cat > "$work/compose.yaml" << EOF
agents:
  worker:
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
QONTAIN_TOOL_LOOKUP="http://127.0.0.1:$tool_port" "$qontain" compose up -f "$work/compose.yaml" > "$work/compose.out" 2>&1 &
compose_pid=$!
pids+=("$compose_pid")
wait_for "$work/compose.out" agent-done 120 || true
broker_port=$(sed -n 's/.*Egress broker on :\([0-9]*\).*/\1/p' "$work/compose.out" | head -1)
if [ -n "$host_ip" ] && [ -n "$broker_port" ]; then
  if curl -s -m 3 "http://$host_ip:$broker_port/healthz" > /dev/null; then
    fail "broker reachable on $host_ip:$broker_port"
  else
    pass "broker refused on $host_ip:$broker_port"
  fi
fi
kill -INT "$compose_pid" 2> /dev/null || true
wait "$compose_pid" 2> /dev/null || true
for check in "tool1 200 first tool call allowed" "tool2 200 second tool call allowed" \
  "tool3 429 tool budget enforced" "egress_denied_host 403 unlisted host denied" \
  "egress_allowed_host 401 allowlisted host reached through the broker"; do
  read -r key value what <<< "$check"
  if grep -qx "$key=$value" "$work/compose.out"; then pass "$what"; else fail "$what: $(grep "^$key=" "$work/compose.out" || echo none)"; fi
done
run_id=$(sed -n 's/.*Flight recorder: \(run-[0-9a-f]*\).*/\1/p' "$work/compose.out" | head -1)
[ -n "$run_id" ] && "$qontain" events "$run_id" > "$work/events.out" 2>&1 || true
if grep -q example.com "$work/events.out" 2> /dev/null; then
  pass "flight recorder has the agent's egress events"
else
  fail "flight recorder has no egress events"
fi

if [ "$failures" -ne 0 ]; then
  for f in probe.out pub.start bg.start compose.out; do echo "--- $f"; cat "$work/$f" 2> /dev/null || true; done
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all checks passed"
