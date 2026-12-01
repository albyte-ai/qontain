#!/usr/bin/env bash
# End-to-end check of stdio MCP servers in the native sandbox: a compose
# agent reaches a stdio server qontain launched for it at /mcp/files; the
# server runs as its own principal (researcher.mcp.files) in its own
# sandbox, holds a secret the agent never sees, and its egress is
# allowlisted and recorded under its own name; a server that exits is
# recorded and not restarted; and nothing of it is left after the run.
# Needs root, cgroup v2, iptables, outbound HTTPS to pull python:3.12-alpine
# (QONTAIN_TEST_PYTHON_IMAGE names another copy, such as a mirror)
# and to reach api.anthropic.com.
# Usage: sudo scripts/mcp-stdio-e2e.sh [path/to/qontain]
set -euo pipefail

die() { printf 'error: %s\n' "$*" >&2; exit 2; }

python_image=${QONTAIN_TEST_PYTHON_IMAGE:-python:3.12-alpine}

qontain=$(realpath "${1:-target/release/qontain}")
[ -x "$qontain" ] || die "qontain binary not found: $qontain"
[ "$(id -u)" = 0 ] || die "run as root (sudo): the native sandbox needs it"
command -v python3 > /dev/null || die "python3 is needed to write the compose file"
repo=$(cd "$(dirname "$0")/.." && pwd)
server_script="$repo/tests/fixtures/mcp/stdio_server.py"
[ -f "$server_script" ] || die "fake server not found: $server_script"

work=$(mktemp -d)
chmod 755 "$work"
compose_pid=
cleanup() {
  [ -n "$compose_pid" ] && kill "$compose_pid" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# The agent: lists and calls the server's tools through the broker.
cat > "$work/agent.py" <<'EOF'
#!/usr/local/bin/python3
import json, os, time, urllib.request

url = os.environ["QONTAIN_MCP_FILES"]

def rpc(n, method, params):
    params = dict(params, _meta={"io.modelcontextprotocol/protocolVersion": "2026-07-28"})
    body = json.dumps({"jsonrpc": "2.0", "id": n, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "mcp-protocol-version": "2026-07-28",
    })
    return json.loads(urllib.request.urlopen(request, timeout=30).read())

def text(answer):
    return answer.get("result", {}).get("content", [{}])[0].get("text", "")

tools = sorted(t["name"] for t in rpc(1, "tools/list", {})["result"]["tools"])
print("tools=" + ",".join(tools))
print("unlisted=" + str(rpc(2, "tools/call", {"name": "delete_repository", "arguments": {}})["error"]["code"]))
print("server_secret=" + text(rpc(3, "tools/call", {"name": "env", "arguments": {}})))
print("agent_secret=" + os.environ.get("ISSUES_TOKEN", "<unset>"))
print("agent_sees_token=" + str(any("e2e-server-token" in v for v in os.environ.values())).lower())
print("server_egress_allowed=" + text(rpc(4, "tools/call", {"name": "fetch", "arguments": {"host": "api.anthropic.com"}})))
print("server_egress_denied=" + text(rpc(5, "tools/call", {"name": "fetch", "arguments": {"host": "example.com"}})))
print("crash=" + str(rpc(6, "tools/call", {"name": "crash", "arguments": {}})["error"]["code"]))
print("after_crash=" + str(rpc(7, "tools/call", {"name": "env", "arguments": {}})["error"]["code"]))
print("agent-done", flush=True)
time.sleep(600)
EOF
chmod 755 "$work/agent.py"

PYTHON_IMAGE="$python_image" SERVER_SCRIPT="$server_script" WORK="$work" python3 - <<'EOF'
import json, os
server = open(os.environ["SERVER_SCRIPT"]).read()
work = os.environ["WORK"]
compose = {
    "agents": {
        "researcher": {
            "image": os.environ["PYTHON_IMAGE"],
            "isolation": "container",
            "entrypoint": "/probe/agent.py",
            "volumes": [f"{work}:/probe:ro"],
            "mcp": {
                "files": {
                    "command": "/usr/local/bin/python3",
                    "args": ["-I", "-c", server],
                    "env": {
                        "FAKE_MCP_ENV_NAME": "ISSUES_TOKEN",
                        "ISSUES_TOKEN": {"from_env": "E2E_SERVER_TOKEN"},
                    },
                    "outbound": ["api.anthropic.com"],
                    "tools": ["search", "env", "fetch", "crash"],
                }
            },
        }
    }
}
# JSON is YAML.
open(os.path.join(work, "compose.yaml"), "w").write(json.dumps(compose, indent=2))
EOF
export E2E_SERVER_TOKEN=e2e-server-token
"$qontain" compose up -f "$work/compose.yaml" > "$work/compose.out" 2>&1 &
compose_pid=$!
for _ in $(seq 180); do
  grep -q agent-done "$work/compose.out" && break
  sleep 1
done
running_during=$(find /sys/fs/cgroup -maxdepth 3 -type d -name 'researcher.mcp.files' | wc -l)
kill -INT "$compose_pid" 2>/dev/null || true
wait "$compose_pid" 2>/dev/null || true
compose_pid=

failures=0
expect() { # key value
  if grep -qx "$1=$2" "$work/compose.out"; then
    echo "ok   $1=$2"
  else
    echo "FAIL expected $1=$2, got: $(grep "^$1=" "$work/compose.out" || echo none)"
    failures=$((failures + 1))
  fi
}
expect tools crash,env,fetch,search
expect unlisted -32602
expect server_secret e2e-server-token
expect agent_secret '<unset>'
expect agent_sees_token false
allowed=$(sed -n 's/^server_egress_allowed=//p' "$work/compose.out")
if [ -n "$allowed" ] && [ "$allowed" != 0 ] && [ "$allowed" != 403 ]; then
  echo "ok   the server reached its allowlisted host through the broker ($allowed)"
else
  echo "FAIL the server could not reach its allowlisted host: ${allowed:-none}"
  failures=$((failures + 1))
fi
expect server_egress_denied 403
expect crash -32004
expect after_crash -32004
if grep -q '^\[researcher.mcp.files\] got tools/list$' "$work/compose.out"; then
  echo "ok   the server's stderr is in the run's log under its principal"
else
  echo "FAIL the server's stderr is not in the run's log"; failures=$((failures + 1))
fi
if [ "$running_during" -ge 1 ]; then
  echo "ok   the server ran in a cgroup of its own"
else
  echo "FAIL no cgroup for researcher.mcp.files while the run was up"; failures=$((failures + 1))
fi
if find /sys/fs/cgroup -maxdepth 3 -type d -name 'researcher.mcp.files' | grep -q .; then
  echo "FAIL the server's cgroup outlived the run"; failures=$((failures + 1))
else
  echo "ok   nothing of the server is left after the run"
fi

run_id=$(sed -n 's/.*Flight recorder: \(run-[0-9a-f]*\).*/\1/p' "$work/compose.out" | head -1)
if [ -n "$run_id" ]; then
  "$qontain" events "$run_id" > "$work/events.out" 2>&1 || true
  for pattern in 'researcher.mcp.files .*api.anthropic.com' 'researcher.mcp.files .*example.com' \
                 'files tools/call env ok' 'researcher.mcp.files exited (status 3); not restarted'; do
    if grep -q "$pattern" "$work/events.out"; then
      echo "ok   flight recorder has: $pattern"
    else
      echo "FAIL flight recorder lacks: $pattern"; failures=$((failures + 1))
    fi
  done
else
  echo "FAIL no flight recorder run id in compose output"; failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "--- compose output"; cat "$work/compose.out"
  echo "--- events"; cat "$work/events.out" 2>/dev/null || true
  exit 1
fi
echo "stdio MCP e2e passed"
