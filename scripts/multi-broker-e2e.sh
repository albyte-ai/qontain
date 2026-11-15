#!/usr/bin/env bash
# Three `qontain broker` processes sharing one budget group in Redis (TLS,
# password), in front of one fake provider (TLS), driven past the budget.
# Checks that the billed total stays within the budget plus the documented
# bound, that a breaker trip and reset on one broker reach the others, that
# the group's cost ceiling trips every broker with committed spend within
# the ceiling plus the documented bound, and that leases are returned on
# shutdown. Everything listens on 127.0.0.1 only.
# Needs docker, python3, curl, and qontain built with --features budget-redis.
# Usage: scripts/multi-broker-e2e.sh [path/to/qontain]
set -euo pipefail

qontain=$(realpath "${1:-target/debug/qontain}")
root=$(cd "$(dirname "$0")/.." && pwd)
fixtures="$root/tests/fixtures/tls"
work=$(mktemp -d)
redis_name="qontain-e2e-redis-$$"
redis_port=${QONTAIN_E2E_REDIS_PORT:-6392}
provider_port=${QONTAIN_E2E_PROVIDER_PORT:-19441}
broker_ports=(19451 19452 19453)
pids=()
cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  docker rm -f "$redis_name" > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

failures=0
check() { # description, then a command that must succeed
  local what=$1; shift
  if "$@"; then echo "ok   $what"; else echo "FAIL $what"; failures=$((failures + 1)); fi
}

# Redis with TLS only and a password, published on loopback only.
mkdir -p "$work/tls"
cp "$fixtures"/test-ca.pem "$fixtures"/test-server.pem "$fixtures"/test-server.key "$work/tls/"
chmod 755 "$work/tls"; chmod 644 "$work/tls"/*
python3 -c 'import secrets; print(secrets.token_hex(24))' > "$work/redis.pass"
chmod 600 "$work/redis.pass"
docker run -d --rm --name "$redis_name" -p "127.0.0.1:$redis_port:6379" \
  -v "$work/tls:/tls:ro" redis:7-alpine redis-server --port 0 --tls-port 6379 \
  --tls-cert-file /tls/test-server.pem --tls-key-file /tls/test-server.key \
  --tls-ca-cert-file /tls/test-ca.pem --tls-auth-clients no \
  --requirepass "$(cat "$work/redis.pass")" > /dev/null
rcli() {
  docker exec "$redis_name" redis-cli --tls --cacert /tls/test-ca.pem \
    -a "$(cat "$work/redis.pass")" --no-auth-warning "$@"
}
for _ in $(seq 50); do rcli ping 2>/dev/null | grep -q PONG && break; sleep 0.2; done

# The provider bills 50% more input than the broker estimates (body/4) and
# the request's whole max_tokens as output, and counts what it billed.
cat > "$work/provider.py" <<'EOF'
import http.server, json, ssl, sys, threading
billed = {"tokens": 0, "requests": 0}
lock = threading.Lock()
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = json.dumps(billed).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length", 0)))
        output = json.loads(raw)["max_tokens"]
        prompt = len(raw) // 4 * 3 // 2
        with lock:
            billed["tokens"] += prompt + output
            billed["requests"] += 1
        body = json.dumps({"model": "claude-sonnet-4-5",
                           "usage": {"input_tokens": prompt, "output_tokens": output}}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[2], sys.argv[3])
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
EOF
python3 "$work/provider.py" "$provider_port" "$fixtures/test-server.pem" "$fixtures/test-server.key" \
  > "$work/provider.log" 2>&1 &
pids+=($!)

budget=60000
cap=4
ceiling=2.5
group="e2e-$$-$RANDOM"
cat > "$work/broker.yaml" <<EOF
max_total_cost_usd: $ceiling
budget_store:
  url: rediss://localhost:$redis_port/0
  group: $group
  run: run-1
  password_file: $work/redis.pass
  ca_file: $fixtures/test-ca.pem
agents:
  - name: worker
    source_ips: ["127.0.0.1"]
    outbound: ["localhost:$provider_port"]
    budget: {max_tokens: $budget, max_concurrent_requests: $cap}
  - name: spender
    source_ips: ["127.0.0.2"]
    outbound: ["localhost:$provider_port"]
EOF

export QONTAIN_EXTRA_CA_FILE="$fixtures/test-ca.pem"
export QONTAIN_EGRESS_ALLOW_PRIVATE=127.0.0.1/32,::1/128
export QONTAIN_CONTROL_TOKEN=e2e-control-token
for i in 0 1 2; do
  mkdir -p "$work/home$i"
  HOME="$work/home$i" "$qontain" broker --config "$work/broker.yaml" \
    --bind "127.0.0.1:${broker_ports[$i]}" > "$work/broker$i.log" 2>&1 &
  pids+=($!)
done
for port in "${broker_ports[@]}"; do
  for _ in $(seq 100); do curl -sf "http://127.0.0.1:$port/healthz" > /dev/null && break; sleep 0.1; done
done
for i in 0 1 2; do
  check "broker $i started with the store" grep -q "budget store: group $group" "$work/broker$i.log"
done
grep -i "password\|$(cat "$work/redis.pass")" "$work"/broker*.log && {
  echo "FAIL a broker log mentions the store password"; failures=$((failures + 1)); } || true

# Drive the worker through all three brokers until each refuses for 3 s.
cat > "$work/drive.py" <<'EOF'
import collections, http.client, json, sys, threading, time
ports, provider, source, workers = sys.argv[1].split(","), sys.argv[2], sys.argv[3], int(sys.argv[4])
statuses = collections.Counter()
last_ok = [time.time()]
lock = threading.Lock()
def send(port, i):
    body = json.dumps({"max_tokens": 300, "pad": "x" * (700 + i % 200)})
    conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=10, source_address=(source, 0))
    try:
        conn.request("POST", f"/egress/localhost:{provider}/v1/messages", body,
                     {"content-type": "application/json"})
        r = conn.getresponse(); r.read(); return r.status
    except Exception:
        return 0
    finally:
        conn.close()
def run(port, w):
    i = w
    while time.time() - last_ok[0] < 3:
        status = send(port, i); i += workers
        with lock:
            statuses[status] += 1
            if status == 200: last_ok[0] = time.time()
        if status != 200: time.sleep(0.05)
threads = [threading.Thread(target=run, args=(p, w)) for p in ports for w in range(workers)]
for t in threads: t.start()
for t in threads: t.join()
print(json.dumps(dict(statuses)))
EOF
ports_csv=$(IFS=,; echo "${broker_ports[*]}")
worker_statuses=$(python3 "$work/drive.py" "$ports_csv" "$provider_port" 127.0.0.1 $((cap + 2)))
billed=$(curl -sk --cacert "$fixtures/test-ca.pem" "https://localhost:$provider_port/" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["tokens"])')
committed=$(rcli HGET "qontain/$group/worker" committed_t)
# A request is estimated at body/4 + 300 and billed body/4 * 1.5 + 300:
# at most 960/4/2 = 120 tokens over. Bound: brokers x cap x that.
bound=$((3 * cap * 120))
echo "worker statuses: $worker_statuses"
echo "budget $budget tokens, billed $billed, committed $committed, bound $bound"
check "billed within budget + bound" test "$billed" -le $((budget + bound))
check "the budget was spent (billed >= 95%)" test "$billed" -ge $((budget * 95 / 100))
check "brokers refused with 429 once spent" python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d.get('429',0)>0 and d.get('0',0)==0 else 1)" "$worker_statuses"

breaker() { # port -> true|false
  curl -s "http://127.0.0.1:$1/control/breaker" | python3 -c 'import json,sys; print(str(json.load(sys.stdin)["tripped"]).lower())'
}
set_breaker() { # port value
  curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $QONTAIN_CONTROL_TOKEN" \
    -d "{\"tripped\":$2}" "http://127.0.0.1:$1/control/breaker"
}
all_breakers() { # value timeout_s
  local deadline=$((SECONDS + $2))
  while [ $SECONDS -le $deadline ]; do
    local all=1
    for port in "${broker_ports[@]}"; do [ "$(breaker "$port")" = "$1" ] || all=0; done
    [ $all = 1 ] && return 0
    sleep 0.1
  done
  return 1
}
set_breaker "${broker_ports[0]}" true > /dev/null
check "a trip on broker 0 reaches every broker within 3 s" all_breakers true 3
check "a reset needs the control token" test "$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  -d '{"tripped":false}' "http://127.0.0.1:${broker_ports[2]}/control/breaker")" = 403
set_breaker "${broker_ports[2]}" false > /dev/null
check "a reset on broker 2 reaches every broker within 3 s" all_breakers false 3

# The spender has no budget: only the group's cost ceiling stops it.
spender_statuses=$(python3 "$work/drive.py" "$ports_csv" "$provider_port" 127.0.0.2 4)
echo "spender statuses: $spender_statuses"
check "the cost ceiling tripped every broker" all_breakers true 3
check "every broker refused the spender with 503" python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d.get('503',0)>=3 else 1)" "$spender_statuses"
for port in "${broker_ports[@]}"; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --interface 127.0.0.2 -X POST -d '{"max_tokens":1}' \
    "http://127.0.0.1:$port/egress/localhost:$provider_port/v1/messages")
  check "broker :$port refuses egress while tripped" test "$code" = 503
done

check "live leases while serving" test "$(rcli HLEN "qontain/$group/worker/leases")" -ge 1
for pid in "${pids[@]:1}"; do kill -TERM "$pid" 2>/dev/null || true; done
for pid in "${pids[@]:1}"; do wait "$pid" 2>/dev/null || true; done
pids=("${pids[0]}")
check "leases returned on shutdown" test "$(rcli HLEN "qontain/$group/worker/leases")" = 0
check "ceiling leases returned on shutdown" test "$(rcli HLEN "qontain/$group/__fleet__/leases")" = 0
# Every request is billed at most 120 input tokens over its estimate, at
# Sonnet's $3/M (its estimate is priced at the highest known rate). Bound:
# brokers x (the worker's cap + the default 16 for the spender) x that.
fleet_cost=$(rcli HGET "qontain/$group" committed_cost)
cost_bound=$(python3 -c "print(3 * ($cap + 16) * 120 * 3 / 1e6)")
echo "group committed \$$fleet_cost, ceiling \$$ceiling, bound \$$cost_bound"
check "committed spend within the ceiling + bound" python3 -c \
  "import sys; c, l, b = map(float, sys.argv[1:]); sys.exit(0 if c <= l + b else 1)" \
  "$fleet_cost" "$ceiling" "$cost_bound"
check "the ceiling's lease budget committed the same" python3 -c \
  "import sys; a, b = map(float, sys.argv[1:]); sys.exit(0 if abs(a - b) < 1e-6 else 1)" \
  "$fleet_cost" "$(rcli HGET "qontain/$group/__fleet__" committed_c)"
for i in 0 1 2; do
  check "broker $i said so" grep -q "budget leases returned" "$work/broker$i.log"
done
for port in "${broker_ports[@]}" "$redis_port"; do
  if ss -ltn | awk '{print $4}' | grep -qE "^(0\.0\.0\.0|\*|\[::\]):$port$"; then
    echo "FAIL wildcard listener on :$port"; failures=$((failures + 1))
  fi
done

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed; logs:"; tail -n 20 "$work"/broker*.log
  exit 1
fi
echo "all checks passed"
