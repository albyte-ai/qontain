# qontain

**Container runtime for AI agents.** Isolate agents in microVMs with port-based communication.

qontain is to AI agents what Docker is to services — a runtime that provides true isolation, controlled communication, and resource governance for autonomous AI agents.

## Why qontain?

AI agents today run with full system access. They can read any file, make any network call, and consume unlimited resources. This is fine for development but dangerous for production.

qontain solves this by:

- **Isolating each agent in its own microVM** — true kernel-level separation, not just process isolation
- **Enforcing port-based communication** — agents can ONLY talk through declared ports, nothing else
- **Governing resources** — token budgets, cost ceilings, time limits, tool call caps
- **Logging everything** — every port message, every tool call, every byte of network traffic

## Quick Start

```bash
# Install
cargo install qontain

# Create a Qontainfile
qontain init

# Build your agent image
qontain build -t my-agent:v1

# Run it
qontain run my-agent:v1 -p 8080:8080

# Or run a multi-agent topology
qontain compose up
```

## Qontainfile

Define your agent's runtime, permissions, and communication ports:

```yaml
name: my-agent
version: "0.1.0"

runtime:
  base: python:3.12-slim
  isolation: microvm
  resources:
    memory: 512m
    cpus: 1.0

model: claude-sonnet-4-6

tools:
  - web-search
  - file-editor

ports:
  - host: 8080
    container: 8080
    protocol: http
    label: agent-api

permissions:
  network:
    outbound:
      - api.anthropic.com
    deny_all_except_ports: true
  filesystem:
    read: [/workspace]
    write: [/workspace/output]

budget:
  max_tokens: 100000
  max_cost_usd: 1.00
  max_duration_secs: 3600
  on_exceed: stop

entrypoint: agent.py
```

## Multi-Agent Compose

Run multiple agents that collaborate through defined ports:

```yaml
version: "1"

agents:
  researcher:
    image: researcher-agent:latest
    ports: ["8080:8080"]
    tools: [web-search]
    budget:
      max_tokens: 50000
      max_cost_usd: 0.50

  coder:
    image: coder-agent:latest
    ports: ["8081:8080"]
    tools: [file-editor, terminal]
    depends_on: [researcher]
    volumes: ["./workspace:/code"]

  reviewer:
    image: reviewer-agent:latest
    ports: ["8082:8080"]
    depends_on: [coder]

networks:
  agent-net:
    driver: bridge
    internal: true

# Agents talk ONLY along declared wires (via the broker, logged).
# A wire may declare a schema — non-conforming payloads are rejected (422).
wires:
  - from: researcher.findings
    to: coder
    schema:
      type: object
      required: [topic, confidence]
      properties:
        topic: {type: string}
        confidence: {type: number}
  - from: coder.review-request
    to: reviewer
```

```bash
qontain compose up -f qontain-compose.yaml

# Inspect the flight recorder afterwards
qontain events --list
qontain events <run-id>

# Re-run the whole topology against recorded LLM responses — free, offline
qontain compose replay <run-id>
```

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                  qontain runtime                     │
│                                                     │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐     │
│  │ Agent A  │    │ Agent B  │    │ Agent C  │     │
│  │ (microVM)│    │ (microVM)│    │ (microVM)│     │
│  │          │    │          │    │          │     │
│  │ :8080 ───┼────┼── :8081 ─┼────┼── :8082  │     │
│  └──────────┘    └──────────┘    └──────────┘     │
│        │                │               │          │
│        └────────────────┴───────────────┘          │
│                    Port Proxy                        │
│              (firewall + logging)                    │
└─────────────────────────────────────────────────────┘
                         │
                    Host Network
              (only declared outbound)
```

## Key Concepts

| Concept | Description |
|---------|-------------|
| **Qontainfile** | Declarative spec for an agent — runtime, model, tools, ports, permissions, budget |
| **Port** | The ONLY way agents communicate. All traffic through declared ports is logged. |
| **Budget** | Token/cost/time/tool-call limits enforced at the runtime level |
| **Firewall** | Default-deny network policy. Only declared outbound destinations are allowed. |
| **Compose** | Multi-agent topologies with dependency ordering and shared networks |

## Environment

| Variable | Effect |
|----------|--------|
| `QONTAIN_BROKER_BIND` | IP the egress broker binds (default `0.0.0.0`). Set to `127.0.0.1` or the docker-gateway IP to restrict the broker to local/agent traffic on the docker backend. |
| `QONTAIN_MAX_REQUEST_BYTES` | Max inbound egress request body (default 32 MB). Raise for very large vision/context requests; bounds per-request memory. |
| `QONTAIN_LOG_FORMAT` | Set to `json` for structured JSON logs (log aggregation on EC2/ECS/k8s); default is human-readable. Levels via `RUST_LOG`. |
| `QONTAIN_BROKER_TOKEN` | When set, the broker requires `Authorization: Bearer <token>` on egress/channel/tool routes (health/metrics stay open). Unset/empty = auth off. |
| `QONTAIN_TOOL_<NAME>` | Host-side HTTP endpoint backing a broker tool (e.g. `QONTAIN_TOOL_WEB_SEARCH=http://127.0.0.1:9201`). |
| `QONTAIN_MOCK_RUNTIME=1` | Run without a real backend (used by tests). |

## CLI Reference

```
qontain build    Build an agent image from a Qontainfile
qontain run      Run an agent in an isolated container
qontain compose  Manage multi-agent topologies
qontain ps       List running agents
qontain top      Live per-agent usage: tokens, cost, tool calls, budget left
qontain events   Flight recorder: every egress/tool/channel event per run
qontain broker   Run the egress broker standalone as a sidecar (ECS/k8s/EC2)
qontain kill-all Global kill switch: stop every agent + supervisor on the host
qontain logs     View agent output and port communication
qontain inspect  Network traffic, token usage, tool calls
qontain stop     Stop a running agent
qontain init     Create a new Qontainfile
```

## Comparison

| | Docker | qontain |
|---|---|---|
| Isolates | Services/processes | AI agents |
| Communication | Any network | Only declared ports |
| Resource limits | CPU/memory | CPU/memory + tokens + cost + time |
| Config format | Dockerfile | Qontainfile |
| Orchestration | docker-compose | qontain compose |
| Observability | Logs | Logs + token usage + tool calls + traffic |

## Roadmap

- [x] CLI structure and spec format
- [ ] microVM backend (Firecracker/libkrun)
- [ ] Container backend (OCI/runc fallback)
- [x] Egress broker: per-agent attribution, hostname allowlist, token metering, budget admission control
- [x] Streaming relay: SSE/token-stream responses are forwarded chunk-by-chunk (not buffered), metered from the stream tail
- [x] Standalone governance sidecar: `qontain broker` runs the egress broker config-driven, deployable next to agents in any ECS task / k8s pod / EC2 host
- [x] Observability: Prometheus `/metrics` (egress/denied/tokens/cost/tool counters), JSON logs (`QONTAIN_LOG_FORMAT=json`), per-request correlation IDs threaded through logs + flight recorder
- [x] Broker authentication: optional shared-secret bearer token (`QONTAIN_BROKER_TOKEN`), constant-time compare, health/metrics stay open
- [x] Kill switch + circuit breaker: `qontain kill-all` (host-wide), and an aggregate spend ceiling (`max_total_cost_usd`) that trips the broker into deny-all (503)
- [x] Flight recorder: per-run event log of every egress/tool/channel event (`qontain events`)
- [x] Deterministic replay: `qontain compose replay <run-id>` re-serves recorded LLM responses
- [x] Budget enforcement engine (duration via monitor; tokens/cost/tool-calls via broker admission control)
- [x] Agent-to-agent channels: declared `wires:` routed and logged through the broker
- [x] Typed channels: per-wire JSON-Schema contracts enforced at the broker (422 on violation)
- [x] `qontain top`: live per-agent tokens/cost/tool-calls with budget remaining
- [x] Tool brokering: `tools_allowed` + `max_tool_calls` enforced host-side
- [x] Detached supervisor: `compose up --detach` keeps broker/recorder/budgets alive in a background process; `compose down` stops it
- [ ] Image registry (push/pull)
- [ ] Web dashboard
- [ ] Python/TypeScript SDKs for agent developers

## License

Apache-2.0
