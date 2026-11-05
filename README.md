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

## Operational model & scope

qontain is a **single-node runtime + governance primitive**, not a
clustered control plane. Read this before deploying it as anything more.

**State is node-local.** All runtime state lives under `~/.qontain` on the
host running qontain:

| Path | Contents | Written by |
|------|----------|------------|
| `~/.qontain/state.json` | Running agents (id, pid, ports, container IP) | runtime |
| `~/.qontain/usage.json` | Per-agent token/cost/tool/byte totals for the current run (reset when a live `compose up` starts) | egress broker (atomic write + advisory `flock`) |
| `~/.qontain/events/<run>.jsonl` | Flight recorder (append-only, newest 100 runs kept) | broker |
| `~/.qontain/supervisors/*.json` | Detached-supervisor registry | `compose up --detach` |

There is **no shared/replicated store and no cross-node coordination.** Two
qontain processes on different hosts do not see each other's agents, usage,
or budgets. Budgets, metering, and the aggregate circuit breaker are
enforced **per broker process**, so run one broker per trust/accounting
boundary and scope budgets to it.

**Failure semantics (by design):**
- **Broker/supervisor crash** drops in-flight egress *reservations* (those
  requests died with the process); the authoritative recorded usage on disk
  survives, so budgets are never *under*-counted across a restart. A hung
  request's reservation is swept after a 10-minute TTL.
- **State files** are written atomically (temp file + rename). `usage.json`
  additionally takes an advisory `flock` around its read-modify-write, so
  concurrent broker writers on the *same host* can't lose updates. Neither
  guarantee extends across hosts (no shared-filesystem locking assumption).
- Recorded usage is best-effort durable, not transactional — a crash mid
  write loses at most the last increment, never the whole file.

**Network exposure (by design):**
- Published agent ports (`-p host:container`, compose `ports:`) listen on
  `127.0.0.1` only. Reach them from elsewhere through an SSH tunnel or a
  proxy you run and secure.
- Native and microVM agents can reach the host only on the broker port and
  in replies to connections the host opened; every other host service is
  closed to them.
- The broker and `qontain dashboard` listen on loopback and on agent-facing
  internal addresses only.

**How to scale it:** don't rebuild orchestration — compose qontain into the
platform you already have.
- **Per-node isolation + governance:** run `qontain run` / `compose` on each
  EC2 host or in each ECS task / k8s pod.
- **Governance-only sidecar:** where the platform already isolates (ECS/EKS),
  run `qontain broker` as a sidecar; agents route egress through it for
  attribution, allowlist, budget admission, metering, and flight recording —
  no redundant sandboxing. One broker (and its budget/breaker) per
  task/pod/tenant.
- Let ECS/EKS/k8s own scheduling, placement, autoscaling, restart, and HA.
  qontain deliberately does not.

## Platform support

| Host | Native sandbox | microVM (`--features krun`) | Tested |
|------|----------------|------------------------------|--------|
| Linux x86_64, Intel | yes | yes, KVM (bare metal, or EC2 c8i/m8i/r8i nested virtualization) | e2e on c8i.large |
| Linux x86_64, AMD | yes | yes, KVM (bare metal) | e2e on c6a.metal |
| Linux arm64 (Graviton, Ampere) | yes | yes, KVM (bare metal on EC2) | e2e on c7g.metal |
| Other Linux architectures | no: the seccomp filters support x86_64 and arm64 only | no | image pulls pick the right platform |
| macOS, Apple Silicon (macOS 14+) | no: the sandbox needs Linux namespaces, cgroups and iptables | yes, Hypervisor.framework, vsock-only (see below) | `scripts/macos-e2e.sh` on an Apple Silicon Mac (macOS 26); the same checks also run against vsock-only VMs on Linux KVM |
| macOS, Intel | no | no: libkrun supports macOS on arm64 only | docker backend only (`--no-default-features --features docker`) |
| Windows | no | no | — |

The SDKs (Python, TypeScript, Rust) are platform-independent. The microVM
backend needs libkrun and libkrunfw for the host architecture;
`infra/testbed/provision.sh` builds them on Amazon Linux 2023 for x86_64
or arm64.

### microVMs on macOS

macOS has no namespace sandbox, so a macOS microVM gets no network device
at all, only vsock. The agent cannot reach the network or the host except
through the broker, which it reaches on `QONTAIN_BROKER`
(`http://127.0.0.1:9118` in the guest, relayed over vsock to a per-agent
Unix socket). Allowlisted `outbound:` hosts are reached through the broker
too; direct egress is always blocked. Published ports still listen on
`127.0.0.1` only. The VMM process itself is not sandboxed on macOS, unlike
on Linux. Design: `docs/design/macos-microvm.md`.

`scripts/macos-e2e.sh` installs libkrun and libkrunfw from the `slp/krun`
Homebrew tap, builds qontain and the `qontain-guest` helper, signs qontain
with the hypervisor entitlement, and runs the checks:

```
brew tap slp/krun && brew install libkrun
rustup target add aarch64-unknown-linux-musl
cargo build --release --features krun
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release -p qontain-guest --target aarch64-unknown-linux-musl
cp target/aarch64-unknown-linux-musl/release/qontain-guest target/release/
codesign --force --sign - --entitlements packaging/macos/qontain.entitlements target/release/qontain
```

`qontain-guest` must sit next to `qontain` (or be named by `QONTAIN_GUEST`).
On Linux, `QONTAIN_MICROVM_NETWORK=vsock` runs microVMs the same way.

## Environment

| Variable | Effect |
|----------|--------|
| `QONTAIN_BROKER_BIND` | Extra address for the compose egress broker (default `127.0.0.1`). It always also listens where agents reach it: `10.200.0.1` on the `qontain0` interface for native and microVM agents, and the `docker0` address for docker agents. A wildcard such as `0.0.0.0` exposes it on every interface and is only for setups that need that. `qontain broker` (sidecar) takes `--bind` instead and defaults to `127.0.0.1:9900`, which every container in the same ECS task or Kubernetes pod can reach. |
| `QONTAIN_MAX_REQUEST_BYTES` | Max inbound egress request body (default 32 MB). Raise for very large vision/context requests; bounds per-request memory. |
| `QONTAIN_LOG_FORMAT` | Set to `json` for structured JSON logs (log aggregation on EC2/ECS/k8s); default is human-readable. Levels via `RUST_LOG`. |
| `QONTAIN_BROKER_TOKEN` | When set, the broker requires `Authorization: Bearer <token>` on egress/channel/tool/control routes (health/metrics stay open). Unset/empty = auth off. |
| `QONTAIN_METRICS_AUTH` | Set to `1` to also require the bearer token on `/metrics` (it exposes fleet spend/token totals). Off by default so Prometheus scraping works; needs `QONTAIN_BROKER_TOKEN`. `/healthz` is always open. |
| `QONTAIN_TOOL_<NAME>` | Host-side HTTP endpoint backing a broker tool (e.g. `QONTAIN_TOOL_WEB_SEARCH=http://127.0.0.1:9201`). |
| `QONTAIN_MICROVM_NETWORK` | Set to `vsock` on Linux to run microVMs without a network device, as on macOS. |
| `QONTAIN_GUEST` | Path to the `qontain-guest` helper for vsock-only microVMs (default: next to the qontain binary). |
| `QONTAIN_MOCK_RUNTIME=1` | Run without a real backend (used by tests). |

## CLI Reference

```
qontain build    Build an agent image from a Qontainfile
qontain push     Push an agent image to an OCI registry
qontain pull     Pull an agent image from an OCI registry
qontain images   List local agent images
qontain run      Run an agent in an isolated container
qontain compose  Manage multi-agent topologies
qontain ps       List running agents
qontain top      Live per-agent usage: tokens, cost, tool calls, budget left
qontain events   Flight recorder: every egress/tool/channel event per run
qontain broker   Run the egress broker standalone as a sidecar (ECS/k8s/EC2)
qontain kill-all Global kill switch: stop every agent + supervisor on the host
qontain dashboard Read-only web dashboard on 127.0.0.1:7300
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
- [x] microVM backend (libkrun): build with `--features krun` on a host with libkrun and `/dev/kvm`; `isolation: microvm` then boots each agent in a KVM guest inside its native sandbox (same network namespace, egress policy and cgroup). The VMM runs under a seccomp deny-list that blocks mounts, namespace creation, ptrace, kernel modules, kexec, eBPF, perf, io_uring, keyrings, userfaultfd, credential and clock changes. Without KVM or the feature it falls back to native namespace isolation with a warning
- [x] Container backend: native Linux namespace isolation with OCI image pull (default), plus Docker (`--features docker`)
- [x] Egress broker: per-agent attribution, hostname allowlist, token metering, budget admission control
- [x] Streaming relay: SSE/token-stream responses are forwarded chunk-by-chunk (not buffered), metered from the stream tail
- [x] Standalone governance sidecar: `qontain broker` runs the egress broker config-driven, deployable next to agents in any ECS task / k8s pod / EC2 host
- [x] Observability: Prometheus `/metrics` (egress/denied/tokens/cost/tool counters), JSON logs (`QONTAIN_LOG_FORMAT=json`), per-request correlation IDs threaded through logs + flight recorder
- [x] Broker authentication: optional shared-secret bearer token (`QONTAIN_BROKER_TOKEN`), constant-time compare, health/metrics stay open
- [x] Kill switch + circuit breaker: `qontain kill-all` (host-wide), an aggregate spend ceiling (`max_total_cost_usd`) that trips the broker into deny-all (503), and a runtime, auth-gated control endpoint (`POST /control/breaker {"tripped":bool}`) to trip/reset without a restart
- [x] Flight recorder: per-run event log of every egress/tool/channel event (`qontain events`)
- [x] Deterministic replay: `qontain compose replay <run-id>` re-serves recorded LLM responses
- [x] Budget enforcement engine (duration via monitor; tokens/cost/tool-calls via broker admission control)
- [x] Agent-to-agent channels: declared `wires:` routed and logged through the broker
- [x] Typed channels: per-wire JSON-Schema contracts enforced at the broker (422 on violation)
- [x] `qontain top`: live per-agent tokens/cost/tool-calls with budget remaining
- [x] Tool brokering: `tools_allowed` + `max_tool_calls` enforced host-side
- [x] Detached supervisor: `compose up --detach` keeps broker/recorder/budgets alive in a background process; `compose down` stops it
- [x] Detached agents: `run -d` hands native and microVM agents to a background qontain process (log in `~/.qontain/logs/run-<name>.log`) that holds the sandbox; `stop` sends SIGTERM, which reaches native agents, ends a microVM immediately (libkrun has no orderly guest shutdown on Linux), and escalates to SIGKILL after the timeout
- [x] Compose isolation: per-agent `isolation:` (`container` by default, or `microvm`)
- [x] Image registry (push/pull): an agent image is an OCI artifact (config = the agent spec, one layer = the build context) that any OCI registry can store. `run <image>` mounts the context read-only at `/app` and runs from there. Credentials come from `QONTAIN_REGISTRY_USER`/`QONTAIN_REGISTRY_PASSWORD` or `~/.docker/config.json`; `localhost` registries use plain HTTP
- [x] Web dashboard: `qontain dashboard` serves agents, usage against budgets, compose runs with their circuit breaker, and the flight recorder. It is read-only, binds loopback only (use `ssh -L 7300:127.0.0.1:7300 <host>` to view it remotely), refuses non-loopback Host headers, and sends a strict CSP
- [x] Python/TypeScript SDKs for agent developers (`sdk/python`, `sdk/typescript`): broker client (tools, channels, egress URLs, typed denial errors) and agent server (routes, channel receivers, `/health`), no runtime dependencies

## License

Apache-2.0
