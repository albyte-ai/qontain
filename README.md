<p align="center">
  <img src="docs/assets/logo.svg" alt="qontain" width="300">
</p>

<h3 align="center">Run AI agents like untrusted code.</h3>

<p align="center">
  Every agent gets its own microVM and no network.<br>
  The only way out is a broker that meters, budgets and records every model call, tool call and message.
</p>

<p align="center">
  <a href="https://github.com/albyte-ai/qontain/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/albyte-ai/qontain/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <img alt="Linux and macOS" src="https://img.shields.io/badge/runs%20on-Linux%20%7C%20macOS-lightgrey">
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-orange">
</p>

<p align="center">
  <a href="#see-it-in-30-seconds">Demo</a> ·
  <a href="#install">Install</a> ·
  <a href="#bring-your-own-agent">Bring your agent</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#security-model">Security model</a> ·
  <a href="#faq">FAQ</a>
</p>

---

<p align="center">
  <img src="docs/assets/demo.svg" alt="The governance demo: a tool budget, a schema-checked wire, the egress allowlist and a blocked direct connection, followed by the flight recorder" width="100%">
</p>

## Why

An agent is a program whose next step is decided by a model, and by whatever
text that model read last. Give it your shell and you are trusting every web
page, README and tool result it will ever see.

| What goes wrong | What qontain does about it |
|---|---|
| A page the agent reads tells it to send your SSH keys somewhere. | The agent has no route out. It reaches only the hosts you list, and only through the broker. |
| A retry loop runs all night, and you find out from the bill. | Token, cost, tool-call and time budgets are enforced by the broker, outside the agent. The request over the limit gets a `429`. |
| Five agents talk to each other and nobody can say who sent what. | Agents talk only along routes you declare, each with an optional JSON Schema. Every message is recorded. |
| A run went wrong yesterday and you can't reproduce it. | `qontain compose replay <run>` re-runs the whole topology against yesterday's recorded model responses, offline and for free. |

## See it in 30 seconds

No API key needed. Two agents start in microVMs. The `researcher` tests every
boundary around it, and the `writer` receives its findings over a typed wire.

```bash
git clone https://github.com/albyte-ai/qontain && cd qontain
./install.sh
sudo examples/governance-demo/run.sh "$(command -v qontain)"   # no sudo on macOS
```

The output above is from a real run on a KVM host. Each line is a different
mechanism at work:

| Line | What decided it |
|---|---|
| Third search denied | `budget.max_tool_calls: 2`, counted by the broker |
| Message without `confidence` rejected | The wire's JSON Schema, checked before delivery |
| `example.com` denied | The agent's `outbound:` allowlist |
| `api.anthropic.com` reached | Allowlisted, so relayed, metered and recorded |
| `1.1.1.1` blocked | The sandbox has no route except to the broker |

The whole demo is [one compose file](examples/governance-demo/qontain-compose.yaml)
and two short Python scripts.

## What you get

- **A kernel per agent.** Agents boot in [libkrun](https://github.com/containers/libkrun)
  microVMs: KVM on Linux, Hypervisor.framework on Apple Silicon. On Linux the
  microVM itself runs inside a namespace, cgroup and seccomp sandbox.
- **Deny-by-default networking.** No route to the internet, your LAN or your
  machine. Published ports listen on `127.0.0.1` only.
- **Budgets that hold.** Tokens, dollars, tool calls and wall-clock time, per
  agent, checked before each request is relayed.
- **Typed agent-to-agent wires.** Declared routes, schema-checked payloads, no
  side channels.
- **A flight recorder and replay.** Every egress, tool call, denial and
  message, per run. Replay a whole topology offline.
- **Your agents, unchanged.** Anthropic and OpenAI SDKs work as they are:
  qontain points `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` at the broker.
- **One binary, no daemon.** `qontain run` for one agent, `qontain compose`
  for a team, `qontain broker` as a sidecar where your platform already
  isolates.

## Install

```bash
git clone https://github.com/albyte-ai/qontain && cd qontain
./install.sh               # with microVM support
./install.sh --no-microvm  # Linux: namespace sandbox only; macOS: docker backend
```

`install.sh` builds qontain and its `qontain-guest` helper and installs both
to `~/.local/bin` (`PREFIX=/usr/local` for system-wide). You need a Rust
toolchain from [rustup](https://rustup.rs).

- **Linux** (Amazon Linux 2023, Fedora, Debian, Ubuntu; x86_64 or arm64):
  builds libkrun 1.19.7 with libkrunfw 5.6.2, which needs sudo. microVMs need
  `/dev/kvm`: bare metal, or nested virtualization such as EC2 C8i, M8i and
  R8i. Agents run as root, for cgroups, namespaces and iptables.
- **macOS** (Apple Silicon, macOS 14+): installs libkrun from the
  [`slp/krun`](https://github.com/slp/homebrew-krun) Homebrew tap and signs
  qontain with the hypervisor entitlement. No root needed.
  [More](docs/macos.md).

## Bring your own agent

A Qontainfile packages an agent and declares what it may do:

```yaml
name: researcher
version: "0.1.0"

runtime:
  base: python:3.12-slim     # any OCI image
  isolation: microvm         # or: container (namespace sandbox, shared kernel)
  resources:
    memory: 512m
    cpus: 1.0

model: claude-sonnet-4-6

ports:
  - host: 8080               # published on 127.0.0.1 only
    container: 8080

permissions:
  network:
    outbound:                # through the broker: metered and budgeted
      - api.anthropic.com
    direct: []               # IPv4 addresses/CIDRs for non-HTTP needs; not metered
  tools_allowed: [web-search]

budget:
  max_tokens: 100000
  max_cost_usd: 1.00
  max_tool_calls: 50
  max_duration_secs: 3600
  on_exceed: stop            # or: warn, pause

entrypoint: agent.py
```

```bash
qontain build -t researcher:0.1                           # an OCI artifact: spec + code
sudo qontain run researcher:0.1                           # -d to detach, -p host:container
qontain push researcher:0.1 ghcr.io/you/researcher:0.1    # any OCI registry
```

Your agent code keeps its model SDK. For brokered tools, wires and typed
refusals there are small SDKs for [Python](sdk/python) and
[TypeScript](sdk/typescript), both with no dependencies, and for
[Rust](crates/qontain-sdk):

```python
from qontain import Agent, Broker, BudgetExceeded

broker = Broker.from_env()
agent = Agent("researcher", port=8080)

@agent.route("/research")
def research(body):
    try:
        hits = broker.call_tool("web-search", {"q": body["topic"]})
    except BudgetExceeded:
        return {"error": "tool budget used up"}
    broker.send("findings", {"topic": body["topic"], "confidence": 0.9})
    return {"ok": True}

agent.serve()
```

### Teams of agents

```yaml
agents:
  researcher:
    image: researcher:0.1          # built with qontain build, or any OCI image
    tools: [web-search]
    outbound: [api.anthropic.com]
    budget: {max_cost_usd: 0.50, max_tool_calls: 20}
  writer:
    image: python:3.12-slim
    isolation: microvm             # compose default: container
    entrypoint: /app/writer.py
    volumes: ["./agents:/app:ro", "./drafts:/out"]   # relative to this file
    ports: ["8081:8080"]           # wires deliver to the first port
    healthcheck: {endpoint: /health}

# The only allowed agent-to-agent routes.
wires:
  - from: researcher.findings
    to: writer
    schema:
      type: object
      required: [topic, confidence]
      properties:
        topic: {type: string}
        confidence: {type: number}
```

```bash
sudo qontain compose up -f qontain-compose.yaml    # --detach to background it
qontain top                                        # live spend against budgets
qontain events --list                              # recorded runs
qontain compose replay <run-id>                    # re-run offline, for free
qontain kill-all                                   # stop every agent on the host
```

## Where it fits

- **Coding agents on code you didn't write.** Clone the repo into a volume,
  let the agent run its tests in a microVM, and allow only your model API.
- **Browsing and research agents.** The pages they read can't send them
  anywhere you didn't list.
- **Multi-agent pipelines in CI.** Budgets cap the spend of every job, and the
  flight recorder is the audit trail.
- **Evaluating agents.** Record a run once, then replay it against new prompts
  or code without paying for the model again.
- **Governance on platforms that already isolate.** Run `qontain broker` as a
  sidecar in an ECS task or Kubernetes pod for attribution, allowlists,
  budgets and recording without a second sandbox.

## How it works

```mermaid
flowchart LR
    subgraph host["Your machine"]
        subgraph sa["Sandbox + microVM"]
            A["researcher"]
        end
        subgraph sb["Sandbox + microVM"]
            B["writer"]
        end
        BR{{"Egress broker<br/>attribution · allowlist · budgets · schemas"}}
        FR[("Flight recorder")]
        T["Host tools"]
    end
    NET(("Internet"))

    A -->|model + HTTP calls| BR
    A -->|"wire: findings"| BR
    BR -->|schema-checked| B
    BR -->|tool calls| T
    BR -->|every event| FR
    BR -->|allowlisted hosts only| NET
    A -.->|"direct connections: blocked"| NET
```

1. **Isolation.** On Linux each agent gets its own PID, mount, network, IPC,
   UTS, cgroup and user namespaces, cgroup limits on memory, CPU and
   processes, a deny-by-default seccomp filter, and uid 1000. With
   `isolation: microvm` it also gets its own kernel, and the VMM runs under a
   seccomp deny-list. iptables lets the sandbox reach only the broker, plus
   any hosts you open with `direct:`.
2. **The broker.** Every outbound request, tool call and message goes through
   one broker on the host. It knows which agent sent each request (by sandbox
   address, or on macOS by a per-agent socket), applies that agent's policy,
   and relays the request or refuses it with a typed error.
3. **The recorder.** Each event is appended to a per-run log under
   `~/.qontain/events/`, which `qontain events`, `qontain top`, the read-only
   dashboard and replay all read.

## Security model

| | Native sandbox (Linux) | microVM (Linux) | microVM (macOS) | Docker backend |
|---|---|---|---|---|
| Kernel | Shared with host | Own guest kernel | Own guest kernel | Shared with host |
| Namespaces, cgroup, seccomp | Yes | Yes, around the VMM | No | Docker seccomp; all capabilities dropped, no-new-privileges, pids limit |
| Direct egress | Blocked (iptables) | Blocked (iptables) | Impossible: no network device | Blocked on Linux (internal network); **not on macOS** |
| Brokered egress, tools, wires | Allowlist, budgets, recorder | Same | Same | Same |
| Host services | Only the broker | Only the broker | Unreachable | Only the broker on Linux as root; otherwise reachable |
| Published ports | `127.0.0.1` only | `127.0.0.1` only | `127.0.0.1` only | `127.0.0.1` only |

What qontain does not do:

- **The docker backend isolates less.** Agents share the host kernel. On
  Linux, qontain run as root firewalls them from host services; without
  root they can reach them. On macOS, where Docker runs in a VM, they could
  open direct connections that bypass the broker, so brokered docker agents
  are refused there unless `QONTAIN_ALLOW_DOCKER_EGRESS=1`. Use it for
  development, or where your platform already isolates containers.
- **On macOS the VMM process is not sandboxed by default.** A guest escape
  would run as your user. `QONTAIN_MACOS_SANDBOX=1` confines the VMM (no IP
  networking, no new programs, writes only to the agent's own files); it is
  opt-in until it has been verified on more Macs.
- **No secret management.** Whatever you put in an agent's environment, the
  agent can read.
- **Single node.** State, budgets and the circuit breaker are per broker
  process. See [docs/operations.md](docs/operations.md) for running it on
  ECS, Kubernetes or EC2, including `qontain broker` as a sidecar.

The broker can require a token (`QONTAIN_BROKER_TOKEN`, sent by the SDKs
as `X-Qontain-Token`; changing the circuit breaker needs the separate
operator `QONTAIN_CONTROL_TOKEN`), exposes
Prometheus metrics, and has a circuit breaker that halts all egress once the
agents it serves reach a combined spend ceiling (`max_total_cost_usd` in a
`qontain broker` config). Report vulnerabilities privately: see
[SECURITY.md](SECURITY.md).

## Compared with

| | Plain Docker | Hosted agent sandbox | Your own Firecracker setup | qontain |
|---|---|---|---|---|
| Kernel isolation | No | Yes | Yes | Yes |
| Runs on your laptop, CI or host | Yes | No: the vendor's cloud | Linux with KVM | Linux and macOS |
| Egress allowlist through a metering proxy | Build it | Varies | Build it | Built in |
| Token, cost and tool budgets | No | Varies | Build it | Built in |
| Typed agent-to-agent routes | No | Varies | Build it | Built in |
| Flight recorder and offline replay | No | Varies | Build it | Built in |

## Platform support

| Host | Native sandbox | microVM | Verified |
|------|----------------|---------|----------|
| Linux x86_64 (Intel, AMD) | yes | yes, KVM | e2e on EC2 c8i.large (nested) and c6a.metal |
| Linux arm64 (Graviton, Ampere) | yes | yes, KVM | e2e on EC2 c7g.metal |
| macOS, Apple Silicon (14+) | no | yes, Hypervisor.framework, vsock only | e2e on an Apple Silicon Mac before the latest hardening; vsock path re-verified on Linux since |
| macOS, Intel | no | no (libkrun is arm64-only on macOS) | docker backend |
| Windows | no | no | — |

## FAQ

**Do I need KVM?** For microVMs, yes on Linux. Without it, `isolation:
microvm` falls back to the namespace sandbox with a warning, and every broker
feature still applies.

**Do I have to change my agent?** No. Model SDKs are pointed at the broker
through their usual base-URL variables. The SDKs are only needed for brokered
tools and wires.

**What does the broker cost in latency?** One local hop. Streaming responses
are relayed chunk by chunk, not buffered.

**What happens when the registry is down or rate-limits me?** qontain runs the
copy of the image it already has and prints a warning.

**Is it production-ready?** It is pre-1.0. Isolation and the broker are
covered by unit tests and end-to-end suites on real KVM and Docker hosts,
but the spec format may still change. Not supported yet, and
refused with an error rather than ignored: `permissions.filesystem`,
`resources.gpu`, `replicas` above 1, compose `networks` and compose `build:`.
A read-write volume must be writable by the agent's own unprivileged uid;
qontain checks this at start and names the uid.

**Will a typo in my spec silently weaken it?** No. Unknown fields are errors,
budgets must be finite and positive, and wire schemas refuse keywords qontain
cannot enforce.

## Learn more

[Features](docs/features.md) · [Operations and environment variables](docs/operations.md) ·
[macOS](docs/macos.md) · [macOS design](docs/design/macos-microvm.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

[Apache-2.0](LICENSE)
