<h1 align="center">qontain</h1>

<p align="center">
  <b>Run AI agents like untrusted code.</b><br>
  Every agent gets its own microVM and a deny-by-default network. One broker
  sees, meters and can refuse every model call, tool call and message it makes.
</p>

<p align="center">
  <a href="https://github.com/albyte-ai/qontain/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/albyte-ai/qontain/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <img alt="Linux and macOS" src="https://img.shields.io/badge/runs%20on-Linux%20%7C%20macOS-lightgrey">
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-orange">
</p>

---

An agent is a program whose next action is decided by a model, and whatever
text the model read last. Running it with your shell's permissions means
trusting every web page, file and tool result it will ever see.

qontain treats agents the way a careful host treats untrusted code:

- **Its own kernel.** Each agent boots in a lightweight microVM
  ([libkrun](https://github.com/containers/libkrun): KVM on Linux,
  Hypervisor.framework on Apple Silicon), inside a namespace, cgroup and
  seccomp sandbox on Linux.
- **No network by default.** The only way out is the broker: hosts you
  list are reachable through it, and everything else, including your
  machine's own services, is not.
- **Budgets enforced outside the agent.** Tokens, dollars, tool calls and
  wall-clock time are admitted or refused by the broker, so a looping agent
  cannot spend past its limit.
- **Typed wires between agents.** Agents in a topology talk only along the
  routes you declare, and each route can carry a JSON Schema the broker
  checks.
- **A flight recorder.** Every model call, tool call, denial and message is
  logged per run, and a run can be replayed offline against its recorded
  responses.

It is one Rust binary with no daemon. Agents keep using their normal model
SDKs: qontain points `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` at the
broker.

## See it in 30 seconds

No API key is needed. The demo starts two agents in microVMs. The
`researcher` tests every boundary qontain draws around it, and the `writer`
receives its findings over a typed wire.

```bash
git clone https://github.com/albyte-ai/qontain && cd qontain
./install.sh
sudo examples/governance-demo/run.sh "$(command -v qontain)"   # no sudo on macOS
```

This is the real output from a KVM host:

```text
Starting 2 agents...
  Flight recorder: run-24ed04cb
  Egress broker on :41165
  Starting writer ...
  Waiting for writer to become healthy ...
  writer started
  Starting researcher ...
  researcher started
  Budget monitor running

All agents running. Press Ctrl+C to stop.
[researcher] search 'microvms'                            ok, 3 hits
[researcher] search 'egress control'                      ok, 3 hits
[researcher] search 'agent budgets'                       DENIED: tool budget used up
[writer]     got findings from researcher: {'topic': 'microvms', 'confidence': 0.92}
[researcher] send findings to writer                      delivered
[researcher] send findings without confidence             REJECTED: breaks the wire schema
[researcher] example.com through the broker               DENIED (403): not on the allowlist
[researcher] api.anthropic.com through the broker         reached (401: no API key, as expected)
[researcher] 1.1.1.1:443 directly                         BLOCKED: no route out of the sandbox
[researcher] done

--- flight recorder: qontain events run-24ed04cb
Run: run-24ed04cb (7 events)
SEQ    T+         KIND             AGENT              DETAIL
0      0.000s     tool_call        researcher         search -> ok
1      0.003s     tool_call        researcher         search -> ok
2      0.004s     tool_call        researcher         search -> denied_budget
3      0.007s     channel_message  researcher         findings -> writer (41 bytes)
4      0.008s     channel_message  researcher         findings -> writer REJECTED by schema: ["$: missing required property 'confidence'"]
5      0.009s     egress_denied    researcher         example.com (not_in_allowlist)
6      0.089s     egress           researcher         api.anthropic.com [401] tokens=0+0 cost=$0.0
```

Each line is a different mechanism doing its job:

| Line | What stopped or allowed it |
|---|---|
| Third search denied | `budget.max_tool_calls: 2`, counted by the broker |
| Message without `confidence` rejected | The wire's JSON Schema, checked before delivery |
| `example.com` denied | The agent's `outbound:` allowlist |
| `api.anthropic.com` reached | Allowlisted, so relayed, metered and recorded |
| `1.1.1.1` blocked | The sandbox has no route except to the broker |

The whole demo is [one compose file](examples/governance-demo/qontain-compose.yaml)
and two short Python scripts.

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

1. **Isolation.** On Linux each agent runs in its own PID, mount, network,
   IPC, UTS, cgroup and user namespaces, with memory, CPU and process limits
   in a cgroup, a deny-by-default seccomp filter, and uid 1000. With
   `isolation: microvm` the agent also gets its own kernel, and the VMM
   itself runs under a seccomp deny-list. iptables lets the sandbox reach
   only the broker, plus any hosts you open with `direct:`.
2. **The broker.** Every outbound request, tool call and agent-to-agent
   message goes through one broker on the host. It knows which agent sent
   each request (by sandbox address, or on macOS by a per-agent socket),
   applies that agent's policy, and either relays the request or refuses it
   with a typed error.
3. **The recorder.** Each event is appended to a per-run log under
   `~/.qontain/events/`. `qontain events` shows a run, `qontain top` shows
   live spend against budgets, and `qontain compose replay <run>` re-runs a
   topology against the recorded model responses with no network.

## Install

```bash
git clone https://github.com/albyte-ai/qontain && cd qontain
./install.sh               # with microVM support
./install.sh --no-microvm  # Linux: native sandbox only; macOS: docker backend
```

`install.sh` builds qontain and its `qontain-guest` helper and installs both
to `~/.local/bin`. Set `PREFIX=/usr/local` to install system-wide.

- **Linux** (Amazon Linux 2023, Fedora, Debian, Ubuntu; x86_64 or arm64): it
  builds libkrun 1.19.7 with libkrunfw 5.6.2, which needs sudo. microVMs need
  `/dev/kvm`: bare metal, or nested virtualization such as EC2 C8i, M8i and
  R8i. Running agents needs root, for cgroups, namespaces and iptables.
- **macOS** (Apple Silicon, macOS 14+): it installs libkrun from the
  [`slp/krun`](https://github.com/slp/homebrew-krun) Homebrew tap and signs
  qontain with the hypervisor entitlement. No root is needed. See
  [docs/macos.md](docs/macos.md).

You need a Rust toolchain ([rustup](https://rustup.rs)). qontain is not
published to crates.io yet.

## Write an agent

A Qontainfile packages an agent and declares its sandbox:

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
    direct: []               # IPv4 addresses/CIDRs opened in the firewall for non-HTTP needs; not metered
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
qontain build -t researcher:0.1      # an OCI artifact: spec + build context
sudo qontain run researcher:0.1      # -d to detach, -p host:container
qontain push researcher:0.1 ghcr.io/you/researcher:0.1   # any OCI registry
```

`qontain run` starts a broker for the agent, so budgets, brokered tools and
the flight recorder apply to a single agent just as they do in a topology.
`--budget-tokens` and `--budget-cost` override the Qontainfile.

Agent code keeps its model SDK; its base URLs already point at the broker.
For tools, wires and typed refusals there are small SDKs for
[Python](sdk/python) and [TypeScript](sdk/typescript), both with no
dependencies, and for [Rust](crates/qontain-sdk):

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

## Multi-agent topologies

A compose agent's `image:` is either an image built with `qontain build`,
which brings its own spec and code, or any OCI image with your code mounted
in:

```yaml
agents:
  researcher:
    image: python:3.12-slim
    isolation: microvm             # compose default: container
    entrypoint: /app/researcher.py
    volumes: ["./agents:/app:ro"]  # relative to this file
    tools: [web-search]
    outbound: [api.anthropic.com]
    budget: {max_cost_usd: 0.50, max_tool_calls: 20}
  writer:
    image: python:3.12-slim
    isolation: microvm
    entrypoint: /app/writer.py
    volumes: ["./agents:/app:ro", "./drafts:/out"]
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

## Platform support

| Host | Native sandbox | microVM | Verified |
|------|----------------|---------|----------|
| Linux x86_64 (Intel, AMD) | yes | yes, KVM | e2e on EC2 c8i.large (nested) and c6a.metal |
| Linux arm64 (Graviton, Ampere) | yes | yes, KVM | e2e on EC2 c7g.metal |
| macOS, Apple Silicon (14+) | no | yes, Hypervisor.framework, vsock only | e2e on an Apple Silicon Mac |
| macOS, Intel | no | no (libkrun is arm64-only on macOS) | docker backend |
| Windows | no | no | — |

The end-to-end suites are [`scripts/microvm-e2e.sh`](scripts/microvm-e2e.sh),
[`scripts/broker-e2e.sh`](scripts/broker-e2e.sh) and
[`scripts/macos-e2e.sh`](scripts/macos-e2e.sh).
[`infra/testbed`](infra/testbed) is a CDK app for a locked-down KVM host to
run them on: private subnet, SSM-only access, no inbound rules.

## CLI

```
qontain init       Create a Qontainfile             qontain events     Flight recorder for a run
qontain build      Build an agent image             qontain top        Live usage against budgets
qontain push/pull  Share images via OCI registries  qontain logs       Agent output
qontain images     List local images                qontain inspect    Traffic, tokens, tool calls
qontain run        Run an agent                     qontain broker     Standalone broker (sidecar)
qontain compose    up / down / status / replay      qontain dashboard  Read-only web UI on 127.0.0.1
qontain ps         List running agents              qontain kill-all   Stop everything on this host
qontain stop       Stop an agent
```

## Status

qontain is pre-1.0. The isolation and broker paths are covered by more than
370 tests and the end-to-end suites above, but the spec format may still
change. Known gaps:

- Not supported yet, and refused with an error rather than ignored:
  `permissions.filesystem`, `resources.gpu`, `replicas` above 1, compose
  `networks` and compose `build:`. Mount what an agent should see with
  `volumes:`; build images with `qontain build`.
- A read-write volume must be writable by the agent's own unprivileged
  uid; qontain checks this at start and names the uid, but does not grant
  it for you. See [docs/operations.md](docs/operations.md).

More detail: [features](docs/features.md) ·
[operations and environment variables](docs/operations.md) ·
[macOS](docs/macos.md) · [macOS design](docs/design/macos-microvm.md) ·
[contributing](CONTRIBUTING.md)

## License

[Apache-2.0](LICENSE)
