<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo-light.svg" alt="qontain" width="300">
  </picture>
</p>

<p align="center"><b>A runtime that runs AI agents like untrusted code.</b></p>

<p align="center">
  <a href="https://github.com/albyte-ai/qontain/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/albyte-ai/qontain/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://crates.io/crates/qontain"><img alt="crates.io" src="https://img.shields.io/crates/v/qontain"></a>
  <a href="https://pypi.org/project/qontain/"><img alt="PyPI" src="https://img.shields.io/pypi/v/qontain"></a>
  <a href="https://www.npmjs.com/package/qontain"><img alt="npm" src="https://img.shields.io/npm/v/qontain"></a>
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue"></a>
  <br>
  <a href="#platform-support"><img alt="Platforms: Linux, macOS" src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey"></a>
  <a href="#security-model"><img alt="Isolation: microVM" src="https://img.shields.io/badge/isolation-microVM-purple"></a>
  <a href="https://github.com/albyte-ai/qontain/actions/workflows/mutants.yml"><img alt="Mutation tested" src="https://img.shields.io/badge/mutation-tested-brightgreen"></a>
  <a href="SECURITY.md"><img alt="Security policy" src="https://img.shields.io/badge/security-policy-red"></a>
</p>

qontain runs each agent in its own microVM with no network: that is what a
Qontainfile gets by default (`isolation: microvm`), and what a compose agent
gets when it asks for it. The only way out is an egress broker that attributes each request to the agent that sent it,
checks it against that agent's allowlist and budget, and records it. Model
calls, tool calls and messages between agents all take that path, so what an
agent can reach, spend and say is decided by policy you wrote, not by the
text it last read.

<p align="center">
  <img src="docs/assets/demo.svg" alt="The governance demo: a tool budget, a schema-checked wire, the egress allowlist and a blocked direct connection, followed by the flight recorder" width="100%">
</p>

## Overview

An agent's next action is chosen by a model, and the model is steered by
whatever it read last: a web page, a README, a tool result. Running it with
your own permissions means trusting all of that input. qontain removes the
trust:

- **Isolation.** With `isolation: microvm` each agent boots its own guest
  kernel in a [libkrun](https://github.com/containers/libkrun) microVM (KVM
  on Linux, Hypervisor.framework on Apple Silicon). On Linux the microVM also
  runs in its own namespaces, cgroup, seccomp filter and host uid range.
  `isolation: container` shares the host kernel: the namespace sandbox, or
  Docker in a build with `--features docker`.
- **Deny-by-default networking.** There is no route to the internet, the
  host, the LAN or other agents. Listed hosts are reachable through the
  broker; published ports bind `127.0.0.1`.
- **Budgets.** Tokens, cost, tool calls and wall-clock time per agent,
  admitted or refused by the broker before a request leaves.
- **Typed routes between agents.** Agents exchange messages only along wires
  you declare, optionally checked against a JSON Schema before delivery.
- **A flight recorder.** Every egress, tool call, denial and message is
  logged per run, with what the agent sent, and a run can be replayed
  offline from its recorded model and tool responses.
- **Keys stay outside the agent.** The broker holds provider API keys and
  sets them on the way out; the agent never sees them.
- **MCP servers, per tool.** An agent's MCP client talks to the broker,
  which shows and allows only the tools you list, checks their arguments,
  counts each call against the budget and holds the server's credential
  ([docs/operations.md](docs/operations.md#mcp-servers)).
- **No changes to the agent.** Anthropic and OpenAI SDKs reach the broker
  through `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL`, which qontain sets.

qontain is a single Rust binary with no daemon: `qontain run` for one agent,
`qontain compose` for a team, and `qontain broker` as a sidecar where the
platform already isolates.

## Quick start

The demo needs no API key. It starts two agents in microVMs: `researcher`
tests each boundary around it, and `writer` receives its findings over a
typed wire.

```bash
curl -fsSL https://raw.githubusercontent.com/albyte-ai/qontain/main/install.sh | sh -s -- --microvm
qontain doctor                                                 # what this host can run, and what to fix
git clone https://github.com/albyte-ai/qontain && cd qontain
sudo examples/governance-demo/run.sh "$(command -v qontain)"   # no sudo on macOS
```

The output above is from a real run on a KVM host. Each line is decided by a
different mechanism:

| Output | Decided by |
|---|---|
| Third search denied | `budget.max_tool_calls: 2`, counted by the broker |
| Message without `confidence` rejected | The wire's JSON Schema, checked before delivery |
| `example.com` denied | The agent's `outbound:` allowlist |
| `api.anthropic.com` reached | Allowlisted, so relayed, metered and recorded |
| `1.1.1.1` blocked | The sandbox has no route except to the broker |

The demo is [one compose file](examples/governance-demo/qontain-compose.yaml)
and two short Python scripts.

### Installing

```bash
curl -fsSL https://raw.githubusercontent.com/albyte-ai/qontain/main/install.sh | sh
```

The installer downloads the release for your platform, checks it against the
release's `SHA256SUMS`, and installs `qontain` and its `qontain-guest` helper
to `~/.local/bin` without sudo. On Linux (x86_64, arm64) the default build has
the namespace sandbox; `--microvm` adds microVMs and builds libkrun, which
needs sudo and `/dev/kvm`. On macOS (Apple Silicon, macOS 14+) it installs
libkrun from Homebrew and signs qontain for the hypervisor. `qontain run` and
`qontain compose up` run as root on Linux; the agents run as an unprivileged
uid of their own.

[INSTALL.md](INSTALL.md) covers requirements, options, verifying downloads,
upgrading, uninstalling, building from source (`./install.sh --from-source`)
and troubleshooting.

## Usage

### Packaging an agent

A Qontainfile describes an agent and what it may do. `qontain init` writes one.

```yaml
name: researcher
version: "0.1.0"

runtime:
  base: python:3.12-slim     # any OCI image
  isolation: microvm         # the default; or: container (shared kernel)
  resources:
    memory: 512m
    cpus: 1.0

model: claude-sonnet-4-6

ports:
  - host: 8080               # published on 127.0.0.1 only
    container: 8080

permissions:
  network:
    outbound:                # reachable through the broker: metered and budgeted
      - api.anthropic.com
    credentials:             # held by the broker, never passed to the agent
      api.anthropic.com: {header: x-api-key, from_env: ANTHROPIC_API_KEY}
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
sudo --preserve-env=ANTHROPIC_API_KEY qontain run --file Qontainfile
qontain events                                          # what it did, and what was refused
qontain build -t researcher:0.1                         # OCI artifact: spec + code
qontain push researcher:0.1 ghcr.io/you/researcher:0.1  # any OCI registry
```

The broker reads `ANTHROPIC_API_KEY` from qontain's own environment
(`sudo` clears it, so pass it through) and sets it on requests to
`api.anthropic.com`. Inside the agent the variable holds a placeholder, so
the SDK starts as usual. Built and pulled images never carry
`credentials:`, because a shared image must not be able to send your key
to a host it chooses. Grant credentials in the Qontainfile you run with
`--file` or in a compose file. The outbound hosts and tools an image's
spec asks for are not granted on their own either: `qontain run IMAGE`
lists them and refuses until you pass `--accept-image-policy`, and a
compose service sets `outbound:` and `tools:` itself or adds
`accept_image_policy: true`.

Under sudo, qontain keeps its state in your own `~/.qontain`, so the image
you built is found and `qontain events` without sudo shows the run.

### Agent code

Existing agent code does not change. Under qontain, every call this makes is
attributed, allowlisted, metered and recorded:

```python
import anthropic

client = anthropic.Anthropic()   # ANTHROPIC_BASE_URL points at the broker
reply = client.messages.create(
    model="claude-sonnet-4-6",
    max_tokens=1024,
    messages=[{"role": "user", "content": "Summarise today's incidents"}],
)
```

For brokered tools and messages to other agents, the SDKs for
[Python](sdk/python), [TypeScript](sdk/typescript) and
[Rust](crates/qontain-sdk) map every refusal to a typed error:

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

### Running a team

A compose file declares the agents and the only routes between them. An
agent built with `qontain build` keeps its Qontainfile's isolation unless
the compose file sets `isolation:`; a plain OCI image defaults to
`container`.

```yaml
agents:
  researcher:
    image: researcher:0.1          # built with qontain build, or any OCI image
    tools: [web-search]
    outbound: [api.anthropic.com]
    budget: {max_cost_usd: 0.50, max_tool_calls: 20}
  writer:
    image: python:3.12-slim
    isolation: microvm             # default here: container (plain OCI image)
    entrypoint: /app/writer.py
    volumes: ["./agents:/app:ro", "./drafts:/out"]   # relative to this file
    ports: ["8081:8080"]           # wires deliver to the first port, signed
    healthcheck: {endpoint: /health}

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
sudo qontain compose up -f qontain-compose.yaml   # --detach to run in the background
qontain top -w 2                                  # live spend against each budget
qontain compose replay <run-id>                   # re-run offline; a request that differs is refused
qontain kill-all                                  # stop every agent on the host
```

### Typical uses

- Coding agents working on untrusted repositories: the agent runs the code's
  tests in a microVM and can reach only your model API.
- Browsing and research agents: the pages they read cannot redirect them to
  hosts you did not list.
- Multi-agent pipelines in CI: each job has hard spend limits and an audit
  log.
- Agent evaluation: record a run once, then replay it offline without calling
  the model or tools again. Strict replay (the default) answers only requests
  identical to the recorded ones and reports the first that differs, so it
  shows where changed prompts or code diverge; `--loose` re-serves the
  recorded responses in order whatever is sent.
- Governance on platforms that already isolate: `qontain broker` as a sidecar
  in an ECS task or Kubernetes pod, without a second sandbox.

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Agents run in sandboxed microVMs; their model calls, tool calls and messages to each other go through the egress broker, which attributes, admits and records them; direct connections have no route" width="100%">
</p>

**Isolation.** On Linux each agent has its own user, PID, mount, network, IPC,
UTS and cgroup namespaces, a dedicated host uid range, cgroup limits on
memory, CPU, processes and I/O, a deny-by-default seccomp filter, a read-only
image root with a private overlay, and IPv6 disabled. With `isolation:
microvm` it also has its own kernel, and the VMM is confined by seccomp (and
Landlock on Linux 5.19+). iptables lets the sandbox reach only the broker,
plus any `direct:` destinations.

**Broker.** Every outbound request, tool call and message passes through one
broker on the host. It identifies the sending agent by its sandbox address
(on macOS, by a per-agent socket), applies that agent's policy, and relays
the request or refuses it with a typed error. Redirects are returned to the
agent rather than followed, so each hop is checked again.

**Recorder.** Each decision is appended to a per-run log under
`~/.qontain/events/`, which `qontain events`, `qontain top`, the dashboard and
replay read.

## Security model

| | Native sandbox | microVM (Linux) | microVM (macOS) | Docker backend |
|---|---|---|---|---|
| Kernel | Shared | Own | Own | Shared |
| Direct egress | Blocked | Blocked | Impossible (no network device) | Blocked on Linux; not on macOS |
| Host services | Broker only | Broker only | Unreachable | Broker only, when run as root on Linux |
| Published ports | `127.0.0.1` | `127.0.0.1` | `127.0.0.1` | `127.0.0.1` |
| Allowlist, budgets, wires, recorder | Yes | Yes | Yes | Yes |
| Process confinement | Namespaces, seccomp, dedicated uid | Same, around the VMM | VMM sandbox profile | Docker seccomp, no capabilities |

Limitations:

- **The docker backend isolates less.** Agents share the host kernel, and
  without root they can reach services on the host. On macOS, where Docker
  runs in a VM, they could open direct connections, so brokered docker agents
  are refused there unless `QONTAIN_ALLOW_DOCKER_EGRESS=1`.
- **The Linux microVM column is the default network mode.**
  `QONTAIN_MICROVM_NETWORK=vsock` runs Linux microVMs the macOS way, with no
  network device. Its VMM runs in the namespace sandbox with no network at
  all and a minimal filesystem view, so it needs root. It is
  there to test the macOS model on Linux.
- **The macOS VMM sandbox is a profile, not namespaces.** It denies the
  VMM IP networking, new programs and writes outside the agent's own files,
  but it reads the host as your user does. `QONTAIN_MACOS_SANDBOX=0` turns
  it off.
- **Credentials cover HTTP headers only.** The broker holds keys for
  allowlisted API hosts. Anything passed with `-e` or `env:` is readable by
  the agent, and hosts without a configured credential get the agent's own
  headers.
- **Proxy tunnels are not metered.** Through `HTTPS_PROXY` an agent can
  send anything to an allowlisted host over TLS the broker cannot read:
  the allowlist bounds where data goes, not what. Only known LLM provider
  hosts are kept off tunnels, and only when a budget or credential would
  otherwise be bypassed.
- **Read-only volumes on macOS are enforced in the guest.** On Linux the
  host enforces `:ro`; on macOS the guest kernel does, with the agent
  running under `no_new_privs`.
- **Single node.** State, budgets and the circuit breaker are per broker
  process.

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Operations

- **Authentication.** With `QONTAIN_BROKER_TOKEN` set, the broker of
  `run`, `compose up` and `qontain broker` requires it. Agents started by
  `run` and `compose` get it as `QONTAIN_BROKER_TOKEN`, and the SDKs send it
  as `X-Qontain-Token`, leaving the agent's own `Authorization` header for
  its upstream API; a plain provider SDK must add that header itself.
- **Allowlist entries.** `host` (with its subdomains), `=host` (exactly),
  `*.host` (subdomains only), or `{host, methods, paths}` to limit a host
  to some HTTP methods and path prefixes.
- **Credentials.** `permissions.network.credentials` maps an allowlisted
  host to a header and a source (`from_env` or `from_file`). The broker
  drops whatever credentials the agent sends to that host and sets its own.
  A `from_file` key is re-read when the file changes, so it rotates without
  a restart. Events record only `credential_injected: true`.
- **Budgets fail closed.** Under a token or cost budget, a provider endpoint
  the broker cannot meter (batch APIs, file uploads) is refused with `403`
  unless listed in `permissions.network.unmetered`. Each budgeted agent may
  have at most 16 requests in flight (`budget.max_concurrent_requests`).
  `budget.requests_per_minute` and `tokens_per_minute` rate-limit it, and
  `budget.period: day|month` makes spend limits span runs.
- **Forward proxy.** Brokered agents get `HTTPS_PROXY` and `NO_PROXY`
  pointing at the broker, so pip, npm, curl and the like reach
  allowlisted hosts (port 443, or a listed `host:port`) through a CONNECT
  tunnel. A tunnel is attributed, allowlisted, capped and recorded, but
  not metered, and never reaches a private or link-local address. A known
  provider host is not tunnelled for an agent with a token or cost budget
  or a held credential for it: those calls must use the base URL.
- **Kill switches.** `qontain kill-all` stops every agent on a host. A circuit
  breaker halts all egress at a combined spend ceiling (`max_total_cost_usd`
  in a compose file or the broker config) and can be reset only with the
  operator's `QONTAIN_CONTROL_TOKEN`.
- **Observability.** Prometheus metrics on `/metrics`, JSON logs with
  `QONTAIN_LOG_FORMAT=json`, a correlation id per request, and `qontain top`.
- **Dashboard.** `qontain dashboard` serves agents, budgets, runs and the
  flight recorder read-only on loopback.
- **Failing closed.** Unknown spec fields are errors; a microVM request on a
  host without KVM is refused unless `QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1`;
  wire schemas that cannot be enforced are rejected.
- **Sidecar mode.** `qontain broker` provides attribution, allowlists,
  budgets and recording next to agents on ECS, Kubernetes or EC2.
- **Shared budgets.** Brokers serving the same agents can share one budget
  per agent and one circuit breaker through Redis (`budget_store:` in the
  broker config, `--features budget-redis`): each admits locally against a
  lease on the budget, and refuses with `503` once it has lost the store
  for longer than its 30-second lease.

Details and all environment variables: [docs/operations.md](docs/operations.md).

## Comparison

| | Plain Docker | Hosted agent sandbox | Self-built Firecracker | qontain |
|---|---|---|---|---|
| Own kernel per agent | No | Yes | Yes | Yes |
| Runs on a laptop, CI runner or host | Yes | No (vendor cloud) | Linux with KVM | Linux and macOS |
| Egress allowlist through a metering proxy | Build it | Varies | Build it | Built in |
| Token, cost and tool budgets | No | Varies | Build it | Built in |
| Typed agent-to-agent routes | No | Varies | Build it | Built in |
| Flight recorder and offline replay | No | Varies | Build it | Built in |

## Platform support

| Host | Native sandbox | microVM | Verified end to end |
|---|---|---|---|
| Linux x86_64 (Intel, AMD) | Yes | Yes (KVM) | EC2 c8i.large (nested) and c6a.metal |
| Linux arm64 (Graviton, Ampere) | Yes | Yes (KVM) | EC2 c7g.metal |
| macOS, Apple Silicon (14+) | No | Yes (Hypervisor.framework) | An Apple Silicon Mac (macOS 26), with the VMM sandbox on and off |
| macOS, Intel | No | No | Docker backend only |

## Status

qontain is pre-1.0. Isolation and the broker are covered by unit tests and by
end-to-end suites on real KVM and Docker hosts; the spec format may still
change. Not yet supported, and refused with an error rather than ignored:
`permissions.filesystem`, `resources.gpu`, `replicas` above 1, compose
`networks` and compose `build:`. A read-write volume must be writable by the
agent's unprivileged uid; qontain checks this at start and reports the uid.

## FAQ

<details>
<summary>Do I need KVM?</summary>

For microVMs on Linux, yes. Without it an `isolation: microvm` agent is
refused rather than silently downgraded; `QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1`
runs it in the namespace sandbox instead. Broker features apply either way.

</details>

<details>
<summary>Do I have to change my agent?</summary>

No. Model SDKs reach the broker through their standard base-URL variables.
The qontain SDKs are needed only for brokered tools and wires.

</details>

<details>
<summary>What latency does the broker add?</summary>

One local hop. Streaming responses are relayed chunk by chunk, not buffered.

</details>

<details>
<summary>Can a typo in a spec weaken it?</summary>

No. Unknown fields are errors, budgets must be finite and positive, and wire
schemas refuse keywords qontain cannot enforce.

</details>

<details>
<summary>What if the registry is down or rate-limits me?</summary>

qontain runs the copy of the image it already has and prints a warning. It
does not fall back on a missing tag or an invalid image.

</details>

## Documentation

[Install](INSTALL.md) · [Features](docs/features.md) · [Operations](docs/operations.md) ·
[macOS](docs/macos.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

Copyright 2026 Albin. Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), or
- MIT license ([LICENSE-MIT](LICENSE-MIT)),

at your option; see also [NOTICE](NOTICE).

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in qontain by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
