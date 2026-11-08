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

<table>
<tr>
<td width="33%" valign="top">

### A kernel per agent
Agents boot in [libkrun](https://github.com/containers/libkrun) microVMs:
KVM on Linux, Hypervisor.framework on Apple Silicon. On Linux the microVM
itself sits inside namespaces, a cgroup, seccomp and its own host uid range.

</td>
<td width="33%" valign="top">

### No network by default
No route to the internet, your LAN, other agents or your machine. Hosts you
list are reached through the broker. Published ports bind `127.0.0.1` only.

</td>
<td width="33%" valign="top">

### Budgets that hold
Tokens, dollars, tool calls and wall-clock time, enforced by the broker
before each request leaves. A looping agent gets a `429`, not your card.

</td>
</tr>
<tr>
<td valign="top">

### Typed agent-to-agent wires
Agents talk only along routes you declare. Each route can carry a JSON
Schema; anything that breaks it is refused before delivery.

</td>
<td valign="top">

### A flight recorder
Every model call, tool call, denial and message, per run, on disk. Replay a
whole topology offline against the recorded responses.

</td>
<td valign="top">

### Your agent, unchanged
Anthropic and OpenAI SDKs just work: qontain points `ANTHROPIC_BASE_URL` and
`OPENAI_BASE_URL` at the broker. One Rust binary, no daemon.

</td>
</tr>
</table>

## Get started

**1 · Install** (Linux x86_64/arm64 or Apple Silicon; needs [Rust](https://rustup.rs))

```bash
git clone https://github.com/albyte-ai/qontain && cd qontain && ./install.sh
```

**2 · Describe your agent.** `qontain init` writes a Qontainfile next to your
code. The parts that matter:

```yaml
name: researcher
version: "0.1.0"
runtime:
  base: python:3.12-slim      # any OCI image
  isolation: microvm          # its own kernel
model: claude-sonnet-4-6
permissions:
  network:
    outbound: [api.anthropic.com]   # reachable through the broker; nothing else is
budget:
  max_cost_usd: 1.00
  max_tool_calls: 50
  max_duration_secs: 3600
entrypoint: agent.py
```

**3 · Run it.**

```bash
qontain build -t researcher:0.1
sudo qontain run researcher:0.1 -e ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY"
qontain events                     # what it did, and what was refused
```

<details>
<summary><b>Install details</b>: requirements per platform, no-microVM builds</summary>

`install.sh` builds qontain and its `qontain-guest` helper and installs both to
`~/.local/bin` (`PREFIX=/usr/local` for system-wide). `--no-microvm` builds the
namespace sandbox only on Linux, or the docker backend on macOS.

- **Linux** (Amazon Linux 2023, Fedora, Debian, Ubuntu): builds libkrun 1.19.7
  with libkrunfw 5.6.2, which needs sudo. microVMs need `/dev/kvm`: bare metal,
  or nested virtualization such as EC2 C8i, M8i and R8i. Agents run as root,
  for cgroups, namespaces and iptables.
- **macOS** (Apple Silicon, macOS 14+): installs libkrun from the
  [`slp/krun`](https://github.com/slp/homebrew-krun) Homebrew tap and signs
  qontain with the hypervisor entitlement. No root needed. See
  [docs/macos.md](docs/macos.md).

</details>

## Bring your own agent

Nothing in your agent changes. This is ordinary Anthropic SDK code, and under
qontain every call it makes is attributed, allowlisted, metered and recorded:

```python
import anthropic

client = anthropic.Anthropic()   # ANTHROPIC_BASE_URL already points at the broker
reply = client.messages.create(
    model="claude-sonnet-4-6",
    max_tokens=1024,
    messages=[{"role": "user", "content": "Summarise today's incidents"}],
)
```

When you want brokered tools or messages to other agents, the small SDKs for
[Python](sdk/python), [TypeScript](sdk/typescript) and
[Rust](crates/qontain-sdk) turn every refusal into a typed error:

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

## Teams of agents

```text
 researcher ──── findings {topic, confidence} ────▶ writer
     │                    schema-checked              │
     └── api.anthropic.com, web-search                └── drafts volume
```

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

wires:                             # the only agent-to-agent routes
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
sudo qontain compose up -f qontain-compose.yaml   # --detach to background it
qontain top                                       # live spend against every budget
qontain compose replay <run-id>                   # the same run, offline, for free
```

## Where it fits

<table>
<tr>
<td width="50%" valign="top">

**Coding agents on code you didn't write.** Mount the repo, let the agent
run its tests in a microVM, and allow only your model API. A malicious
`postinstall` script has nowhere to send your keys.

</td>
<td width="50%" valign="top">

**Browsing and research agents.** The pages they read can tell them anything;
they can still reach only the hosts you listed, and every attempt is logged.

</td>
</tr>
<tr>
<td valign="top">

**Multi-agent pipelines in CI.** Each job gets hard spend limits and a flight
recorder, so a bad prompt costs cents and leaves an audit trail.

</td>
<td valign="top">

**Evaluating agents.** Record a run once, then replay it against new prompts
or code without paying for the model again.

</td>
</tr>
<tr>
<td colspan="2" valign="top">

**Governance on platforms that already isolate.** Run `qontain broker` as a
sidecar in an ECS task or Kubernetes pod for attribution, allowlists, budgets
and recording, without a second sandbox.

</td>
</tr>
</table>

## How it works

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Agents run in sandboxed microVMs; their model calls, tool calls and messages to each other go through the egress broker, which attributes, admits and records them; direct connections have no route" width="100%">
</p>

- **Isolation.** On Linux each agent gets its own user, PID, mount, network,
  IPC, UTS and cgroup namespaces, a dedicated host uid range, cgroup limits, a
  deny-by-default seccomp filter, a read-only image root with a private
  overlay, and no IPv6. With `isolation: microvm` it also gets its own kernel,
  and the VMM is confined by seccomp (and Landlock on Linux 5.19+).
- **The broker.** Every outbound request, tool call and message goes through
  one broker on the host. It knows which agent sent each request, applies that
  agent's policy, and relays it or refuses it with a typed error.
- **The recorder.** Every decision is appended to a per-run log that
  `qontain events`, `qontain top`, the dashboard and replay all read.

## Security model

| Guarantee | Native sandbox | microVM, Linux | microVM, macOS | Docker backend |
|---|:---:|:---:|:---:|:---:|
| Own kernel | – | ✅ | ✅ | – |
| No direct egress | ✅ | ✅ | ✅ no network device | ✅ Linux · ⚠️ macOS |
| Host services unreachable | ✅ | ✅ | ✅ | ✅ as root on Linux |
| Published ports on `127.0.0.1` only | ✅ | ✅ | ✅ | ✅ |
| Allowlist, budgets, wires, recorder | ✅ | ✅ | ✅ | ✅ |
| Namespaces, seccomp, dedicated uid | ✅ | ✅ around the VMM | VMM sandbox, opt-in | Docker seccomp, no capabilities |

<details>
<summary><b>What qontain does not do</b></summary>

- **The docker backend isolates less.** Agents share the host kernel. Without
  root, they can reach services on the host. On macOS, where Docker runs in a
  VM, they could open direct connections, so brokered docker agents are refused
  there unless `QONTAIN_ALLOW_DOCKER_EGRESS=1`. Use it for development, or where
  your platform already isolates containers.
- **On macOS the VMM is not sandboxed by default.** `QONTAIN_MACOS_SANDBOX=1`
  confines it (no IP networking, no new programs, writes only to the agent's own
  files); opt-in until it has been verified on more Macs.
- **No secret management.** Whatever you put in an agent's environment, the
  agent can read.
- **Single node.** State, budgets and the circuit breaker are per broker
  process. See [operations](docs/operations.md) for ECS, Kubernetes and EC2.

Found a hole? Report it privately: [SECURITY.md](SECURITY.md).

</details>

## Run it in production

<table>
<tr>
<td width="33%" valign="top">

**Authenticated broker**<br>
`QONTAIN_BROKER_TOKEN`, sent by the SDKs as `X-Qontain-Token`, so your agents'
own `Authorization` headers pass through untouched.

</td>
<td width="33%" valign="top">

**Kill switches**<br>
`qontain kill-all` stops every agent on a host. A circuit breaker halts all
egress at a fleet spend ceiling; only the operator's `QONTAIN_CONTROL_TOKEN`
can reset it.

</td>
<td width="33%" valign="top">

**Observability**<br>
Prometheus metrics on `/metrics`, JSON logs with `QONTAIN_LOG_FORMAT=json`,
per-request correlation ids, and `qontain top` for live spend.

</td>
</tr>
<tr>
<td valign="top">

**Dashboard**<br>
`qontain dashboard`: agents, budgets, runs and the flight recorder, read-only,
on loopback, with a strict CSP.

</td>
<td valign="top">

**Fails closed**<br>
Unknown spec fields are errors. A microVM request on a host without KVM is
refused unless you opt in to the downgrade. Unenforceable schemas are rejected.

</td>
<td valign="top">

**Sidecar mode**<br>
`qontain broker` gives you attribution, allowlists, budgets and recording next
to agents on ECS, Kubernetes or EC2.

</td>
</tr>
</table>

## Compared with

| | Plain Docker | Hosted agent sandbox | DIY Firecracker | **qontain** |
|---|:---:|:---:|:---:|:---:|
| Own kernel per agent | – | ✅ | ✅ | ✅ |
| Runs on your laptop, CI or host | ✅ | – vendor cloud | Linux + KVM | ✅ Linux and macOS |
| Egress allowlist through a metering proxy | build it | varies | build it | ✅ |
| Token, cost and tool budgets | – | varies | build it | ✅ |
| Typed agent-to-agent routes | – | varies | build it | ✅ |
| Flight recorder and offline replay | – | varies | build it | ✅ |

## Platform support

| Host | Native sandbox | microVM | Verified end to end |
|---|:---:|:---:|---|
| Linux x86_64 (Intel, AMD) | ✅ | ✅ KVM | EC2 c8i.large (nested) and c6a.metal |
| Linux arm64 (Graviton, Ampere) | ✅ | ✅ KVM | EC2 c7g.metal |
| macOS, Apple Silicon (14+) | – | ✅ Hypervisor.framework | An Apple Silicon Mac, before the latest hardening; the same vsock path re-verified on Linux since |
| macOS, Intel | – | – | docker backend only |

## FAQ

<details>
<summary><b>Do I need KVM?</b></summary>

For microVMs, yes on Linux. Without it, an `isolation: microvm` agent is
refused rather than quietly downgraded; set
`QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1` to run it in the namespace sandbox
instead. Every broker feature applies either way.

</details>

<details>
<summary><b>Do I have to change my agent?</b></summary>

No. Model SDKs reach the broker through their usual base-URL variables. The
qontain SDKs are only needed for brokered tools and wires.

</details>

<details>
<summary><b>What does the broker cost in latency?</b></summary>

One local hop. Streaming responses are relayed chunk by chunk, not buffered.

</details>

<details>
<summary><b>Will a typo in my spec silently weaken it?</b></summary>

No. Unknown fields are errors, budgets must be finite and positive, and wire
schemas refuse keywords qontain cannot enforce.

</details>

<details>
<summary><b>What happens when the registry is down or rate-limits me?</b></summary>

qontain runs the copy of the image it already has and prints a warning. It
does not fall back on a missing tag or an invalid image.

</details>

<details>
<summary><b>Is it production-ready?</b></summary>

It is pre-1.0. Isolation and the broker are covered by unit tests and
end-to-end suites on real KVM and Docker hosts, but the spec format may still
change. Not supported yet, and refused with an error rather than ignored:
`permissions.filesystem`, `resources.gpu`, `replicas` above 1, compose
`networks` and compose `build:`. A read-write volume must be writable by the
agent's own unprivileged uid; qontain checks this at start and names the uid.

</details>

---

<p align="center">
  <a href="docs/features.md">Features</a> ·
  <a href="docs/operations.md">Operations</a> ·
  <a href="docs/macos.md">macOS</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="LICENSE">Apache-2.0</a>
</p>
