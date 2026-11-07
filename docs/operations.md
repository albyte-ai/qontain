# Operating qontain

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
  closed to them. On Linux each docker-backend agent gets an internal network
  with no route out, and, when qontain runs as root, a firewall on its
  bridge that admits only the broker port; without root it can reach
  services listening on the host; on macOS they can also open direct outbound
  connections, and the broker governs only what is sent through it.
- The broker and `qontain dashboard` listen on loopback and on agent-facing
  internal addresses only.

**Images and registries:** base images are pulled once and cached under
`~/.qontain/images`. If the registry is unreachable or rate-limits the
pull (Docker Hub limits anonymous pulls), qontain runs the copy it already
has and prints a warning. Native agents get the image's own environment
(`PATH` and the like), with the agent's variables taking precedence.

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

## Environment variables

| Variable | Effect |
|----------|--------|
| `QONTAIN_BROKER_BIND` | Extra address for the compose egress broker (default `127.0.0.1`). It always also listens where agents reach it: `10.200.0.1` on the `qontain0` interface for native and microVM agents, and the `docker0` address for docker agents. A wildcard such as `0.0.0.0` exposes it on every interface and is only for setups that need that. `qontain broker` (sidecar) takes `--bind` instead and defaults to `127.0.0.1:9900`, which every container in the same ECS task or Kubernetes pod can reach. |
| `QONTAIN_MAX_REQUEST_BYTES` | Max inbound egress request body (default 32 MB). Raise for very large vision/context requests; bounds per-request memory. |
| `QONTAIN_LOG_FORMAT` | Set to `json` for structured JSON logs (log aggregation on EC2/ECS/k8s); default is human-readable. Levels via `RUST_LOG`. |
| `QONTAIN_BROKER_TOKEN` | When set, the broker requires `Authorization: Bearer <token>` on egress/channel/tool/control routes (health/metrics stay open). Unset/empty = auth off. |
| `QONTAIN_CONTROL_TOKEN` | Operator credential for `POST /control/breaker` (trip or reset the circuit breaker). Never give it to agents. Unset: the breaker cannot be changed over HTTP. |
| `QONTAIN_METRICS_AUTH` | Set to `1` to also require the bearer token on `/metrics` (it exposes fleet spend/token totals). Off by default so Prometheus scraping works; needs `QONTAIN_BROKER_TOKEN`. `/healthz` is always open. |
| `QONTAIN_TOOL_<NAME>` | Host-side HTTP endpoint backing a broker tool (e.g. `QONTAIN_TOOL_WEB_SEARCH=http://127.0.0.1:9201`). |
| `QONTAIN_MICROVM_NETWORK` | Set to `vsock` on Linux to run microVMs without a network device, as on macOS. |
| `QONTAIN_GUEST` | Path to the `qontain-guest` helper for vsock-only microVMs (default: next to the qontain binary). |
| `QONTAIN_MACOS_SANDBOX` | Set to `1` on macOS to confine each VMM with a sandbox profile. Opt-in. |
| `QONTAIN_MOCK_RUNTIME=1` | Run without a real backend (used by tests). |
