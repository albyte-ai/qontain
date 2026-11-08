# Operating qontain

qontain is a **single-node runtime + governance primitive**, not a
clustered control plane. Read this before deploying it as anything more.

**State is node-local.** All runtime state lives under `~/.qontain` on the
host running qontain. The directory is created private to its user (0700).
Which directory that is:

1. `QONTAIN_HOME`, when set, is the state directory itself (not a home that
   gets `.qontain` appended) and overrides every rule below. It must be an
   absolute path. sudo drops it unless you keep it
   (`sudo --preserve-env=QONTAIN_HOME qontain ...`).
2. Under sudo (qontain runs as root and `SUDO_UID`, or else `SUDO_USER`,
   names a real non-root user), qontain uses that user's home directory from
   the password database, whatever sudo did to `HOME`. That way
   `qontain build` as you and `sudo qontain run` see the same images, and
   `qontain ps`, `events`, `top` and `logs` run as you show the sudo runs.
   Directories and state files qontain creates there are chowned to
   `SUDO_UID`:`SUDO_GID`, so they stay readable after sudo exits. Stopping
   a sudo-started agent (`stop`, `kill-all`) still needs sudo. If `HOME` is
   set to somewhere other than root's or that user's home
   (`sudo HOME=/srv/ci qontain ...`), it was chosen on purpose and is used
   as root's own state instead; so is root's home when sudo was run by root
   or by a user with no home directory.
3. Otherwise `$HOME/.qontain`. When `HOME` is unset (root under systemd,
   cron or SSM) qontain uses the user's home directory from the password
   database, and refuses to start if there is none rather than falling back
   to a shared directory such as `/tmp`.

`~/.qontain` and every directory qontain creates in it are opened without
following symlinks: qontain refuses to start if one of them is a symlink,
is not a directory, or is owned by anyone other than the state's user or
root. The home directory above `.qontain` may itself be a symlink.

Under sudo, root reads and writes state the invoking user owns, so that user
can influence what root does with it. That is no change for someone who can
run anything with sudo. If a sudoers rule grants a user *only* qontain, point
it at a wrapper that runs qontain with `QONTAIN_HOME` set to a root-owned
directory, so root never trusts that user's files.

| Path | Contents | Written by |
|------|----------|------------|
| `~/.qontain/state.json` | Running agents (id, pid, ports, container IP) | runtime |
| `~/.qontain/usage.json` | Per-agent token/cost/tool/byte totals for the current run (reset when a live `run` or `compose up` has claimed the agent's name; a start refused because the name is taken leaves it alone) | egress broker (atomic write + advisory `flock`) |
| `~/.qontain/events/<run>.jsonl` | Flight recorder (append-only and hash-chained, newest 100 runs kept; see [Flight recorder](#flight-recorder)) | broker |
| `~/.qontain/supervisors/*.json` | Detached-supervisor registry | `compose up --detach` |
| `~/.qontain/run/<agent>/` | One directory per live agent: a vsock microVM's own root (an overlay or copy of the cached image, with the guest helper installed in it), its broker and published-port sockets, and the name claim held while it starts. Removed when the agent stops; leftovers of crashed runs are reconciled on the next start. Native agents' writable layers live under `/run/qontain/layers/<agent>` instead. | runtime |
| `~/.qontain/logs/` | `run-<agent>.log` for detached agents, `supervisor-*.log` for detached compose runs | `run -d`, `compose up -d` |
| `~/.qontain/images/`, `~/.qontain/agent-images/` | Cached base images; agent images from `qontain build`/`pull` | `run`, `build`, `pull` |

There is **no shared/replicated store and no cross-node coordination.** Two
qontain processes on different hosts do not see each other's agents, usage,
or budgets. Budgets, metering, and the aggregate circuit breaker are
enforced **per broker process**, so run one broker per trust/accounting
boundary and scope budgets to it. A compose file's top-level
`max_total_cost_usd` (like the broker config's) trips that run's breaker,
halting all egress, once its agents' recorded costs add up to it. A proposal for sharing budgets across
brokers: [design/multi-node-budgets.md](design/multi-node-budgets.md).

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
  closed to them. The process holding the agent re-checks its iptables
  chains and jumps every 2 seconds: anything removed outside qontain
  (`iptables -F`, `firewall-cmd --reload`) is logged at error and put back,
  and if it cannot be, the agent is killed rather than left unconfined. On Linux each docker-backend agent gets an internal network
  with no route out, and, when qontain runs as root, a firewall on its
  bridge that admits only the broker port; without root it can reach
  services listening on the host; on macOS they could also open direct
  outbound connections, so brokered docker agents are refused there unless
  `QONTAIN_ALLOW_DOCKER_EGRESS=1`, and then the broker governs only what is
  sent through it.
- The broker and `qontain dashboard` listen on loopback and on agent-facing
  internal addresses only.

**Images and registries:** base images are pulled once and cached under
`~/.qontain/images`. If the registry is unreachable or rate-limits the
pull (Docker Hub limits anonymous pulls), qontain runs the copy it already
has and prints `warning: <reason>; using the cached <image>` on stderr.
Native agents get the image's own environment (`PATH` and the like), with
the agent's variables taking precedence. No agent ever writes into the
cache: each gets its own writable layer or root.

`qontain build` packs the Qontainfile's directory. `.git`, `target`,
`node_modules`, `__pycache__`, `.venv` and `.env` are never packed unless a
`.qontainignore` in that directory re-includes them with `!pattern`; list
anything else to leave out in `.qontainignore` (gitignore-like syntax).
Images never carry host access: volumes, `direct` openings and
secret-looking `env` entries are stripped from the stored spec. The
outbound hosts and tools an image asks for are kept but not granted on
their own: `qontain run IMAGE` prints them with the budget and refuses
unless `--accept-image-policy` is given (`--file` runs your own
Qontainfile instead). A compose service on a qontain-built image is refused
the same way unless it sets `outbound:` and `tools:` itself (`[]` means
none; leaving one out inherits the image's) or `accept_image_policy: true`.

**Writable volumes:** native and microVM agents run as an unprivileged host
uid of their own (a per-sandbox id from `0x40000000` up, which can differ
between runs), never as you or root. A `rw` volume's host directory must
be writable by that uid: qontain does not change the ownership of your
directories, and fails the start with the uid to grant when it cannot
write. Grant it with an ACL (`setfacl -m u:<uid>:rwx <dir>`, which qontain
accepts as given), or make the directory world-writable (qontain warns:
any local user can then write it), or mount it `:ro`.

**Spec rules worth knowing:**
- `permissions.network.direct` takes IPv4 addresses and CIDRs only.
  Hostnames are refused: name-based egress belongs in `outbound`, through
  the broker.
- A hard budget (`on_exceed: stop` or `pause`) denies a request whose own
  pre-flight estimate (prompt size plus its `max_tokens`) would exceed
  what is left, before it reaches the upstream; `warn` lets it through and
  records the overrun.
- Agent names are `[a-z0-9][a-z0-9_-]{0,62}`; unknown spec fields, volume
  modes other than `ro`/`rw`, compose `build:` and `networks:` are errors.

**Upgrading docker agents:** containers qontain creates carry the
`io.qontain.managed` label, and qontain only ever removes labelled ones.
Containers left by older qontain versions have no label: a new agent with
the same name is refused until you remove the old container yourself
(`docker rm -f <name>`).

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
| `QONTAIN_BROKER_BIND` | Extra address for the `run` and compose egress broker (default `127.0.0.1`). Anything but a loopback address is refused unless `QONTAIN_BROKER_TOKEN` is set, as is a value that is not an IP address. It always also listens where agents reach it: `.0.1` of `QONTAIN_SUBNET` (`10.200.0.1` by default) on the `qontain0` interface for native and microVM agents, and the `docker0` address for docker agents. A wildcard such as `0.0.0.0` exposes it on every interface and is only for setups that need that. `qontain broker` (sidecar) takes `--bind` instead and defaults to `127.0.0.1:9900`, which every container in the same ECS task or Kubernetes pod can reach. |
| `QONTAIN_SUBNET` | The /16 native and microVM agents get their addresses from (default `10.200.0.0/16`): agent *n* gets `<a>.<b>.<n>.0/24`, and `<a>.<b>.0.1` on `qontain0` is the broker. Agents are never forwarded to anything in it. Must be a /16 that is not loopback, link-local or multicast; qontain refuses to start an agent when it overlaps a route on this host (other than the default route and qontain's own interfaces), naming the route. Set it to a range your network does not use, e.g. `172.31.0.0/16`, and use the same value for every qontain process on the host. |
| `QONTAIN_MAX_REQUEST_BYTES` | Max inbound egress request body (default 32 MB). Raise for very large vision/context requests; bounds per-request memory. |
| `QONTAIN_LOG_FORMAT` | Set to `json` for structured JSON logs (log aggregation on EC2/ECS/k8s); default is human-readable. Levels via `RUST_LOG`. |
| `QONTAIN_BROKER_TOKEN` | When set, the broker (`run`, `compose up` and `qontain broker`) requires the token on egress, channel and tool routes, sent as `X-Qontain-Token: <token>` (what the Python, TypeScript and Rust SDKs send) or `Authorization: Bearer <token>` (proxy requests: `Proxy-Authorization`, see "Forward proxy" below); `/healthz` and `/metrics` stay open. `run` and `compose` give it to their agents as `QONTAIN_BROKER_TOKEN`; a provider SDK pointed at the broker through `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL` does not send it, so add the header to its requests. A `qontain broker` sidecar's agents set the variable themselves. Unset/empty = auth off. |
| `QONTAIN_CONTROL_TOKEN` | Operator credential for `POST /control/breaker` (trip or reset the circuit breaker). Never give it to agents. Unset: the breaker cannot be changed over HTTP. |
| `QONTAIN_METRICS_AUTH` | Set to `1` to also require the bearer token on `/metrics` (it exposes fleet spend/token totals). Off by default so Prometheus scraping works; needs `QONTAIN_BROKER_TOKEN`. `/healthz` is always open. |
| `QONTAIN_EVENTS_MAX_BYTES` | Bytes one run's flight recorder log may reach before it stops recording bodies (default 256 MiB). Past it every event is still recorded, without its `*_body` fields, and one `recorder_truncated` event marks the point. |
| `QONTAIN_RECORDER_REQUIRED` | Set to `1` to fail closed when the flight recorder cannot write: a tool call or channel message whose event cannot be written gets `503` instead of its result, an egress response whose event cannot be written is cut off, and after a failed write every egress, tool and channel request is refused with `503` until the broker restarts. Off by default: a failed write is logged and the request goes ahead. |
| `QONTAIN_TOOL_<NAME>` | Host-side HTTP endpoint backing a broker tool (e.g. `QONTAIN_TOOL_WEB_SEARCH=http://127.0.0.1:9201`). |
| `QONTAIN_ALLOW_ISOLATION_DOWNGRADE` | Set to `1` to let an `isolation: microvm` agent run in the namespace sandbox when this host or build cannot run microVMs (no `krun` feature or no `/dev/kvm`). qontain warns. Without it such a start fails. |
| `QONTAIN_ALLOW_DOCKER_EGRESS` | Set to `1` to run brokered docker agents where docker cannot confine their egress (Docker Desktop on macOS). They can then bypass the broker, so its allowlist and budgets do not hold. Refused without it. |
| `QONTAIN_REGISTRY_HOST` | The only registry `QONTAIN_REGISTRY_USER`/`QONTAIN_REGISTRY_PASSWORD` are sent to (push and pull). Other registries use `~/.docker/config.json`; credential helpers are not run. |
| `QONTAIN_REGISTRY_USER`, `QONTAIN_REGISTRY_PASSWORD` | Registry credentials for `QONTAIN_REGISTRY_HOST`. |
| `QONTAIN_MICROVM_NETWORK` | Set to `vsock` on Linux to run microVMs without a network device, as on macOS. For testing the macOS model on Linux; the default (TSI) mode is the one the security model describes. |
| `QONTAIN_GUEST` | Path to the `qontain-guest` helper for vsock-only microVMs (default: next to the qontain binary). |
| `QONTAIN_MACOS_SANDBOX` | macOS: each VMM is confined with a sandbox profile; set to `0` to turn it off. |
| `QONTAIN_HOME` | The state directory, used as is instead of `~/.qontain` (including under sudo). Absolute path. See "State is node-local" above. |
| `QONTAIN_MOCK_RUNTIME=1` | Run without a real backend (used by tests). |

## Credentials

By default an agent authenticates to its LLM provider itself: whatever
`Authorization` / `x-api-key` header it sends to an allowlisted host is
forwarded unchanged. That means the agent holds the real key, and a
prompt-injected agent can leak it, or swap in an attacker's key on the same
allowlisted host and send your data into the attacker's account.

To keep keys out of agents, let the broker hold them:

```yaml
# Qontainfile
permissions:
  network:
    outbound: [api.anthropic.com, api.openai.com]
    credentials:
      api.anthropic.com: {header: x-api-key, from_env: ANTHROPIC_API_KEY}
      api.openai.com: {header: authorization, scheme: Bearer, from_env: OPENAI_API_KEY}
```

The same map goes under a compose service's `credentials:` and under an
agent of the standalone broker config (`qontain broker --config`).

- Each key is a host from `outbound` (no port; it applies on every port).
  `header` is the header to set; `scheme`, if given, is put before the
  secret (`Bearer <secret>`).
- The secret comes from `from_env` (a variable of **qontain's own**
  environment) or `from_file` (a file, read and trimmed), exactly one. It is
  read when the agent starts; if it is unset, empty or unreadable the start
  fails, naming the host and the variable or file. `compose up` and
  `qontain broker` check every agent's secrets before starting anything.
- **Rotation.** A `from_file` secret follows its file: the broker checks it
  at most once a second, on the next request to its host, and reads it
  again when it changed, so a rotated key is used without restarting the
  agent. Replace the file atomically (write a new file, then rename it over
  the old one). If the new file cannot be read, or holds no usable secret,
  the broker keeps the previous one and logs a warning naming the host. A
  `from_env` secret is read once: rotating it needs a restart.
- For a host with a credential the broker drops every credential the agent
  sends (`authorization`, `x-api-key`, `api-key`, `x-goog-api-key`,
  `proxy-authorization`, the configured header, and `key` / `api_key` query
  parameters) and sets the configured one. The upstream sees only yours.
- Hosts without a credential keep today's pass-through: the agent's own
  headers are forwarded. Configure a credential for every provider host
  whose key you do not want agents to hold.
- Agents never receive the secret: agents do not inherit qontain's
  environment, only `run -e` / compose `env:` / the spec's `env` reach
  them. qontain warns if one of those passes the same variable a credential
  reads, since the agent could then read it.
- A brokered agent gets placeholder `ANTHROPIC_API_KEY` and
  `OPENAI_API_KEY` values, so SDKs that require a key at construction
  start. An explicit `-e`, compose `env:` or spec `env` value replaces them.
- The secret is never written anywhere: specs store only the variable name
  or path, events and logs record `credential_injected: true`, and nothing
  else about it. Images built with `qontain build` (and pulled images) carry
  no `credentials` at all: a shared image could otherwise point your secret
  at a host of its choosing. Grant credentials from the Qontainfile you run
  with `--file`, a compose file, or the broker config.
- Credentials are only ever set on egress to their own host: tool
  backends and channel destinations never receive them.
- Responses are relayed to the agent unchanged. A host that reflects
  request headers back (an echo or debugging service) would show the agent
  its credential, so configure credentials only for API hosts; the flight
  recorder redacts the secret from recorded response bodies regardless.

## Forward proxy (HTTPS_PROXY)

Tools that have no base-URL variable (pip, npm, curl, language SDKs)
reach allowlisted hosts through the broker's forward-proxy mode, on the
same listeners as `/egress` (including the per-agent Unix socket and the
guest relay at `127.0.0.1:9118` of vsock microVMs, which carries bytes
unchanged). Every brokered agent, on every backend, gets `HTTPS_PROXY`,
`HTTP_PROXY`, `https_proxy` and `http_proxy` set to the broker's URL, and
`NO_PROXY`/`no_proxy` set to the broker's own host, `127.0.0.1`,
`localhost` and `::1`. A `-e`, compose `env:` or spec `env` value of the
same name replaces each one.

- **`CONNECT host:port`.** The request is attributed like `/egress` (by
  source address or per-agent socket) and checked against the same
  allowlist. A bare entry allows port 443 only; another port needs an
  explicit `host:port` entry. The broker resolves the host itself and
  connects only to public unicast addresses: a name resolving to private,
  loopback, link-local (instance metadata), CGNAT, unique-local or reserved
  addresses, or to the agent subnet, is refused (`403`, reason
  `private_address`). The tunnel goes to the address the broker checked,
  so a second DNS answer cannot redirect it.
- **Provider hosts.** A known LLM provider host (the hosts in the table
  below) is not tunnelled for an agent with a token or cost budget, or with
  a broker-held credential for that host: the broker answers `403` (reason
  `provider_not_tunnelled`) telling the client to use the base URL
  (`$QONTAIN_EGRESS/<host>`, which `ANTHROPIC_BASE_URL` and
  `OPENAI_BASE_URL` already point at), so metering and credentials cannot
  be bypassed. Without either, a provider host tunnels like any other.
- **Not metered.** The broker sees only TLS bytes. A tunnel is recorded
  as one `tunnel` event when it closes (host, port, resolved IP,
  `bytes_up`, `bytes_down`, `duration_ms`, and `end`: `closed`,
  `idle_timeout`, `max_duration` or `error`); its bytes count in the
  agent's usage as one request. Refusals are `egress_denied` events with a reason.
  Metrics: `qontain_tunnels_total`, `qontain_tunnel_denied_total`,
  `qontain_tunnel_upstream_errors_total`, `qontain_tunnel_bytes_total`.
- **Limits.** A tunnel closes after 5 minutes without traffic or after an
  hour. An agent may have `budget.max_concurrent_requests` tunnels open
  with a budget, 64 without one (`429`, reason `concurrency_limit`); a
  vsock microVM's guest relay carries at most 64 broker connections.
  Tunnels are refused while replaying a run.
- **Plain HTTP.** An absolute-form request (`GET http://host/path`) is
  handled exactly as `/egress/host/path`: allowlist, budget, metering,
  credentials and an `egress` event. It is sent upstream over HTTPS
  (port 80 becomes 443; another port is kept), so a host that serves only
  plain HTTP cannot be reached this way.
- **Authentication.** With `QONTAIN_BROKER_TOKEN` set, proxy requests need
  it too, and are answered `407` without it. Put it in the proxy URL
  (`HTTPS_PROXY=http://qontain:<token>@<broker>:<port>`, percent-encoding
  any reserved characters), which clients send as `Proxy-Authorization:
  Basic`; `Proxy-Authorization: Bearer <token>` and `X-Qontain-Token` work
  as well.

## Budgets: what is metered

A token or cost budget (`max_tokens`, `max_cost_usd`) is only as good as
the metering behind it, so for known provider hosts the broker is
fail-closed:

| Provider | Hosts | Metered | Known free | Refused under a budget |
|----------|-------|---------|------------|------------------------|
| Anthropic | `api.anthropic.com` | `POST /v1/messages`, `/v1/complete` | `POST /v1/messages/count_tokens`, `GET /v1/models…`, `GET` batch status/results and files | `/v1/messages/batches` (create, cancel), file uploads, anything else |
| OpenAI | `api.openai.com` | `POST /v1/chat/completions`, `/v1/completions`, `/v1/responses`, `/v1/embeddings` | `POST /v1/moderations`, `GET /v1/models…`, `GET` batches/files | `/v1/batches`, `/v1/files`, `/v1/uploads`, images, audio, anything else |
| Bedrock | `bedrock*.<region>.amazonaws.com` | `POST /model/{id}/invoke`, `invoke-with-response-stream`, `converse`, `converse-stream` (model from the URL) | `POST /model/{id}/count-tokens`, `GET /foundation-models…`, `GET /inference-profiles…` | `async-invoke`, model invocation (batch) jobs, agents, anything else |
| Gemini | `generativelanguage.googleapis.com` | `POST /v1*/models/{m}:generateContent`, `:streamGenerateContent`, `:embedContent`, `:batchEmbedContents`, `/v1beta/openai/…` (model from the URL) | `:countTokens`, `GET /v1*/models…` | `:batchGenerateContent`, `cachedContents`, files, anything else |
| Vertex AI | `aiplatform.googleapis.com`, `<region>-aiplatform.googleapis.com` | `…/publishers/{p}/models/{m}:generateContent`, `:streamGenerateContent`, `:rawPredict`, `:streamRawPredict`, `:predict`, `…/endpoints/openapi/chat/completions` | `:countTokens` | batch prediction jobs, anything else |
| Azure OpenAI | `*.openai.azure.com`, `*.cognitiveservices.azure.com`, `*.services.ai.azure.com` | `/openai/deployments/{d}/chat/completions`, `/completions`, `/embeddings`, `/responses`; `/openai/v1/…`; `/models/chat/completions` | `GET /openai/models…`, `GET /openai/deployments` | `/openai/batches`, `/openai/files`, anything else |

- A metered request is admitted on a pessimistic estimate (body size plus
  its output limit: `max_tokens`, `max_completion_tokens`,
  `max_output_tokens`, `inferenceConfig.maxTokens` or
  `generationConfig.maxOutputTokens`, else 4096), priced at the model named
  in the URL or body (unknown models and Azure deployment names at the
  highest known rate). It is charged what the response reports: `usage`
  (Anthropic, OpenAI, Bedrock Converse, Anthropic-on-Bedrock, Azure),
  `usageMetadata` (Gemini, Vertex), in JSON bodies, SSE streams, Gemini's
  JSON-array streams and Bedrock's binary event streams where the usage is
  plain JSON. A successful (or cut-off) response whose usage cannot be read
  is charged its estimate (`metering: failed` in the flight recorder), on
  every metered endpoint: Bedrock's `invoke-with-response-stream` hides
  usage in base64 frames and is always charged this way.
- A request to a known provider host that is neither metered nor known to
  be free is refused under a token or cost budget with `403` ("unmetered
  endpoint under a budget") and recorded as `egress_denied` with reason
  `unmetered_endpoint`, whatever `on_exceed` says. Paths with empty, `.` or
  `..` segments never match a listed endpoint. Batch APIs are refused this
  way by default: a batch carries any number of generations the broker
  never sees the results of.
- To call such an endpoint anyway, allow it explicitly with
  `permissions.network.unmetered: [host/path-prefix]` (compose
  `unmetered:`, broker config `unmetered:`), e.g.
  `[api.anthropic.com/v1/messages/batches]`. The prefix matches whole path
  segments. **Its spend is not counted against the budget**: the budget no
  longer bounds what the agent can spend there. Images cannot grant it.
- Each budgeted agent may have at most `budget.max_concurrent_requests`
  egress requests in flight (default 16); more are refused with `429`
  (reason `concurrency_limit`). Requests are admitted on their estimates, so
  this bounds how far a burst can overshoot when actual usage exceeds them.
- A request's reservation is refreshed while its response is still being
  relayed, so a long stream keeps counting against the budget until it is
  metered; only a reservation nobody refreshes (its request died) expires
  after the TTL.
- Hosts that are not known providers keep the generic treatment: a
  response that reports usage is charged, a request body naming a `model`
  is charged its estimate when the response reports none, and anything else
  is free. Budgets still count tool calls and duration for every agent.

## Flight recorder

Each run's log is one JSON object per line. Every event carries `seq`, and
`prev_hash`, the SHA-256 of the line before it (all zeros for the first), so
`qontain events --verify <run>` can show a line that was edited, removed or
reordered, or a line that is not an event; it exits non-zero when the chain
is broken. It cannot show events cut off the end of the log, or a log
rewritten as a whole by someone who can write `~/.qontain`: the chain makes
tampering evident, it does not prevent it. Logs written before the chain
existed verify as unchained.

What an event keeps of the traffic is set per agent with `record:` (a
Qontainfile's top level, a compose service, an agent of the standalone
broker config):

- `full` (the default): egress events carry the query string without
  API-key parameters (`key`, `api_key`, `api-key`), the SHA-256 of the
  whole request body (`request_sha256`), its first 256 KiB
  (`request_body`, `request_truncated`) and of the response
  (`response_body`, `response_truncated`), with a broker-held credential
  redacted from both bodies. Tool events carry the arguments
  (`request_*`) and the result (`response_*`); channel events carry the
  message (`message_*`).
- `metadata`: the same events, query and hashes, without any `*_body`
  field. Such a run cannot be replayed.

An image's own `record:` is ignored, as are its credentials: only the
Qontainfile you run with `--file`, the compose file or the broker config
sets it. `qontain events` prints one compact line per event; `--json` shows
every field. The dashboard never shows bodies.

## Replay

`qontain compose replay <run-id>` starts the compose file's agents against
a broker that answers egress and tool calls from the run's recording. It
never contacts an upstream or a tool backend, reads no credentials and
spends no budget. Wires between agents are delivered live.

- **Strict** (the default): a request is answered with a recorded response
  to the same agent, method, host and path (or tool), with the same query
  string (API-key parameters removed) and the same request body by
  SHA-256, in recorded order among identical requests. Anything else gets
  `409` (`ReplayDivergence` in the SDKs) with `detail.differed`:
  `request_body`, `query`, `no_recording` (nothing recorded, or nothing
  left, for that target) or `unhashed_recording` (recorded before request
  hashes existed), and a `replay_divergence` event naming the request and
  what was expected. Strict replay detects divergence; it does not
  generate new answers for changed requests.
- **Loose** (`--loose`): each target's recorded responses are served in
  order whatever was sent; when they run out the request gets `410`. This
  is the only mode for recordings without request hashes.

A response the recorder kept only in part (over 256 KiB) is refused with
`409`, and runs recorded with `record: metadata`, or past the byte cap,
have no bodies to replay.

## Wires

A wire delivers to the first port its destination publishes, on
`127.0.0.1`: every backend needs a `ports:` mapping on a wire's target, and
a wire to an agent without one is refused at start. Delivering to the
agent's sandbox address instead is not implemented yet.

Any local process can connect to that port, so the sender header alone
proves nothing. Every delivery is signed:

- For each run, qontain generates a random key per receiving agent and
  passes it to that agent alone as `QONTAIN_WIRE_KEY`. Senders never get
  it; it is not written to events, logs or state files. `QONTAIN_WIRE_KEY`
  in a compose `env:` or a spec's `env` is an error.
- The broker sends `x-qontain-source-agent`, `x-qontain-channel`,
  `x-qontain-timestamp` (unix seconds), `x-qontain-delivery` (a random id)
  and `x-qontain-signature: v1=<hex>`, the HMAC-SHA256 under the key of
  `qontain-wire-v1`, the method, the path, the sender, the channel, the
  timestamp, the delivery id and the hex SHA-256 of the body, joined with
  `\n`.
- The Python, TypeScript and Rust SDKs check the signature in constant
  time, refuse a timestamp more than 300 seconds off, a delivery id they
  have seen, and a repeated signed header, and answer 401 before the
  channel handler runs. Without `QONTAIN_WIRE_KEY` they refuse every
  delivery. An agent that does not use an SDK must do the same checks
  itself, or it can be sent forged messages.
- Plain request routes on the same port (`route`, `handler`) are not
  signed: anything that can reach the port can call them.

The standalone broker does not start agents, so each wire in its config
names where its key comes from, and the operator gives the destination the
same value as `QONTAIN_WIRE_KEY`:

```yaml
wires:
  - from: researcher.findings
    to: writer
    to_addr: 10.0.0.6:8080
    key: {from_env: WRITER_WIRE_KEY}   # or {from_file: /run/secrets/writer-wire-key}; 32+ characters
```

Wires to the same agent must use the same key source.
