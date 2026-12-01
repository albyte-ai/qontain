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
| `~/.qontain/usage.json` | Per-agent token/cost/tool/byte totals for the current run (reset when a live `run` or `compose up` has claimed the agent's name; a start refused because the name is taken leaves it alone), and per-agent totals for the current UTC day and month for budgets with a `period` (not reset) | egress broker (atomic write + advisory `flock`) |
| `~/.qontain/events/<run>.jsonl` | Flight recorder (append-only and hash-chained, newest 100 runs kept; see [Flight recorder](#flight-recorder)) | broker |
| `~/.qontain/supervisors/*.json` | Detached-supervisor registry | `compose up --detach` |
| `~/.qontain/run/<agent>/` | One directory per live agent: a vsock microVM's own root (an overlay or copy of the cached image, with the guest helper installed in it), its broker and published-port sockets, and the name claim held while it starts. Removed when the agent stops; leftovers of crashed runs are reconciled on the next start. Native agents' writable layers live under `/run/qontain/layers/<agent>` instead. | runtime |
| `~/.qontain/logs/` | `run-<agent>.log` for detached agents, `supervisor-*.log` for detached compose runs | `run -d`, `compose up -d` |
| `~/.qontain/images/`, `~/.qontain/agent-images/` | Cached base images; agent images from `qontain build`/`pull` | `run`, `build`, `pull` |

By default there is **no shared/replicated store and no cross-node
coordination.** Two qontain processes on different hosts do not see each
other's agents, usage, or budgets. Budgets, metering, and the aggregate
circuit breaker are enforced **per broker process**, so run one broker per
trust/accounting boundary and scope budgets to it. Standalone brokers that
serve the same agents can share their budgets and breaker through Redis
instead: see [Shared budgets](#shared-budgets-several-brokers).

**Aggregate cost ceiling.** A compose file's top-level `max_total_cost_usd`
(like the broker config's) is enforced at admission, as a budget is: an
egress request is sent only if the run's recorded cost across all its
agents, the estimates of every request still in flight, and its own
estimate stay within the ceiling. The request that would pass it trips the
breaker (logged once), is refused with `503` ("broker circuit breaker
tripped") and recorded as `egress_denied` with reason `cost_ceiling`; from
then on all egress, channels and tools get `503` until an operator resets
the breaker with `POST /control/breaker` (`QONTAIN_CONTROL_TOKEN`). The
ceiling covers agents with and without a budget, so under it every agent
has at most `budget.max_concurrent_requests` (default 16) egress requests
in flight, and `on_exceed: warn` lets a request past its agent's budget
but not past the ceiling. Known-free endpoints and tool calls cost nothing
and are only refused once the breaker is tripped. **Bound:** recorded cost
exceeds the ceiling only by what in-flight requests are metered beyond
their estimates: at most, summed over the agents, `max_concurrent_requests`
× the largest overrun of one request. Every 2 s the broker also sums the
agents' recorded cost and trips at the ceiling, which catches that overrun
and usage other processes recorded for the same agents; a reset while
spend is over the ceiling trips again.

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
  bridge that admits only the broker port, checked the same way by the
  process holding the agent: its INPUT rules are put back in their order
  (the catch-all reject below the accepts), and if they cannot be, its
  container is killed; without root it can reach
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
  task/pod/tenant, or a `budget_store` group when several brokers serve
  one agent (see [Shared budgets](#shared-budgets-several-brokers)).
- Let ECS/EKS/k8s own scheduling, placement, autoscaling, restart, and HA.
  qontain deliberately does not.

## Environment variables

| Variable | Effect |
|----------|--------|
| `QONTAIN_BROKER_BIND` | Extra address for the `run` and compose egress broker (default `127.0.0.1`). Anything but a loopback address is refused unless `QONTAIN_BROKER_TOKEN` is set, as is a value that is not an IP address. It always also listens where agents reach it: `.0.1` of `QONTAIN_SUBNET` (`10.200.0.1` by default) on the `qontain0` interface for native and microVM agents, and the `docker0` address for docker agents. A wildcard such as `0.0.0.0` exposes it on every interface and is only for setups that need that. `qontain broker` (sidecar) takes `--bind` instead and defaults to `127.0.0.1:9900`, which every container in the same ECS task or Kubernetes pod can reach. |
| `QONTAIN_SUBNET` | The /16 native and microVM agents get their addresses from (default `10.200.0.0/16`): agent *n* gets `<a>.<b>.<n>.0/24`, and `<a>.<b>.0.1` on `qontain0` is the broker. Agents are never forwarded to anything in it. Must be a /16 that is not loopback, link-local or multicast; qontain refuses to start an agent when it overlaps a route on this host (other than the default route and qontain's own interfaces), naming the route. Set it to a range your network does not use, e.g. `172.31.0.0/16`, and use the same value for every qontain process on the host. |
| `QONTAIN_EGRESS_ALLOW_PRIVATE` | Comma-separated CIDRs of private addresses `/egress` and CONNECT tunnels may reach anyway, e.g. `10.20.0.0/16` for an internal API a sidecar's agents call. By default the broker connects only to public unicast addresses: a host that is, or resolves only to, a private, loopback, CGNAT, unique-local or reserved address is refused with `403` (reason `private_address`). Link-local addresses (instance metadata) cannot be allowed. |
| `QONTAIN_MAX_REQUEST_BYTES` | Max inbound egress request body (default 32 MB). Raise for very large vision/context requests; bounds per-request memory. |
| `QONTAIN_EXTRA_CA_FILE` | A PEM bundle of extra CA certificates the broker trusts for upstream TLS (a TLS-inspecting proxy, a private model gateway), on top of the bundled Mozilla roots and the operating system's roots (on Linux, the system bundle such as `/etc/ssl/certs/ca-certificates.crt`, or `SSL_CERT_FILE`/`SSL_CERT_DIR`). A file that cannot be read or holds no certificate fails `compose up`, `run` and `qontain broker` at start. Read once per process. |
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

## Outbound allowlist

`permissions.network.outbound` (compose and broker config `outbound`) lists
what an agent may reach through the broker. Each entry is one of:

| Entry | Allows |
|-------|--------|
| `api.example.com` | The host and every subdomain (`x.api.example.com`) |
| `=api.example.com` | That host only |
| `*.example.com` | Subdomains only, not `example.com` itself |
| `{host: =api.github.com, methods: [GET, HEAD], paths: [/repos/, /user]}` | Requests to the host (any of the three forms) with one of `methods` to a path under one of `paths` |

```yaml
outbound:
  - api.anthropic.com
  - =api.openai.com
  - {host: =api.github.com, methods: [GET], paths: [/repos/]}
```

- A host may end in `:port`; the request's port must then be that port,
  and an entry without one matches only requests without one.
- `methods` and `paths` are each optional; omitting one allows every
  method or path. `paths` are prefixes of whole segments: `/repos` allows
  `/repos` and `/repos/o/r`, not `/repository`. A request to a host with a
  path rule is refused if its path has an empty, `.` or `..` segment, a
  backslash or a percent sign left after decoding (a second encoding the
  upstream might resolve elsewhere).
- A request matching no entry's host is refused with `403` (reason
  `not_in_allowlist`); one whose host is listed but whose method or path no
  entry allows, with `403` (reason `outside_outbound_rules`).
- Entries are checked when the spec is parsed: an invalid host, an unknown
  key, an empty `methods`/`paths` list or a path that is not plain segments
  is an error.
- A credential or an `unmetered` entry names a host covered by some entry,
  whatever that entry's port, methods and paths.
- A tunnel (`CONNECT`), which hides the method and path, is only allowed by
  an entry without `methods` and `paths`, on the entry's port or 443 when
  it names none (`qontain::network::broker::connect_allowed`).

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

## MCP servers

An agent can reach Model Context Protocol servers over Streamable HTTP,
and stdio servers qontain launches for it, through the broker's
`/mcp/{server}` route, which parses every JSON-RPC message in both
directions. The agent sees and calls only the tools you
list, with arguments the tool's schema accepts, within `max_tool_calls`,
and never holds the server's credential. Declare each server under
`permissions.mcp`:

```yaml
# Qontainfile
permissions:
  network:
    outbound: [api.anthropic.com]
  mcp:
    issues:
      url: https://mcp.example.com/mcp
      credential: {header: authorization, scheme: Bearer, from_file: /run/secrets/issues-mcp}
      tools: [search_issues, get_issue]
budget:
  max_tool_calls: 50          # counts /tools calls and MCP tools/call
```

The same map goes under a compose service's `mcp:` and under an agent of
the standalone broker config.

- The server name follows the agent name rules (`[a-z0-9][a-z0-9_-]*`):
  it appears in the URL and in a variable name. Each brokered agent gets
  `QONTAIN_MCP_<SERVER>` (uppercased, `-` as `_`) set to
  `http://<broker>/mcp/<server>`; point its MCP client there instead of at
  the server.
- `url` must be `https`, without a user name, password or fragment.
  `private: true` allows `http` and a private or loopback address for
  that server alone; a link-local address (instance metadata) is refused
  even then. Names resolve through the broker's guarded resolver, IP
  literals are checked the same way, and redirects are not followed.
- `credential` is a credential as under `permissions.network.credentials`
  (`header`/`scheme` with `from_env` or `from_file`, or `sigv4`), set on
  every request to `url` and nowhere else. Every credential the agent
  sends, and every other header it sends, is dropped: the request to the
  server is built from the JSON-RPC body alone. A server named by an IPv6
  address cannot hold a credential.
- `tools` lists the tools the agent may see and call; empty means none.
- A server's host may not also be covered by the agent's `outbound`
  entries or `direct` openings, which would let the agent reach it around
  the route; validation names the overlapping entry.
- An image's own `permissions.mcp` is never used, even with
  `accept_image_policy`: a shared image could otherwise point your
  credential at a host of its choosing. Declare servers in the
  Qontainfile you run with `--file`, the compose file or the broker
  config.
- Not supported yet, and refused by validation: `resources`, `prompts`,
  tool definition pins (`{name, sha256}`) and `server_requests`. OAuth
  flows are not run; use a token you already hold. A `credential` with
  OAuth client settings (`client_id`, `token_url`, `scopes`, ...) is
  refused saying so.

**Stdio servers.** Set `command` instead of `url` (exactly one of the two)
and qontain starts the server with the run, in a sandbox of its own, and
speaks MCP to it over its stdin and stdout (one JSON-RPC message per line,
as the MCP stdio transport defines it). The agent reaches it at
`/mcp/{server}` with the same checks as a server at a URL: filtered
`tools/list`, checked `tools/call`, `max_tool_calls`, refusals, events and
replay.

```yaml
permissions:
  mcp:
    files:
      command: /usr/local/bin/files-mcp     # absolute, inside its sandbox
      args: [--root, /data]
      image: node:22-slim                    # default: the agent's runtime.base
      env:
        MODE: read-only
        FILES_TOKEN: {from_env: FILES_TOKEN} # or {from_file: /run/secrets/files}
      outbound: [api.files.example]          # the server's own egress
      credentials:
        api.files.example: {header: authorization, scheme: Bearer, from_env: FILES_API_KEY}
      budget: {max_cost_usd: 1.00}
      tools: [read_file, list_dir]
```

- The server runs as its own principal, `<agent>.mcp.<server>`, in the
  native sandbox (Linux, root): its own namespaces, seccomp policy, cgroup
  (512 MiB, one CPU, 256 tasks), no volumes, no published ports and no
  `direct` openings. Its network reaches only the broker, under its own
  name: `outbound`, `credentials` (as under
  `permissions.network.credentials`, checked against its `outbound`) and
  `budget` apply to its egress and are recorded under the principal. It
  calls no `/tools` and no MCP server.
- `env` values are literal, or read from qontain's environment or a file
  when the server starts. They are the server's alone: the agent's
  environment never has them, and qontain warns if `-e` or the spec's
  `env` gives the agent a variable a server's secret is read from. The
  broker's variables (`HTTPS_PROXY`, `QONTAIN_BROKER`, ...) are set after
  `env` and win.
- A server whose secret cannot be read fails the run before anything
  starts. Each server starts before its agent; if it cannot start, the
  agent is not started either.
- An agent with `isolation: microvm` is refused a stdio server unless
  `QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1`: the server's native sandbox
  isolates less than a microVM. Other hosts (macOS, builds without the
  native sandbox) refuse stdio servers; run the server behind Streamable
  HTTP there.
- The server's stderr goes to the run's log (qontain's stderr, or the log
  file of a detached run), each line prefixed `[<agent>.mcp.<server>]`.
  Lines on stdout that are not JSON-RPC are logged and dropped, and one
  over `QONTAIN_MAX_REQUEST_BYTES`'s default (32 MiB) ends the connection.
  Requests the server sends (sampling, elicitation, roots) are answered
  `-32601`, its notifications are not relayed, and a stdio server has no
  session: a legacy `initialize` opens none.
- When the run ends, each server's stdin is closed, then after 3 seconds
  it is sent SIGTERM, then after 3 more it is killed. A server that exits
  during the run is recorded as an `mcp_server_exited` event (with its
  principal and exit status) and logged as an error; it is not restarted.
  The call in flight gets `mcp_upstream_failed` (`-32004`) and is counted,
  and every later call gets the same error without being counted.
- `command` and its arguments come only from your own configuration: an
  image's `permissions.mcp` is dropped whole. Compose services take the
  same block; the standalone broker config refuses `command`, since only
  `qontain run` and `qontain compose up` launch servers. Replay launches
  no server and reads none of its secrets.

**Protocol versions.** The broker relays revision 2026-07-28 (stateless)
and the legacy revisions 2025-06-18 and 2025-11-25 (with `initialize`) in
whichever the agent's client chose, without translating between them.
Every message but `initialize` must carry `MCP-Protocol-Version`; another
or a missing version is refused with `-32022` before the server is
contacted. A legacy `initialize` whose server opens a session gets a
broker session id (`qms-...`) bound to that agent and server; the server's
own id never reaches the agent, any other use of the id is `404`, a
session idle for `tunnel_idle` ends, an agent holds at most 8 (opening
another ends its least recently used), and sessions do not survive a
broker restart. `DELETE` ends a session at the broker and the server.
`GET` streams are not relayed (`405`).

**What the broker relays.** `initialize`, `server/discover`, `ping`,
`logging/setLevel`, `tools/list` and `tools/call`, and the notifications
`notifications/initialized` and `notifications/cancelled`:

- `tools/list` pages are cut to the listed tools; `nextCursor` is kept, so
  a page may come back empty with a cursor.
- `tools/call` must name a listed tool the server lists, with arguments
  valid for its `inputSchema` as last listed (the broker reads
  `tools/list` itself when it has none). Arguments are checked with the
  same JSON Schema subset as wires; annotation keywords (`format`,
  `readOnly`, `deprecated`, `x-*`, ...) are ignored, and a tool whose
  schema uses another keyword (`anyOf`, `$ref`, ...) cannot be called.
- `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` headers must match the body
  (`-32020` otherwise); the broker sends the server headers built from
  the body.
- Client capabilities for sampling, elicitation and roots are removed, and
  a server request for one (a legacy request on a stream, or an MRTR
  `input_required` result) is refused: the server gets `-32601`, and an
  input request reaches the agent as `-32001`. Server capabilities for
  resources, prompts and completions are removed from `initialize` and
  `server/discover`.
- Resources, prompts, completion and subscription methods, and any other
  method, are refused with `-32601`.
- Event streams are relayed event by event with `X-Accel-Buffering: no`:
  progress, log and tool-list-changed notifications are forwarded, others
  are dropped, and an event that is not a JSON-RPC message for the request
  ends the stream with an error.

**Budgets.** Each `tools/call` reserves one call against `max_tool_calls`
before it is sent, exactly as `/tools` does, and commits it once the
server's answer has been read, whether it is a result, `isError: true`,
a JSON-RPC error or a refused input request. A request that never reaches
the server, or a stream cut before its first byte, gives the reservation
back. Lists, `initialize` and the rest are not counted. With a budget, each
MCP request (a stream until it ends) also takes one of the agent's
`budget.max_concurrent_requests` slots.

**Refusals.** Before the body is read (breaker, recorder, broker token,
unknown source, a server the agent was not granted, an `Origin` header) a
request gets the usual HTTP status and denial body. After it, a refusal is
a JSON-RPC error with HTTP `200`, so MCP clients treat it as an ordinary
failure, carrying the denial in `error.data.qontain` with `type`,
`reason`, `status` (the HTTP status `/tools` would use, which the SDKs map
to their error types) and `server`:

| Reason | Code | `status` |
|---|---|---|
| `mcp_tool_not_allowed` | `-32602` | 403 |
| `mcp_arguments_invalid` | `-32602` | 422 |
| `mcp_method_not_allowed` | `-32601` | 403 |
| `mcp_server_request_denied` | `-32001` | 403 |
| `max_tool_calls_exhausted`, `concurrency_limit` | `-32002` | 429 |
| `budget_store_unavailable` | `-32003` | 503 |
| `mcp_upstream_failed` | `-32004` | 502 |
| `mcp_upstream_unauthorized` | `-32005` | 502 |
| `replay_divergence`, `replay_exhausted` | `-32006` | 409, 410 |
| `mcp_parse_error`, `mcp_invalid_request`, `mcp_header_mismatch`, `mcp_protocol_version_unsupported` | `-32700`, `-32600`, `-32020`, `-32022` | 400 (with HTTP `400`) |

A refused notification gets HTTP `400`. A server's own JSON-RPC errors
reach the agent unchanged; its `401` or `403` becomes
`mcp_upstream_unauthorized`, with `WWW-Authenticate` recorded but not
followed.

**Recording and replay.** Each request is one `mcp` event, written when it
ends, with the server, its host (or `transport: stdio`), the method, the tool name, the agent's
protocol version and JSON-RPC id, the session, the request's
`request_sha256`, the answer, for a stream the forwarded notifications
(their bodies under `notifications_body` with `record: full`), and for a
list the removed tools and each kept tool's definition digest. The request
hash leaves out the JSON-RPC `id` and every `_meta` field but the protocol
version, so strict replay answers a request whose id changed, rewriting
the answer's id to the agent's. Event streams replay as streams, a
recorded `initialize` gets a fresh session, and a recorded call in which
the server sent a request diverges as `server_request`. `qontain events`
prints `mcp issues tools/call get_issue ok`; `/metrics` adds
`qontain_mcp_requests_total`, `qontain_mcp_denied_total`,
`qontain_mcp_upstream_errors_total` and
`qontain_mcp_tools_filtered_total`.

## Forward proxy (HTTPS_PROXY)

Tools that have no base-URL variable (pip, npm, curl, language SDKs)
reach allowlisted hosts through the broker's forward-proxy mode, on the
same listeners as `/egress` (including the per-agent Unix socket and the
guest relay at `127.0.0.1:9118` of vsock microVMs, which carries bytes
unchanged). Every brokered agent, on every backend, gets `HTTPS_PROXY` and
`https_proxy` set to the broker's URL, and `NO_PROXY`/`no_proxy` set to
the broker's own host, `127.0.0.1`, `localhost` and `::1`. A `-e`, compose
`env:` or spec `env` value of the same name replaces each one.

`HTTP_PROXY` is not set: the broker itself is a plain-HTTP address, and
clients that ignore `NO_PROXY` (busybox `wget`, which also turns a POST
into a GET through a proxy) would send their broker calls through it. Set
`http_proxy` yourself for plain-HTTP downloads; a proxy-form request for
the broker's own address is still answered as a request to the broker.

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

### AWS (Bedrock): SigV4

An AWS SDK signs its own request, and that signature covers the broker's
host and the `/egress/...` path, so it can never verify upstream. A `sigv4`
credential makes the broker sign instead:

```yaml
credentials:
  bedrock-runtime.us-east-1.amazonaws.com:
    sigv4:
      service: bedrock          # the signing name, also for bedrock-runtime
      region: us-east-1         # optional: taken from the host
      from_env:                 # optional: these are the defaults
        access_key_id: AWS_ACCESS_KEY_ID
        secret_access_key: AWS_SECRET_ACCESS_KEY
        session_token: AWS_SESSION_TOKEN   # used if set; required if named
```

- The broker drops the agent's `Authorization`, every `X-Amz-*` header and
  `X-Amz-*` query parameter (`X-Amzn-*` headers such as
  `X-Amzn-Bedrock-Trace` pass), and signs the request as it sends it:
  method, path, query, `host`, `x-amz-date`, `x-amz-security-token` with
  temporary keys, and the SHA-256 of the body. The body is already
  buffered (within `QONTAIN_MAX_REQUEST_BYTES`), so it is hashed rather
  than sent as `UNSIGNED-PAYLOAD`; responses still stream.
- Keys are read from qontain's environment at start, like `from_env`, and
  are not re-read: temporary keys need a restart before they expire.
  Profiles, SSO and instance or container roles are not read. The keys
  never appear in specs, logs or events, and the flight recorder redacts
  the key id, secret and session token from recorded response bodies.
- The signing is checked against the AWS SigV4 test suite's `get-vanilla`
  vector, against botocore's signer for Bedrock-shaped requests, and
  against live Bedrock in us-east-1: Converse and ConverseStream with an
  on-demand model id and a cross-region inference profile id (whose `:`
  is percent-encoded), with the agent's own signature stripped and the
  usage metered exactly.

### Provider base URLs

A brokered agent gets these variables, under any it is given with `-e`,
compose `env:` or the spec's `env`:

| Variable | When | Read by |
|----------|------|---------|
| `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` | Always | Anthropic and OpenAI SDKs |
| `GOOGLE_GEMINI_BASE_URL` | Always (`GEMINI_API_KEY` placeholder with a credential for `generativelanguage.googleapis.com`) | Python `google-genai` (checked in 3.0.0); other Gemini SDKs not checked |
| `AZURE_OPENAI_ENDPOINT` | `outbound` names exactly one Azure OpenAI resource host (`AZURE_OPENAI_API_KEY` placeholder with a credential for it) | OpenAI SDK `AzureOpenAI` (checked in Python `openai` 3.46; it appends `/openai/...`). `OPENAI_API_VERSION` is still yours to set |
| `QONTAIN_MCP_<SERVER>` | One per server in `permissions.mcp` (see MCP servers) | The agent's MCP client, pointed at it by you |
| `AWS_ENDPOINT_URL_BEDROCK_RUNTIME`, `AWS_ENDPOINT_URL_BEDROCK` | A `sigv4` credential for a `bedrock-runtime.*` / `bedrock.*` host, with `AWS_REGION`, `AWS_DEFAULT_REGION` and placeholder `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (SDKs refuse to sign without keys; the broker replaces the signature) | AWS SDKs with service-specific endpoints (checked with boto3/botocore 1.35, which keeps the `/egress/...` path prefix); other SDKs not checked |

Vertex AI has no standard base-URL variable for its regional hosts, so
none is set.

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
- Each budgeted agent (every agent, under a `max_total_cost_usd`) may have
  at most `budget.max_concurrent_requests` egress requests in flight
  (default 16); more are refused with `429` (reason `concurrency_limit`).
  Requests are admitted on their estimates, so this bounds how far a burst
  can overshoot when actual usage exceeds them.
- `budget.requests_per_minute` and `budget.tokens_per_minute` rate-limit a
  budgeted agent's egress with token buckets that hold one minute's worth
  and refill continuously. Every request takes one from the request bucket;
  a request the budget counts takes its admission estimate (prompt size
  plus output limit) from the token bucket, and what its metered usage
  came in under the estimate is given back. A request larger than the whole
  token bucket is admitted only when the bucket is full, and leaves it in
  debt. A refused request gets `429` with a `Retry-After` header (whole
  seconds) and is recorded as `egress_denied` with reason `rate_limited`,
  whatever `on_exceed` says. The buckets are per broker process and start
  full.
- `budget.period: day` or `month` makes `max_tokens` and `max_cost_usd`
  apply per UTC calendar day or month, across runs: that usage is kept in
  `usage.json` under `periods` (only the current day's and month's), and a
  new `compose up` does not reset it, while per-run usage still starts from
  zero. `max_tool_calls` and `max_duration_secs` stay per run. A response is
  counted in the period it finished in.
- A request's reservation is refreshed while its response is still being
  relayed, so a long stream keeps counting against the budget until it is
  metered; only a reservation nobody refreshes (its request died) expires
  after the TTL.
- **Prices** are compiled in. To override them (a new model, a negotiated
  rate), write `~/.qontain/prices.yaml` (in the state directory, so
  `QONTAIN_HOME` applies), or a top-level `prices:` in a compose file or
  broker config, which wins over the file:

  ```yaml
  claude-sonnet-4-5: {input_per_mtok: 2.4, output_per_mtok: 12}
  "my-finetune-*": {input_per_mtok: 1, output_per_mtok: 4, cache_read_per_mtok: 0.1, cache_write_per_mtok: 1.25}
  ```

  Keys are model ids, matched after the same normalization as the compiled
  table (platform and region prefixes, versions and snapshot dates
  dropped), or prefixes ending in `*`, the longest matching first. Rates
  are dollars per million tokens, finite and not negative; unknown keys are
  errors and a file that cannot be parsed fails the start. Cache reads
  default to a tenth of the input rate, five-minute cache writes to 1.25
  times it, and one-hour writes cost 1.6 times the cache-write rate. An
  override wins over the compiled-in price; a model in neither is charged
  the highest rate of both. Each metered egress event records
  `price_source`: `builtin`, `override` or `fallback`.
- Hosts that are not known providers keep the generic treatment: a
  response that reports usage is charged, a request body naming a `model`
  is charged its estimate when the response reports none, and anything else
  is free. Budgets still count tool calls and duration for every agent.

## Shared budgets (several brokers)

When several `qontain broker` processes serve the same agent (N tasks of an
ECS service or Kubernetes deployment, two brokers behind a load balancer),
each would otherwise admit up to the whole budget. With a `budget_store`,
brokers in one `group` share one budget per agent name, and one circuit
breaker. It needs qontain built with `--features budget-redis`; a broker
built without it refuses a config with a `budget_store`.

```yaml
# qontain broker --config
budget_store:
  url: rediss://budgets.internal:6379/0  # redis:// or rediss:// (TLS)
  group: research-prod                   # brokers sharing budgets
  password_file: /run/secrets/redis      # or password_env: REDIS_PASSWORD
  ca_file: /etc/qontain/redis-ca.pem     # optional, for rediss://; default: system roots
  run: "2026-11"                         # optional; a new run resets the counters
  on_store_loss: refuse                  # or local, see below
max_total_cost_usd: 200                  # optional: the group's breaker ceiling
agents:
  - name: researcher
    source_ips: ["127.0.0.1"]
    budget: {max_cost_usd: 50, max_tokens: 2000000, max_tool_calls: 500}
```

- **Configuration.** The URL may name a user (Redis ACLs) but never a
  password: the password comes from `password_file` (whitespace trimmed) or
  the variable `password_env` names, is never logged or recorded, and a URL
  holding one is refused. Use `rediss://` across hosts. Keys are
  `qontain/<group>/<agent>` (counters), `qontain/<group>/<agent>/leases`,
  the same two for `__fleet__` (the cost ceiling's budget) and
  `qontain/<group>` (breaker), so give each tenant its own group and
  its own Redis user scoped to `qontain/<group>*` (`~qontain/<group>*` in an
  ACL). The store must not be reachable from agents. A single Redis (or a
  primary) is required; Redis Cluster is not supported. `budget.period` is
  refused with a `budget_store` for now. Compose files do not take a
  `budget_store`: a `compose up` is one broker, and resetting the shared
  counters on every `up` would reset other brokers' budgets.
- **Registration.** At start every agent of the config is registered in the
  group, with or without a budget. The first broker writes the limits
  (`max_tokens`, `max_cost_usd`, `max_tool_calls`); a broker with other
  limits for the same agent, or another `max_total_cost_usd`, refuses to
  start. A broker with another `run` resets that agent's counters and
  leases (and the group's breaker): every broker of a group must use the
  same `run`, and a broker of the old run then refuses the agent with `503`.
  A broker that cannot reach the store at start does not start.
- **Leases.** Each broker holds a lease per agent: a slice of what is left
  (`limit − committed − other leases`), at most a tenth of the limit and an
  even share of what is left between twice the brokers holding leases.
  Admission is local and in memory against the lease, exactly as it is
  against the whole budget without a store. Every second, and as soon as
  three quarters of a lease is used, the broker reports its metered usage;
  one atomic update (a Lua script) commits it, renews the lease for 30 s
  and tops it up. A request that does not fit waits up to 250 ms for a
  top-up (which then grants at least what it needs, if that much is left)
  and is otherwise refused with `429` like any exhausted budget. Tool calls
  use the same leases, in whole calls. On SIGTERM or Ctrl-C the broker
  reports what is unreported and returns its leases; a broker that dies
  loses its lease after 30 s, and its unspent part goes back to the group.
- **Overshoot bound.** Committed usage exceeds the budget only by metering
  that arrives after admission: at most, per broker, `max_concurrent_requests`
  requests' worth of usage beyond their estimates. So the bound across N
  brokers is N times the single-broker bound; lower
  `max_concurrent_requests` to tighten it. A broker that dies loses what it
  metered but had not reported (at most its lease plus that overrun): that
  spend happened but is not counted, and the expired lease returns it to
  the group, so actual spend can exceed the budget by that much more per
  crash. Brokers that hold leases they do not use strand them until they
  report usage or shut down; the last few requests of a nearly spent budget
  can therefore be refused on one broker while another holds a little.
- **When the store is unreachable** (fail closed): a broker keeps admitting
  against the lease it holds, without top-ups (a request that does not fit
  gets `503`), until 30 s after its last successful report; then it refuses
  the agent's egress and tool calls with `503` and records `egress_denied`
  with reason `budget_store_unavailable`. Usage is reported once the store
  is back. `on_store_loss: local` instead admits against the whole budget
  minus what the group had committed at the last report, which **gives up
  the shared bound**: N brokers cut off from the store may each spend what
  was left. `on_exceed: warn` lets requests through either way, as it does
  over budget, except past the ceiling lease of a `max_total_cost_usd`.
- **Fleet circuit breaker.** With a store, `max_total_cost_usd` is the
  group's, and it is leased like an agent's cost budget (the budget
  `qontain/<group>/__fleet__`): every broker holds a lease on it, and an
  egress request of any agent is admitted only if its estimate fits both
  the agent's lease and the broker's ceiling lease, with the same grants,
  reports, top-ups, 30 s expiry and fail-closed `503` when the store is
  gone. A request that does not fit the ceiling lease waits up to 250 ms
  for a top-up; when none covers it, because the ceiling is spent or held
  in other brokers' leases, the broker trips its breaker and the shared
  flag, refusing that request with `503` (reason `cost_ceiling`). Every
  broker reads the flag with its next report (about one second) and halts
  egress, channels and tools with `503`. The bound is the agents' one: the
  group's committed spend exceeds the ceiling by at most N brokers ×
  (every agent's `max_concurrent_requests`, 16 for agents without a
  budget) × the largest overrun of one request, plus a dead broker's
  unreported usage as above. Since other brokers' unspent ceiling leases
  count as spent, the breaker can trip somewhat before the committed spend
  reaches the ceiling. The update that commits spend at or over the
  ceiling also trips the flag, as a backstop. `POST /control/breaker` on
  any broker (with `QONTAIN_CONTROL_TOKEN`) trips or resets every broker
  the same way; after a reset, the next request that does not fit trips it
  again. Only changes are shared: a broker applies each trip or reset
  once. A trip set while the store is down is written when it is back.
- **Visibility.** Each broker's `~/.qontain/usage.json`, `qontain top` and
  the dashboard show what that broker metered; the group's totals are the
  `committed_*` fields of `qontain/<group>/<agent>` in Redis, and the
  group's spend is `committed_cost` of `qontain/<group>`.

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
  message (`message_*`); `mcp` events carry the JSON-RPC request as sent
  and the answer (see MCP servers).
- `metadata`: the same events, query and hashes, without any `*_body`
  field. Such a run cannot be replayed.

An image's own `record:` is ignored, as are its credentials: only the
Qontainfile you run with `--file`, the compose file or the broker config
sets it. `qontain events` prints one compact line per event; `--json` shows
every field. The dashboard never shows bodies.

## Replay

`qontain compose replay <run-id>` starts the compose file's agents against
a broker that answers egress, tool and MCP calls from the run's recording
(MCP requests are matched as described under MCP servers). It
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
