# Changelog

All notable changes to qontain are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and qontain uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0 the
spec format and CLI may still change between minor versions; such changes
are marked **Breaking**.

## [Unreleased]

### Added

- MCP brokering: `permissions.mcp` (and `mcp:` on a compose service or a
  broker config agent) declares Streamable HTTP MCP servers an agent
  reaches through the broker at `/mcp/{server}`, given to it as
  `QONTAIN_MCP_<SERVER>`. The broker relays the 2026-07-28 revision and
  the 2025-06-18 and 2025-11-25 revisions in whichever the agent chose,
  with legacy sessions owned by the broker and bound to the agent and
  server. Agents see only the listed tools in `tools/list`; each
  `tools/call` must name a listed tool, with arguments its `inputSchema`
  accepts, and counts against `max_tool_calls` as `/tools` calls do. The
  broker sets the configured credential and drops every credential the
  agent sends, connects through the destination guard (`private: true`
  for a private server), follows no redirects, and refuses resources,
  prompts and every server-initiated request. Refusals are JSON-RPC
  errors with HTTP `200` and the denial in `error.data.qontain`. Each
  request is recorded as an `mcp` event, strict replay matches it without
  its JSON-RPC id, and `/metrics` counts MCP requests and filtered tools.
  A server's URL, credential and other grants never come from an image.
- Stdio MCP servers: `command:` (with `args`, `env`, `image`, and the
  server's own `outbound`, `credentials` and `budget`) instead of `url:`
  under `permissions.mcp` or a compose service's `mcp:`. qontain starts
  the server with `qontain run` or `compose up`, before its agent, in a
  native sandbox of its own as the principal `<agent>.mcp.<server>`,
  whose egress the broker allowlists, credentials, budgets and records
  under that name. The broker speaks newline-delimited JSON-RPC to the
  server's stdin and stdout behind the same `/mcp/{server}` checks as a
  Streamable HTTP server. `env` values may be read from qontain's
  environment or a file and never reach the agent. The server's stderr
  goes to the run's log; it is stopped with the run (stdin closed, then
  SIGTERM, then SIGKILL), and one that exits is recorded as an
  `mcp_server_exited` event and not restarted, its calls answered with
  `mcp_upstream_failed`. A microVM agent needs
  `QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1` for one, and the standalone
  broker config refuses `command`. An image's MCP servers, `command`
  included, are never used.
- The Python and TypeScript SDKs return a server's broker URL
  (`mcp_url`/`mcpUrl`) and turn an MCP refusal into the same typed error a
  `/tools` refusal raises (`mcp_error_for`/`mcpErrorFor`).
- `qontain inspect` lists the outbound hosts, allowed tools and MCP
  servers (name, host and tools) an agent was started with.
- An MCP server `credential` with OAuth client settings (`client_id`,
  `token_url`, `scopes`, ...) is refused with the reason, qontain runs no
  OAuth flow, instead of as an unknown field.
- An MCP server at an IPv6 address can hold a credential: broker-held
  credentials accept IPv6 hosts, bracketed or not, and match them on any
  port.

### Fixed

- A truncated Anthropic stream sent with a content type other than
  `text/event-stream` is charged its `message_start` input tokens too, not
  only the output of its last usage.
- iptables calls wait at most 10 seconds for the xtables lock where the
  installed iptables (1.6 or later) can bound the wait, instead of
  waiting for good behind a process that never releases it.

## [0.1.0] - 2026-12-01

The first release. This section covers everything since the first commit.

### Security

- The broker reads an IP-literal host the way its URL parser does, so
  `127.1`, `0x7f.0.0.1`, `2130706433` and octal forms are refused as
  private addresses instead of reaching loopback or instance metadata.
- A broker-held credential cannot be swapped out with a percent-encoded
  parameter name (`?k%65y=`), and a credential that is not ASCII is now
  redacted from the flight recorder.
- `%2e%2e` and `\` in a path no longer escape an unmetered endpoint or an
  `unmetered:` prefix, and CONNECT tunnels honour
  `QONTAIN_RECORDER_REQUIRED` like every other route.
- Read-only volumes are bound without their submounts, so a filesystem
  mounted under a `:ro` volume's host directory is no longer writable in
  the sandbox. A sandbox process that cannot drop its capabilities stops
  the sandbox.
- The firewall guard tells an agent's chains from same-named chains in
  another table or family, and every iptables call waits for the xtables
  lock.
- Image layers are bounded in size and metadata, a registry token is never
  sent to another host over plain HTTP, and a local image whose manifest
  cannot be read is reported instead of being pulled from a registry of the
  same name without the image-policy check.
- A whitespace-only AWS key is refused instead of signing with an empty
  key, and a compose volume with an empty host path (`:/data`) is refused
  instead of mounting the compose directory.

- **Breaking:** the broker connects only to public unicast addresses for
  `/egress` as well as CONNECT tunnels. An allowlisted name that resolves
  only to a private, loopback, link-local (instance metadata), CGNAT or
  reserved address, or an IP-literal host in those ranges, is refused with
  `403` (`private_address`), so a wildcard allowlist entry whose subdomain
  an attacker controls cannot reach the host's network. List internal
  ranges an agent must reach in `QONTAIN_EGRESS_ALLOW_PRIVATE`.
- **Native sandbox rebuilt.** Each sandbox maps its users to a dedicated
  host uid range (from `0x40000000`) instead of running the workload as host
  uid 1000, drops groups and capabilities before exec, and runs under a
  minimal init that forwards stop signals and reaps orphans. The seccomp
  filter is an allowlist with explicit denials for namespace creation,
  raw/packet sockets, `TIOCSTI`/`TIOCLINUX` and x32 syscalls (it previously
  failed to build at all). The image root is a read-only overlay with a
  per-sandbox upper layer; root, `/dev`, `/tmp` and volumes are mounted
  before the user namespace exists so the agent cannot remount them
  writable. Volume targets are walked with `O_NOFOLLOW`. The host terminal
  is no longer passed in.
- **Network isolation.** Per-agent `QONTAIN-IN-`/`QONTAIN-FWD-` iptables
  chains admit only the broker port; IPv6 is disabled in the sandbox; a
  broad `direct:` entry can no longer reach other agents (10.200.0.0/16) or
  instance metadata (169.254.0.0/16); host forwarding is enabled per
  interface rather than host-wide. Published ports bind `127.0.0.1` only,
  and the compose broker no longer listens on every interface.
- **microVM hardening.** The VMM runs as the sandbox's unprivileged uid
  under a seccomp deny-list (no exec, no credential changes) and, on Linux
  5.19+, Landlock. The guest helper drops the agent to an unprivileged uid
  and bounds each relay to 64 connections. vsock microVMs get their own
  root per agent instead of writing into the shared image cache. macOS
  VMMs run under a sandbox profile by default (**Breaking** for setups
  that relied on the VMM reaching the network or writing elsewhere;
  `QONTAIN_MACOS_SANDBOX=0` turns it off).
- **No silent downgrade.** `isolation: microvm` on a host or build without
  microVM support is refused unless `QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1`.
  Brokered docker agents where docker cannot confine egress (Docker Desktop
  on macOS) are refused unless `QONTAIN_ALLOW_DOCKER_EGRESS=1`.
- **Broker holes closed.** Percent-encoded hosts
  (`/egress/evil.com%2Fx.anthropic.com`) can no longer pass an allowlist;
  redirects are returned to the agent instead of followed; hop-by-hop and
  forwarding headers are dropped; the broker token is never forwarded
  upstream and is compared in constant time; the circuit breaker can no
  longer be reset by agents.
- **Honest metering and admission.** A hard budget denies a request whose
  own estimate would exceed what is left, counting live reservations;
  responses without readable usage are charged their estimate; streamed
  usage, prompt-cache tokens and very large bodies are metered; prices come
  from an exact model map with unknown models charged the highest rate;
  counters saturate instead of wrapping.
- **Image and registry safety.** Layer digests and image references are
  validated, extraction cannot escape the rootfs, and everything pulled is
  verified. Images never carry host access: volumes, `direct:` openings and
  secret-looking `env` entries are stripped from stored and pulled specs.
  Registry credentials from the environment are sent only to
  `QONTAIN_REGISTRY_HOST`.
- **Docker backend hardening.** Containers drop all capabilities, set
  `no-new-privileges`, a pids limit, swap equal to memory and an init, use
  an internal network, and (as root on Linux) a bridge firewall that admits
  only the broker.
- **Private state.** `~/.qontain` is created 0700 and never falls back to
  `/tmp`; state files are written atomically under a lock. The state
  directory and the directories qontain creates in it are refused if they
  are symlinks or owned by another user. The dashboard is read-only,
  loopback-only, strips recorded bodies and sends the broker token only to
  a live supervisor of the same user. Wire schemas refuse keywords qontain
  cannot enforce.
- **Pinned microVM dependencies.** `install.sh` verifies the libkrunfw
  tarball's SHA256 and the libkrun commit before installing them.
- **Signed wire deliveries.** The broker signs each delivery with a per-run
  key only the receiving agent gets (`QONTAIN_WIRE_KEY`), and the SDKs
  refuse unsigned, forged, stale or replayed deliveries with 401 before the
  channel handler runs. **Breaking**: a standalone broker config needs
  `key:` on every wire, and SDK channel receivers without a key refuse all
  deliveries.

### Added

- Shared budgets for standalone brokers: with `budget_store: {url, group,
  password_file | password_env, ca_file?, run?, on_store_loss?}` in the
  broker config and qontain built with `--features budget-redis`, brokers
  in one group share one budget per agent and one circuit breaker through
  Redis (`redis://` or `rediss://`). Each broker admits locally against a
  lease carved from what is left, reports usage every second (and when
  three quarters of a lease is used), returns its leases on shutdown, and
  refuses with `503` (`budget_store_unavailable`) once the store has been
  unreachable for longer than the 30-second lease. A broker with other
  limits for an agent refuses to start. `max_total_cost_usd` becomes the
  group's ceiling, and a trip or reset through `/control/breaker` reaches
  every broker of the group within about a second. Admission now goes
  through a `BudgetStore` trait, with the usage ledger as the default.

- `qontain doctor`: checks the build, root, KVM, cgroup v2, user
  namespaces, Landlock, iptables, the agent subnet against the host's
  routes, docker, the guest helper, the state directory and the
  `QONTAIN_EXTRA_CA_FILE` / `QONTAIN_EGRESS_ALLOW_PRIVATE` settings, and
  says what to change for each problem; exits non-zero on a failure.
- `QONTAIN_SUBNET` picks the /16 native and microVM agents are addressed
  from (default `10.200.0.0/16`). An agent start is refused when the range
  overlaps a route on the host, instead of shadowing those destinations.
- `qontain run`, `compose up/down/status/replay`, `ps`, `logs`, `inspect`,
  `stop`, `events`, `top`, `kill-all`, `init`, and the native namespace,
  libkrun microVM (Linux KVM, macOS Hypervisor.framework, TSI or vsock
  networking) and docker backends.
- The egress broker: per-agent attribution, hostname allowlist, token and
  cost metering, budget admission, streaming relay, brokered tools
  (`QONTAIN_TOOL_<NAME>`), typed agent-to-agent wires with JSON Schema
  contracts, the flight recorder and offline replay.
- `qontain broker`: the broker as a config-driven sidecar for ECS,
  Kubernetes or EC2.
- Agent images: `qontain build`, `push`, `pull` and `images`, stored as OCI
  artifacts in any registry; `.qontainignore`.
- `qontain dashboard`, Prometheus `/metrics`, JSON logs
  (`QONTAIN_LOG_FORMAT=json`) and per-request correlation ids.
- Broker authentication (`QONTAIN_BROKER_TOKEN`), an aggregate spend
  circuit breaker with an operator control endpoint
  (`QONTAIN_CONTROL_TOKEN`), and opt-in `/metrics` auth
  (`QONTAIN_METRICS_AUTH`).
- Detached runs (`run -d`) and detached compose supervisors (`compose up
  -d`), with logs under `~/.qontain/logs`.
- Python, TypeScript and Rust SDKs with typed refusal errors.
- `install.sh`, the governance demo, arm64 Linux and macOS support.
- `QONTAIN_HOME` to name the state directory explicitly.
- A tag-triggered release workflow publishing release archives,
  `install.sh`, `SHA256SUMS` and build provenance attestations.
- Broker-held credentials (`permissions.network.credentials`): the broker
  drops the credentials an agent sends to a host and sets the operator's,
  read from qontain's environment or a file. A `from_file` key is re-read
  when its file changes, so it rotates without restarting the agent.
  Brokered agents get placeholder `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`
  values so SDKs start. Built and pulled images never carry credentials.
- `permissions.network.unmetered` to allow a provider endpoint the broker
  cannot meter under a budget, and `budget.max_concurrent_requests`
  (default 16).
- Forward-proxy mode on every broker listener, so pip, npm, curl and SDKs
  without a base-URL variable reach allowlisted hosts. `CONNECT host:443`
  (or an explicit `host:port` entry) is tunnelled after the broker resolves
  the host itself and refuses private, loopback, link-local and reserved
  addresses; known provider hosts are not tunnelled for an agent with a
  token or cost budget or a held credential for them. Tunnels are capped
  per agent, time out when idle (5 minutes) or after an hour, and are
  recorded as `tunnel` events with bytes and duration, but are not
  metered. Absolute-form `http://` requests are handled as `/egress`
  (sent over HTTPS). Brokered agents get `HTTPS_PROXY` and `NO_PROXY` (and
  lowercase forms) pointing at the broker; `HTTP_PROXY` is left to the
  agent, since the broker itself is plain HTTP.
- Flight recorder: a hash chain over each run's events (`qontain events
  --verify <run>`), a per-run byte cap past which bodies are dropped
  (`QONTAIN_EVENTS_MAX_BYTES`, default 256 MiB, marked by a
  `recorder_truncated` event), and a fail-closed mode
  (`QONTAIN_RECORDER_REQUIRED=1`) that refuses with 503 what cannot be
  recorded.
- Replay is offline for tools too, and strict by default: `compose replay`
  answers tool calls from the recording instead of calling the backend,
  and answers egress and tool calls only when the query and request body
  match the recording, refusing anything else with 409 and a
  `replay_divergence` event. **Breaking**: `--loose` restores the old
  ordered matching. The SDKs map 409 to `ReplayDivergence`.
- The flight recorder keeps what the agent sent: the query string without
  API-key parameters, the request body's SHA-256 and first 256 KiB (with
  held credentials redacted), tool arguments and results, and wire
  messages. `record: metadata` (Qontainfile, compose service, broker
  config agent) keeps the hashes without bodies; `full` is the default.
- Finer outbound entries: `=host` allows that host only, `*.host` its
  subdomains only, and `{host, methods, paths}` restricts a host to HTTP
  methods and whole-segment path prefixes. A plain `host` still allows the
  host and every subdomain.
- Rate limits: `budget.requests_per_minute` and `budget.tokens_per_minute`
  (on the admission estimate) refuse with `429`, a `Retry-After` header and
  reason `rate_limited`.
- `budget.period: day|month`: `max_tokens` and `max_cost_usd` apply per UTC
  calendar day or month, across runs; that usage is kept in `usage.json`
  and not reset when a new run starts.
- Built-in prices for the Nova models (Micro, Lite, Pro, Premier) on Bedrock,
  which were charged the highest known rate.
- `sigv4` broker-held credentials for AWS (Bedrock): the broker drops the
  agent's signature and `X-Amz-*` headers and signs the request it sends.
  Brokered agents get `AWS_ENDPOINT_URL_BEDROCK_RUNTIME` (with the region
  and placeholder keys) for such a host, `GOOGLE_GEMINI_BASE_URL`, and
  `AZURE_OPENAI_ENDPOINT` when one Azure resource is allowlisted.
- The broker's upstream TLS also trusts the operating system's root
  certificates, and the PEM bundle `QONTAIN_EXTRA_CA_FILE` names.
- Price overrides in `~/.qontain/prices.yaml` and a compose file's or
  broker config's `prices:` (model id or `prefix*` to per-million rates);
  metered egress events record `price_source` (`builtin`, `override`,
  `fallback`).

### Changed

- qontain is dual licensed under MIT OR Apache-2.0 (LICENSE-MIT,
  LICENSE-APACHE), instead of Apache-2.0 alone.
- **Breaking:** `install.sh` installs a GitHub release instead of building
  the checkout: it downloads the archive for the host, checks it against
  `SHA256SUMS` (and with `--verify-provenance`, its build attestation), and
  installs `qontain` and `qontain-guest` to `~/.local/bin`
  (`QONTAIN_INSTALL_DIR`) without sudo. `--microvm` (the default on macOS)
  installs libkrun. The source build moved to `scripts/build-from-source.sh`
  (`./install.sh --from-source`), which honours `QONTAIN_INSTALL_DIR`.
  See [INSTALL.md](INSTALL.md).
- Release archives are `qontain-<version>-<target>.tar.gz` for x86_64 and
  aarch64 Linux and Apple Silicon macOS, each with `qontain-guest`, plus
  `qontain-microvm-<version>-<target>.tar.gz` Linux builds with microVM
  support (glibc 2.34+, libkrun on the host). The docker variant is no
  longer published; build it from source with `--features docker`.
- macOS installs take libkrun and libkrunfw from Homebrew core, where they
  now live, instead of the `slp/krun` tap, and expect libkrun 1.19.8, the
  version core ships and the macOS suite passes with. Linux still builds
  libkrun 1.19.7 from source.
- **Breaking:** an image no longer grants itself broker access. `qontain
  run IMAGE` whose spec asks for outbound hosts or tools prints them, with
  its budget, and refuses unless `--accept-image-policy` is given; a
  compose service on a qontain-built image that leaves `outbound:` or
  `tools:` to the image is refused unless it sets
  `accept_image_policy: true`. Compose `outbound: []` and `tools: []` now
  mean none instead of inheriting the image's.
- **Breaking:** under a token or cost budget, provider endpoints the broker
  cannot meter (batch APIs, file uploads) are refused with `403` unless
  listed in `permissions.network.unmetered`, and each budgeted agent may
  have at most 16 requests in flight.
- **Breaking:** on Linux, vsock microVMs (`QONTAIN_MICROVM_NETWORK=vsock`)
  run their VMM in the namespace sandbox with a minimal view, so they need
  root. A volume whose host path is a file is refused for vsock microVMs
  (and on macOS) before anything starts.
- **Breaking:** spec files are parsed strictly: every Qontainfile, compose
  file and broker config type has `deny_unknown_fields`, so a typo is an
  error naming the key. Volume modes other than `ro`/`rw`, non-positive
  budgets and timings, zero or overflowing memory sizes and duplicate ports
  are errors.
- **Breaking:** agent names (Qontainfile `name`, compose agent keys, broker
  agents, `run --name`) must match `[a-z0-9][a-z0-9_-]{0,62}`: lowercase
  only.
- **Breaking:** `permissions.network.direct` takes IPv4 addresses and CIDRs
  only; hostnames and IPv6 are refused (name-based egress belongs in
  `outbound`).
- **Breaking:** the SDKs send the broker token as `X-Qontain-Token`, and the
  broker accepts it there (or as a matching `Authorization: Bearer`, which
  is then not forwarded). Other `Authorization` headers now pass through to
  the upstream API instead of being consumed.
- **Breaking:** `POST /control/breaker` requires `QONTAIN_CONTROL_TOKEN`
  instead of the agents' broker token; without it the breaker cannot be
  changed over HTTP.
- **Breaking:** native and microVM agents run as an unprivileged
  per-sandbox uid, so a read-write volume must be writable by that uid.
  qontain does not chown your directories; the start fails naming the uid
  to grant (an ACL is accepted as the grant).
- **Breaking:** qontain only removes docker containers carrying the
  `io.qontain.managed` label. A container with the agent's name left by an
  older version is refused until you remove it (`docker rm -f <name>`).
- **Breaking:** under sudo, state lives in the invoking user's
  `~/.qontain` (not root's), so `qontain build` as the user and
  `sudo qontain run` share images and the user's `events`/`top` see sudo
  runs. Set `QONTAIN_HOME` to keep a separate directory.
- **Breaking:** `run --network`, `logs --ports-only` and `logs -f/-n` are
  gone (use `--follow`/`--tail`); `kill-all` needs `-y` when stdin is not
  a terminal.
- An `outbound` entry that is not a valid host (`https://api.example.com`,
  `bad host`) is refused when the spec is parsed; it used to match nothing.
  A plain `host` entry keeps matching the host and all its subdomains:
  write `=host` where subdomains should stay closed.
- Warnings are shown by default and all logs go to stderr, so `--json`
  output stays parseable.
- Supervisor state files are named by a stable hash of the compose path.

### Removed

- Spec fields that were accepted but never enforced now fail with "not
  supported": `permissions.filesystem`, `resources.gpu`,
  `isolation: wasm`, `replicas` other than 1, non-TCP port protocols,
  compose `build:` and `networks:`. `deny_all_except_ports` is gone (the
  firewall always denies by default).
- The unused firewall, proxy and network-manager modules, and the tonic and
  protobuf build step.

### Fixed

- Budgets stay enforced when `usage.json` cannot be read: budgeted
  requests are refused until it can, instead of counting from zero.
- An unreachable or slow Docker daemon no longer makes a running agent look
  exited, which dropped its record and, as root, its host firewall rules.
- `stop` and `kill-all` keep an agent on record, and report it, when they
  cannot kill it; an agent started with sudo is no longer forgotten by a
  non-root `compose down`.
- On a freshly booted host the sandbox mounts overlayfs instead of falling
  back to a read-only root because the kernel module was not loaded yet.
- With `RUST_BACKTRACE` set, a failed background start shows its error
  instead of only backtrace frames.
- Native and microVM agents' firewall is checked every 2 seconds by the
  process holding the agent. Rules removed outside qontain (a firewalld
  reload, `iptables -F`) are logged at error and restored; if they cannot
  be, the agent is killed. Before, isolation silently failed open.
- Docker agents' host firewall (the INPUT rules on their bridge, as root on
  Linux) is checked the same way while the agent lives: removed rules are
  logged at error and put back in their order, and if they cannot be, the
  agent's container is killed. Before, a firewalld reload or `iptables -F`
  let a docker agent reach every service on the host.
- Broker: `run` and `compose up` honour `QONTAIN_BROKER_TOKEN` (and
  `QONTAIN_METRICS_AUTH`) and give the token to their agents as
  `QONTAIN_BROKER_TOKEN`; before, only `qontain broker` did, and a run's
  broker accepted anyone. A non-loopback or unparsable
  `QONTAIN_BROKER_BIND` is refused without a token, like
  `qontain broker --bind`. Compose files take `max_total_cost_usd`, the
  aggregate breaker ceiling of the broker config.
- Budgets: a second `run` or `compose up` of a live agent's name is refused
  without resetting that agent's recorded usage; usage is reset only once
  the new run holds the name. Before, the refused start zeroed it and the
  live broker's next write refilled the budget.
- Budgets: `on_exceed` is honoured by the broker, `pause` resumes, bursts
  cannot overshoot a budget, and leaked reservations are swept after 10
  minutes.
- Circuit breaker: `max_total_cost_usd` is enforced at admission instead of
  only by a poll (every 2 s on one broker, every report with a
  `budget_store`), which let a burst overshoot it badly ($3.64 committed
  against $2.50 in the three-broker test). A request is sent only if the
  run's recorded cost, every in-flight request's estimate and its own
  estimate stay within the ceiling; the one that would pass it trips the
  breaker and gets `503` (reason `cost_ceiling`). Brokers sharing a
  `budget_store` lease the ceiling like an agent's cost budget
  (`qontain/<group>/__fleet__`), and a broker that cannot top up its
  ceiling lease trips the whole group. Overshoot is bounded by the
  agents' concurrency caps times the largest overrun of one request's
  estimate, per broker; under a ceiling, agents without a budget are also
  capped at 16 concurrent egress requests. The poll stays as a backstop.
- Lifecycle: stop signals reach the workload, zombies and recycled pids are
  never mistaken for live agents, failed or interrupted starts roll back
  what they started, `kill-all` stops docker containers and their
  networks, and crashed runs' firewall rules, cgroups and veths are
  reconciled on the next start.
- State: concurrent writers no longer lose updates to `state.json` and
  `usage.json`; a corrupt state file is moved aside instead of failing every
  command; a missing `HOME` uses the password database's home.
- Images: hard links and parent symlinks in layers resolve inside the
  rootfs; multi-platform indexes are pulled; a cached image is used, with a
  warning, when the registry is unreachable.
- Reporting: `run -d`, `compose up -d` and `kill-all` report background
  failures; `inspect`, `top`, `ps` and `events` show only recorded facts and
  escape terminal control characters; `logs --follow` no longer drops lines.

[Unreleased]: https://github.com/albyte-ai/qontain/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/albyte-ai/qontain/releases/tag/v0.1.0
