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
| `~/.qontain/usage.json` | Per-agent token/cost/tool/byte totals for the current run (reset when a live `compose up` starts), and per-agent totals for the current UTC day and month for budgets with a `period` (not reset) | egress broker (atomic write + advisory `flock`) |
| `~/.qontain/events/<run>.jsonl` | Flight recorder (append-only, newest 100 runs kept) | broker |
| `~/.qontain/supervisors/*.json` | Detached-supervisor registry | `compose up --detach` |
| `~/.qontain/run/<agent>/` | One directory per live agent: a vsock microVM's own root (an overlay or copy of the cached image, with the guest helper installed in it), its broker and published-port sockets, and the name claim held while it starts. Removed when the agent stops; leftovers of crashed runs are reconciled on the next start. Native agents' writable layers live under `/run/qontain/layers/<agent>` instead. | runtime |
| `~/.qontain/logs/` | `run-<agent>.log` for detached agents, `supervisor-*.log` for detached compose runs | `run -d`, `compose up -d` |
| `~/.qontain/images/`, `~/.qontain/agent-images/` | Cached base images; agent images from `qontain build`/`pull` | `run`, `build`, `pull` |

There is **no shared/replicated store and no cross-node coordination.** Two
qontain processes on different hosts do not see each other's agents, usage,
or budgets. Budgets, metering, and the aggregate circuit breaker are
enforced **per broker process**, so run one broker per trust/accounting
boundary and scope budgets to it. A proposal for sharing budgets across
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
  closed to them. On Linux each docker-backend agent gets an internal network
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
secret-looking `env` entries are stripped from the stored spec.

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
| `QONTAIN_BROKER_BIND` | Extra address for the compose egress broker (default `127.0.0.1`). It always also listens where agents reach it: `10.200.0.1` on the `qontain0` interface for native and microVM agents, and the `docker0` address for docker agents. A wildcard such as `0.0.0.0` exposes it on every interface and is only for setups that need that. `qontain broker` (sidecar) takes `--bind` instead and defaults to `127.0.0.1:9900`, which every container in the same ECS task or Kubernetes pod can reach. |
| `QONTAIN_MAX_REQUEST_BYTES` | Max inbound egress request body (default 32 MB). Raise for very large vision/context requests; bounds per-request memory. |
| `QONTAIN_EXTRA_CA_FILE` | A PEM bundle of extra CA certificates the broker trusts for upstream TLS (a TLS-inspecting proxy, a private model gateway), on top of the bundled Mozilla roots and the operating system's roots (on Linux, the system bundle such as `/etc/ssl/certs/ca-certificates.crt`, or `SSL_CERT_FILE`/`SSL_CERT_DIR`). A file that cannot be read or holds no certificate fails `compose up`, `run` and `qontain broker` at start. Read once per process. |
| `QONTAIN_LOG_FORMAT` | Set to `json` for structured JSON logs (log aggregation on EC2/ECS/k8s); default is human-readable. Levels via `RUST_LOG`. |
| `QONTAIN_BROKER_TOKEN` | When set, the broker requires the token on egress, channel and tool routes, sent as `X-Qontain-Token: <token>` (what the Python, TypeScript and Rust SDKs send) or `Authorization: Bearer <token>`; `/healthz` and `/metrics` stay open. Unset/empty = auth off. |
| `QONTAIN_CONTROL_TOKEN` | Operator credential for `POST /control/breaker` (trip or reset the circuit breaker). Never give it to agents. Unset: the breaker cannot be changed over HTTP. |
| `QONTAIN_METRICS_AUTH` | Set to `1` to also require the bearer token on `/metrics` (it exposes fleet spend/token totals). Off by default so Prometheus scraping works; needs `QONTAIN_BROKER_TOKEN`. `/healthz` is always open. |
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
  vector and against botocore's signer for Bedrock-shaped requests. It has
  not been run against the live Bedrock service.

### Provider base URLs

A brokered agent gets these variables, under any it is given with `-e`,
compose `env:` or the spec's `env`:

| Variable | When | Read by |
|----------|------|---------|
| `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` | Always | Anthropic and OpenAI SDKs |
| `GOOGLE_GEMINI_BASE_URL` | Always (`GEMINI_API_KEY` placeholder with a credential for `generativelanguage.googleapis.com`) | Python `google-genai` (checked in 3.0.0); other Gemini SDKs not checked |
| `AZURE_OPENAI_ENDPOINT` | `outbound` names exactly one Azure OpenAI resource host (`AZURE_OPENAI_API_KEY` placeholder with a credential for it) | OpenAI SDK `AzureOpenAI` (checked in Python `openai` 3.46; it appends `/openai/...`). `OPENAI_API_VERSION` is still yours to set |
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
- Each budgeted agent may have at most `budget.max_concurrent_requests`
  egress requests in flight (default 16); more are refused with `429`
  (reason `concurrency_limit`). Requests are admitted on their estimates, so
  this bounds how far a burst can overshoot when actual usage exceeds them.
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
