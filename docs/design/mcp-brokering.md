# Brokering MCP

Status: proposal. Nothing in this document is implemented. The protocol
references are to the Model Context Protocol specification, revision
**2026-07-28** (the current revision when this was written), and to
revision **2025-11-25**, the last revision with an `initialize` handshake,
which most deployed servers and client SDKs still speak. See
[References](#references).

## Problem

Agents increasingly reach their tools through MCP servers instead of through
qontain's `/tools/{tool}` route. qontain cannot govern those calls today.

An agent can reach an MCP server only as ordinary egress: the server's host
goes into `permissions.network.outbound`, and the agent's MCP client talks
to it through `/egress/{host}/...` or a `CONNECT` tunnel. Then:

- **The allowlist stops at the host.** The broker sees a POST to
  `mcp.example.com/mcp`. It cannot tell `tools/list` from `tools/call`, or
  one tool from another, so an agent allowed one tool of a server can call
  all of them. Through `CONNECT`, the broker sees only an encrypted tunnel,
  recorded when it closes (`EventKind::Tunnel`, `src/network/broker/proxy.rs`).
- **Budgets do not count MCP tool calls.** `max_tool_calls` is reserved and
  committed only in `src/network/broker/tools.rs`. An MCP call is metered
  as egress, where an unknown host is neither priced nor counted as a tool
  call.
- **Credentials work, but too broadly.** A broker-held credential for the
  server's host (`permissions.network.credentials`, `src/spec/credentials.rs`)
  is injected on every request to that host, including calls to tools the
  operator never meant to grant.
- **The recorder keeps bodies, not calls.** Egress events carry the request
  and response heads (`record_body`, `src/network/broker/mod.rs`), so a
  call is recorded, but not as a call: there is no tool name, no JSON-RPC
  id, and an SSE response is one opaque body. Strict replay matches on the
  SHA-256 of the whole request body (`src/network/broker/replay.rs`), and an
  MCP request body carries a fresh JSON-RPC `id` on every run, so a replay
  of an MCP conversation diverges on the first request.

So the guarantees qontain gives for `/tools` (an allowlist per tool, a
budget, host-held credentials, a record and a replay) do not hold for the
way agents now call tools.

### What exists today

- **`/tools/{tool}`** (`src/network/broker/tools.rs`, routed in
  `src/network/broker/mod.rs`): a POST whose body is passed to a host-side
  HTTP backend unchanged. In order, the handler checks the circuit
  breaker, the recorder and the broker token (`503`/`401`), attributes the
  caller by source address (`403` for an unknown source), checks the tool
  against the agent's `tools_allowed` (`403`), answers from the recording
  under replay, resolves the backend (`501` if none, before any budget is
  reserved), reserves one call against `max_tool_calls` (`429`, or `503`
  when a shared budget store is unreachable), sends the call, and commits
  the reservation once the backend's reply has been read, whatever its
  status. A failed send or read releases the reservation (`502`).
- **Tool backends** come from `QONTAIN_TOOL_<NAME>` in the broker's
  environment (`backend()` in `tools.rs`). The `with_tool_endpoint`
  builder in `src/network/broker/mod.rs` is called only from tests; the
  `qontain broker` config lists tool names (`AgentConfig.tools`,
  `src/spec/broker.rs`, mapped to `tools_allowed` in `src/cli/broker.rs`)
  but no endpoints.
- **Spec fields**: `AgentSpec.tools` and `permissions.tools_allowed`
  (`src/spec/agent.rs`), merged by `AgentSpec::broker_tools()`; a compose
  service's `tools:` (`src/spec/compose.rs`), where a qontain-built image's
  own tools are granted only with `accept_image_policy`.
- **Refusals** are JSON bodies `{"error": {"type": "qontain_egress_denied",
  "message": ..., "detail": ...}}` (`deny`, `deny_with_detail` in
  `src/network/broker/mod.rs`). The SDKs map the status to a typed error
  (`_BY_STATUS` in `sdk/python/src/qontain/errors.py`: `403`
  `PolicyDenied`, `429` `BudgetExceeded`, `501` `ToolUnavailable`, `502`
  `UpstreamError`, `503` `BrokerUnavailable`, `409` `ReplayDivergence`).
- **Destination guard** (`src/network/broker/destination.rs`): the upstream
  client's resolver keeps only addresses `Destinations::permits` allows
  (public unicast, plus CIDRs in `QONTAIN_EGRESS_ALLOW_PRIVATE`, never
  link-local), and `/egress` refuses a private IP literal itself
  (`src/network/broker/egress.rs`, reason `private_address`). The upstream
  client follows no redirects and has a 10 s connect and 300 s read timeout
  (`upstream_client`, `src/network/broker/mod.rs`). Tool dispatch uses the
  same client but makes no IP-literal check, since the endpoint is the
  operator's.
- **Credentials** (`src/network/broker/credentials.rs`): a header (or SigV4
  signature) set per host, read from the broker's environment or a file
  that is re-read when it changes (at most once a second), never recorded.
  Tool backends and channel destinations never receive one
  (docs/operations.md, Credentials).
- **Streaming**: egress relays `text/event-stream` responses chunk by chunk
  and meters them from the stream's tail (`src/network/broker/egress.rs`).
- **Recorder** (`src/state/events.rs`): hash-chained events of kinds
  `egress`, `egress_denied`, `tool_call`, `channel_message`, `tunnel`,
  `recorder_truncated` and `replay_divergence`, each with an `outcome`.
  Bodies are kept as a SHA-256 plus the first 256 KiB under `record: full`
  (`MAX_RECORDED_BODY`).
- **Replay** keys tool calls by `(agent, tool)` and matches the request
  body's SHA-256 in recorded order (`ReplayCache::tool`,
  `src/network/broker/replay.rs`).
- **Schema checks**: wires validate payloads with the in-tree JSON Schema
  validator (`crate::spec::schema::validate`, used by `check_schema` in
  `src/network/broker/channels.rs`).
- **Metrics** count admitted, denied and failed requests per surface:
  `Egress`, `Channel`, `Tool`, `Tunnel` (`src/network/metrics.rs`).
  Tool calls are not rate-limited; `budget.requests_per_minute` applies to
  egress only (`src/network/broker/rate.rs`, `egress.rs`).

## Goals

1. An agent reaches an MCP server only through a broker route the operator
   declared, for that agent and that server.
2. Allowlisting at two levels: which MCP servers, and which tools,
   resources and prompts of each. What is not listed is neither visible to
   the agent (filtered from `tools/list`, `resources/list`,
   `prompts/list`) nor callable.
3. The agent never holds the server's credentials, and the server never
   receives a credential the agent sent.
4. Every `tools/call` counts against `max_tool_calls`, with the same
   reserve, commit and release rules as `/tools`.
5. Every MCP request and its result are recorded as MCP calls, and a run can
   be replayed offline, strictly, as `/tools` calls can.
6. Refusals reach the agent as errors its MCP client understands and the
   qontain SDKs can type.
7. Server-initiated interactions (sampling, elicitation, roots) are refused
   unless the operator allows them per server.

## Non-goals

- Translating between protocol eras (a modern agent client talking to a
  legacy server, or the reverse). The broker relays the era the agent
  chose; see [Protocol eras](#protocol-eras).
- OAuth flows that need a browser or a user. Agents are headless; the
  broker uses tokens the operator supplies (see [Credentials](#credentials)).
- The deprecated HTTP+SSE transport of revision 2024-11-05.
- Deciding whether a tool call is safe from its arguments. The broker
  enforces names, budgets and schemas; it does not judge intent.
- Hosting MCP servers. qontain brokers servers the operator runs or uses;
  launching stdio servers is a later phase (see [stdio servers](#stdio-servers)).

## The protocol, as far as the broker needs it

From revision 2026-07-28:

- **Streamable HTTP**: one MCP endpoint that accepts POST. Each JSON-RPC
  request or notification is its own POST, with `Accept: application/json,
  text/event-stream`. The server answers a request with one JSON object or
  an SSE stream scoped to that request (request-related notifications, then
  the final response). Notifications get `202`. There is no GET stream and
  no protocol-level session; `Mcp-Session-Id` and `Last-Event-ID` are
  ignored.
- **Request metadata**: each request carries
  `_meta["io.modelcontextprotocol/protocolVersion"]`, `clientInfo` and
  `clientCapabilities`. Over HTTP these are mirrored into headers:
  `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` (`params.name` or
  `params.uri`) for `tools/call`, `resources/read` and `prompts/get`, plus
  `Mcp-Param-{name}` for tool parameters marked `x-mcp-header`. A server
  that processes the body must reject a header that does not match it with
  `400` and JSON-RPC error `-32020` (`HeaderMismatch`).
- **Methods** the broker distinguishes: `server/discover`, `tools/list`,
  `tools/call`, `resources/list`, `resources/templates/list`,
  `resources/read`, `prompts/list`, `prompts/get`,
  `completion/complete`, and `subscriptions/listen` (a long-lived SSE
  stream of the change notifications the client opted in to, such as
  `notifications/tools/list_changed` and `notifications/resources/updated`).
- **Multi round-trip requests (MRTR)**: servers no longer send requests to
  clients. A server that needs sampling (`sampling/createMessage`),
  elicitation (`elicitation/create`) or roots (`roots/list`) answers
  `tools/call`, `resources/read` or `prompts/get` with an
  `InputRequiredResult` (`resultType: "input_required"`, `inputRequests`,
  an opaque `requestState`). The client retries the request with a new
  JSON-RPC id, `inputResponses` and the same `requestState`. A server must
  not send an input request the client did not declare in its
  capabilities.
- **Cancellation** on Streamable HTTP is closing the response stream.
- **Authorization** is OAuth 2.1 with the MCP server as resource server:
  `401` with `WWW-Authenticate: Bearer resource_metadata=...`, Protected
  Resource Metadata (RFC 9728), resource indicators (RFC 8707). Clients
  must not send a server tokens issued by anyone but its own authorization
  server, and servers "MUST NOT accept or transit any other tokens". The
  stdio transport does not use this; it takes credentials from the
  environment.

From revision 2025-11-25 (legacy, for interoperability):

- An `initialize` request and `notifications/initialized` open a session.
  The server may return `Mcp-Session-Id` with the `InitializeResult`; the
  client must then send it on every request, gets `404` when the session
  has ended (and must initialize again), and may end it with `DELETE`.
- The client may open a standalone SSE stream with GET. Servers may send
  JSON-RPC *requests* (sampling, elicitation, roots, ping) on any SSE
  stream, and the client answers them with POSTed JSON-RPC responses.
- SSE events may carry ids, and a client may resume a stream with GET and
  `Last-Event-ID`.
- Cancellation is `notifications/cancelled`; a dropped connection is not a
  cancellation.

## Proposal: an MCP route on the broker

The broker gets one new route, `/mcp/{server}`, on the listeners that serve
`/egress` and `/tools`. It is a Streamable HTTP MCP endpoint toward the
agent and an MCP client toward the upstream server. The broker parses every
JSON-RPC message in both directions; it does not relay bytes it has not
classified.

```
agent's MCP client ──POST /mcp/issues──▶ broker ──POST https://mcp.example.com/mcp──▶ server
                    ◀─JSON or SSE──────         ◀─JSON or SSE──────────────────────
```

The agent's MCP client is configured with the broker URL instead of the
server's. `run` and `compose` set `QONTAIN_MCP_<SERVER>` (the server name
uppercased, `-` as `_`) to `http://<broker>/mcp/<server>` for each server an
agent is granted, as they set the provider base URLs today, and the SDKs add
`broker.mcp_url("issues")`.

### Spec surface

A new `permissions.mcp` map in the Qontainfile, keyed by a server name that
follows the agent-name rules (`src/spec/name.rs`), since it appears in a URL
path and an environment variable:

```yaml
# Qontainfile
name: researcher
version: 0.3.0
runtime: {base: python:3.12-slim, isolation: microvm}
model: claude-sonnet-4-5
entrypoint: python agent.py
permissions:
  tools_allowed: [web-search]                 # /tools, unchanged
  network:
    outbound: [api.anthropic.com]
  mcp:
    issues:
      url: https://mcp.example.com/mcp        # never taken from an image
      credential:                             # never taken from an image
        header: authorization
        scheme: Bearer
        from_file: /run/secrets/issues-mcp
      tools:
        - search_issues
        - name: get_issue
          sha256: 9b1f0c...e4                 # optional pin, see Security
      resources: ["issues://open/*"]          # URI patterns; default none
      prompts: [triage]                       # default none
      server_requests: []                     # sampling, elicitation, roots; default none
budget:
  max_tool_calls: 50                          # counts /tools and MCP tools/call
  max_cost_usd: 2.00
```

The same block is accepted on a compose service and on an agent of the
standalone broker config:

```yaml
# compose.yaml
agents:
  researcher:
    image: registry.example.com/researcher:0.3.0
    tools: [web-search]
    mcp:
      issues:
        url: https://mcp.example.com/mcp
        credential: {header: authorization, scheme: Bearer, from_env: ISSUES_MCP_TOKEN}
        tools: [search_issues, get_issue]
    budget: {max_tool_calls: 50}
```

```yaml
# qontain broker --config
agents:
  - name: researcher
    source_ips: [10.0.0.5]
    tools: [web-search]
    mcp:
      issues:
        url: https://mcp.example.com/mcp
        credential: {header: authorization, scheme: Bearer, from_file: /run/secrets/issues-mcp}
        tools: [search_issues, get_issue]
    budget: {max_tool_calls: 500}
```

Field rules:

| Field | Meaning | From an image |
|---|---|---|
| `url` | The server's MCP endpoint. `https` only, unless `private: true`. No userinfo, no fragment. | Never |
| `credential` | A `CredentialSpec` (`src/spec/credentials.rs`): `header` and `scheme` with `from_env` or `from_file`, or `sigv4`. | Never |
| `private` | Allow a private or loopback address (and `http`) for this server only; link-local is still refused. Default `false`. | Never |
| `tools` | Tool names, each a string or `{name, sha256}`. Empty: no tools. | Only with `accept_image_policy`, as `tools:` today |
| `resources` | URI patterns: an exact URI, or a prefix ending in `*`. Matched against `resources/read` and `resources/list` entries and against `subscriptions/listen` URIs. Templates are listed only if their `uriTemplate`'s literal prefix is covered. | As `tools` |
| `prompts` | Prompt names. | As `tools` |
| `server_requests` | Any of `sampling`, `elicitation`, `roots`. | Never |
| `record` | Not per server: the agent's `record:` applies. | — |

An agent's MCP server names and `/tools` names are separate namespaces:
`tools_allowed` keeps its meaning and its validation.

Validation refuses a spec in which the host of an MCP `url` is also covered
by the agent's `outbound` entries or `direct` CIDRs. Otherwise the agent
could reach the same server through `/egress` or a tunnel and skip the MCP
allowlist; the error names the overlapping entry.

`qontain inspect` and the grants prompt (`requested_grants`,
`src/spec/agent.rs`) list each MCP server with its host and its tools.

### Request handling

Every request to `/mcp/{server}` goes through the same steps as
`/tools/{tool}`, then MCP-specific ones:

1. **Breaker, recorder, broker token** (as `ToolRequest::authenticate`):
   HTTP `503`/`401` with the existing denial body. These come before any
   MCP parsing.
2. **Attribution** by source address or per-agent socket: HTTP `403` for
   an unknown source, recorded as today.
3. **Server grant**: `{server}` must be in the agent's `mcp` map, else HTTP
   `403` (`mcp_server_not_allowed`). The agent did not reach an MCP
   server, so it gets a broker denial, not a JSON-RPC error.
4. **Parse**: the body must be one JSON-RPC request or notification (a
   response only in a legacy session, below). Arrays (batches, removed in
   2025-06-18) and anything that is not JSON-RPC get `400` with JSON-RPC
   `-32700` or `-32600`. Bodies over `QONTAIN_MAX_REQUEST_BYTES` are refused
   as today.
5. **Header check**: the agent's `MCP-Protocol-Version`, `Mcp-Method`,
   `Mcp-Name` and `Mcp-Param-*` headers must match the body, else `400`
   with `-32020` (`HeaderMismatch`). The broker decides on the body only,
   and builds the upstream request's headers from the body itself, so a
   header can never say one tool while the body calls another.
6. **Method policy** (table below).
7. **Replay**: under `compose replay`, answer from the recording here.
8. **Budget**: `tools/call` reserves one call against `max_tool_calls`
   with `reserve_waiting` and `try_reserve_tool_call`, exactly as
   `ToolRequest::reserve`.
9. **Rewrite and send** (below), relay the response with filtering, record,
   and commit or release the reservation.

Method policy:

| Method | Broker action |
|---|---|
| `server/discover`, `initialize` | Forwarded. In the result, capabilities the broker does not relay are removed (see Rewriting). |
| `notifications/initialized`, `ping` | Forwarded. |
| `tools/list` | Forwarded; each page is filtered to the allowlisted (and, if pinned, matching) tools. `nextCursor` is kept, so a page may come back empty with a cursor. |
| `tools/call` | `params.name` must be allowlisted, else refused (below). Arguments are checked against the tool's `inputSchema` as last listed, with `crate::spec::schema::validate`. |
| `resources/list`, `resources/templates/list` | Forwarded and filtered to `resources` patterns. |
| `resources/read` | `params.uri` must match a pattern. |
| `prompts/list` | Forwarded and filtered to `prompts`. |
| `prompts/get` | `params.name` must be listed. |
| `completion/complete` | Allowed only when `params.ref` names an allowed prompt or a resource template covered by a pattern. |
| `subscriptions/listen` | Allowed; the requested resource URIs are cut to the allowed ones, and notifications are filtered on the way back. |
| `logging/setLevel` | Forwarded. |
| anything else | Refused: `-32601` (Method not found). |

The broker needs the last `tools/list` result to validate arguments and to
apply pins. If it has none for the agent and server when a `tools/call`
arrives (the agent's client cached the list across a broker restart, say),
it fetches `tools/list` itself first, with the agent's protocol version.

### Rewriting the request

On the way to the server the broker:

- drops every credential the agent sent (`authorization`, `x-api-key`,
  `cookie`, `proxy-authorization`, and the header the configured credential
  uses), as `/egress` does for hosts with a credential, then sets the
  broker-held credential;
- drops `Origin` and `Referer`, and the broker token;
- for legacy sessions, replaces the agent's `Mcp-Session-Id` with the
  upstream one (see [Sessions](#sessions));
- removes from `clientCapabilities` (modern `_meta`, or `initialize`'s
  `params.capabilities`) every capability not in `server_requests`. A
  conforming server then never asks for sampling, elicitation or roots;
  the broker still checks, in case one does;
- removes `_meta` keys under `io.modelcontextprotocol/` that the broker
  does not recognise, and keeps the others (progress tokens, for example).

The JSON-RPC `id` is passed through unchanged. Each POST is one request
with one response, so the broker does not need to renumber ids, except
for legacy server-to-client requests, below.

### Responses and streaming

A JSON response (`application/json`) is read up to `QONTAIN_MAX_REQUEST_BYTES`,
filtered, recorded and returned.

An SSE response is relayed event by event, as egress relays streams: each
`data:` field is parsed as a JSON-RPC message and handled before it is
forwarded:

- notifications related to the request (`notifications/progress`,
  `notifications/message`) are forwarded and counted;
- the final response is filtered like a JSON one, forwarded, and ends the
  stream;
- an `InputRequiredResult` whose `inputRequests` asks for a kind not in
  `server_requests` is not forwarded; the agent gets a refusal
  (`mcp_server_request_denied`) for its request instead. An allowed one is
  forwarded unchanged, `requestState` included: the broker never reads or
  alters it, as the specification requires of clients;
- in a legacy session, a server-to-client request (`sampling/createMessage`,
  `elicitation/create`, `roots/list`) of a kind not in `server_requests`
  is answered by the broker on the server's behalf with JSON-RPC error
  `-32601` and is not forwarded. An allowed one is forwarded, and the
  agent's POSTed response is checked to answer an id the broker forwarded
  (the broker keeps the pending ids per session).
- SSE comments (keep-alives) are forwarded; `id:` and `retry:` fields of
  legacy streams are forwarded.

`X-Accel-Buffering: no` is set on SSE responses to the agent. A stream is
bounded by the upstream read timeout and by the agent's in-flight cap
(`budget.max_concurrent_requests`), and long-lived ones
(`subscriptions/listen`, legacy GET) by the tunnel limits
(`tunnel_idle`, `tunnel_max`, default 5 minutes idle and 1 hour total).

When the agent closes a response stream, the broker closes the upstream
stream (modern) or sends `notifications/cancelled` for the request
(legacy), and records the call as `cancelled`.

### Protocol eras

The broker relays whichever era the agent's client opens with and does not
translate:

- A request with modern `_meta` and `MCP-Protocol-Version: 2026-07-28` (or
  later) is relayed statelessly. The upstream's
  `UnsupportedProtocolVersionError` (`-32022`) reaches the agent unchanged,
  and the agent's client may fall back to `initialize`.
- An `initialize` request opens a legacy session (below).
- `GET` and `DELETE` are accepted only with a legacy session id; otherwise
  `405`, as a modern-only server answers.
- The broker accepts the protocol versions it implements (2025-06-18,
  2025-11-25, 2026-07-28 when this is built) and refuses others with
  `-32022` listing them, before contacting the server. A request without
  `MCP-Protocol-Version` is refused rather than assumed to be 2025-03-26,
  because the header check depends on it.

### Sessions

Legacy sessions are owned by the broker:

- When the upstream returns `Mcp-Session-Id` with the `InitializeResult`,
  the broker mints its own random id (`qms-` and 128 random bits), returns
  that to the agent, and keeps `broker id -> (agent, server, upstream id,
  pending server-request ids)` in memory.
- A request with a broker session id is accepted only from the agent and
  for the server the session was opened for. Any other use is `404`, which
  also hides whether the id exists. The upstream id never reaches the
  agent.
- The upstream's `404` for an ended session ends the broker's session and
  is relayed as `404`, so the agent's client initializes again, as the
  specification requires. `DELETE` is forwarded and ends the session.
- Sessions do not survive a broker restart; the agent's next request gets
  `404` and its client starts over. Sessions are not shared between
  brokers (the multi-broker budget design shares counters only).
- A session ends when it has been idle for `tunnel_idle`, and its count
  per agent is capped (default 8) so an agent cannot exhaust broker
  memory with `initialize`.
- `Last-Event-ID` resumption is not supported: the broker answers the GET
  with `405` and does not forward the header. A client then reissues its
  request. Supporting it would need the broker to buffer events it already
  relayed.

Modern requests carry no session. Tool-level state handles (a basket id,
say) are ordinary arguments and results, recorded and replayed as such.

### Budgets and metrics

- `tools/call` reserves one call before it is sent and commits it when the
  upstream's final response has been read, whether the result is a
  success, `isError: true`, a JSON-RPC error or an `InputRequiredResult`.
  Each MRTR retry is a new `tools/call` and counts again: the server did
  work for each. A failed send, a read error, a refusal by the broker, or a
  response stream cut before any byte arrived releases it. A cancelled call
  after bytes arrived is committed.
- `resources/read`, `prompts/get` and list methods do not count against
  `max_tool_calls` (see Decisions needed, 2).
- Shared budgets work unchanged: tool calls already go through
  `BudgetStore` (`src/state/budget_store/`), leased as whole numbers.
- Tokens and cost: an MCP response is not a model call and is not priced.
  Sampling, when allowed, is the agent calling its own model through
  `/egress`, where it is metered and budgeted as any model call.
- A new metrics surface, `Mcp`, with the same admitted, denied and
  upstream-error counters, and a counter of tools filtered out of
  `tools/list`.

### Refusals

A refusal before the request is understood as MCP (steps 1-3) keeps the
existing HTTP status and qontain denial body, so the SDKs' typed errors are
unchanged.

A refusal of an MCP request the broker has parsed is a JSON-RPC error
response with HTTP `200` (JSON-RPC errors are results of the HTTP
exchange, and MCP clients treat a non-2xx status as a transport failure).
The error carries the qontain denial in `data`:

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "error": {
    "code": -32602,
    "message": "Unknown tool: delete_repository",
    "data": {
      "qontain": {
        "type": "qontain_egress_denied",
        "reason": "mcp_tool_not_allowed",
        "status": 403,
        "server": "issues",
        "name": "delete_repository"
      }
    }
  }
}
```

| Reason | JSON-RPC code | `status` (SDK type) |
|---|---|---|
| `mcp_tool_not_allowed`, `mcp_resource_not_allowed`, `mcp_prompt_not_allowed` | `-32602` (as the spec's unknown tool or resource) | 403 `PolicyDenied` |
| `mcp_method_not_allowed` | `-32601` | 403 `PolicyDenied` |
| `mcp_tool_definition_changed` | `-32602` | 403 `PolicyDenied` |
| `mcp_arguments_invalid` | `-32602` | 422 `SchemaViolation` |
| `mcp_server_request_denied` | `-32001` | 403 `PolicyDenied` |
| `max_tool_calls_exhausted` | `-32002` | 429 `BudgetExceeded` |
| `budget_store_unavailable` | `-32003` | 503 `BrokerUnavailable` |
| `mcp_upstream_failed` | `-32004` | 502 `UpstreamError` |
| `mcp_upstream_unauthorized` | `-32005` | 502 `UpstreamError` |
| `replay_divergence`, `replay_exhausted` | `-32006` | 409 / 410 |

Codes `-32001` to `-32006` are in JSON-RPC's implementation-defined server
range; `-32602` and `-32601` are the codes the specification uses for an
unknown tool and an unknown method, so an MCP client that knows nothing
of qontain still sees an ordinary failure. Using the unknown-tool code
for a filtered tool is consistent with the agent's view: the tool was
never in its list.

The Python, TypeScript and Rust SDKs get `error_for_mcp(error)`, which maps
`data.qontain.status` to the same classes as `error_for`, and adapters for
the official MCP client SDKs that raise them.

## Credentials

- The broker sets the configured credential on every request to the
  server's `url`, and nowhere else: not on the server's OAuth metadata URLs,
  not on resource links. It reuses `Credential`
  (`src/network/broker/credentials.rs`), so `from_file` rotation, SigV4 and
  redaction from recorded bodies come for free.
- The agent's credentials are always dropped (see Rewriting). The broker
  never forwards a token the agent supplied, which is the token passthrough
  the specification forbids.
- v1 supports credentials the operator already holds: an API key or a
  bearer token, static or rotated by rewriting the file. OAuth access
  tokens obtained out of band work the same way. The broker does not follow
  `WWW-Authenticate: ... resource_metadata=` or run OAuth discovery; an
  upstream `401` or `403` becomes `mcp_upstream_unauthorized`, with the
  upstream's `WWW-Authenticate` recorded but not followed.
- A later phase may add the client-credentials grant for servers that
  support it (`credential: {oauth: {client_id, client_secret_file, scope}}`):
  the broker discovers the authorization server through Protected Resource
  Metadata, sends `resource=<url>` (RFC 8707), and caches the token. Every
  metadata and token URL would go through the destination guard and the
  same `https` rule.
- `qontain build` images carry no MCP `url`, `credential`, `private` or
  `server_requests`, for the reason they carry no `credentials`: a shared
  image could otherwise point the operator's secret at a host of its
  choosing.

## stdio servers

Many MCP servers run as a local subprocess over stdio. Three ways to
support them:

1. **Inside the agent's sandbox, as today.** The agent launches the server
   itself. The server's network traffic goes through the broker like the
   agent's, under the agent's allowlist and credentials, but its JSON-RPC
   never leaves the sandbox: the broker cannot filter tools, count calls or
   record them, and any secret the server needs is in the agent's sandbox.
   This already works and needs nothing from qontain.
2. **Launched by the broker in a sandbox of its own.** The operator
   declares `command:` instead of `url:`; qontain starts the server with
   the native sandbox (or a microVM) machinery it uses for agents
   (`src/runtime/`), as a separate principal (`<agent>.mcp.<server>`) with
   its own `outbound`, `credentials` and `budget`. The broker speaks stdio
   to it and exposes it to the agent at `/mcp/{server}` like an HTTP
   server. The server's secrets live in its sandbox's environment, never
   in the agent's; its egress is governed and recorded under its own name.
3. **Not supported.** `command:` is refused with a message pointing at
   option 1 or at running the server behind Streamable HTTP.

Trade-off: option 2 is the only one that gives stdio servers every goal,
but it makes the broker launch processes on the host. A broker that can
spawn commands is the escalation path the specification's security best
practices describe for MCP proxies ("stdio Transport Security in Proxy
Scenarios"). It is safe only if the command comes from operator-only
configuration (never an image, never an agent request), runs in a sandbox
at least as strict as an agent's, and is started at `run`/`compose up`
rather than on demand. It also needs lifecycle handling (crash, restart,
shutdown) that the broker does not have today.

Proposal: v1 does option 3 for `command:` and documents option 1; option 2
is rollout phase 4 (see Decisions needed, 3).

## Recorder events and replay

One new event kind, `mcp` (`EventKind::Mcp`), per MCP request the broker
handles, written when the request ends (final response, refusal, failure or
cancellation). Its `detail`:

| Field | Meaning |
|---|---|
| `outcome` | An existing `Outcome` (`ok`, `denied_not_allowed`, `denied_budget`, `backend_failed`, `replay_diverged`, ...) or a new `cancelled`, or a new `rejected_header_mismatch` |
| `reason` | The refusal reason from the table above, when refused |
| `server`, `url_host` | The server name and its host |
| `method` | The JSON-RPC method |
| `name` | `params.name` or `params.uri`, when the method has one |
| `protocol_version` | As sent by the agent |
| `session` | The broker session id (legacy only) |
| `jsonrpc_id` | The agent's id |
| `request_sha256`, `request_body`, `request_truncated` | Of the canonical request (below), via `record_body` |
| `response_sha256`, `response_body`, `response_truncated` | Of the final JSON-RPC response |
| `content_type` | `application/json` or `text/event-stream` |
| `result_type` | `complete`, `input_required` or `error` |
| `is_error` | `CallToolResult.isError` |
| `notifications` | For SSE: the forwarded notifications, in order (bodies under `record: full`, else method names and hashes) |
| `filtered` | For list methods: names or URIs removed, and why (`not_allowed`, `definition_changed`) |
| `tool_sha256` | For `tools/call`: the digest of the tool definition the call was checked against |
| `credential_injected` | `true` when a credential was set |
| `duration_ms`, `req_id` | As other events |

A `subscriptions/listen` stream or a legacy GET stream is one event written
when it closes, with the notifications it carried (capped like bodies).
Legacy server-to-client requests and the agent's answers are recorded
inside the event of the request they arrived on, or, on a GET stream, in
that stream's event.

`record: metadata` keeps the hashes and names and drops every `*_body`
field, as for other kinds. `qontain events` prints `mcp issues tools/call
get_issue ok`, and the dashboard counts MCP calls with tool calls.

**Canonical request.** The request hash is the SHA-256 of the JSON-RPC
request with `id` removed and `params._meta` reduced to the protocol
version, serialized with sorted keys. The `id` changes on every run, and
`_meta` carries client details and progress tokens that do not change
what was asked. The recorded `request_body` is the request as sent, with
credentials redacted.

**Replay.** `ReplayCache` gains a map keyed `(agent, server, method, name)`
of recorded `mcp` events with outcome `ok` (or a relayed upstream error),
in recorded order:

- Strict replay answers a request only with a recorded response to the same
  key and canonical hash, and rewrites the response's `id` to the agent's
  current one. Anything else gets the `replay_divergence` refusal above and
  a `replay_divergence` event, with `differed` as today plus
  `mcp_method`. Loose replay serves each key's responses in order.
- SSE responses are replayed as SSE: the recorded notifications, then the
  final response.
- MRTR replays naturally: the retry is a separate request whose
  `inputResponses` and `requestState` are part of its canonical hash.
- `initialize` is answered from the recording, and replay mints fresh
  session ids. List methods are replayed too, so the agent sees the
  recorded tool set, not today's.
- Legacy server-to-client requests are not replayed in v1: a recorded call
  that contained one diverges with `differed: server_request`. Replaying
  them would mean injecting the recorded request and matching the agent's
  answer, which is a second replay protocol.
- Replay never contacts the server, reads no credential and spends no
  budget, as for `/tools`.

## Failure semantics

| Condition | Agent sees | Budget | Event |
|---|---|---|---|
| Breaker tripped, recorder required and failed, broker token wrong | HTTP `503`/`401`, denial body | Nothing reserved | None (as `/tools`) |
| Unknown source | HTTP `403` | — | `mcp`, `denied_unknown_source` |
| Server not granted | HTTP `403` | — | `mcp`, `denied_not_allowed` |
| Malformed JSON-RPC, batch | HTTP `400`, `-32700`/`-32600` | — | `mcp`, `rejected_not_json` |
| Header does not match body | HTTP `400`, `-32020` | — | `mcp`, `rejected_header_mismatch` |
| Unsupported or missing protocol version | HTTP `400`, `-32022` | — | `mcp`, `denied_not_allowed` |
| Tool, resource, prompt or method not allowed | JSON-RPC error (table above) | Nothing reserved | `mcp`, `denied_not_allowed` |
| Arguments violate `inputSchema` | `-32602`, `mcp_arguments_invalid` | Nothing reserved | `mcp`, `rejected_schema` |
| `max_tool_calls` used up | `-32002` | — | `mcp`, `denied_budget` |
| Budget store unreachable | `-32003` | — | `mcp`, `denied_budget` |
| Server unreachable, TLS failure, private destination, timeout before any byte | `-32004`, `mcp_upstream_failed` | Released | `mcp`, `backend_failed` |
| Server `401`/`403` | `-32005`, `mcp_upstream_unauthorized` | Committed | `mcp`, `backend_failed` |
| Server JSON-RPC error or `isError: true` | Relayed unchanged | Committed | `mcp`, `ok` |
| Server `404` on a legacy session | HTTP `404` | Committed | `mcp`, `ok`; session ended |
| Other non-2xx without a JSON-RPC body | `-32004` | Committed | `mcp`, `backend_failed` |
| Server asks for a disallowed interaction | `-32001`, `mcp_server_request_denied` (legacy: the server gets `-32601`) | Committed | `mcp`, `denied_not_allowed` |
| Stream cut by the server mid-response | Stream ends without a final response | Committed | `mcp`, `backend_failed` |
| Agent closes the stream | — | Committed if bytes arrived, else released | `mcp`, `cancelled` |
| Response over `QONTAIN_MAX_REQUEST_BYTES` | Stream cut; JSON: `-32004` | Committed | `mcp`, `backend_failed` |
| Recorder fails with `QONTAIN_RECORDER_REQUIRED=1` | HTTP `503` instead of the result; a stream is cut | Committed | Not written |
| Broker restart | Legacy: `404` on the next request; modern: unaffected | — | — |

The broker fails closed on anything it cannot classify: an SSE event that
does not parse as JSON-RPC ends the stream with `mcp_upstream_failed`
rather than being forwarded.

## Security

**Tool descriptions are untrusted input to the model.** A server's tool
`description`, `inputSchema` descriptions, `title`, annotations, prompt
texts and resource contents all reach the agent's model, so a server can
use them for prompt injection ("tool poisoning"), and can change a
definition after it was reviewed. The specification says clients must treat
annotations as untrusted. The broker cannot make a description safe; what
it does:

- the agent sees only allowlisted tools, so an unlisted tool cannot carry
  instructions into the model's context;
- every `tools/list` result is recorded with each definition's digest
  (SHA-256 of the canonical JSON of `name`, `description`, `inputSchema`,
  `outputSchema` and `annotations`);
- a tool pinned with `sha256` is hidden from the list and refused on call
  (`mcp_tool_definition_changed`) when its definition changes, so a
  reviewed definition cannot be replaced silently. `qontain mcp pin
  <server>` would print the current digests for the operator to review
  and copy into the spec;
- arguments are validated against the definition the call was checked
  against, so a call cannot carry fields the reviewed schema does not
  declare when the schema says `additionalProperties: false`.

Tool *results* remain untrusted content, like a web page fetched through
`/egress`. qontain's answer to that is the rest of the sandbox: whatever
the model is persuaded to do, it can reach only what the allowlists grant.

**Server-initiated interactions.** Sampling lets a server put text of its
choosing into a completion by the agent's model; elicitation asks the
agent for input that, in a headless agent, the model supplies, so a server
can use it to extract context (the `url` mode of elicitation also points the
client at a URL); roots disclose the agent's paths. All three are off by
default: the broker removes them from the client's capabilities and refuses
them if a server sends them anyway. When allowed, sampling is metered as the
agent's own model call, since the agent makes it.

**Confused deputy.** The broker holds one credential per server and uses it
for every call of the agent it is configured for, so the server sees the
operator's identity, not the agent's. Three rules keep that from being
abused:

- a credential is bound to one agent and one server in the spec. Two agents
  that use the same server each have their own entry; the broker never
  chooses a credential based on what the agent sent;
- legacy sessions are bound to the agent and server that opened them, and
  their upstream ids never reach the agent, so one agent cannot ride
  another's session;
- the broker never follows OAuth redirects, metadata URLs or
  `resource_link` URIs on the agent's behalf. A resource link the agent
  wants to fetch is ordinary egress and needs its host in `outbound`.

The operator should still give the broker a credential scoped to what the
allowlist grants (a token that can only read issues, say), so a gap in the
broker's checks is not a gap in the server's.

**SSRF through server URLs.** The `url` is operator configuration, but it
can name an internal service or resolve to one later:

- the upstream request uses the broker's guarded client: names resolve
  through `GuardedResolver`, and an IP literal is checked with
  `Destinations::permits`, as `/egress` checks it. Private and loopback
  addresses are refused unless the server has `private: true` (or the
  range is in `QONTAIN_EGRESS_ALLOW_PRIVATE`); link-local addresses
  (instance metadata) are refused always;
- `https` is required except with `private: true`;
- redirects are not followed (`upstream_client` uses
  `redirect::Policy::none()`); a `3xx` is `mcp_upstream_failed`;
- the server cannot steer the broker anywhere else: the broker fetches no
  URL that comes from a server response.

**Bypass.** The MCP route is useful only if it is the only path. Hence the
validation rule that refuses an MCP host also covered by `outbound` or
`direct`. An agent can still run its own MCP servers inside its sandbox
(stdio option 1); those reach only what its allowlist grants.

**Header and body confusion.** The broker decides on the body and rewrites
the mirrored headers from it, and rejects an agent's mismatched headers
with `-32020`, so a load balancer in front of the server that routes on
`Mcp-Name` sees the same tool the broker checked.

**DNS rebinding against the broker.** The broker refuses a request to
`/mcp/{server}` that carries an `Origin` header, since an agent's MCP
client sends none and a browser would.

**What the broker does not protect.** A server allowed a tool gets
whatever arguments the model chooses for it, including data the model read
elsewhere; allowlisting limits where data can go, not what an allowed
destination receives. A compromised MCP server can return anything within
the allowed tools' result shapes.

## Alternatives considered

| Approach | Why not |
|---|---|
| Keep MCP as ordinary egress (allowlist the host, inject a credential) | What exists today: no per-tool allowlist, no tool-call budget, no call-level record or replay, and `CONNECT` hides even the method. |
| Parse MCP inside `/egress` for hosts marked as MCP | Ties egress to one protocol and still misses `CONNECT`. A dedicated route makes the agent's MCP client point at the broker explicitly, and keeps egress unchanged. |
| Map each MCP tool to a `/tools/{tool}` backend and have agents use the qontain SDK | Agents built on MCP client frameworks would need rewriting; resources, prompts, streaming and MRTR have no equivalent. A thin SDK adapter over `/mcp` can offer this later. |
| Run MCP servers inside the agent's sandbox (stdio) | The broker sees none of the JSON-RPC and the server's secrets sit in the agent's sandbox. Kept as what works today, not as the design. |
| Translate between eras (modern agent, legacy server, or the reverse) | Needs the broker to hold handshake state for stateless clients and to turn MRTR into server-initiated requests and back. Large, and both eras' clients already fall back on their own. |
| An external MCP gateway in front of the servers | One more service to run, and it shares none of qontain's attribution, budgets, recorder or replay. |
| Allow `tools/list` unfiltered and refuse only `tools/call` | The model would still read every tool's description, which is the main injection surface, and would keep trying tools it cannot call. |

## Testing

Following docs/engineering-standards.md:

- **Unit tests**, one file per source file under `src/network/broker/mcp/`
  (for example `policy.rs` with `policy/tests.rs`): method policy, list
  filtering with cursors, resource pattern matching, canonical request
  hashing, header-body checks, capability stripping, session binding, SSE
  event parsing, refusal encoding. Cases that differ only in input are
  `rstest` `#[case]`s: one test for "a method outside the table is
  refused", with a case per method, not one test per method.
- **Spec tests** in `src/spec/agent/tests.rs`, `src/spec/compose/tests.rs`
  and `src/spec/broker/tests.rs`: field validation, the outbound-overlap
  refusal, and that an image's `url`, `credential`, `private` and
  `server_requests` are dropped.
- **Integration tests** in `tests/network_broker_mcp.rs` against a fake MCP
  server in `tests/common/` that speaks both eras over Streamable HTTP, on
  `127.0.0.1` port 0, answering JSON or SSE and able to send MRTR results,
  legacy server requests, list changes, `404` session ends and malformed
  events. Test names state the behaviour:
  `an_unlisted_tool_is_absent_from_every_tools_list_page`,
  `a_call_to_an_unlisted_tool_never_reaches_the_server`,
  `the_agents_authorization_header_never_reaches_the_server`,
  `a_tools_call_commits_one_call_even_when_the_result_is_an_error`,
  `a_sampling_request_from_the_server_is_answered_by_the_broker`,
  `a_session_id_used_by_another_agent_gets_404`,
  `strict_replay_answers_a_call_whose_jsonrpc_id_changed`. Each asserts
  what the fake server received (or did not), what the agent got, the
  budget counters and the recorded events.
- **Property tests** (`proptest`, as `tests/network_broker_host.rs`): for
  random tool sets, allowlists, pagination and call sequences, no tool
  outside the allowlist is ever listed to or callable by the agent, and the
  number of committed calls equals the number of `tools/call` requests the
  fake server received. The SSE parser is fuzzed with arbitrary chunk
  boundaries.
- **Determinism**: streams and session expiry are driven by waiting on
  conditions with deadlines, never by sleeps.
- **Coverage** at 100% for lines, regions, functions and branches of the
  new code, measured with `cargo llvm-cov --branch` as today.
- **Mutation testing**: `cargo mutants` on the policy, filtering, budget
  mapping, credential handling and session binding leaves no surviving
  mutant.
- **SDK tests** in `sdk/python/tests` and `sdk/typescript/test` for
  `error_for_mcp` and the MCP client adapters.
- **End to end**: `scripts/mcp-e2e.sh` runs an agent in the native sandbox
  and in a microVM, using the official Python MCP client against two
  reference servers (one modern, one 2025-11-25), checks filtered lists, a
  refused call, a budget refusal and the recorded events, then replays the
  run offline with the servers stopped.

## Rollout

1. **Tools over Streamable HTTP.** Spec fields and validation; the
   `/mcp/{server}` route for both eras; `tools/list` filtering,
   `tools/call` checks, argument validation, budgets, credentials, the
   destination guard, legacy sessions; server requests always refused;
   `mcp` events and strict replay of JSON and SSE responses. Resources and
   prompts methods are refused.
2. **Resources and prompts.** Allowlists for `resources` and `prompts`,
   `completion/complete`, `subscriptions/listen` and the legacy GET
   stream with notification filtering.
3. **Pinning and server requests.** Tool definition pins and `qontain mcp
   pin`; `server_requests` opt-in for sampling, elicitation and roots,
   with MRTR relay and legacy request forwarding.
4. **stdio servers launched by qontain** in their own sandbox, if the
   owner chooses it (Decisions needed, 3).
5. **OAuth client credentials** for servers that support it.

Each phase is documented in docs/operations.md and docs/features.md as it
ships.

## Decisions needed

1. **How refusals reach the agent's MCP client.**
   (a) JSON-RPC error with HTTP `200` and the qontain denial in
   `error.data.qontain`; (b) HTTP status and the existing denial body, as
   `/tools`; (c) a `CallToolResult` with `isError: true` and the reason as
   text, which the model reads.
   Recommended: (a). MCP clients treat non-2xx as a transport failure, so
   (b) breaks them, and (c) puts broker text into the model's context and
   makes a refusal look like a tool's answer.
2. **What counts against `max_tool_calls`.**
   (a) `tools/call` only; (b) `tools/call`, `resources/read` and
   `prompts/get`; (c) `tools/call` only, plus a separate optional
   `max_mcp_reads`.
   Recommended: (a) for phase 1, so the field keeps meaning "tool calls"
   across `/tools` and MCP; revisit (c) in phase 2 if resource reads need
   a ceiling of their own.
3. **stdio MCP servers.**
   (a) Not supported by the broker in v1; document running them inside the
   agent's sandbox; (b) launched by qontain in their own sandbox in v1;
   (c) never supported.
   Recommended: (a) now, with (b) as phase 4. (b) is the only option that
   gives stdio servers every guarantee, but it makes the broker launch host
   processes and needs lifecycle handling that does not exist yet.
4. **Tool definition pinning.**
   (a) Record definition digests only; (b) optional `sha256` pins, a
   changed pinned tool hidden and refused; (c) pins required for every
   tool.
   Recommended: (b). It stops a silent replacement of a reviewed
   definition where the operator asks for it, without making every
   server upgrade a spec change. (c) would be the default for a
   locked-down profile later.
5. **Protocol eras.**
   (a) Relay both modern (2026-07-28) and legacy (2025-06-18, 2025-11-25)
   requests in the era the agent chose, without translation; (b) modern
   only; (c) translate between eras.
   Recommended: (a). Most client SDKs and servers deployed today speak the
   legacy era, so (b) would leave most agents without brokering, and (c)
   is a large state machine for a gap both eras' clients already handle by
   falling back.

## References

- MCP specification, revision 2026-07-28:
  [Versioning](https://modelcontextprotocol.io/specification/versioning),
  [Transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports),
  [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http),
  [Message patterns](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns),
  [Multi round-trip requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr),
  [Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools),
  [Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources),
  [Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization),
  [Versioning and compatibility](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning).
- MCP specification, revision 2025-11-25:
  [Transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
  (sessions, GET streams, resumability, server-initiated requests).
- [Security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
  (confused deputy, token passthrough, SSRF, local server compromise, stdio
  in proxy scenarios).
