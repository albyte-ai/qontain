# qontain (TypeScript SDK)

For agents running under the qontain runtime. No runtime dependencies; Node 22.18+.

```sh
npm install qontain
```

- `Broker`: calls brokered tools, sends messages on declared wires, and builds
  egress URLs. Broker refusals reject with typed errors.
- `Agent`: HTTP server for the agent's ports, with `/health` built in and a
  receiver for each wire channel.

```ts
import { Agent, Broker, BudgetExceeded } from "qontain";

const broker = Broker.fromEnv(); // QONTAIN_BROKER, optional QONTAIN_BROKER_TOKEN

await new Agent("researcher", 8080)
  .route("/research", async (body) => {
    const { topic } = body as { topic: string };
    try {
      const hits = await broker.callTool("web-search", { q: topic });
      await broker.send("findings", { topic, hits });
      return { ok: true };
    } catch (e) {
      if (e instanceof BudgetExceeded) return { error: "tool budget used up" };
      throw e;
    }
  })
  .channel("reviews", (message, sourceAgent) => ({ ack: true }))
  .listen();
```

LLM SDKs need no changes: qontain sets `ANTHROPIC_BASE_URL` and
`OPENAI_BASE_URL` to the broker. For other APIs use
`broker.egressUrl("api.example.com", "v1/items")`.

Errors: `BrokerAuthError` (401), `PolicyDenied` (403), `ReplayDivergence`
(409, strict replay has no recorded response to this request; `detail.differed`
says why), `ReplayExhausted` (410), `SchemaViolation` (422, `detail` has the reason), `BudgetExceeded` (429),
`ToolUnavailable` (501), `UpstreamError` (502), `BrokerUnavailable` (503). All
extend `BrokerDenied` (`isDenial` is true) and `BrokerError`, which is also
thrown as-is for error statuses that did not come from broker policy.
`BrokerTransportError` (`status` is undefined, the original error is `cause`)
means the broker could not be reached or did not answer within `timeoutMs`;
`Broker.fromEnv()` throws `BrokerNotConfigured` when `QONTAIN_BROKER` is unset.

The broker token is sent as `X-Qontain-Token`, so `Authorization` stays free for
the agent's own API keys. `callTool(name)` with no arguments sends JSON `null`.

MCP servers in the agent's `permissions.mcp` are reached through the broker:
`mcpUrl("issues")` returns `QONTAIN_MCP_ISSUES` (throwing `BrokerNotConfigured`
when the agent was not granted the server) for your MCP client to connect to.
The broker answers a refused request with a JSON-RPC error carrying the denial
in `error.data.qontain`; `mcpErrorFor(response)` returns the error above that
its `status` maps to (`BrokerDenied` for a refused transport, `400`), with the
denial as `detail`, or undefined for a result or the server's own error.

```ts
const response = await client.call(mcpUrl("issues"), "tools/call", { name: "get_issue", arguments: { id: 7 } });
const denial = mcpErrorFor(response);
if (denial) throw denial;
```

A channel receiver runs only for deliveries the broker signed with this
agent's `QONTAIN_WIRE_KEY` (set by qontain; `new Agent(name, port, wireKey)`
overrides it) within the last 300 seconds and not seen before; anything else
gets 401, so a local process posting to the agent's port cannot pose as
another agent. Without a key every delivery is refused. Plain routes are not
signed: anything that can reach the port can call them.

`Agent` answers request bodies over 8 MiB with 413. Throw
`new AgentError(status, message)` from a handler to reply with that status (500
if it is not 100-999); any other error is logged with `console.error` and the
caller gets a 500 with a generic message.

The Python README has a table of how names map across the Python,
TypeScript and Rust SDKs. Differences: TypeScript `listen()` binds and serves
in one call (Python's `server()` and Rust's `bind()` return a bound server
first), and Rust has one `BrokerError::Denied` variant with a `DenialKind`
instead of a class per status.

```
npm install
npm run typecheck
npm test
npm run build      # emits dist/
```
