# @qontain/sdk (TypeScript)

For agents running under the qontain runtime. No runtime dependencies; Node 22.18+.

- `Broker`: calls brokered tools, sends messages on declared wires, and builds
  egress URLs. Broker refusals reject with typed errors.
- `Agent`: HTTP server for the agent's ports, with `/health` built in and a
  receiver for each wire channel.

```ts
import { Agent, Broker, BudgetExceeded } from "@qontain/sdk";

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

Errors: `BrokerAuthError` (401), `PolicyDenied` (403), `ReplayExhausted` (410),
`SchemaViolation` (422, `detail` has the reason), `BudgetExceeded` (429),
`ToolUnavailable` (501), `UpstreamError` (502), `BrokerUnavailable` (503). All
extend `BrokerError`, which is also thrown as-is for errors that did not come
from broker policy.

```
npm install
npm run typecheck
npm test
npm run build      # emits dist/
```
