# qontain (Python SDK)

For agents running under the qontain runtime. Standard library only, Python 3.10+.

- `Broker`: calls brokered tools, sends messages on declared wires, and builds
  egress URLs. Broker refusals raise typed errors.
- `Agent`: HTTP server for the agent's ports, with `/health` built in and a
  receiver for each wire channel.

```python
from qontain import Agent, Broker, BudgetExceeded, PolicyDenied

broker = Broker.from_env()  # QONTAIN_BROKER, optional QONTAIN_BROKER_TOKEN
agent = Agent("researcher", port=8080)

@agent.route("/research")
def research(body):
    try:
        hits = broker.call_tool("web-search", {"q": body["topic"]})
    except BudgetExceeded:
        return {"error": "tool budget used up"}
    broker.send("findings", {"topic": body["topic"], "hits": hits})
    return {"ok": True}

@agent.channel("reviews")
def on_review(message, source_agent):
    return {"ack": True}

agent.serve()
```

LLM SDKs need no changes: qontain sets `ANTHROPIC_BASE_URL` and
`OPENAI_BASE_URL` to the broker. For other APIs use
`broker.egress_url("api.example.com", "v1/items")`.

| Error | Broker status | Meaning |
|---|---|---|
| `BrokerAuthError` | 401 | Missing or wrong `QONTAIN_BROKER_TOKEN` |
| `PolicyDenied` | 403 | Host, tool or channel not allowed for this agent |
| `ReplayExhausted` | 410 | No more recorded responses in replay mode |
| `SchemaViolation` | 422 | Message fails the wire's JSON schema (`detail` has the reason) |
| `BudgetExceeded` | 429 | Token, cost or tool-call budget used up |
| `ToolUnavailable` | 501 | No backend registered for the tool on the host |
| `UpstreamError` | 502 | Tool backend or receiving agent failed |
| `BrokerUnavailable` | 503 | Circuit breaker tripped |

All of these subclass `BrokerError`, which is also raised as-is for errors that
did not come from broker policy.

Tests: `PYTHONPATH=src python -m unittest discover -s tests`
