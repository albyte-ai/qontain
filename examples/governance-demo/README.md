# Governance demo

Two agents in microVMs, no API key needed. The `researcher` tests each
boundary qontain draws around it and prints what happened; the `writer`
receives its findings over a typed wire. `run.sh` then prints the run's
flight recorder.

```bash
sudo examples/governance-demo/run.sh "$(command -v qontain)"   # Linux
examples/governance-demo/run.sh "$(command -v qontain)"        # macOS
```

| File | Role |
|---|---|
| [`qontain-compose.yaml`](qontain-compose.yaml) | The topology: tool budget, egress allowlist, typed wire |
| [`researcher.py`](researcher.py) | Calls the tool three times, sends a valid and an invalid message, tries three kinds of egress |
| [`writer.py`](writer.py) | Prints the messages the broker delivers |
| [`tools.py`](tools.py) | Stub `search` tool on the host; the broker calls it for agents |
| [`run.sh`](run.sh) | Starts the tool, runs the topology, prints `qontain events` |

What to expect:

- The third search is denied: `max_tool_calls: 2`.
- The message without `confidence` is rejected by the wire's schema and never
  reaches the writer.
- `example.com` is denied by the broker; it is not in `outbound:`.
- `api.anthropic.com` is reached through the broker and answers 401, because
  there is no API key.
- A direct connection to `1.1.1.1` fails: the sandbox has no route out.

The agents use the [Python SDK](../../sdk/python), mounted from this
checkout. The first run pulls `python:3.12-alpine`.
