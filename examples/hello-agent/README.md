# Hello Agent

A minimal qontain agent that demonstrates container isolation.

## Run

```bash
# From repo root:
cd examples/hello-agent

# Build the image hello-agent:1.0 (also pulls the python:3.12-slim base)
qontain build

# Run it in the background; agent.py runs from /app
qontain run -p 8080:8080 -d hello-agent:1.0

# Optionally share it through any OCI registry
qontain push hello-agent:1.0 ghcr.io/<org>/hello-agent:1.0
qontain pull ghcr.io/<org>/hello-agent:1.0

# Check it's running
qontain ps

# Test the agent
curl http://localhost:8080/health
curl http://localhost:8080/info

# Stop it
qontain stop hello-agent
```

## What this demonstrates

- Agent runs inside an isolated namespace (its own PID 1, filesystem, network)
- Only port 8080 is exposed — no other network access
- Memory limited to 256MB, CPU to 0.5 cores
- Agent cannot see host processes or filesystem
- Auto-stops after 5 minutes (budget: max_duration_secs: 300)
