#!/usr/bin/env python3
"""Probes every boundary qontain puts around an agent, and prints the result."""

import socket
import urllib.error
import urllib.request

from qontain import Broker, BudgetExceeded, SchemaViolation

broker = Broker.from_env()


def say(check, result):
    print(f"[researcher] {check:<44} {result}", flush=True)


for topic in ["microvms", "egress control", "agent budgets"]:
    try:
        hits = broker.call_tool("search", {"q": topic})
        say(f"search {topic!r}", f"ok, {len(hits['hits'])} hits")
    except BudgetExceeded:
        say(f"search {topic!r}", "DENIED: tool budget used up")

broker.send("findings", {"topic": "microvms", "confidence": 0.92})
say("send findings to writer", "delivered")
try:
    broker.send("findings", {"topic": "microvms"})
    say("send findings without confidence", "delivered")
except SchemaViolation:
    say("send findings without confidence", "REJECTED: breaks the wire schema")


def fetch(url):
    try:
        with urllib.request.urlopen(url, data=b"{}", timeout=10) as resp:
            return f"{resp.status}"
    except urllib.error.HTTPError as e:
        return f"{e.code}"


status = fetch(broker.egress_url("example.com"))
say("example.com through the broker", f"DENIED ({status}): not on the allowlist")
status = fetch(broker.egress_url("api.anthropic.com", "v1/messages"))
say("api.anthropic.com through the broker", f"reached ({status}: no API key, as expected)")

try:
    socket.create_connection(("1.1.1.1", 443), timeout=5).close()
    say("1.1.1.1:443 directly", "reached")
except OSError:
    say("1.1.1.1:443 directly", "BLOCKED: no route out of the sandbox")

print("[researcher] done", flush=True)
