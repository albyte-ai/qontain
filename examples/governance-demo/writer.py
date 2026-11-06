#!/usr/bin/env python3
"""Receives findings over the declared wire."""

from qontain import Agent

agent = Agent("writer", port=8080)


@agent.channel("findings")
def on_findings(message, source_agent):
    print(f"[writer]     got findings from {source_agent}: {message}", flush=True)
    return {"ack": True}


agent.serve()
