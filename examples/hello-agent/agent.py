#!/usr/bin/env python3
"""
Minimal qontain agent: serves HTTP on port 8080.
Demonstrates that the agent runs in isolation with only port 8080 exposed.
"""

import http.server
import json
import os
import sys

PORT = 8080

class AgentHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "healthy"}).encode())
        elif self.path == "/info":
            info = {
                "agent": "hello-agent",
                "version": "1.0",
                "pid": os.getpid(),
                "uid": os.getuid(),
                "hostname": os.uname().nodename,
                "python": sys.version,
            }
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(info, indent=2).encode())
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        print(f"[hello-agent] {args[0]}", flush=True)

if __name__ == "__main__":
    print(f"[hello-agent] Starting on port {PORT}", flush=True)
    print(f"[hello-agent] PID={os.getpid()} UID={os.getuid()}", flush=True)
    server = http.server.HTTPServer(("0.0.0.0", PORT), AgentHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("[hello-agent] Shutting down", flush=True)
        server.shutdown()
