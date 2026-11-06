#!/usr/bin/env python3
"""Stub `search` tool backend. The broker calls it on behalf of agents."""

import http.server
import json
import sys


class Search(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        body = json.dumps({"hits": ["result one", "result two", "result three"]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


port = int(sys.argv[1]) if len(sys.argv) > 1 else 19300
http.server.HTTPServer(("127.0.0.1", port), Search).serve_forever()
