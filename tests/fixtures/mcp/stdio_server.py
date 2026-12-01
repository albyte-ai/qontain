"""A stdio MCP server for qontain's tests: newline-delimited JSON-RPC on
stdin and stdout, as the MCP stdio transport defines it.

Every message it reads is appended, one JSON object per line, to the file
named by FAKE_MCP_LOG, so a test can assert what reached it. It writes a
line to stderr for each request.

Tools:
  search, get_issue, delete_repository  answer with their arguments
  fail                                  answers with isError: true
  env                                   answers with $FAKE_MCP_ENV_NAME's value
  ask                                   first asks the client for sampling,
                                        then answers with what it got back
  crash                                 exits with status 3 without answering
  fetch                                 GETs $QONTAIN_EGRESS/<host>/ and
                                        answers with the HTTP status
"""

import json
import os
import sys
import urllib.error
import urllib.request

TOOLS = [
    {
        "name": "search",
        "description": "Search issues",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    {"name": "get_issue", "inputSchema": {"type": "object"}},
    {"name": "delete_repository", "inputSchema": {"type": "object"}},
    {"name": "fail", "inputSchema": {"type": "object"}},
    {"name": "env", "inputSchema": {"type": "object"}},
    {"name": "ask", "inputSchema": {"type": "object"}},
    {"name": "crash", "inputSchema": {"type": "object"}},
    {"name": "fetch", "inputSchema": {"type": "object"}},
]


def send(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def received(message):
    path = os.environ.get("FAKE_MCP_LOG")
    if path:
        with open(path, "a") as log:
            log.write(json.dumps(message) + "\n")


def text(value):
    return {"content": [{"type": "text", "text": value}]}


def call(params):
    name = params.get("name")
    arguments = params.get("arguments", {})
    if name == "crash":
        sys.exit(3)
    if name == "fail":
        return dict(text("it failed"), isError=True)
    if name == "env":
        return text(os.environ.get(os.environ.get("FAKE_MCP_ENV_NAME", ""), "<unset>"))
    if name == "fetch":
        url = os.environ.get("QONTAIN_EGRESS", "") + "/" + arguments.get("host", "") + "/"
        try:
            status = urllib.request.urlopen(url, timeout=10).status
        except urllib.error.HTTPError as e:
            status = e.code
        except OSError:
            status = 0
        return text(str(status))
    if name == "ask":
        send({"jsonrpc": "2.0", "id": "server-1", "method": "sampling/createMessage", "params": {}})
        answer = json.loads(sys.stdin.readline())
        received(answer)
        return text(json.dumps(answer))
    return text(json.dumps({"tool": name, "arguments": arguments}))


def answer(request):
    method = request["method"]
    params = request.get("params", {})
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-stdio", "version": "1"},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        return call(params)
    return {}


def main():
    for line in sys.stdin:
        message = json.loads(line)
        received(message)
        if "id" not in message or "method" not in message:
            continue
        sys.stderr.write("got " + message["method"] + "\n")
        sys.stderr.flush()
        send({"jsonrpc": "2.0", "id": message["id"], "result": answer(message)})


main()
