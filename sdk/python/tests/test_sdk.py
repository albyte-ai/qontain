import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from qontain import (
    Agent,
    Broker,
    BrokerAuthError,
    BrokerError,
    BrokerUnavailable,
    BudgetExceeded,
    PolicyDenied,
    SchemaViolation,
    ToolUnavailable,
)


def denial(status, message, detail=None):
    error = {"type": "qontain_egress_denied", "message": message}
    if detail is not None:
        error["detail"] = detail
    return status, {"error": error}


class FakeBroker:
    """Answers POSTs from a {path: (status, body)} table and records requests."""

    def __init__(self, responses):
        self.responses = responses
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                fake.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                status, reply = fake.responses[self.path]
                data = json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class BrokerTest(unittest.TestCase):
    def test_from_env_reads_url_and_token(self):
        broker = Broker.from_env({"QONTAIN_BROKER": "http://169.254.169.253/", "QONTAIN_BROKER_TOKEN": "t"})
        self.assertEqual(broker.url, "http://169.254.169.253")
        self.assertEqual(broker.token, "t")

    def test_from_env_without_broker_explains_why(self):
        with self.assertRaisesRegex(RuntimeError, "QONTAIN_BROKER is not set"):
            Broker.from_env({})

    def test_egress_url(self):
        broker = Broker("http://b")
        self.assertEqual(broker.egress_url("api.anthropic.com", "/v1/messages"), "http://b/egress/api.anthropic.com/v1/messages")

    def test_call_tool_and_send_post_json_with_bearer_token(self):
        fake = FakeBroker({"/tools/web-search": (200, {"hits": 3}), "/channels/findings": (200, {"ack": True})})
        self.addCleanup(fake.close)
        broker = Broker(fake.url, token="secret")

        self.assertEqual(broker.call_tool("web-search", {"q": "rust"}), {"hits": 3})
        self.assertEqual(broker.send("findings", {"n": 1}), {"ack": True})

        path, headers, body = fake.requests[0]
        self.assertEqual(path, "/tools/web-search")
        self.assertEqual(json.loads(body), {"q": "rust"})
        self.assertEqual(headers["authorization"], "Bearer secret")

    def test_no_token_sends_no_authorization_header(self):
        fake = FakeBroker({"/tools/t": (200, None)})
        self.addCleanup(fake.close)
        self.assertIsNone(Broker(fake.url).call_tool("t"))
        self.assertNotIn("authorization", fake.requests[0][1])

    def test_broker_denials_map_to_typed_errors(self):
        cases = {
            "/tools/a": (denial(401, "missing or invalid bearer token"), BrokerAuthError),
            "/tools/b": (denial(403, "tool not allowed"), PolicyDenied),
            "/tools/c": (denial(422, "schema", {"path": "/n"}), SchemaViolation),
            "/tools/d": (denial(429, "max_tool_calls exhausted"), BudgetExceeded),
            "/tools/e": (denial(501, "no backend"), ToolUnavailable),
            "/tools/f": (denial(503, "circuit breaker tripped"), BrokerUnavailable),
        }
        fake = FakeBroker({path: response for path, (response, _) in cases.items()})
        self.addCleanup(fake.close)
        broker = Broker(fake.url)
        for path, ((status, _), error_type) in cases.items():
            with self.subTest(path=path):
                with self.assertRaises(error_type) as ctx:
                    broker.call_tool(path.rsplit("/", 1)[1])
                self.assertEqual(ctx.exception.status, status)
        with self.assertRaises(SchemaViolation) as ctx:
            broker.call_tool("c")
        self.assertEqual(ctx.exception.detail, {"path": "/n"})

    def test_non_broker_error_is_a_plain_broker_error(self):
        fake = FakeBroker({"/tools/x": (404, {"error": {"type": "not_found", "message": "nope"}})})
        self.addCleanup(fake.close)
        with self.assertRaises(BrokerError) as ctx:
            Broker(fake.url).call_tool("x")
        self.assertIs(type(ctx.exception), BrokerError)
        self.assertEqual(ctx.exception.message, "nope")


class AgentTest(unittest.TestCase):
    def start(self, agent):
        server = agent.server(host="127.0.0.1", port=0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}"

    def request(self, url, data=None, headers=None):
        req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read(), r.headers.get("content-type")
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers.get("content-type")

    def test_health_routes_and_channels(self):
        agent = Agent("researcher")

        @agent.route("/run")
        def run(body):
            return {"echo": body}

        @agent.route("/text")
        def text(body):
            return "plain"

        @agent.route("/nothing")
        def nothing(body):
            return None

        @agent.route("/boom")
        def boom(body):
            raise ValueError("bad input")

        @agent.channel("findings")
        def findings(message, source):
            return {"from": source, "got": message}

        url = self.start(agent)
        self.assertEqual(self.request(url + "/health")[:2], (200, b"ok"))
        status, body, ctype = self.request(url + "/run", json.dumps({"a": 1}).encode())
        self.assertEqual((status, json.loads(body), ctype), (200, {"echo": {"a": 1}}, "application/json"))
        self.assertEqual(self.request(url + "/text", b"")[:2], (200, b"plain"))
        self.assertEqual(self.request(url + "/nothing", b"")[0], 204)
        status, body, _ = self.request(url + "/boom", b"{}")
        self.assertEqual((status, json.loads(body)["error"]["message"]), (500, "bad input"))
        status, body, _ = self.request(
            url + "/channels/findings", b'{"n": 2}', {"x-qontain-source-agent": "coder"}
        )
        self.assertEqual(json.loads(body), {"from": "coder", "got": {"n": 2}})
        self.assertEqual(self.request(url + "/missing", b"")[0], 404)

    def test_non_json_body_arrives_as_bytes(self):
        agent = Agent("a")

        @agent.route("/raw")
        def raw(body):
            return body

        url = self.start(agent)
        self.assertEqual(self.request(url + "/raw", b"\x00\x01binary")[1], b"\x00\x01binary")

    def test_invalid_handler_paths_are_rejected(self):
        agent = Agent("a")
        agent.route("/x")(lambda body: None)
        for path, message in [("x", "must start with"), ("/health", "reserved"), ("/x", "duplicate")]:
            with self.subTest(path=path):
                with self.assertRaisesRegex(ValueError, message):
                    agent.route(path)(lambda body: None)


if __name__ == "__main__":
    unittest.main()
