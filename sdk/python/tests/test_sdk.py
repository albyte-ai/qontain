import http.client
import json
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from qontain import (
    Agent,
    AgentError,
    Broker,
    BrokerAuthError,
    BrokerDenied,
    BrokerError,
    BrokerNotConfigured,
    BrokerTransportError,
    BrokerUnavailable,
    BudgetExceeded,
    PolicyDenied,
    ReplayDivergence,
    ReplayExhausted,
    SchemaViolation,
    ToolUnavailable,
    UpstreamError,
)
from qontain.agent import MAX_BODY_BYTES, sign_delivery

WIRE_KEY = "qontain-test-wire-key-0123456789abcdef"


def signed_headers(path, body, key=WIRE_KEY, sender="coder", channel="findings", timestamp=None, delivery="d-1"):
    timestamp = str(int(time.time()) if timestamp is None else timestamp)
    return {
        "x-qontain-source-agent": sender,
        "x-qontain-channel": channel,
        "x-qontain-timestamp": timestamp,
        "x-qontain-delivery": delivery,
        "x-qontain-signature": sign_delivery(key, "POST", path, sender, channel, timestamp, delivery, body),
    }


def denial(status, message, detail=None):
    error = {"type": "qontain_egress_denied", "message": message}
    if detail is not None:
        error["detail"] = detail
    return status, {"error": error}


class FakeBroker:
    """Answers POSTs from a {path: (status, body)} table and records requests."""

    def __init__(self, responses, delay=0.0):
        self.responses = responses
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                fake.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                time.sleep(delay)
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
        self.server.daemon_threads = True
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
        with self.assertRaisesRegex(BrokerNotConfigured, "QONTAIN_BROKER is not set") as ctx:
            Broker.from_env({})
        self.assertIsInstance(ctx.exception, BrokerError)
        self.assertIsInstance(ctx.exception, RuntimeError)
        self.assertFalse(ctx.exception.is_denial)

    def test_egress_url(self):
        broker = Broker("http://b")
        self.assertEqual(broker.egress_url("api.anthropic.com", "/v1/messages"), "http://b/egress/api.anthropic.com/v1/messages")

    def test_call_tool_and_send_post_json_with_the_broker_token(self):
        fake = FakeBroker({"/tools/web-search": (200, {"hits": 3}), "/channels/findings": (200, {"ack": True})})
        self.addCleanup(fake.close)
        broker = Broker(fake.url, token="secret")

        self.assertEqual(broker.call_tool("web-search", {"q": "rust"}), {"hits": 3})
        self.assertEqual(broker.send("findings", {"n": 1}), {"ack": True})

        path, headers, body = fake.requests[0]
        self.assertEqual(path, "/tools/web-search")
        self.assertEqual(json.loads(body), {"q": "rust"})
        self.assertEqual(headers["x-qontain-token"], "secret")
        self.assertNotIn("authorization", headers)

    def test_no_token_and_no_arguments(self):
        fake = FakeBroker({"/tools/t": (200, None)})
        self.addCleanup(fake.close)
        self.assertIsNone(Broker(fake.url).call_tool("t"))
        _, headers, body = fake.requests[0]
        self.assertNotIn("x-qontain-token", headers)
        self.assertEqual(body, b"null")
        self.assertEqual(headers["content-type"], "application/json")

    def test_broker_denials_map_to_typed_errors(self):
        cases = {
            "/tools/a": (denial(401, "missing or invalid token"), BrokerAuthError),
            "/tools/b": (denial(403, "tool not allowed"), PolicyDenied),
            "/tools/c": (denial(422, "schema", {"path": "/n"}), SchemaViolation),
            "/tools/d": (denial(429, "max_tool_calls exhausted"), BudgetExceeded),
            "/tools/e": (denial(501, "no backend"), ToolUnavailable),
            "/tools/f": (denial(503, "circuit breaker tripped"), BrokerUnavailable),
            "/tools/g": (denial(410, "replay exhausted"), ReplayExhausted),
            "/tools/j": (denial(409, "replay divergence", {"differed": "query"}), ReplayDivergence),
            "/tools/h": (denial(502, "backend failed"), UpstreamError),
            "/tools/i": (denial(418, "unknown"), BrokerDenied),
        }
        fake = FakeBroker({path: response for path, (response, _) in cases.items()})
        self.addCleanup(fake.close)
        broker = Broker(fake.url)
        for path, ((status, _), error_type) in cases.items():
            with self.subTest(path=path):
                with self.assertRaises(error_type) as ctx:
                    broker.call_tool(path.rsplit("/", 1)[1])
                self.assertEqual(ctx.exception.status, status)
                self.assertTrue(ctx.exception.is_denial)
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
        self.assertFalse(ctx.exception.is_denial)

    def test_unreachable_broker_is_a_transport_error(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with self.assertRaises(BrokerTransportError) as ctx:
            Broker(f"http://127.0.0.1:{port}").call_tool("t")
        self.assertIsInstance(ctx.exception, BrokerError)
        self.assertIsNone(ctx.exception.status)
        self.assertFalse(ctx.exception.is_denial)

    def test_timeout_is_a_transport_error(self):
        fake = FakeBroker({"/tools/slow": (200, {})}, delay=1.0)
        self.addCleanup(fake.close)
        with self.assertRaises(BrokerTransportError):
            Broker(fake.url, timeout=0.2).call_tool("slow")


class AgentTest(unittest.TestCase):
    def start(self, agent):
        server = agent.server(host="127.0.0.1", port=0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_address[1]
        return f"http://127.0.0.1:{self.port}"

    def request(self, url, data=None, headers=None):
        req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read(), r.headers.get("content-type")
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers.get("content-type")

    def raw_post(self, path, headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.putrequest("POST", path, skip_accept_encoding=True)
        for name, value in headers.items():
            conn.putheader(name, value)
        conn.endheaders()
        response = conn.getresponse()
        return response.status, response.read()

    def test_health_routes_and_channels(self):
        agent = Agent("researcher", wire_key=WIRE_KEY)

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
            raise ValueError("secret detail")

        @agent.route("/refuse")
        def refuse(body):
            raise AgentError(422, "need a topic")

        @agent.channel("findings")
        def findings(message, source):
            return {"from": source, "got": message}

        url = self.start(agent)
        self.assertEqual(self.request(url + "/health")[:2], (200, b"ok"))
        self.assertEqual(self.request(url + "/health?probe=1")[:2], (200, b"ok"))
        status, body, ctype = self.request(url + "/run?x=1", json.dumps({"a": 1}).encode())
        self.assertEqual((status, json.loads(body), ctype), (200, {"echo": {"a": 1}}, "application/json"))
        self.assertEqual(self.request(url + "/text", b"")[:2], (200, b"plain"))
        self.assertEqual(self.request(url + "/nothing", b"")[0], 204)
        with self.assertLogs("qontain.agent", "ERROR") as logs:
            status, body, _ = self.request(url + "/boom", b"{}")
        self.assertEqual((status, json.loads(body)["error"]["message"]), (500, "internal error"))
        self.assertNotIn(b"secret detail", body)
        self.assertIn("secret detail", "\n".join(logs.output))
        status, body, _ = self.request(url + "/refuse", b"{}")
        self.assertEqual((status, json.loads(body)["error"]["message"]), (422, "need a topic"))
        status, body, _ = self.request(
            url + "/channels/findings", b'{"n": 2}', signed_headers("/channels/findings", b'{"n": 2}')
        )
        self.assertEqual(json.loads(body), {"from": "coder", "got": {"n": 2}})
        self.assertEqual(self.request(url + "/missing", b"")[0], 404)

    def test_signature_matches_the_shared_test_vector(self):
        self.assertEqual(
            sign_delivery(WIRE_KEY, "POST", "/channels/findings", "researcher", "findings", "1700000000", "d-1", b'{"topic":"x"}'),
            "v1=34860db2b4498bdc98fb9bd4cce18c7208ae6e9c03caf35dc5d4e668980a9882",
        )

    def test_forged_unsigned_stale_and_replayed_deliveries_are_refused(self):
        calls = []
        agent = Agent("writer", wire_key=WIRE_KEY)
        agent.channel("findings")(lambda message, source: calls.append((message, source)) or {"ok": True})
        url = self.start(agent) + "/channels/findings"
        path, body = "/channels/findings", b'{"n": 1}'

        def refused(headers, data=body):
            with self.assertLogs("qontain.agent", "WARNING"):
                status, reply, _ = self.request(url, data, headers)
            return status, json.loads(reply)["error"]["message"]

        self.assertEqual(refused({"x-qontain-source-agent": "researcher"}), (401, "unsigned wire delivery"))
        forged = signed_headers(path, body, key="an-attacker-guess-0123456789abcdef")
        self.assertEqual(refused(forged), (401, "invalid wire delivery signature"))
        spoofed = signed_headers(path, body, delivery="d-2")
        spoofed["x-qontain-source-agent"] = "boss"
        self.assertEqual(refused(spoofed)[1], "invalid wire delivery signature")
        tampered = signed_headers(path, body, delivery="d-3")
        self.assertEqual(refused(tampered, b'{"n": 2}')[1], "invalid wire delivery signature")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.putrequest("POST", path)
        for name, value in [*signed_headers(path, body, delivery="d-7").items(), ("x-qontain-source-agent", "boss")]:
            conn.putheader(name, value)
        conn.putheader("content-length", str(len(body)))
        conn.endheaders(body)
        with self.assertLogs("qontain.agent", "WARNING"):
            self.assertEqual(conn.getresponse().status, 401)
        stale = signed_headers(path, body, timestamp=int(time.time()) - 301, delivery="d-4")
        self.assertEqual(refused(stale)[1], "stale wire delivery")
        elsewhere = signed_headers("/channels/other", body, delivery="d-5")
        self.assertEqual(refused(elsewhere)[1], "invalid wire delivery signature")
        self.assertEqual(calls, [])

        good = signed_headers(path, body, delivery="d-6")
        self.assertEqual(self.request(url, body, good)[0], 200)
        self.assertEqual(refused(good)[1], "replayed wire delivery")
        self.assertEqual(calls, [({"n": 1}, "coder")])

    def test_without_a_wire_key_every_delivery_is_refused_but_routes_work(self):
        agent = Agent("writer", wire_key="")
        agent.channel("findings")(lambda message, source: self.fail("handler ran"))
        agent.route("/run")(lambda body: {"ok": True})
        url = self.start(agent)
        with self.assertLogs("qontain.agent", "WARNING"):
            headers = signed_headers("/channels/findings", b"{}")
            status, reply, _ = self.request(url + "/channels/findings", b"{}", headers)
        self.assertEqual(status, 401)
        self.assertIn("QONTAIN_WIRE_KEY", json.loads(reply)["error"]["message"])
        self.assertEqual(self.request(url + "/run", b"{}")[0], 200)
        self.assertNotIn(WIRE_KEY, repr(Agent("a", wire_key=WIRE_KEY).__dict__))

    def test_bad_and_oversized_bodies_are_refused(self):
        agent = Agent("a")
        agent.route("/x")(lambda body: {"ok": True})
        self.start(agent)
        self.assertEqual(self.raw_post("/x", {"Content-Length": "-5"})[0], 400)
        self.assertEqual(self.raw_post("/x", {"Content-Length": "lots"})[0], 400)
        self.assertEqual(self.raw_post("/x", {"Content-Length": str(MAX_BODY_BYTES + 1)})[0], 413)
        self.assertEqual(self.raw_post("/x", {"Content-Length": "0"})[0], 200)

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
