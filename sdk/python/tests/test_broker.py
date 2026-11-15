import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from qontain import Broker, BrokerError, BrokerNotConfigured, BrokerTransportError, PolicyDenied
from qontain.broker import DEFAULT_TIMEOUT_SECS


class FakeBroker:
    """Answers POSTs from a {path: (status, raw body)} table and records requests.

    A path in `hold` gets no answer until the test ends; a body longer than
    its declared length is cut short."""

    def __init__(self, responses, hold=(), truncate=()):
        self.requests = []
        self.release = threading.Event()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                fake.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                if self.path in hold:
                    fake.release.wait()
                    return
                status, data = responses[self.path]
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data) + (1 if self.path in truncate else 0)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()


def as_json(value):
    return json.dumps(value).encode()


class BrokerConfigTest(unittest.TestCase):
    def test_from_env_reads_url_and_token(self):
        broker = Broker.from_env({"QONTAIN_BROKER": "http://169.254.169.253/", "QONTAIN_BROKER_TOKEN": "t"})
        self.assertEqual((broker.url, broker.token, broker.timeout), ("http://169.254.169.253", "t", DEFAULT_TIMEOUT_SECS))

    def test_from_env_without_a_broker_raises_not_configured(self):
        for env in ({}, {"QONTAIN_BROKER": ""}):
            with self.subTest(env=env):
                with self.assertRaises(BrokerNotConfigured):
                    Broker.from_env(env)

    def test_an_empty_token_means_no_token(self):
        self.assertIsNone(Broker("http://b", token="").token)

    def test_egress_url_joins_host_and_path(self):
        broker = Broker("http://b/")
        for path, expected in [
            ("/v1/messages", "http://b/egress/api.anthropic.com/v1/messages"),
            ("v1/messages", "http://b/egress/api.anthropic.com/v1/messages"),
            ("", "http://b/egress/api.anthropic.com/"),
        ]:
            with self.subTest(path=path):
                self.assertEqual(broker.egress_url("api.anthropic.com", path), expected)


class BrokerRequestTest(unittest.TestCase):
    def fake(self, responses, **kwargs):
        fake = FakeBroker(responses, **kwargs)
        self.addCleanup(fake.close)
        return fake

    def test_call_tool_and_send_post_json_with_the_broker_token(self):
        fake = self.fake({"/tools/web%20search": (200, as_json({"hits": 3})), "/channels/a%2Fb": (200, as_json({"ack": True}))})
        broker = Broker(fake.url, token="secret")
        self.assertEqual(broker.call_tool("web search", {"q": "rust"}), {"hits": 3})
        self.assertEqual(broker.send("a/b", {"n": 1}), {"ack": True})
        (tool_path, headers, body), (channel_path, _, _) = fake.requests
        self.assertEqual((tool_path, channel_path), ("/tools/web%20search", "/channels/a%2Fb"))
        self.assertEqual(json.loads(body), {"q": "rust"})
        self.assertEqual((headers["x-qontain-token"], headers["content-type"]), ("secret", "application/json"))
        self.assertNotIn("authorization", headers)

    def test_without_token_or_arguments_no_token_header_and_null_are_sent(self):
        fake = self.fake({"/tools/t": (200, b"")})
        self.assertIsNone(Broker(fake.url).call_tool("t"))
        _, headers, body = fake.requests[0]
        self.assertNotIn("x-qontain-token", headers)
        self.assertEqual(body, b"null")

    def test_a_reply_that_is_not_json_is_returned_as_text(self):
        fake = self.fake({"/tools/t": (200, b"plain \xff")})
        self.assertEqual(Broker(fake.url).call_tool("t"), "plain �")

    def test_a_broker_denial_raises_its_typed_error(self):
        denial = {"error": {"type": "qontain_egress_denied", "message": "tool not allowed", "detail": {"tool": "t"}}}
        fake = self.fake({"/tools/t": (403, as_json(denial))})
        with self.assertRaises(PolicyDenied) as ctx:
            Broker(fake.url).call_tool("t")
        self.assertEqual((ctx.exception.status, ctx.exception.message, ctx.exception.detail), (403, "tool not allowed", {"tool": "t"}))

    def test_other_error_statuses_raise_a_plain_broker_error_with_the_message(self):
        cases = [
            ("error object", as_json({"error": {"type": "not_found", "message": "nope"}}), "nope"),
            ("text", b"gateway down", "gateway down"),
            ("other JSON", as_json([1, 2]), "[1, 2]"),
        ]
        fake = self.fake({f"/tools/{i}": (404, raw) for i, (_, raw, _) in enumerate(cases)})
        for i, (name, _, message) in enumerate(cases):
            with self.subTest(name):
                with self.assertRaises(BrokerError) as ctx:
                    Broker(fake.url).call_tool(str(i))
                self.assertIs(type(ctx.exception), BrokerError)
                self.assertEqual((ctx.exception.status, ctx.exception.message), (404, message))

    def test_an_unreadable_error_reply_is_a_transport_error(self):
        fake = self.fake({"/tools/t": (500, b"cut")}, truncate={"/tools/t"})
        with self.assertRaisesRegex(BrokerTransportError, "broker reply unreadable"):
            Broker(fake.url).call_tool("t")

    def test_an_unreadable_success_reply_is_a_transport_error(self):
        fake = self.fake({"/tools/t": (200, b"cut")}, truncate={"/tools/t"})
        with self.assertRaisesRegex(BrokerTransportError, "broker request failed"):
            Broker(fake.url).call_tool("t")

    def test_an_unreachable_broker_is_a_transport_error(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with self.assertRaisesRegex(BrokerTransportError, "broker request failed") as ctx:
            Broker(f"http://127.0.0.1:{port}").call_tool("t")
        self.assertIsNone(ctx.exception.status)

    def test_a_broker_that_does_not_answer_in_time_is_a_transport_error(self):
        fake = self.fake({}, hold={"/tools/slow"})
        with self.assertRaises(BrokerTransportError):
            Broker(fake.url, timeout=0.2).call_tool("slow")


if __name__ == "__main__":
    unittest.main()
