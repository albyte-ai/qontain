import email.message
import http.client
import json
import os
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

from qontain import Agent, AgentError
from qontain.agent import DEFAULT_HOST, DEFAULT_PORT, MAX_BODY_BYTES, MAX_SKEW_SECS, WireVerifier, sign_delivery

WIRE_KEY = "qontain-test-wire-key-0123456789abcdef"
NOW = 1_700_000_000
PATH = "/channels/findings"
BODY = b'{"n": 1}'


def signed_headers(path=PATH, body=BODY, key=WIRE_KEY, sender="coder", channel="findings", timestamp=NOW, delivery="d-1"):
    timestamp = str(timestamp)
    return {
        "x-qontain-source-agent": sender,
        "x-qontain-channel": channel,
        "x-qontain-timestamp": timestamp,
        "x-qontain-delivery": delivery,
        "x-qontain-signature": sign_delivery(key, "POST", path, sender, channel, timestamp, delivery, body),
    }


def repeated(headers, name, value):
    message = email.message.Message()
    for key, existing in headers.items():
        message[key] = existing
    message[name] = value
    return message


class SignDeliveryTest(unittest.TestCase):
    def test_signature_matches_the_shared_test_vector(self):
        self.assertEqual(
            sign_delivery(WIRE_KEY, "POST", PATH, "researcher", "findings", "1700000000", "d-1", b'{"topic":"x"}'),
            "v1=34860db2b4498bdc98fb9bd4cce18c7208ae6e9c03caf35dc5d4e668980a9882",
        )


class WireVerifierTest(unittest.TestCase):
    def check(self, headers, body=BODY, path=PATH, now=NOW, key=WIRE_KEY):
        return WireVerifier(key).check("POST", path, headers, body, now=now)

    def test_an_authentic_delivery_is_accepted_once(self):
        verifier = WireVerifier(WIRE_KEY)
        self.assertIsNone(verifier.check("POST", PATH, signed_headers(), BODY, now=NOW))
        self.assertEqual(verifier.check("POST", PATH, signed_headers(), BODY, now=NOW), "replayed wire delivery")

    def test_deliveries_within_the_skew_are_accepted(self):
        for skew in (-MAX_SKEW_SECS, MAX_SKEW_SECS):
            with self.subTest(skew=skew):
                self.assertIsNone(self.check(signed_headers(timestamp=NOW + skew)))

    def test_inauthentic_deliveries_are_refused_with_the_reason(self):
        good = signed_headers()
        signature = good["x-qontain-signature"]
        cases = [
            ("no key", good, {"key": ""}, "QONTAIN_WIRE_KEY is not set: wire deliveries cannot be verified"),
            ("missing header", {k: v for k, v in good.items() if k != "x-qontain-delivery"}, {}, "unsigned wire delivery"),
            ("empty header", {**good, "x-qontain-channel": ""}, {}, "unsigned wire delivery"),
            ("repeated header", repeated(good, "x-qontain-source-agent", "boss"), {}, "unsigned wire delivery"),
            ("non-ASCII digit timestamp", {**good, "x-qontain-timestamp": "²"}, {}, "invalid wire delivery timestamp"),
            ("signed timestamp", {**good, "x-qontain-timestamp": "-5"}, {}, "invalid wire delivery timestamp"),
            ("stale", signed_headers(timestamp=NOW - MAX_SKEW_SECS - 1), {}, "stale wire delivery"),
            ("from the future", signed_headers(timestamp=NOW + MAX_SKEW_SECS + 1), {}, "stale wire delivery"),
            ("wrong key", signed_headers(key="an-attacker-guess-0123456789abcdef"), {}, "invalid wire delivery signature"),
            ("uppercase hex", {**good, "x-qontain-signature": "v1=" + signature[3:].upper()}, {}, "invalid wire delivery signature"),
            ("no version", {**good, "x-qontain-signature": signature[3:]}, {}, "invalid wire delivery signature"),
            ("spoofed sender", {**good, "x-qontain-source-agent": "boss"}, {}, "invalid wire delivery signature"),
            ("tampered body", good, {"body": b'{"n": 2}'}, "invalid wire delivery signature"),
            ("another path", good, {"path": "/channels/other"}, "invalid wire delivery signature"),
        ]
        for name, headers, overrides, reason in cases:
            with self.subTest(name):
                self.assertEqual(self.check(headers, **overrides), reason)

    def test_delivery_ids_are_forgotten_after_twice_the_skew(self):
        verifier = WireVerifier(WIRE_KEY)
        self.assertIsNone(verifier.check("POST", PATH, signed_headers(), BODY, now=NOW))
        later = NOW + 2 * MAX_SKEW_SECS
        self.assertEqual(
            verifier.check("POST", PATH, signed_headers(timestamp=later), BODY, now=later), "replayed wire delivery"
        )
        self.assertIsNone(verifier.check("POST", PATH, signed_headers(timestamp=later + 1), BODY, now=later + 1))

    def test_the_key_is_never_printed(self):
        self.assertNotIn(WIRE_KEY, repr(WireVerifier(WIRE_KEY)))
        self.assertNotIn(WIRE_KEY, repr(Agent("a", wire_key=WIRE_KEY).__dict__))


class AgentRegistrationTest(unittest.TestCase):
    def test_invalid_handler_paths_are_rejected(self):
        agent = Agent("a")
        agent.route("/x")(lambda body: None)
        for path, message in [("x", "must start with"), ("/health", "reserved"), ("/x", "duplicate")]:
            with self.subTest(path=path):
                with self.assertRaisesRegex(ValueError, message):
                    agent.route(path)(lambda body: None)

    def test_defaults_come_from_the_constants_and_the_environment(self):
        with mock.patch.dict(os.environ, {"QONTAIN_WIRE_KEY": WIRE_KEY}):
            agent = Agent("a")
        self.assertEqual(agent.port, DEFAULT_PORT)
        self.assertIsNone(agent._verifier.check("POST", PATH, signed_headers(), BODY, now=NOW))

    def test_serve_binds_the_host_and_the_agent_port(self):
        bound = []
        with mock.patch.object(ThreadingHTTPServer, "serve_forever", autospec=True, side_effect=lambda s: bound.append(s.server_address)):
            Agent("a", port=0).serve(host="127.0.0.1")
        self.assertEqual(bound[0][0], "127.0.0.1")
        self.assertEqual(DEFAULT_HOST, "0.0.0.0")


class AgentServerTest(unittest.TestCase):
    def start(self, agent):
        server = agent.server(host="127.0.0.1", port=0)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_address[1]

    def request(self, method, path, body=None, headers=()):
        """(status, body, content type); `headers` is (name, value) pairs so names may repeat."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.putrequest(method, path, skip_accept_encoding=True)
        for name, value in headers:
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("content-length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.read(), response.getheader("content-type")

    def error_message(self, reply):
        return json.loads(reply)["error"]["message"]

    def test_health_answers_with_or_without_a_query(self):
        self.start(Agent("a"))
        for path in ("/health", "/health?probe=1"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[:2], (200, b"ok"))
        self.assertEqual(self.request("GET", "/other")[0], 404)

    def test_handler_results_become_replies_by_type(self):
        agent = Agent("a")
        agent.route("/echo")(lambda body: {"echo": body})
        agent.route("/text")(lambda body: "plain")
        agent.route("/bytes")(lambda body: body)
        agent.route("/nothing")(lambda body: None)
        self.start(agent)
        cases = [
            ("/echo?x=1", b'{"a": 1}', (200, b'{"echo": {"a": 1}}', "application/json")),
            ("/text", b"", (200, b"plain", "text/plain; charset=utf-8")),
            ("/bytes", b"\x00\x01binary", (200, b"\x00\x01binary", "application/octet-stream")),
            ("/nothing", b"", (204, b"", "text/plain")),
        ]
        for path, body, expected in cases:
            with self.subTest(path=path):
                self.assertEqual(self.request("POST", path, body), expected)

    def test_unknown_routes_are_not_found(self):
        self.start(Agent("a"))
        status, reply, _ = self.request("POST", "/missing", b"")
        self.assertEqual((status, self.error_message(reply)), (404, "no such route"))

    def test_agent_errors_reply_with_their_status_and_invalid_statuses_with_500(self):
        agent = Agent("a")

        @agent.route("/refuse")
        def refuse(body):
            raise AgentError(body["status"], "need a topic")

        self.start(agent)
        for status, expected in [(422, 422), (999, 999), (99, 500), (1000, 500), (0, 500)]:
            with self.subTest(status=status):
                reply_status, reply, _ = self.request("POST", "/refuse", json.dumps({"status": status}).encode())
                self.assertEqual((reply_status, self.error_message(reply)), (expected, "need a topic"))

    def test_handler_failures_are_logged_and_answered_with_a_generic_500(self):
        agent = Agent("a")

        @agent.route("/boom")
        def boom(body):
            raise ValueError("secret detail")

        agent.route("/unserializable")(lambda body: {"value": object()})
        self.start(agent)
        for path in ("/boom", "/unserializable"):
            with self.subTest(path=path):
                with self.assertLogs("qontain.agent", "ERROR") as logs:
                    status, reply, _ = self.request("POST", path, b"{}")
                self.assertEqual((status, self.error_message(reply)), (500, "internal error"))
                self.assertIn(path, "\n".join(logs.output))
        self.assertNotIn(b"secret detail", reply)

    def test_bad_and_oversized_bodies_are_refused(self):
        agent = Agent("a")
        agent.route("/x")(lambda body: {"ok": True})
        self.start(agent)
        cases = [
            ([("Content-Length", "-5")], 400),
            ([("Content-Length", "lots")], 400),
            ([("Content-Length", str(MAX_BODY_BYTES + 1))], 413),
            ([("Transfer-Encoding", "chunked")], 411),
            ([("Content-Length", "0")], 200),
        ]
        for headers, status in cases:
            with self.subTest(headers=headers):
                self.assertEqual(self.request("POST", "/x", headers=headers)[0], status)

    def test_a_signed_delivery_reaches_the_channel_with_its_sender(self):
        agent = Agent("writer", wire_key=WIRE_KEY)
        agent.channel("findings")(lambda message, source: {"from": source, "got": message})
        self.start(agent)
        headers = signed_headers(timestamp=_now())
        status, reply, _ = self.request("POST", PATH, BODY, headers.items())
        self.assertEqual((status, json.loads(reply)), (200, {"from": "coder", "got": {"n": 1}}))

    def test_refused_deliveries_never_reach_the_handler(self):
        calls = []
        agent = Agent("writer", wire_key=WIRE_KEY)
        agent.channel("findings")(lambda message, source: calls.append(message))
        self.start(agent)
        good = list(signed_headers(timestamp=_now()).items())
        cases = [
            ("repeated header", [*good, ("x-qontain-source-agent", "boss")], "unsigned wire delivery"),
            (
                "non-ASCII digit timestamp",
                [(k, "²" if k == "x-qontain-timestamp" else v) for k, v in good],
                "invalid wire delivery timestamp",
            ),
        ]
        for name, headers, reason in cases:
            with self.subTest(name):
                with self.assertLogs("qontain.agent", "WARNING"):
                    status, reply, _ = self.request("POST", PATH, BODY, headers)
                self.assertEqual((status, self.error_message(reply)), (401, reason))
        self.assertEqual(calls, [])

    def test_without_a_wire_key_deliveries_are_refused_but_routes_work(self):
        agent = Agent("writer", wire_key="")
        agent.channel("findings")(lambda message, source: self.fail("handler ran"))
        agent.route("/run")(lambda body: {"ok": True})
        self.start(agent)
        with self.assertLogs("qontain.agent", "WARNING"):
            status, reply, _ = self.request("POST", PATH, BODY, signed_headers(timestamp=_now()).items())
        self.assertEqual(status, 401)
        self.assertIn("QONTAIN_WIRE_KEY", self.error_message(reply))
        self.assertEqual(self.request("POST", "/run", b"{}")[0], 200)


def _now():
    return int(time.time())


if __name__ == "__main__":
    unittest.main()
