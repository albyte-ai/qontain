import hashlib
import hmac
import json
import logging
import os
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

HEALTH_PATH = "/health"
SOURCE_HEADER = "x-qontain-source-agent"
CHANNEL_HEADER = "x-qontain-channel"
TIMESTAMP_HEADER = "x-qontain-timestamp"
DELIVERY_HEADER = "x-qontain-delivery"
SIGNATURE_HEADER = "x-qontain-signature"
WIRE_KEY_ENV = "QONTAIN_WIRE_KEY"
MAX_SKEW_SECS = 300
MAX_BODY_BYTES = 8 << 20
DEFAULT_PORT = 8080
# All interfaces: the broker reaches the agent from outside its sandbox.
DEFAULT_HOST = "0.0.0.0"

_SIGNED_HEADERS = (SOURCE_HEADER, CHANNEL_HEADER, TIMESTAMP_HEADER, DELIVERY_HEADER, SIGNATURE_HEADER)
_SIGNATURE_DOMAIN = "qontain-wire-v1"
_SIGNATURE_VERSION = "v1="
_SEEN_RETENTION_SECS = 2 * MAX_SKEW_SECS
_VALID_STATUSES = range(100, 1000)
_INTERNAL_ERROR = 500

Handler = Callable[[Any], Any]
ChannelHandler = Callable[[Any, Optional[str]], Any]

log = logging.getLogger("qontain.agent")


class AgentError(Exception):
    """Raise from a handler to reply `status` with `message` to the caller.

    A status outside 100-999 is replied as 500."""

    def __init__(self, status: int, message: str):
        super().__init__(f"{message} (HTTP {status})")
        self.status = status
        self.message = message


def sign_delivery(
    key: str, method: str, path: str, sender: str, channel: str, timestamp: str, delivery: str, body: bytes
) -> str:
    """The signature the broker sends with a wire delivery."""
    canonical = "\n".join(
        [_SIGNATURE_DOMAIN, method, path, sender, channel, timestamp, delivery, hashlib.sha256(body).hexdigest()]
    )
    return _SIGNATURE_VERSION + hmac.new(key.encode(), canonical.encode(), hashlib.sha256).hexdigest()


def _single(headers: Any, name: str) -> Optional[str]:
    """The header's value, or None if it is missing or repeated (a repeated
    header would leave it open which value was signed)."""
    values = headers.get_all(name) if hasattr(headers, "get_all") else [headers.get(name)]
    values = [v for v in values or [] if v is not None]
    return values[0] if len(values) == 1 else None


class WireVerifier:
    """Checks that a delivery was signed by the broker with this agent's wire
    key, recently, and not seen before."""

    def __init__(self, key: Optional[str]):
        self._key = key or None
        self._seen: Dict[str, float] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "WireVerifier(<redacted>)"

    def check(self, method: str, path: str, headers: Any, body: bytes, now: Optional[float] = None) -> Optional[str]:
        """None if the delivery is authentic, else why it is refused."""
        if self._key is None:
            return f"{WIRE_KEY_ENV} is not set: wire deliveries cannot be verified"
        sender, channel, timestamp, delivery, signature = (_single(headers, h) for h in _SIGNED_HEADERS)
        if not (sender and channel and timestamp and delivery and signature):
            return "unsigned wire delivery"
        if not (timestamp.isascii() and timestamp.isdigit()):
            return "invalid wire delivery timestamp"
        now = time.time() if now is None else now
        if abs(now - int(timestamp)) > MAX_SKEW_SECS:
            return "stale wire delivery"
        expected = sign_delivery(self._key, method, path, sender, channel, timestamp, delivery, body)
        if not hmac.compare_digest(expected.encode(), signature.encode()):
            return "invalid wire delivery signature"
        return self._remember(delivery, now)

    def _remember(self, delivery: str, now: float) -> Optional[str]:
        with self._lock:
            self._seen = {d: t for d, t in self._seen.items() if now - t <= _SEEN_RETENTION_SECS}
            if delivery in self._seen:
                return "replayed wire delivery"
            self._seen[delivery] = now
        return None


class Agent:
    """HTTP server for an agent's declared ports: request handlers, wire
    (channel) receivers, and the `/health` endpoint qontain probes.

    Channel deliveries are verified with `wire_key` (default: the
    `QONTAIN_WIRE_KEY` qontain sets) before the handler runs; without a key
    every delivery is refused."""

    def __init__(self, name: str, port: int = DEFAULT_PORT, wire_key: Optional[str] = None):
        self.name = name
        self.port = port
        self._routes: Dict[str, Tuple[bool, Callable[[Any, Optional[str]], Any]]] = {}
        self._verifier = WireVerifier(wire_key if wire_key is not None else os.environ.get(WIRE_KEY_ENV))

    def route(self, path: str) -> Callable[[Handler], Handler]:
        """Register `fn(body) -> reply` for POST `path`."""

        def register(fn: Handler) -> Handler:
            self._add(path, False, lambda body, _source: fn(body))
            return fn

        return register

    def channel(self, name: str) -> Callable[[ChannelHandler], ChannelHandler]:
        """Register `fn(message, source_agent) -> reply` for messages the
        broker delivers on wire channel `name`."""

        def register(fn: ChannelHandler) -> ChannelHandler:
            self._add(f"/channels/{name}", True, fn)
            return fn

        return register

    def _add(self, path: str, signed: bool, fn: Callable[[Any, Optional[str]], Any]) -> None:
        if not path.startswith("/"):
            raise ValueError(f"handler path {path!r} must start with '/'")
        if path == HEALTH_PATH:
            raise ValueError(f"handler path {HEALTH_PATH!r} is reserved for the health check")
        if path in self._routes:
            raise ValueError(f"duplicate handler path {path!r}")
        self._routes[path] = (signed, fn)

    def server(self, host: str = DEFAULT_HOST, port: Optional[int] = None) -> ThreadingHTTPServer:
        """A bound, not yet serving, HTTP server (port 0 picks a free port)."""
        handler = type("RequestHandler", (_RequestHandler,), {"routes": dict(self._routes), "verifier": self._verifier})
        return ThreadingHTTPServer((host, self.port if port is None else port), handler)

    def serve(self, host: str = DEFAULT_HOST) -> None:
        """Serve forever on `self.port`."""
        with self.server(host) as httpd:
            httpd.serve_forever()


class _RequestHandler(BaseHTTPRequestHandler):
    routes: Dict[str, Tuple[bool, Callable[[Any, Optional[str]], Any]]]
    verifier: WireVerifier

    def do_GET(self) -> None:
        if _path(self.path) == HEALTH_PATH:
            self._reply(200, b"ok", "text/plain")
        else:
            self._reply(404, b"", "text/plain")

    def do_POST(self) -> None:
        path = _path(self.path)
        route = self.routes.get(path)
        if route is None:
            self._fail(404, "no such route")
            return
        signed, handler = route
        raw = self._read_body()
        if raw is None:
            return
        source = None
        if signed:
            refused = self.verifier.check("POST", path, self.headers, raw)
            if refused is not None:
                log.warning("refused a wire delivery to %s: %s", path, refused)
                self._error(401, refused)
                return
            source = self.headers.get(SOURCE_HEADER)
        self._run(path, handler, _decode(raw), source)

    def _read_body(self) -> Optional[bytes]:
        """The request body, or None once an error reply has been sent."""
        if "chunked" in (self.headers.get("transfer-encoding") or "").lower():
            self._fail(411, "content-length required")
            return None
        try:
            length = int(self.headers.get("content-length") or 0)
        except ValueError:
            length = -1
        if length < 0:
            self._fail(400, "invalid content-length")
            return None
        if length > MAX_BODY_BYTES:
            self._fail(413, f"request body over {MAX_BODY_BYTES} bytes")
            return None
        return self.rfile.read(length)

    def _run(self, path: str, handler: Callable[[Any, Optional[str]], Any], body: Any, source: Optional[str]) -> None:
        try:
            status, payload, content_type = _encode(handler(body, source))
        except AgentError as e:
            self._error(e.status, e.message)
            return
        except Exception:
            log.exception("handler for %s failed", path)
            self._error(_INTERNAL_ERROR, "internal error")
            return
        self._reply(status, payload, content_type)

    def _fail(self, status: int, message: str) -> None:
        self.close_connection = True
        self._error(status, message)

    def _error(self, status: int, message: str) -> None:
        error = {"error": {"type": "agent_error", "message": message}}
        self._reply(_reply_status(status), json.dumps(error).encode(), "application/json")

    def _reply(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


def _encode(result: Any) -> Tuple[int, bytes, str]:
    if result is None:
        return 204, b"", "text/plain"
    if isinstance(result, bytes):
        return 200, result, "application/octet-stream"
    if isinstance(result, str):
        return 200, result.encode(), "text/plain; charset=utf-8"
    return 200, json.dumps(result).encode(), "application/json"


def _reply_status(status: Any) -> int:
    return status if isinstance(status, int) and status in _VALID_STATUSES else _INTERNAL_ERROR


def _path(target: str) -> str:
    return urllib.parse.urlsplit(target).path


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw
