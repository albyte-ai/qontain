import json
import logging
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional

HEALTH_PATH = "/health"
SOURCE_HEADER = "x-qontain-source-agent"
MAX_BODY_BYTES = 8 << 20

Handler = Callable[[Any], Any]
ChannelHandler = Callable[[Any, Optional[str]], Any]

log = logging.getLogger("qontain.agent")


class AgentError(Exception):
    """Raise from a handler to reply `status` with `message` to the caller."""

    def __init__(self, status: int, message: str):
        super().__init__(f"{message} (HTTP {status})")
        self.status = status
        self.message = message


class Agent:
    """HTTP server for an agent's declared ports: request handlers, wire
    (channel) receivers, and the `/health` endpoint qontain probes."""

    def __init__(self, name: str, port: int = 8080):
        self.name = name
        self.port = port
        self._routes: Dict[str, Callable[[Any, Optional[str]], Any]] = {}

    def route(self, path: str) -> Callable[[Handler], Handler]:
        """Register `fn(body) -> reply` for POST `path`."""

        def register(fn: Handler) -> Handler:
            self._add(path, lambda body, _source: fn(body))
            return fn

        return register

    def channel(self, name: str) -> Callable[[ChannelHandler], ChannelHandler]:
        """Register `fn(message, source_agent) -> reply` for messages the
        broker delivers on wire channel `name`."""

        def register(fn: ChannelHandler) -> ChannelHandler:
            self._add(f"/channels/{name}", fn)
            return fn

        return register

    def _add(self, path: str, fn: Callable[[Any, Optional[str]], Any]) -> None:
        if not path.startswith("/"):
            raise ValueError(f"handler path {path!r} must start with '/'")
        if path == HEALTH_PATH:
            raise ValueError(f"handler path {HEALTH_PATH!r} is reserved for the health check")
        if path in self._routes:
            raise ValueError(f"duplicate handler path {path!r}")
        self._routes[path] = fn

    def server(self, host: str = "0.0.0.0", port: Optional[int] = None) -> ThreadingHTTPServer:
        """A bound, not yet serving, HTTP server (port 0 picks a free port)."""
        routes = dict(self._routes)

        class RequestHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if _path(self.path) == HEALTH_PATH:
                    self._reply(200, b"ok", "text/plain")
                else:
                    self._reply(404, b"", "text/plain")

            def do_POST(self) -> None:
                handler = routes.get(_path(self.path))
                if handler is None:
                    self._fail(404, "no such route")
                    return
                if "chunked" in (self.headers.get("transfer-encoding") or "").lower():
                    self._fail(411, "content-length required")
                    return
                try:
                    length = int(self.headers.get("content-length") or 0)
                except ValueError:
                    length = -1
                if length < 0:
                    self._fail(400, "invalid content-length")
                    return
                if length > MAX_BODY_BYTES:
                    self._fail(413, f"request body over {MAX_BODY_BYTES} bytes")
                    return
                body = _decode(self.rfile.read(length))
                try:
                    result = handler(body, self.headers.get(SOURCE_HEADER))
                except AgentError as e:
                    self._error(e.status, e.message)
                    return
                except Exception:
                    log.exception("handler for %s failed", _path(self.path))
                    self._error(500, "internal error")
                    return
                if result is None:
                    self._reply(204, b"", "text/plain")
                elif isinstance(result, bytes):
                    self._reply(200, result, "application/octet-stream")
                elif isinstance(result, str):
                    self._reply(200, result.encode(), "text/plain; charset=utf-8")
                else:
                    self._reply(200, json.dumps(result).encode(), "application/json")

            def _fail(self, status: int, message: str) -> None:
                self.close_connection = True
                self._error(status, message)

            def _error(self, status: int, message: str) -> None:
                error = {"error": {"type": "agent_error", "message": message}}
                self._reply(status, json.dumps(error).encode(), "application/json")

            def _reply(self, status: int, body: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("content-type", content_type)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                pass

        return ThreadingHTTPServer((host, self.port if port is None else port), RequestHandler)

    def serve(self, host: str = "0.0.0.0") -> None:
        """Serve forever on `self.port`."""
        with self.server(host) as httpd:
            httpd.serve_forever()


def _path(target: str) -> str:
    return urllib.parse.urlsplit(target).path


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw
