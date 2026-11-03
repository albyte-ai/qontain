import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional

HEALTH_PATH = "/health"
SOURCE_HEADER = "x-qontain-source-agent"

Handler = Callable[[Any], Any]
ChannelHandler = Callable[[Any, Optional[str]], Any]


class Agent:
    """HTTP server for an agent's declared ports: request handlers, wire
    (channel) receivers, and the `/health` endpoint qontain probes."""

    def __init__(self, name: str, port: int = 8080):
        self.name = name
        self.port = port
        self._routes: Dict[str, Handler] = {}

    def route(self, path: str) -> Callable[[Handler], Handler]:
        """Register `fn(body) -> reply` for POST `path`."""

        def register(fn: Handler) -> Handler:
            self._add(path, fn)
            return fn

        return register

    def channel(self, name: str) -> Callable[[ChannelHandler], ChannelHandler]:
        """Register `fn(message, source_agent) -> reply` for messages the
        broker delivers on wire channel `name`."""

        def register(fn: ChannelHandler) -> ChannelHandler:
            self._add(f"/channels/{name}", lambda body, source: fn(body, source), wants_source=True)
            return fn

        return register

    def _add(self, path: str, fn: Callable[..., Any], wants_source: bool = False) -> None:
        if not path.startswith("/"):
            raise ValueError(f"handler path {path!r} must start with '/'")
        if path == HEALTH_PATH:
            raise ValueError(f"handler path {HEALTH_PATH!r} is reserved for the health check")
        if path in self._routes:
            raise ValueError(f"duplicate handler path {path!r}")
        self._routes[path] = fn if wants_source else (lambda body, _source: fn(body))

    def server(self, host: str = "0.0.0.0", port: Optional[int] = None) -> ThreadingHTTPServer:
        """A bound, not yet serving, HTTP server (port 0 picks a free port)."""
        routes = dict(self._routes)

        class RequestHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == HEALTH_PATH:
                    self._reply(200, b"ok", "text/plain")
                else:
                    self._reply(404, b"", "text/plain")

            def do_POST(self) -> None:
                handler = routes.get(self.path)
                if handler is None:
                    self._reply(404, b"", "text/plain")
                    return
                length = int(self.headers.get("content-length") or 0)
                body = _decode(self.rfile.read(length))
                try:
                    result = handler(body, self.headers.get(SOURCE_HEADER))
                except Exception as e:
                    error = {"error": {"type": "agent_error", "message": str(e)}}
                    self._reply(500, json.dumps(error).encode(), "application/json")
                    return
                if result is None:
                    self._reply(204, b"", "text/plain")
                elif isinstance(result, bytes):
                    self._reply(200, result, "application/octet-stream")
                elif isinstance(result, str):
                    self._reply(200, result.encode(), "text/plain; charset=utf-8")
                else:
                    self._reply(200, json.dumps(result).encode(), "application/json")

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


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw
