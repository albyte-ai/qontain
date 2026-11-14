import http.client
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping, Optional

from .errors import BROKER_ENV, BrokerError, BrokerNotConfigured, BrokerTransportError, error_for

TOKEN_ENV = "QONTAIN_BROKER_TOKEN"
TOKEN_HEADER = "x-qontain-token"
DEFAULT_TIMEOUT_SECS = 60.0


class Broker:
    """Client for the qontain egress broker an agent runs behind."""

    def __init__(self, url: str, token: Optional[str] = None, timeout: float = DEFAULT_TIMEOUT_SECS):
        self.url = url.rstrip("/")
        self.token = token or None
        self.timeout = timeout

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None, timeout: float = DEFAULT_TIMEOUT_SECS) -> "Broker":
        """A client for the broker in `QONTAIN_BROKER`, with `QONTAIN_BROKER_TOKEN`."""
        env = os.environ if env is None else env
        url = env.get(BROKER_ENV)
        if not url:
            raise BrokerNotConfigured()
        return cls(url, env.get(TOKEN_ENV), timeout)

    def egress_url(self, host: str, path: str = "") -> str:
        """URL that reaches `https://{host}/{path}` through the broker."""
        return f"{self.url}/egress/{host}/{path.lstrip('/')}"

    def call_tool(self, name: str, arguments: Any = None) -> Any:
        """Invoke a host-side tool; counts against the agent's max_tool_calls."""
        return self._post(f"/tools/{urllib.parse.quote(name, safe='')}", arguments)

    def send(self, channel: str, message: Any) -> Any:
        """Send a message on a declared wire; returns the receiving agent's reply."""
        return self._post(f"/channels/{urllib.parse.quote(channel, safe='')}", message)

    def _post(self, path: str, payload: Any) -> Any:
        headers = {"content-type": "application/json"}
        if self.token:
            headers[TOKEN_HEADER] = self.token
        request = urllib.request.Request(
            self.url + path, data=json.dumps(payload).encode(), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return _decode(response.read())
        except urllib.error.HTTPError as e:
            try:
                body = _decode(e.read())
            except (OSError, http.client.HTTPException) as read_error:
                raise BrokerTransportError(f"broker reply unreadable: {read_error}") from read_error
            raise error_for(e.code, body) or BrokerError(e.code, _message(body)) from None
        except urllib.error.URLError as e:
            raise BrokerTransportError(f"broker request failed: {e.reason}") from e
        except (OSError, http.client.HTTPException) as e:
            raise BrokerTransportError(f"broker request failed: {e!r}") from e


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw.decode(errors="replace")


def _message(body: Any) -> str:
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        return str(body["error"].get("message", ""))
    return body if isinstance(body, str) else json.dumps(body)
