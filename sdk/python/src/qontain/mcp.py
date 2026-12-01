import os
from typing import Any, Mapping, Optional

from .errors import BrokerDenied, BrokerNotConfigured, denial_for

MCP_ENV_PREFIX = "QONTAIN_MCP_"
MCP_DENIAL_KEY = "qontain"


def mcp_env_var(server: str) -> str:
    """The variable qontain sets to the broker's URL for MCP server `server`."""
    return MCP_ENV_PREFIX + server.upper().replace("-", "_")


def mcp_url(server: str, env: Optional[Mapping[str, str]] = None) -> str:
    """The broker URL to point an MCP client at for `server`, from `QONTAIN_MCP_<SERVER>`.

    Raises BrokerNotConfigured when the agent was not granted `server`."""
    env = os.environ if env is None else env
    var = mcp_env_var(server)
    url = env.get(var)
    if not url:
        raise BrokerNotConfigured(var, f"is MCP server {server!r} in the agent's permissions.mcp?")
    return url


def mcp_error_for(response: Any) -> Optional[BrokerDenied]:
    """The BrokerDenied a JSON-RPC response from the broker's MCP route
    represents, or None if it is not a broker refusal (a result, or the
    server's own JSON-RPC error)."""
    error = response.get("error") if isinstance(response, dict) else None
    data = error.get("data") if isinstance(error, dict) else None
    denial = data.get(MCP_DENIAL_KEY) if isinstance(data, dict) else None
    if not isinstance(denial, dict):
        return None
    status = denial.get("status")
    if not isinstance(status, int):
        return None
    return denial_for(status, denial, str(error.get("message", "")), denial)
