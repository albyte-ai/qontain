from typing import Any, Optional


class BrokerError(Exception):
    """The qontain broker refused or could not complete a request."""

    def __init__(self, status: int, message: str, detail: Optional[Any] = None):
        super().__init__(f"{message} (HTTP {status})")
        self.status = status
        self.message = message
        self.detail = detail


class BrokerAuthError(BrokerError):
    """Missing or wrong QONTAIN_BROKER_TOKEN."""


class PolicyDenied(BrokerError):
    """Destination, tool or channel not allowed for this agent."""


class ReplayExhausted(BrokerError):
    """Replay mode has no more recorded responses for this agent."""


class SchemaViolation(BrokerError):
    """The channel message does not match the wire's JSON schema."""


class BudgetExceeded(BrokerError):
    """Token, cost or tool-call budget is used up."""


class ToolUnavailable(BrokerError):
    """No backend is registered on the host for this tool."""


class UpstreamError(BrokerError):
    """The upstream API, tool backend or receiving agent failed."""


class BrokerUnavailable(BrokerError):
    """The broker's circuit breaker is tripped (fleet spend ceiling or kill switch)."""


_BY_STATUS = {
    401: BrokerAuthError,
    403: PolicyDenied,
    410: ReplayExhausted,
    422: SchemaViolation,
    429: BudgetExceeded,
    501: ToolUnavailable,
    502: UpstreamError,
    503: BrokerUnavailable,
}

DENIAL_TYPE = "qontain_egress_denied"


def error_for(status: int, body: Any) -> Optional[BrokerError]:
    """The BrokerError a broker response represents, or None if it is not a broker denial."""
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict) or error.get("type") != DENIAL_TYPE:
        return None
    cls = _BY_STATUS.get(status, BrokerError)
    return cls(status, str(error.get("message", "")), error.get("detail"))
