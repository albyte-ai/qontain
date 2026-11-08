from typing import Any, Optional

BROKER_ENV = "QONTAIN_BROKER"


class BrokerError(Exception):
    """The qontain broker refused or could not complete a request.

    `status` is the HTTP status, or None when no response arrived."""

    is_denial = False

    def __init__(self, status: Optional[int], message: str, detail: Optional[Any] = None):
        super().__init__(message if status is None else f"{message} (HTTP {status})")
        self.status = status
        self.message = message
        self.detail = detail


class BrokerDenied(BrokerError):
    """The broker's policy refused the request."""

    is_denial = True


class BrokerAuthError(BrokerDenied):
    """Missing or wrong QONTAIN_BROKER_TOKEN."""


class PolicyDenied(BrokerDenied):
    """Destination, tool or channel not allowed for this agent."""


class ReplayExhausted(BrokerDenied):
    """Replay mode has no more recorded responses for this agent."""


class ReplayDivergence(BrokerDenied):
    """Strict replay has no recorded response to this request (`detail["differed"]`
    says why), or only a truncated one."""


class SchemaViolation(BrokerDenied):
    """The channel message does not match the wire's JSON schema."""


class BudgetExceeded(BrokerDenied):
    """Token, cost or tool-call budget is used up."""


class ToolUnavailable(BrokerDenied):
    """No backend is registered on the host for this tool."""


class UpstreamError(BrokerDenied):
    """The upstream API, tool backend or receiving agent failed."""


class BrokerUnavailable(BrokerDenied):
    """The broker's circuit breaker is tripped (fleet spend ceiling or kill switch)."""


class BrokerTransportError(BrokerError):
    """The request could not be sent or the reply not read, including timeouts."""

    def __init__(self, message: str):
        super().__init__(None, message)


class BrokerNotConfigured(BrokerError, RuntimeError):
    """QONTAIN_BROKER is not set."""

    def __init__(self) -> None:
        super().__init__(
            None, f"{BROKER_ENV} is not set; is this agent running under qontain with a broker?"
        )


_BY_STATUS = {
    401: BrokerAuthError,
    403: PolicyDenied,
    409: ReplayDivergence,
    410: ReplayExhausted,
    422: SchemaViolation,
    429: BudgetExceeded,
    501: ToolUnavailable,
    502: UpstreamError,
    503: BrokerUnavailable,
}

DENIAL_TYPE = "qontain_egress_denied"


def error_for(status: int, body: Any) -> Optional[BrokerError]:
    """The BrokerDenied a broker response represents, or None if it is not a broker denial."""
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict) or error.get("type") != DENIAL_TYPE:
        return None
    cls = _BY_STATUS.get(status, BrokerDenied)
    return cls(status, str(error.get("message", "")), error.get("detail"))
