//! How the broker refuses an MCP request it has parsed: a JSON-RPC error
//! the agent's MCP client understands, with the qontain denial under
//! `error.data.qontain` for the qontain SDKs to type.
//!
//! A refused request is answered with HTTP `200`, since MCP clients treat a
//! non-2xx status as a transport failure. Refusals of the transport itself
//! (a body that is not one JSON-RPC message, mismatched headers, an
//! unsupported protocol version) and of notifications, which have no id to
//! answer, use `400`, as the MCP transport requires.

use super::super::DENIAL_TYPE;
use super::jsonrpc;
use crate::state::events::Outcome;
use axum::body::Body;
use axum::http::{HeaderValue, Response, StatusCode, header};
use serde_json::{Map, Value};

/// JSON-RPC's code for a body that is not JSON.
const PARSE_ERROR: i64 = -32700;
/// JSON-RPC's code for JSON that is not one request.
const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC's code for an unknown method.
const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC's code for invalid parameters; MCP's for an unknown tool.
const INVALID_PARAMS: i64 = -32602;
/// MCP's code for headers that do not match the body.
const HEADER_MISMATCH: i64 = -32020;
/// MCP's code for an unsupported protocol version.
const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
/// Implementation-defined server errors, one per kind of broker refusal.
const SERVER_REQUEST_DENIED: i64 = -32001;
const BUDGET_EXHAUSTED: i64 = -32002;
const BUDGET_STORE_UNAVAILABLE: i64 = -32003;
const UPSTREAM_FAILED: i64 = -32004;
const UPSTREAM_UNAUTHORIZED: i64 = -32005;
const REPLAY_REFUSED: i64 = -32006;

/// Why the broker refused an MCP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reason {
    ParseError,
    InvalidRequest,
    HeaderMismatch,
    UnsupportedProtocolVersion,
    MethodNotAllowed,
    ToolNotAllowed,
    ArgumentsInvalid,
    ServerRequestDenied,
    ToolCallsExhausted,
    ConcurrencyLimit,
    BudgetStoreUnavailable,
    UpstreamFailed,
    UpstreamUnauthorized,
    ReplayDivergence,
    ReplayExhausted,
}

impl Reason {
    /// The `reason` recorded and sent in `data.qontain`.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::ParseError => "mcp_parse_error",
            Reason::InvalidRequest => "mcp_invalid_request",
            Reason::HeaderMismatch => "mcp_header_mismatch",
            Reason::UnsupportedProtocolVersion => "mcp_protocol_version_unsupported",
            Reason::MethodNotAllowed => "mcp_method_not_allowed",
            Reason::ToolNotAllowed => "mcp_tool_not_allowed",
            Reason::ArgumentsInvalid => "mcp_arguments_invalid",
            Reason::ServerRequestDenied => "mcp_server_request_denied",
            Reason::ToolCallsExhausted => "max_tool_calls_exhausted",
            Reason::ConcurrencyLimit => "concurrency_limit",
            Reason::BudgetStoreUnavailable => "budget_store_unavailable",
            Reason::UpstreamFailed => "mcp_upstream_failed",
            Reason::UpstreamUnauthorized => "mcp_upstream_unauthorized",
            Reason::ReplayDivergence => "replay_divergence",
            Reason::ReplayExhausted => "replay_exhausted",
        }
    }

    /// The JSON-RPC error code.
    pub fn code(self) -> i64 {
        match self {
            Reason::ParseError => PARSE_ERROR,
            Reason::InvalidRequest => INVALID_REQUEST,
            Reason::HeaderMismatch => HEADER_MISMATCH,
            Reason::UnsupportedProtocolVersion => UNSUPPORTED_PROTOCOL_VERSION,
            Reason::MethodNotAllowed => METHOD_NOT_FOUND,
            Reason::ToolNotAllowed | Reason::ArgumentsInvalid => INVALID_PARAMS,
            Reason::ServerRequestDenied => SERVER_REQUEST_DENIED,
            Reason::ToolCallsExhausted | Reason::ConcurrencyLimit => BUDGET_EXHAUSTED,
            Reason::BudgetStoreUnavailable => BUDGET_STORE_UNAVAILABLE,
            Reason::UpstreamFailed => UPSTREAM_FAILED,
            Reason::UpstreamUnauthorized => UPSTREAM_UNAUTHORIZED,
            Reason::ReplayDivergence | Reason::ReplayExhausted => REPLAY_REFUSED,
        }
    }

    /// The HTTP status a `/tools` call refused this way gets, which the
    /// SDKs map to the same error type.
    pub fn status(self) -> StatusCode {
        match self {
            Reason::ParseError
            | Reason::InvalidRequest
            | Reason::HeaderMismatch
            | Reason::UnsupportedProtocolVersion => StatusCode::BAD_REQUEST,
            Reason::MethodNotAllowed | Reason::ToolNotAllowed | Reason::ServerRequestDenied => {
                StatusCode::FORBIDDEN
            }
            Reason::ArgumentsInvalid => StatusCode::UNPROCESSABLE_ENTITY,
            Reason::ToolCallsExhausted | Reason::ConcurrencyLimit => StatusCode::TOO_MANY_REQUESTS,
            Reason::BudgetStoreUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Reason::UpstreamFailed | Reason::UpstreamUnauthorized => StatusCode::BAD_GATEWAY,
            Reason::ReplayDivergence => StatusCode::CONFLICT,
            Reason::ReplayExhausted => StatusCode::GONE,
        }
    }

    /// The outcome of the request's `mcp` event.
    pub fn outcome(self) -> Outcome {
        match self {
            Reason::ParseError | Reason::InvalidRequest => Outcome::RejectedNotJson,
            Reason::HeaderMismatch => Outcome::RejectedHeaderMismatch,
            Reason::UnsupportedProtocolVersion
            | Reason::MethodNotAllowed
            | Reason::ToolNotAllowed
            | Reason::ServerRequestDenied => Outcome::DeniedNotAllowed,
            Reason::ArgumentsInvalid => Outcome::RejectedSchema,
            Reason::ToolCallsExhausted
            | Reason::ConcurrencyLimit
            | Reason::BudgetStoreUnavailable => Outcome::DeniedBudget,
            Reason::UpstreamFailed | Reason::UpstreamUnauthorized => Outcome::BackendFailed,
            Reason::ReplayDivergence | Reason::ReplayExhausted => Outcome::ReplayDiverged,
        }
    }

    /// Whether the refusal is of the transport, answered with `400`.
    fn is_transport(self) -> bool {
        self.status() == StatusCode::BAD_REQUEST
    }
}

/// One refusal: why, what to tell the agent, and what to add to
/// `data.qontain` besides the type, reason, status and server.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Refusal {
    pub reason: Reason,
    pub message: String,
    pub extra: Map<String, Value>,
}

impl Refusal {
    pub fn new(reason: Reason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
            extra: Map::new(),
        }
    }

    /// With `key: value` in `data.qontain`.
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.extra.insert(key.to_string(), value.into());
        self
    }

    /// The JSON-RPC error response to `id` for `server`.
    pub fn body(&self, id: Option<&Value>, server: &str) -> Value {
        let mut qontain = Map::new();
        qontain.insert("type".into(), DENIAL_TYPE.into());
        qontain.insert("reason".into(), self.reason.as_str().into());
        qontain.insert("status".into(), self.reason.status().as_u16().into());
        qontain.insert("server".into(), server.into());
        qontain.extend(self.extra.clone());
        jsonrpc::error_response(
            id,
            self.reason.code(),
            &self.message,
            serde_json::json!({ "qontain": qontain }),
        )
    }

    /// The HTTP response carrying [`Self::body`]: `200` for a request, `400`
    /// for a refused transport or a message without an id.
    pub fn response(&self, id: Option<&Value>, server: &str) -> Response<Body> {
        let status = if id.is_none() || self.reason.is_transport() {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::OK
        };
        json_response(status, &self.body(id, server))
    }
}

/// `body` as an `application/json` response with `status`.
pub(super) fn json_response(status: StatusCode, body: &Value) -> Response<Body> {
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(super::JSON_CONTENT_TYPE),
    );
    response
}

#[cfg(test)]
mod tests;
