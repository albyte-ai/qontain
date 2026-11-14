//! `/tools/{tool}`: tool calls, checked against the agent's `tools_allowed`
//! and `max_tool_calls`, dispatched to the tool's host-side HTTP backend.

use super::attribution::Registered;
use super::{
    BrokerState, UNKNOWN_AGENT, auth, deny, merge, read_capped, record_body, recorder_failed,
    relay, relay_failed, replay,
};
use crate::network::metrics::Surface;
use crate::state::budget_store::{Reserve, reserve_waiting};
use crate::state::events::{EventKind, Outcome};
use crate::state::usage::ReservationId;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, Response, StatusCode, header};
use std::net::SocketAddr;
use std::sync::Arc;

/// A tool without a configured backend reads it from this prefix and the
/// tool's name, uppercased with `-` as `_`.
const BACKEND_ENV_PREFIX: &str = "QONTAIN_TOOL_";

/// A refusal, already counted and recorded, to return to the agent;
/// boxed, as a response is too large to return by value in a `Result`.
type Refused = Box<Response<Body>>;

/// The backend for a tool: configured on the broker, else the
/// `QONTAIN_TOOL_<NAME>` environment variable (`web-search` reads
/// `QONTAIN_TOOL_WEB_SEARCH`).
fn backend(state: &BrokerState, tool: &str) -> Option<String> {
    if let Some(endpoint) = state.tool_endpoints.get(tool) {
        return Some(endpoint.clone());
    }
    let key = format!(
        "{BACKEND_ENV_PREFIX}{}",
        tool.to_ascii_uppercase().replace('-', "_")
    );
    std::env::var(key).ok().filter(|e| !e.is_empty())
}

pub(super) async fn handle_tool(
    State(state): State<Arc<BrokerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(tool): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let request = ToolRequest {
        state: &state,
        tool: &tool,
        source_ip: peer.ip().to_string(),
    };
    request
        .handle(&headers, body)
        .await
        .unwrap_or_else(|refused| *refused)
}

/// One tool call on its way through the broker's checks.
struct ToolRequest<'a> {
    state: &'a BrokerState,
    tool: &'a str,
    source_ip: String,
}

/// A call from an attributed agent.
struct Call<'a> {
    policy: &'a Registered,
    /// The arguments' fields of every event about the call.
    arguments: serde_json::Value,
}

impl Call<'_> {
    fn agent(&self) -> &str {
        self.policy.agent()
    }
}

impl ToolRequest<'_> {
    async fn handle(&self, headers: &HeaderMap, body: Bytes) -> Result<Response<Body>, Refused> {
        self.authenticate(headers)?;
        let policy = self.attribute().await?;
        let mut arguments = serde_json::json!({});
        record_body(&mut arguments, "request", &body, policy.policy.record, None);
        let call = Call {
            policy: &policy,
            arguments,
        };
        self.check_allowed(&call)?;
        if let Some(cache) = self.state.replay.get() {
            return Ok(self.replay(cache, &call));
        }
        // Resolve the backend before reserving: a call that cannot be
        // dispatched must not consume budget.
        let Some(endpoint) = backend(self.state, self.tool) else {
            self.log(
                &call,
                Outcome::NoBackend,
                serde_json::json!({"tool": self.tool}),
            );
            return Err(self.denied(
                StatusCode::NOT_IMPLEMENTED,
                "no backend registered for this tool on the host",
            ));
        };
        let reservation = self.reserve(&call).await?;
        let mut request = self.state.client.post(&endpoint).body(body);
        if let Some(ct) = headers.get(header::CONTENT_TYPE) {
            request = request.header(header::CONTENT_TYPE, ct);
        }
        let response = match request.send().await {
            Ok(r) => r,
            Err(e) => {
                self.backend_failed(&call, reservation, &e);
                return Err(Box::new(deny(
                    StatusCode::BAD_GATEWAY,
                    "tool backend request failed",
                )));
            }
        };
        let status = response.status();
        let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
        let reply = match read_capped(response, self.state.max_body_bytes).await {
            Ok(reply) => reply,
            Err(e) => {
                self.backend_failed(&call, reservation, &e);
                return Err(Box::new(relay_failed(&e, "tool backend")));
            }
        };
        self.state
            .budgets()
            .commit_tool_call(call.agent(), reservation);
        self.state.metrics.admitted(Surface::Tool);
        let mut detail = serde_json::json!({
            "tool": self.tool,
            "status": status.as_u16(),
            "content_type": content_type.as_ref().and_then(|ct| ct.to_str().ok()),
        });
        record_body(
            &mut detail,
            "response",
            &reply,
            call.policy.policy.record,
            None,
        );
        if !self.log(&call, Outcome::Ok, detail) {
            return Err(Box::new(recorder_failed()));
        }
        Ok(relay(status, content_type, reply))
    }

    fn denied(&self, status: StatusCode, message: &str) -> Refused {
        self.state.metrics.denied(Surface::Tool);
        Box::new(deny(status, message))
    }

    /// Record a `tool_call` event with the call's argument fields. False if
    /// a required recorder could not.
    fn log(&self, call: &Call, outcome: Outcome, mut detail: serde_json::Value) -> bool {
        merge(&mut detail, &call.arguments);
        self.state
            .log(EventKind::ToolCall, outcome, call.agent(), detail)
    }

    /// Let the call past the breaker, the recorder and the broker token,
    /// which come before attribution and so record nothing.
    fn authenticate(&self, headers: &HeaderMap) -> Result<(), Refused> {
        if self.state.is_tripped() {
            return Err(self.denied(
                StatusCode::SERVICE_UNAVAILABLE,
                "broker circuit breaker tripped: tools halted",
            ));
        }
        let refused = match self.state.recorder_unavailable() {
            Some(refused) => refused,
            None => match auth::check(self.state.auth_token.as_deref(), headers) {
                Ok(_) => return Ok(()),
                Err(response) => *response,
            },
        };
        self.state.metrics.denied(Surface::Tool);
        Err(Box::new(refused))
    }

    async fn attribute(&self) -> Result<Arc<Registered>, Refused> {
        if let Some(policy) = self.state.attribution.policy_for(&self.source_ip).await {
            return Ok(policy);
        }
        self.state.log(
            EventKind::ToolCall,
            Outcome::DeniedUnknownSource,
            UNKNOWN_AGENT,
            serde_json::json!({"tool": self.tool, "source_ip": self.source_ip}),
        );
        Err(self.denied(
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        ))
    }

    fn check_allowed(&self, call: &Call) -> Result<(), Refused> {
        if call
            .policy
            .policy
            .tools_allowed
            .iter()
            .any(|t| t == self.tool)
        {
            return Ok(());
        }
        tracing::warn!(agent = %call.agent(), tool = %self.tool, "Tool denied: not in tools_allowed");
        self.log(
            call,
            Outcome::DeniedNotAllowed,
            serde_json::json!({"tool": self.tool}),
        );
        Err(self.denied(
            StatusCode::FORBIDDEN,
            "tool not in this agent's tools_allowed list",
        ))
    }

    /// Answer from the recording: replay never calls the backend, and
    /// spends nothing.
    fn replay(&self, cache: &replay::ReplayCache, call: &Call) -> Response<Body> {
        let sha256 = call.arguments["request_sha256"]
            .as_str()
            .unwrap_or_default();
        let request = replay::Request {
            sha256,
            query: None,
        };
        let found = cache.tool(call.agent(), self.tool, &request);
        match &found {
            Ok(_) => self.state.metrics.admitted(Surface::Tool),
            Err(divergence) => {
                self.state.metrics.denied(Surface::Tool);
                replay::record_divergence(
                    self.state,
                    call.agent(),
                    serde_json::json!({"surface": "tool", "tool": self.tool, "request_sha256": sha256}),
                    divergence,
                );
            }
        }
        replay::respond(found)
    }

    /// Reserve one call against `max_tool_calls`.
    async fn reserve(&self, call: &Call<'_>) -> Result<ReservationId, Refused> {
        let agent = call.agent();
        let max_calls = call
            .policy
            .policy
            .budget
            .as_ref()
            .and_then(|b| b.max_tool_calls);
        let budgets = self.state.budgets();
        let reserved = reserve_waiting(budgets, agent, || {
            budgets.try_reserve_tool_call(agent, max_calls)
        })
        .await;
        match reserved {
            Ok(Reserve::Admitted(id)) => Ok(id),
            Ok(Reserve::Unavailable) => {
                tracing::warn!(%agent, tool = %self.tool, "Tool denied: budget store unavailable");
                self.log(
                    call,
                    Outcome::DeniedBudget,
                    serde_json::json!({"tool": self.tool, "reason": "budget_store_unavailable"}),
                );
                Err(self.denied(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "budget store unavailable: this broker cannot account for the call",
                ))
            }
            // Tool calls cost nothing, so no store reports the ceiling for one.
            Ok(Reserve::Exhausted | Reserve::CeilingReached) => {
                tracing::warn!(%agent, tool = %self.tool, "Tool denied: max_tool_calls reached");
                self.log(
                    call,
                    Outcome::DeniedBudget,
                    serde_json::json!({"tool": self.tool}),
                );
                Err(self.denied(
                    StatusCode::TOO_MANY_REQUESTS,
                    "max_tool_calls exhausted: request denied by admission control",
                ))
            }
            Err(e) => {
                tracing::error!(%agent, error = %e, "Usage store unavailable");
                Err(self.denied(StatusCode::INTERNAL_SERVER_ERROR, "usage store unavailable"))
            }
        }
    }

    /// Give the reservation back and record the failed call.
    fn backend_failed(
        &self,
        call: &Call,
        reservation: ReservationId,
        error: &dyn std::fmt::Display,
    ) {
        tracing::error!(agent = %call.agent(), tool = %self.tool, %error, "Tool backend failed");
        self.state
            .budgets()
            .release_tool_call(call.agent(), reservation);
        self.state.metrics.upstream_error(Surface::Tool);
        self.log(
            call,
            Outcome::BackendFailed,
            serde_json::json!({"tool": self.tool}),
        );
    }
}
