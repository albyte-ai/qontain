//! `/tools/{tool}`: tool calls, checked against the agent's `tools_allowed`
//! and `max_tool_calls`, dispatched to the tool's host-side HTTP backend.

use super::{
    BrokerState, UNKNOWN_AGENT, auth, deny, merge, read_capped, record_body, recorder_failed,
    relay, relay_failed, replay,
};
use crate::network::metrics::Surface;
use crate::state::budget_store::{Reserve, reserve_waiting};
use crate::state::events::{EventKind, Outcome};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, Response, StatusCode, header};
use std::net::SocketAddr;
use std::sync::Arc;

/// The backend for a tool: configured on the broker, else the
/// `QONTAIN_TOOL_<NAME>` environment variable (`web-search` reads
/// `QONTAIN_TOOL_WEB_SEARCH`).
fn backend(state: &BrokerState, tool: &str) -> Option<String> {
    if let Some(endpoint) = state.tool_endpoints.get(tool) {
        return Some(endpoint.clone());
    }
    let key = format!(
        "QONTAIN_TOOL_{}",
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
    let denied = |status, message: &str| {
        state.metrics.denied(Surface::Tool);
        deny(status, message)
    };
    if state.is_tripped() {
        return denied(
            StatusCode::SERVICE_UNAVAILABLE,
            "broker circuit breaker tripped: tools halted",
        );
    }
    if let Some(refused) = state.recorder_unavailable() {
        state.metrics.denied(Surface::Tool);
        return refused;
    }
    if let Err(response) = auth::check(state.auth_token.as_deref(), &headers) {
        state.metrics.denied(Surface::Tool);
        return *response;
    }
    let Some(policy) = state.attribution.policy_for(&peer.ip().to_string()).await else {
        state.log(
            EventKind::ToolCall,
            Outcome::DeniedUnknownSource,
            UNKNOWN_AGENT,
            serde_json::json!({"tool": tool, "source_ip": peer.ip().to_string()}),
        );
        return denied(
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        );
    };
    let agent = policy.agent();
    let record = policy.policy.record;
    let mut arguments = serde_json::json!({});
    record_body(&mut arguments, "request", &body, record, None);
    let log = |outcome, mut detail: serde_json::Value| {
        merge(&mut detail, &arguments);
        state.log(EventKind::ToolCall, outcome, agent, detail)
    };

    if !policy.policy.tools_allowed.iter().any(|t| t == &tool) {
        tracing::warn!(%agent, %tool, "Tool denied: not in tools_allowed");
        log(Outcome::DeniedNotAllowed, serde_json::json!({"tool": tool}));
        return denied(
            StatusCode::FORBIDDEN,
            "tool not in this agent's tools_allowed list",
        );
    }

    // Replay never calls the backend, and spends nothing.
    if let Some(cache) = state.replay.get() {
        let sha256 = arguments["request_sha256"].as_str().unwrap_or_default();
        let request = replay::Request {
            sha256,
            query: None,
        };
        let found = cache.tool(agent, &tool, &request);
        match &found {
            Ok(_) => state.metrics.admitted(Surface::Tool),
            Err(divergence) => {
                state.metrics.denied(Surface::Tool);
                replay::record_divergence(
                    &state,
                    agent,
                    serde_json::json!({"surface": "tool", "tool": tool, "request_sha256": sha256}),
                    divergence,
                );
            }
        }
        return replay::respond(found);
    }

    // Resolve the backend before reserving: a call that cannot be dispatched
    // must not consume budget.
    let Some(endpoint) = backend(&state, &tool) else {
        log(Outcome::NoBackend, serde_json::json!({"tool": tool}));
        return denied(
            StatusCode::NOT_IMPLEMENTED,
            "no backend registered for this tool on the host",
        );
    };

    let max_calls = policy.policy.budget.as_ref().and_then(|b| b.max_tool_calls);
    let budgets = state.budgets();
    let reserved = reserve_waiting(budgets, agent, || {
        budgets.try_reserve_tool_call(agent, max_calls)
    })
    .await;
    let reservation = match reserved {
        Ok(Reserve::Admitted(id)) => id,
        Ok(Reserve::Unavailable) => {
            tracing::warn!(%agent, %tool, "Tool denied: budget store unavailable");
            log(
                Outcome::DeniedBudget,
                serde_json::json!({"tool": tool, "reason": "budget_store_unavailable"}),
            );
            return denied(
                StatusCode::SERVICE_UNAVAILABLE,
                "budget store unavailable: this broker cannot account for the call",
            );
        }
        // Tool calls cost nothing, so no store reports the ceiling for one.
        Ok(Reserve::Exhausted | Reserve::CeilingReached) => {
            tracing::warn!(%agent, %tool, "Tool denied: max_tool_calls reached");
            log(Outcome::DeniedBudget, serde_json::json!({"tool": tool}));
            return denied(
                StatusCode::TOO_MANY_REQUESTS,
                "max_tool_calls exhausted: request denied by admission control",
            );
        }
        Err(e) => {
            tracing::error!(%agent, error = %e, "Usage store unavailable");
            return denied(StatusCode::INTERNAL_SERVER_ERROR, "usage store unavailable");
        }
    };

    let mut request = state.client.post(&endpoint).body(body);
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        request = request.header(header::CONTENT_TYPE, ct);
    }
    let backend_failed = |error: &dyn std::fmt::Display| {
        tracing::error!(%agent, %tool, %error, "Tool backend failed");
        state.budgets().release_tool_call(agent, reservation);
        state.metrics.upstream_error(Surface::Tool);
        log(Outcome::BackendFailed, serde_json::json!({"tool": tool}));
    };
    let response = match request.send().await {
        Ok(r) => r,
        Err(e) => {
            backend_failed(&e);
            return deny(StatusCode::BAD_GATEWAY, "tool backend request failed");
        }
    };
    let status = response.status();
    let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
    let reply = match read_capped(response, state.max_body_bytes).await {
        Ok(b) => b,
        Err(e) => {
            backend_failed(&e);
            return relay_failed(&e, "tool backend");
        }
    };

    state.budgets().commit_tool_call(agent, reservation);
    state.metrics.admitted(Surface::Tool);
    let mut detail = serde_json::json!({
        "tool": tool,
        "status": status.as_u16(),
        "content_type": content_type.as_ref().and_then(|ct| ct.to_str().ok()),
    });
    record_body(&mut detail, "response", &reply, record, None);
    if !log(Outcome::Ok, detail) {
        return recorder_failed();
    }
    relay(status, content_type, reply)
}
