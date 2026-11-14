//! Operator endpoints: `/metrics` and `/control/breaker`.

use super::{BrokerState, auth, deny};
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Response, StatusCode, header};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// The content type of Prometheus's text exposition format.
const PROMETHEUS_TEXT: &str = "text/plain; version=0.0.4";

/// GET /metrics: Prometheus text exposition. Open unless `metrics_auth` is
/// set, since the totals reveal fleet spend.
pub(super) async fn handle_metrics(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
) -> Response<Body> {
    if state.metrics_auth
        && let Err(response) = auth::check(state.auth_token.as_deref(), &headers)
    {
        return *response;
    }
    let mut response = Response::new(Body::from(state.metrics.render_prometheus()));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(PROMETHEUS_TEXT),
    );
    response
}

/// GET /control/breaker: whether egress is halted. Needs the broker token.
pub(super) async fn handle_breaker_get(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
) -> Response<Body> {
    if let Err(response) = auth::check(state.auth_token.as_deref(), &headers) {
        return *response;
    }
    breaker_state(&state)
}

/// POST /control/breaker {"tripped": bool}: trip or reset the breaker
/// without restarting the broker. Needs the control token, which agents
/// never hold.
pub(super) async fn handle_breaker_post(
    State(state): State<Arc<BrokerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let authorized = state
        .control_token
        .as_deref()
        .zip(auth::bearer(&headers))
        .is_some_and(|(expected, presented)| auth::tokens_match(presented, expected));
    if !authorized {
        return deny(
            StatusCode::FORBIDDEN,
            "changing the breaker needs the control token (QONTAIN_CONTROL_TOKEN)",
        );
    }
    let tripped = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("tripped").and_then(serde_json::Value::as_bool));
    let Some(tripped) = tripped else {
        return deny(
            StatusCode::UNPROCESSABLE_ENTITY,
            "body must be JSON with a boolean \"tripped\" field",
        );
    };
    state.tripped.store(tripped, Ordering::SeqCst);
    state.budgets().breaker_set(tripped);
    tracing::warn!(tripped, "Circuit breaker set via control endpoint");
    breaker_state(&state)
}

fn breaker_state(state: &BrokerState) -> Response<Body> {
    let mut response = Response::new(Body::from(
        serde_json::json!({ "tripped": state.is_tripped() }).to_string(),
    ));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    response
}
