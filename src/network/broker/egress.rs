//! `/egress/{host}/{path}`: attribute, allowlist, admit, forward, and meter
//! the response while streaming it to the agent.

use super::admission::{self, Admission, Estimate};
use super::meter_tap::{Metering, Tap};
use super::replay::Recorded;
use super::{
    BrokerState, UNKNOWN_AGENT, auth, deny, egress_host, headers as relay_headers, next_req_id,
};
use crate::network::metrics::Surface;
use crate::state::events::{EventKind, Outcome};
use crate::state::usage::ReservationId;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, OriginalUri, Path, State};
use axum::http::{HeaderMap, Method, Response, StatusCode, header};
use futures_util::StreamExt;
use std::net::SocketAddr;
use std::sync::Arc;

/// `/egress/{host}` and `/egress/{host}/`: the host's root path, which the
/// wildcard route cannot match because `{*path}` needs at least one segment.
pub(super) async fn handle_egress_root(
    state: State<Arc<BrokerState>>,
    peer: ConnectInfo<SocketAddr>,
    Path(host): Path<String>,
    uri: OriginalUri,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    handle_egress(
        state,
        peer,
        Path((host, String::new())),
        uri,
        method,
        headers,
        body,
    )
    .await
}

pub(super) async fn handle_egress(
    State(state): State<Arc<BrokerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((raw_host, path)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let source_ip = peer.ip().to_string();
    let req_id = next_req_id();

    if state.is_tripped() {
        state.metrics.denied(Surface::Egress);
        return deny(
            StatusCode::SERVICE_UNAVAILABLE,
            "broker circuit breaker tripped: egress halted",
        );
    }
    let authenticated = match auth::check(state.auth_token.as_deref(), &headers) {
        Ok(a) => a,
        Err(response) => {
            state.metrics.denied(Surface::Egress);
            return *response;
        }
    };

    let refuse = |agent: &str, outcome: Outcome, reason: &str, status, message: &str| {
        tracing::warn!(%req_id, %agent, host = %raw_host, reason, "Egress denied");
        state.metrics.denied(Surface::Egress);
        state.log(
            EventKind::EgressDenied,
            outcome,
            agent,
            serde_json::json!({
                "req_id": req_id, "host": raw_host, "reason": reason, "source_ip": source_ip,
            }),
        );
        deny(status, message)
    };

    let Some(policy) = state.attribution.policy_for(&source_ip).await else {
        return refuse(
            UNKNOWN_AGENT,
            Outcome::DeniedUnknownSource,
            "unknown_source",
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        );
    };
    let agent = policy.agent();
    let Some(host) = egress_host(&raw_host) else {
        return refuse(
            agent,
            Outcome::DeniedInvalidHost,
            "invalid_host",
            StatusCode::FORBIDDEN,
            "invalid egress host",
        );
    };
    if !policy.allows(&host) {
        return refuse(
            agent,
            Outcome::DeniedNotInAllowlist,
            "not_in_allowlist",
            StatusCode::FORBIDDEN,
            "destination host not in this agent's outbound allowlist",
        );
    }

    let estimate = admission::estimate(&body);
    let (reservation, over_budget) = match admission::admit(
        &state.usage,
        agent,
        policy.policy.budget.as_ref(),
        &estimate,
    ) {
        Ok(Admission::Admitted {
            reservation,
            over_budget,
        }) => (reservation, over_budget),
        Ok(Admission::Denied) => {
            let used = state.usage.current(agent);
            tracing::warn!(%req_id, %agent, tokens = used.total_tokens(), cost = used.cost_usd, "Egress denied: budget exhausted");
            state.metrics.denied(Surface::Egress);
            state.log(
                EventKind::EgressDenied,
                Outcome::DeniedBudget,
                agent,
                serde_json::json!({
                    "req_id": req_id, "host": host, "reason": "budget_exhausted",
                    "tokens": used.total_tokens(), "cost_usd": used.cost_usd,
                    "estimated_tokens": estimate.tokens(),
                }),
            );
            return deny(
                StatusCode::TOO_MANY_REQUESTS,
                "budget exhausted: request denied by admission control",
            );
        }
        Err(e) => {
            tracing::error!(%req_id, %agent, error = %e, "Usage store unavailable");
            state.metrics.denied(Surface::Egress);
            return deny(StatusCode::INTERNAL_SERVER_ERROR, "usage store unavailable");
        }
    };
    if over_budget {
        tracing::warn!(%req_id, %agent, %host, "Budget exceeded (on_exceed=warn): allowing request");
    }
    let release = |id: Option<ReservationId>| {
        if let Some(id) = id {
            state.usage.release_egress(agent, id);
        }
    };

    if let Some(cache) = state.replay.get() {
        release(reservation);
        state.metrics.admitted(Surface::Egress);
        return replay_response(cache.next(agent, method.as_str(), &host, &path));
    }

    let Ok(mut url) = reqwest::Url::parse(&format!("{}://{host}/", state.upstream_scheme)) else {
        release(reservation);
        state.metrics.denied(Surface::Egress);
        return deny(StatusCode::FORBIDDEN, "invalid egress host");
    };
    url.set_path(&path);
    url.set_query(uri.query());
    let bytes_out = body.len() as u64;
    let request = state
        .client
        .request(method.clone(), url.clone())
        .headers(relay_headers::upstream_request(
            &headers,
            authenticated.authorization_is_broker_token,
        ))
        .body(body);

    let response = match request.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(%req_id, %agent, %url, error = %e, "Upstream request failed");
            state.metrics.upstream_error(Surface::Egress);
            release(reservation);
            return deny(StatusCode::BAD_GATEWAY, "upstream request failed");
        }
    };
    state.metrics.admitted(Surface::Egress);

    let status = response.status();
    let response_headers = relay_headers::agent_response(response.headers());
    let content_type = response_headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let meter = Meter {
        state: state.clone(),
        agent: agent.to_string(),
        req_id,
        method: method.to_string(),
        host,
        path,
        status,
        content_type,
        estimate,
        reservation,
        over_budget,
        bytes_out,
    };
    tokio::spawn(meter.run(response, tx));

    let body_stream =
        futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) });
    let mut relayed = Response::new(Body::from_stream(body_stream));
    *relayed.status_mut() = status;
    *relayed.headers_mut() = response_headers;
    relayed
}

fn replay_response(recorded: Option<Recorded>) -> Response<Body> {
    let Some(recorded) = recorded else {
        return deny(
            StatusCode::GONE,
            "replay cache exhausted: no more recorded responses for this request",
        );
    };
    if recorded.truncated {
        return deny(
            StatusCode::CONFLICT,
            "the recorded response was truncated by the flight recorder and cannot be replayed",
        );
    }
    let content_type = recorded
        .content_type
        .as_deref()
        .and_then(|ct| axum::http::HeaderValue::from_str(ct).ok())
        .unwrap_or(axum::http::HeaderValue::from_static("application/json"));
    let mut response = Response::new(Body::from(recorded.body));
    *response.status_mut() = StatusCode::from_u16(recorded.status).unwrap_or(StatusCode::OK);
    let h = response.headers_mut();
    h.insert(header::CONTENT_TYPE, content_type);
    h.insert(
        "x-qontain-replay",
        axum::http::HeaderValue::from_static("1"),
    );
    response
}

/// Relays one upstream response to the agent and charges for it.
struct Meter {
    state: Arc<BrokerState>,
    agent: String,
    req_id: String,
    method: String,
    host: String,
    path: String,
    status: StatusCode,
    content_type: Option<String>,
    estimate: Estimate,
    reservation: Option<ReservationId>,
    over_budget: bool,
    bytes_out: u64,
}

impl Meter {
    async fn run(
        self,
        response: reqwest::Response,
        tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    ) {
        let event_stream = self
            .content_type
            .as_deref()
            .is_some_and(|ct| ct.contains("text/event-stream"));
        let mut tap = Tap::new(event_stream);
        let mut upstream = response.bytes_stream();
        let mut client_gone = false;
        let mut stream_failed = false;
        while let Some(chunk) = upstream.next().await {
            match chunk {
                Ok(bytes) => {
                    tap.push(&bytes);
                    // A departed agent does not stop the upstream from
                    // billing, so keep draining to meter the real spend.
                    if !client_gone && tx.send(Ok(bytes)).await.is_err() {
                        client_gone = true;
                    }
                }
                Err(e) => {
                    tracing::error!(req_id = %self.req_id, agent = %self.agent, error = %e, "Upstream stream error");
                    stream_failed = true;
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    break;
                }
            }
        }

        // Charge before the agent sees the end of the body, so usage read
        // right after a response already includes it.
        let charge = tap.charge(&self.estimate, self.status.is_success() || stream_failed);
        let usage = &charge.usage;
        let state = &self.state;
        if let Err(e) = state.usage.record(
            &self.agent,
            usage.prompt_tokens,
            usage.completion_tokens,
            usage.cost_usd,
            tap.total(),
            self.bytes_out,
        ) {
            tracing::error!(req_id = %self.req_id, agent = %self.agent, error = %e, "Failed to record usage");
        }
        state
            .metrics
            .add_usage(usage.prompt_tokens, usage.completion_tokens, usage.cost_usd);
        if charge.metering == Metering::Failed {
            state.metrics.metering_failed();
            tracing::warn!(
                req_id = %self.req_id, agent = %self.agent, host = %self.host,
                charged_tokens = usage.total_tokens(),
                "metering_failed: response usage unreadable, charged the request estimate"
            );
        }
        if let Some(id) = self.reservation {
            state.usage.release_egress(&self.agent, id);
        }
        tracing::info!(
            req_id = %self.req_id, agent = %self.agent, host = %self.host, status = %self.status,
            prompt_tokens = usage.prompt_tokens, completion_tokens = usage.completion_tokens,
            cost_usd = usage.cost_usd, "Egress request completed"
        );
        state.log(
            EventKind::Egress,
            if self.over_budget {
                Outcome::AllowedOverBudget
            } else {
                Outcome::Ok
            },
            &self.agent,
            serde_json::json!({
                "req_id": self.req_id,
                "method": self.method,
                "host": self.host,
                "path": self.path,
                "status": self.status.as_u16(),
                "content_type": self.content_type,
                "prompt_tokens": usage.prompt_tokens,
                "completion_tokens": usage.completion_tokens,
                "cache_creation_tokens": usage.cache_creation_tokens,
                "cache_read_tokens": usage.cache_read_tokens,
                "cost_usd": usage.cost_usd,
                "metering": charge.metering.as_str(),
                "bytes_out": self.bytes_out,
                "bytes_in": tap.total(),
                "response_body": String::from_utf8_lossy(tap.head()),
                "response_truncated": tap.truncated(),
            }),
        );
        drop(tx);
    }
}
