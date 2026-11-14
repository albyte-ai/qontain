//! `/egress/{host}/{path}`: attribute, allowlist, admit, forward, and meter
//! the response while streaming it to the agent.

use super::admission::{self, Admission, Estimate};
use super::inflight::{Refresher, Slot};
use super::meter_tap::{Metering, Tap};
use super::replay;
use super::{
    BrokerState, UNKNOWN_AGENT, Verdict, auth, deny, egress_host, headers as relay_headers, merge,
    next_req_id, record_body,
};
use crate::network::metrics::Surface;
use crate::network::provider::endpoints::{self, Endpoint};
use crate::spec::RecordMode;
use crate::spec::budget::DEFAULT_MAX_CONCURRENT_REQUESTS;
use crate::state::events::{EventKind, Outcome};
use crate::state::usage::ReservationId;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, OriginalUri, Path, State};
use axum::http::{HeaderMap, Method, Response, StatusCode, header};
use futures_util::StreamExt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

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
    if let Some(refused) = state.recorder_unavailable() {
        state.metrics.denied(Surface::Egress);
        return refused;
    }
    let authenticated = match auth::check(state.auth_token.as_deref(), &headers) {
        Ok(a) => a,
        Err(response) => {
            state.metrics.denied(Surface::Egress);
            return *response;
        }
    };

    let refuse = |agent: &str, outcome: Outcome, reason: &str, status, message: &str| {
        tracing::warn!(%req_id, %agent, host = %raw_host, %path, reason, "Egress denied");
        state.metrics.denied(Surface::Egress);
        state.log(
            EventKind::EgressDenied,
            outcome,
            agent,
            serde_json::json!({
                "req_id": req_id, "host": raw_host, "path": path, "method": method.as_str(),
                "reason": reason, "source_ip": source_ip,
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
    if state.upstream_scheme == "https"
        && let Some(ip) = literal_ip(&host)
        && !state.destinations.permits(ip)
    {
        return refuse(
            policy.agent(),
            Outcome::DeniedNotInAllowlist,
            "private_address",
            StatusCode::FORBIDDEN,
            "egress to a private, loopback or link-local address is not allowed",
        );
    }
    match policy.check(&host, method.as_str(), &path) {
        Verdict::Allowed => {}
        Verdict::HostNotAllowed => {
            return refuse(
                agent,
                Outcome::DeniedNotInAllowlist,
                "not_in_allowlist",
                StatusCode::FORBIDDEN,
                "destination host not in this agent's outbound allowlist",
            );
        }
        Verdict::RequestNotAllowed => {
            return refuse(
                agent,
                Outcome::DeniedNotInAllowlist,
                "outside_outbound_rules",
                StatusCode::FORBIDDEN,
                "method or path not allowed by this agent's outbound rules for this host",
            );
        }
    }

    let budget = policy.policy.budget.as_ref();
    let endpoint = endpoints::classify(&host, method.as_str(), &path);
    // Under a token or cost budget, a provider endpoint the broker cannot
    // meter would be free spend: refuse it unless the spec allows it.
    if let Endpoint::Unmetered { provider, what } = &endpoint
        && budget.is_some_and(|b| b.limits_spend())
        && !policy.allows_unmetered(&host, &path)
    {
        return refuse(
            agent,
            Outcome::DeniedBudget,
            "unmetered_endpoint",
            StatusCode::FORBIDDEN,
            &format!(
                "unmetered endpoint under a budget: {method} /{path} is a {provider} {what}, \
                 whose cost the broker cannot count against this agent's budget; allow it with \
                 permissions.network.unmetered: [{host}/{path}] if the spend is acceptable"
            ),
        );
    }
    // Bound how many estimates a burst can be admitted on at once. Under a
    // cost ceiling that applies to every agent.
    let cap = match budget {
        Some(b) => Some(b.concurrency_limit()),
        None if state.budgets().has_ceiling() => Some(DEFAULT_MAX_CONCURRENT_REQUESTS),
        None => None,
    };
    let slot: Option<Slot> = match cap {
        Some(cap) => match state.in_flight.acquire(agent, cap) {
            Some(slot) => Some(slot),
            None => {
                return refuse(
                    agent,
                    Outcome::DeniedBudget,
                    "concurrency_limit",
                    StatusCode::TOO_MANY_REQUESTS,
                    &format!(
                        "too many concurrent requests: this agent may have {cap} in flight \
                         (budget.max_concurrent_requests); retry when one completes"
                    ),
                );
            }
        },
        None => None,
    };

    let estimate = admission::estimate(&body, &endpoint, &state.prices);
    // Known-free endpoints (model listings, token counting) reserve nothing.
    let billed = !matches!(endpoint, Endpoint::Safe { .. });
    let admit_budget = budget.filter(|_| billed);
    let (reservation, over_budget) = match admission::admit(
        state.budgets(),
        agent,
        budget,
        &estimate,
        billed,
    )
    .await
    {
        Ok(Admission::Admitted {
            reservation,
            over_budget,
        }) => (reservation, over_budget),
        Ok(Admission::Denied) => {
            let used = match budget.and_then(|b| b.period) {
                Some(period) => state.usage.current_period(agent, period),
                None => state.usage.current(agent),
            };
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
        Ok(Admission::StoreUnavailable) => {
            return refuse(
                agent,
                Outcome::DeniedBudget,
                "budget_store_unavailable",
                StatusCode::SERVICE_UNAVAILABLE,
                "budget store unavailable: this broker's lease on the shared budget has expired",
            );
        }
        Ok(Admission::CeilingReached) => {
            if !state.tripped.swap(true, Ordering::SeqCst) {
                tracing::error!(
                    %agent, estimated_cost_usd = estimate.cost,
                    "Aggregate cost ceiling reached at admission — circuit breaker TRIPPED, all egress halted"
                );
                state.budgets().breaker_set(true);
            }
            return refuse(
                agent,
                Outcome::DeniedBudget,
                "cost_ceiling",
                StatusCode::SERVICE_UNAVAILABLE,
                "broker circuit breaker tripped: egress halted",
            );
        }
        Err(e) => {
            tracing::error!(%req_id, %agent, error = %e, "Usage store unavailable");
            state.metrics.denied(Surface::Egress);
            return deny(StatusCode::INTERNAL_SERVER_ERROR, "usage store unavailable");
        }
    };
    // Rate limits take the same estimate, for requests the budget counts.
    let rate_tokens = if admit_budget.is_some() && estimate.generation {
        estimate.tokens()
    } else {
        0
    };
    if let Some(b) = budget
        && let Err(limited) = state.rates.admit(agent, b, rate_tokens)
    {
        if let Some(id) = reservation {
            state.budgets().release_egress(agent, id);
        }
        let mut response = refuse(
            agent,
            Outcome::DeniedBudget,
            "rate_limited",
            StatusCode::TOO_MANY_REQUESTS,
            &format!(
                "rate limited: this agent's budget.{} is used up; retry in {}s",
                limited.what, limited.retry_after_secs
            ),
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, limited.retry_after_secs.into());
        return response;
    }
    if over_budget {
        tracing::warn!(%req_id, %agent, %host, "Budget exceeded (on_exceed=warn): allowing request");
    }
    let release = |id: Option<ReservationId>| {
        if let Some(id) = id {
            state.budgets().release_egress(agent, id);
        }
    };
    let refresher = reservation.map(|id| Refresher::start(state.clone(), agent.to_string(), id));
    let credential = policy.credential_for(&host);
    let query = relay_headers::recorded_query(uri.query());
    let mut request_record = serde_json::json!({ "query": query });
    record_body(
        &mut request_record,
        "request",
        &body,
        policy.policy.record,
        credential,
    );

    if let Some(cache) = state.replay.get() {
        release(reservation);
        let sha256 = request_record["request_sha256"]
            .as_str()
            .unwrap_or_default();
        let request = replay::Request {
            sha256,
            query: query.as_deref(),
        };
        let found = cache.egress(agent, method.as_str(), &host, &path, &request);
        match &found {
            Ok(_) => state.metrics.admitted(Surface::Egress),
            Err(divergence) => {
                state.metrics.denied(Surface::Egress);
                replay::record_divergence(
                    &state,
                    agent,
                    serde_json::json!({
                        "surface": "egress", "req_id": req_id, "method": method.as_str(),
                        "host": host, "path": path, "query": query, "request_sha256": sha256,
                    }),
                    divergence,
                );
            }
        }
        return replay::respond(found);
    }

    let Ok(mut url) = reqwest::Url::parse(&format!("{}://{host}/", state.upstream_scheme)) else {
        release(reservation);
        state.rates.refund_tokens(agent, rate_tokens);
        state.metrics.denied(Surface::Egress);
        return deny(StatusCode::FORBIDDEN, "invalid egress host");
    };
    url.set_path(&path);
    url.set_query(relay_headers::upstream_query(uri.query(), credential).as_deref());
    let bytes_out = body.len() as u64;
    let mut upstream_headers = relay_headers::upstream_request(
        &headers,
        authenticated.authorization_is_broker_token,
        credential,
    );
    if let Some(credential) = credential {
        credential.sign(method.as_str(), &url, &mut upstream_headers, &body);
    }
    let request = state
        .client
        .request(method.clone(), url.clone())
        .headers(upstream_headers)
        .body(body);

    let response = match request.send().await {
        Ok(r) => r,
        Err(e) if super::destination::is_private_destination(&e) => {
            release(reservation);
            state.rates.refund_tokens(agent, rate_tokens);
            return refuse(
                agent,
                Outcome::DeniedNotInAllowlist,
                "private_address",
                StatusCode::FORBIDDEN,
                &format!("{host} resolves only to addresses egress may not reach"),
            );
        }
        Err(e) => {
            // Without the query, which may carry an agent-supplied key.
            let target = format!("{}://{host}/{path}", state.upstream_scheme);
            tracing::error!(%req_id, %agent, url = %target, error = %e.without_url(), "Upstream request failed");
            state.metrics.upstream_error(Surface::Egress);
            release(reservation);
            state.rates.refund_tokens(agent, rate_tokens);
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
        provider: endpoint.provider(),
        credential: credential.cloned(),
        record: policy.policy.record,
        request_record,
        period: budget.and_then(|b| b.period),
        rate_tokens,
        _slot: slot,
        _refresher: refresher,
    };
    tokio::spawn(meter.run(response, tx));

    let body_stream =
        futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) });
    let mut relayed = Response::new(Body::from_stream(body_stream));
    *relayed.status_mut() = status;
    *relayed.headers_mut() = response_headers;
    relayed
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
    /// The known provider the host belongs to.
    provider: Option<&'static str>,
    /// The held credential the broker set on the request, if any.
    credential: Option<super::Credential>,
    record: RecordMode,
    /// The request's query and body fields of its event.
    request_record: serde_json::Value,
    /// The calendar period the budget's spend limits apply to, if any.
    period: Option<crate::spec::BudgetPeriod>,
    /// Tokens taken from the agent's per-minute bucket on the estimate.
    rate_tokens: u64,
    /// The agent's concurrency slot, held until the response is metered.
    _slot: Option<Slot>,
    /// Keeps the reservation alive while the response is relayed.
    _refresher: Option<Refresher>,
}

impl Meter {
    async fn run(
        mut self,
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
        let charge = tap.charge(
            &self.estimate,
            self.status.is_success() || stream_failed,
            &self.state.prices,
        );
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
        if let Some(period) = self.period {
            state.usage.record_period(
                &self.agent,
                period,
                usage.prompt_tokens,
                usage.completion_tokens,
                usage.cost_usd,
            );
        }
        state
            .budgets()
            .charge_egress(&self.agent, usage.total_tokens(), usage.cost_usd);
        state.rates.refund_tokens(
            &self.agent,
            self.rate_tokens.saturating_sub(usage.total_tokens()),
        );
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
            state.budgets().release_egress(&self.agent, id);
        }
        tracing::info!(
            req_id = %self.req_id, agent = %self.agent, host = %self.host, status = %self.status,
            prompt_tokens = usage.prompt_tokens, completion_tokens = usage.completion_tokens,
            cost_usd = usage.cost_usd, "Egress request completed"
        );
        let mut detail = serde_json::json!({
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
                "price_source": charge.price_source.map(|s| s.as_str()),
                "provider": self.provider,
                "credential_injected": self.credential.is_some(),
                "bytes_out": self.bytes_out,
                "bytes_in": tap.total(),
        });
        merge(&mut detail, &self.request_record);
        if self.record.is_full() {
            let head = String::from_utf8_lossy(tap.head());
            merge(
                &mut detail,
                &serde_json::json!({
                    "response_body": match &self.credential {
                        Some(c) => c.redact(&head).into_owned(),
                        None => head.into_owned(),
                    },
                    "response_truncated": tap.truncated(),
                }),
            );
        }
        let outcome = if self.over_budget {
            Outcome::AllowedOverBudget
        } else {
            Outcome::Ok
        };
        let recorded = state.log(EventKind::Egress, outcome, &self.agent, detail);
        if !recorded {
            // The body has been relayed; failing the stream is all that is left.
            let _ = tx
                .send(Err(std::io::Error::other(
                    "the flight recorder could not record this response",
                )))
                .await;
        }
        // Free the slot before the agent sees the end of the body: an agent
        // at its concurrency limit sends its next request right then.
        drop(self._slot.take());
        drop(tx);
    }
}

/// The address an egress host names directly, as the upstream URL reads it:
/// `1.2.3.4`, and also forms such as `127.1` or `0x7f.0.0.1`. No resolver
/// sees these, so the resolver's address check never applies to them.
fn literal_ip(host: &str) -> Option<IpAddr> {
    let url = reqwest::Url::parse(&format!("https://{host}/")).ok()?;
    url.host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

#[cfg(test)]
mod tests;
