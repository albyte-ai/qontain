//! `/egress/{host}/{path}`: attribute, allowlist, admit, forward, and meter
//! the response while streaming it to the agent.

use super::admission::{self, Admission, Estimate};
use super::attribution::Registered;
use super::inflight::{Refresher, Slot};
use super::meter_tap::{Charge, Metering, Tap};
use super::replay;
use super::{
    BrokerState, Credential, TLS_SCHEME, UNKNOWN_AGENT, Verdict, auth, deny, egress_host,
    headers as relay_headers, merge, next_req_id, record_body,
};
use crate::network::metrics::Surface;
use crate::network::provider::endpoints::{self, Endpoint};
use crate::spec::budget::DEFAULT_MAX_CONCURRENT_REQUESTS;
use crate::spec::{Budget, BudgetPeriod, RecordMode};
use crate::state::events::{EventKind, Outcome};
use crate::state::usage::ReservationId;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, OriginalUri, Path, State};
use axum::http::{HeaderMap, Method, Response, StatusCode, Uri, header};
use futures_util::StreamExt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Response chunks buffered between the upstream and the agent.
const RELAY_BUFFER_CHUNKS: usize = 16;
/// The content type of a server-sent event stream.
const EVENT_STREAM: &str = "text/event-stream";

/// A refusal, already counted and recorded, to return to the agent;
/// boxed, as a response is too large to return by value in a `Result`.
type Refused = Box<Response<Body>>;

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
    let request = Request {
        state: &state,
        req_id: next_req_id(),
        source_ip: peer.ip().to_string(),
        raw_host: &raw_host,
        path: &path,
        method: &method,
    };
    request
        .handle(&uri, &headers, body)
        .await
        .unwrap_or_else(|refused| *refused)
}

/// One egress request on its way through the broker's checks.
struct Request<'a> {
    state: &'a Arc<BrokerState>,
    req_id: String,
    source_ip: String,
    /// The host as the agent wrote it in the URL.
    raw_host: &'a str,
    /// Without the leading slash.
    path: &'a str,
    method: &'a Method,
}

/// What admission granted a request.
struct Admitted {
    reservation: Option<ReservationId>,
    over_budget: bool,
    /// Tokens taken from the agent's per-minute bucket on the estimate.
    rate_tokens: u64,
}

impl Request<'_> {
    async fn handle(
        &self,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Response<Body>, Refused> {
        let authorization_is_broker_token = self.authenticate(headers)?;
        let policy = self.attribute().await?;
        let host = self.destination(&policy)?;
        let budget = policy.policy.budget.as_ref();
        let endpoint = endpoints::classify(&host, self.method.as_str(), self.path);
        self.check_metered(&policy, &host, &endpoint, budget)?;
        let slot = self.take_slot(policy.agent(), budget)?;
        let estimate = admission::estimate(&body, &endpoint, &self.state.prices);
        let admitted = self
            .admit(policy.agent(), budget, &endpoint, &estimate, &host)
            .await?;
        let refresher = admitted
            .reservation
            .map(|id| Refresher::start(self.state.clone(), policy.agent().to_string(), id));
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
        if let Some(cache) = self.state.replay.get() {
            self.release(policy.agent(), admitted.reservation);
            return Ok(self.replay(
                cache,
                policy.agent(),
                &host,
                query.as_deref(),
                &request_record,
            ));
        }
        let upstream = Upstream {
            host: &host,
            query: uri.query(),
            headers,
            authorization_is_broker_token,
            credential,
        };
        let response = self
            .send(&policy, &upstream, &admitted, body.clone())
            .await?;
        self.state.metrics.admitted(Surface::Egress);
        Ok(self.relay(
            response,
            Meter {
                state: self.state.clone(),
                agent: policy.agent().to_string(),
                req_id: self.req_id.clone(),
                method: self.method.to_string(),
                host: host.clone(),
                path: self.path.to_string(),
                status: StatusCode::OK,
                content_type: None,
                estimate,
                reservation: admitted.reservation,
                over_budget: admitted.over_budget,
                bytes_out: body.len() as u64,
                provider: endpoint.provider(),
                credential: credential.cloned(),
                record: policy.policy.record,
                request_record,
                period: budget.and_then(|b| b.period),
                rate_tokens: admitted.rate_tokens,
                slot,
                _refresher: refresher,
            },
        ))
    }

    /// Refuse the request: counted, logged, and recorded as an
    /// `egress_denied` event that names `reason`.
    fn refuse(
        &self,
        agent: &str,
        outcome: Outcome,
        reason: &str,
        status: StatusCode,
        message: &str,
    ) -> Refused {
        let (req_id, host, path) = (&self.req_id, self.raw_host, self.path);
        tracing::warn!(%req_id, %agent, %host, %path, reason, "Egress denied");
        self.state.metrics.denied(Surface::Egress);
        self.state.log(
            EventKind::EgressDenied,
            outcome,
            agent,
            serde_json::json!({
                "req_id": req_id, "host": host, "path": path, "method": self.method.as_str(),
                "reason": reason, "source_ip": self.source_ip,
            }),
        );
        Box::new(deny(status, message))
    }

    /// Refuse without an event: the breaker, the recorder and the broker
    /// token come before attribution, so there is no agent to record.
    fn refuse_unattributed(&self, refused: Response<Body>) -> Refused {
        self.state.metrics.denied(Surface::Egress);
        Box::new(refused)
    }

    /// Whether `Authorization` carried the broker token, once the breaker,
    /// the recorder and the token let the request in.
    fn authenticate(&self, headers: &HeaderMap) -> Result<bool, Refused> {
        if self.state.is_tripped() {
            return Err(self.refuse_unattributed(deny(
                StatusCode::SERVICE_UNAVAILABLE,
                "broker circuit breaker tripped: egress halted",
            )));
        }
        if let Some(refused) = self.state.recorder_unavailable() {
            return Err(self.refuse_unattributed(refused));
        }
        match auth::check(self.state.auth_token.as_deref(), headers) {
            Ok(authenticated) => Ok(authenticated.authorization_is_broker_token),
            Err(response) => Err(self.refuse_unattributed(*response)),
        }
    }

    async fn attribute(&self) -> Result<Arc<Registered>, Refused> {
        self.state
            .attribution
            .policy_for(&self.source_ip)
            .await
            .ok_or_else(|| {
                self.refuse(
                    UNKNOWN_AGENT,
                    Outcome::DeniedUnknownSource,
                    "unknown_source",
                    StatusCode::FORBIDDEN,
                    "unknown source: no agent registered for this address",
                )
            })
    }

    /// The normalized host, if it is a valid name the agent may reach with
    /// this method and path.
    fn destination(&self, policy: &Registered) -> Result<String, Refused> {
        let agent = policy.agent();
        let Some(host) = egress_host(self.raw_host) else {
            return Err(self.refuse(
                agent,
                Outcome::DeniedInvalidHost,
                "invalid_host",
                StatusCode::FORBIDDEN,
                "invalid egress host",
            ));
        };
        if self.state.upstream_scheme == TLS_SCHEME
            && let Some(ip) = literal_ip(&host)
            && !self.state.destinations.permits(ip)
        {
            return Err(self.refuse(
                agent,
                Outcome::DeniedNotInAllowlist,
                "private_address",
                StatusCode::FORBIDDEN,
                "egress to a private, loopback or link-local address is not allowed",
            ));
        }
        match policy.check(&host, self.method.as_str(), self.path) {
            Verdict::Allowed => Ok(host),
            Verdict::HostNotAllowed => Err(self.refuse(
                agent,
                Outcome::DeniedNotInAllowlist,
                "not_in_allowlist",
                StatusCode::FORBIDDEN,
                "destination host not in this agent's outbound allowlist",
            )),
            Verdict::RequestNotAllowed => Err(self.refuse(
                agent,
                Outcome::DeniedNotInAllowlist,
                "outside_outbound_rules",
                StatusCode::FORBIDDEN,
                "method or path not allowed by this agent's outbound rules for this host",
            )),
        }
    }

    /// Under a token or cost budget, a provider endpoint the broker cannot
    /// meter would be free spend: refuse it unless the spec allows it.
    fn check_metered(
        &self,
        policy: &Registered,
        host: &str,
        endpoint: &Endpoint,
        budget: Option<&Budget>,
    ) -> Result<(), Refused> {
        let Endpoint::Unmetered { provider, what } = endpoint else {
            return Ok(());
        };
        if !budget.is_some_and(Budget::limits_spend) || policy.allows_unmetered(host, self.path) {
            return Ok(());
        }
        let (method, path) = (self.method, self.path);
        Err(self.refuse(
            policy.agent(),
            Outcome::DeniedBudget,
            "unmetered_endpoint",
            StatusCode::FORBIDDEN,
            &format!(
                "unmetered endpoint under a budget: {method} /{path} is a {provider} {what}, \
                 whose cost the broker cannot count against this agent's budget; allow it with \
                 permissions.network.unmetered: [{host}/{path}] if the spend is acceptable"
            ),
        ))
    }

    /// One of the agent's concurrency slots, when a cap applies: its
    /// budget's, or under a cost ceiling the default for every agent. The
    /// cap bounds how many estimates a burst is admitted on at once.
    fn take_slot(&self, agent: &str, budget: Option<&Budget>) -> Result<Option<Slot>, Refused> {
        let cap = match budget {
            Some(b) => b.concurrency_limit(),
            None if self.state.budgets().has_ceiling() => DEFAULT_MAX_CONCURRENT_REQUESTS,
            None => return Ok(None),
        };
        self.state
            .in_flight
            .acquire(agent, cap)
            .map(Some)
            .ok_or_else(|| {
                self.refuse(
                    agent,
                    Outcome::DeniedBudget,
                    "concurrency_limit",
                    StatusCode::TOO_MANY_REQUESTS,
                    &format!(
                        "too many concurrent requests: this agent may have {cap} in flight \
                         (budget.max_concurrent_requests); retry when one completes"
                    ),
                )
            })
    }

    /// Reserve the estimate against the budget and the cost ceiling, then
    /// take it from the rate limits. Known-free endpoints (model listings,
    /// token counting) reserve nothing.
    async fn admit(
        &self,
        agent: &str,
        budget: Option<&Budget>,
        endpoint: &Endpoint,
        estimate: &Estimate,
        host: &str,
    ) -> Result<Admitted, Refused> {
        let billed = !matches!(endpoint, Endpoint::Safe { .. });
        let admission =
            admission::admit(self.state.budgets(), agent, budget, estimate, billed).await;
        let (reservation, over_budget) = match admission {
            Ok(Admission::Admitted {
                reservation,
                over_budget,
            }) => (reservation, over_budget),
            Ok(Admission::Denied) => {
                return Err(self.budget_exhausted(agent, budget, estimate, host));
            }
            Ok(Admission::StoreUnavailable) => {
                return Err(self.refuse(
                    agent,
                    Outcome::DeniedBudget,
                    "budget_store_unavailable",
                    StatusCode::SERVICE_UNAVAILABLE,
                    "budget store unavailable: this broker's lease on the shared budget has expired",
                ));
            }
            Ok(Admission::CeilingReached) => return Err(self.ceiling_reached(agent, estimate)),
            Err(e) => {
                tracing::error!(req_id = %self.req_id, %agent, error = %e, "Usage store unavailable");
                return Err(self.refuse_unattributed(deny(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "usage store unavailable",
                )));
            }
        };
        let counted = budget.is_some() && billed && estimate.generation;
        let rate_tokens = if counted { estimate.tokens() } else { 0 };
        if let Some(b) = budget
            && let Err(limited) = self.state.rates.admit(agent, b, rate_tokens)
        {
            self.release(agent, reservation);
            let mut response = self.refuse(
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
            return Err(response);
        }
        if over_budget {
            tracing::warn!(req_id = %self.req_id, %agent, %host, "Budget exceeded (on_exceed=warn): allowing request");
        }
        Ok(Admitted {
            reservation,
            over_budget,
            rate_tokens,
        })
    }

    /// The refusal of a request a hard budget limit would be exceeded by,
    /// recorded with what the agent has used.
    fn budget_exhausted(
        &self,
        agent: &str,
        budget: Option<&Budget>,
        estimate: &Estimate,
        host: &str,
    ) -> Refused {
        let state = self.state;
        let used = match budget.and_then(|b| b.period) {
            Some(period) => state.usage.current_period(agent, period),
            None => state.usage.current(agent),
        };
        tracing::warn!(req_id = %self.req_id, %agent, tokens = used.total_tokens(), cost = used.cost_usd, "Egress denied: budget exhausted");
        state.metrics.denied(Surface::Egress);
        state.log(
            EventKind::EgressDenied,
            Outcome::DeniedBudget,
            agent,
            serde_json::json!({
                "req_id": self.req_id, "host": host, "reason": "budget_exhausted",
                "tokens": used.total_tokens(), "cost_usd": used.cost_usd,
                "estimated_tokens": estimate.tokens(),
            }),
        );
        Box::new(deny(
            StatusCode::TOO_MANY_REQUESTS,
            "budget exhausted: request denied by admission control",
        ))
    }

    /// Trip the circuit breaker, once, and refuse the request that would
    /// have passed the aggregate cost ceiling.
    fn ceiling_reached(&self, agent: &str, estimate: &Estimate) -> Refused {
        if !self.state.tripped.swap(true, Ordering::SeqCst) {
            tracing::error!(
                %agent, estimated_cost_usd = estimate.cost,
                "Aggregate cost ceiling reached at admission: circuit breaker tripped, all egress halted"
            );
            self.state.budgets().breaker_set(true);
        }
        self.refuse(
            agent,
            Outcome::DeniedBudget,
            "cost_ceiling",
            StatusCode::SERVICE_UNAVAILABLE,
            "broker circuit breaker tripped: egress halted",
        )
    }

    fn release(&self, agent: &str, reservation: Option<ReservationId>) {
        if let Some(id) = reservation {
            self.state.budgets().release_egress(agent, id);
        }
    }

    /// Give back what admission took for a request that was never sent.
    fn unadmit(&self, agent: &str, admitted: &Admitted) {
        self.release(agent, admitted.reservation);
        self.state.rates.refund_tokens(agent, admitted.rate_tokens);
    }

    /// Answer from the recording instead of the upstream.
    fn replay(
        &self,
        cache: &replay::ReplayCache,
        agent: &str,
        host: &str,
        query: Option<&str>,
        request_record: &serde_json::Value,
    ) -> Response<Body> {
        let sha256 = request_record["request_sha256"]
            .as_str()
            .unwrap_or_default();
        let request = replay::Request { sha256, query };
        let found = cache.egress(agent, self.method.as_str(), host, self.path, &request);
        match &found {
            Ok(_) => self.state.metrics.admitted(Surface::Egress),
            Err(divergence) => {
                self.state.metrics.denied(Surface::Egress);
                replay::record_divergence(
                    self.state,
                    agent,
                    serde_json::json!({
                        "surface": "egress", "req_id": self.req_id,
                        "method": self.method.as_str(), "host": host, "path": self.path,
                        "query": query, "request_sha256": sha256,
                    }),
                    divergence,
                );
            }
        }
        replay::respond(found)
    }

    /// Send the request upstream with the agent's headers as the broker
    /// forwards them, its held credential set or signed in.
    async fn send(
        &self,
        policy: &Registered,
        upstream: &Upstream<'_>,
        admitted: &Admitted,
        body: Bytes,
    ) -> Result<reqwest::Response, Refused> {
        let agent = policy.agent();
        let host = upstream.host;
        let Ok(mut url) = reqwest::Url::parse(&format!("{}://{host}/", self.state.upstream_scheme))
        else {
            self.unadmit(agent, admitted);
            return Err(
                self.refuse_unattributed(deny(StatusCode::FORBIDDEN, "invalid egress host"))
            );
        };
        url.set_path(self.path);
        url.set_query(
            relay_headers::upstream_query(upstream.query, upstream.credential).as_deref(),
        );
        let mut headers = relay_headers::upstream_request(
            upstream.headers,
            upstream.authorization_is_broker_token,
            upstream.credential,
        );
        if let Some(credential) = upstream.credential {
            credential.sign(self.method.as_str(), &url, &mut headers, &body);
        }
        let sent = self
            .state
            .client
            .request(self.method.clone(), url)
            .headers(headers)
            .body(body)
            .send()
            .await;
        sent.map_err(|e| {
            self.unadmit(agent, admitted);
            if super::destination::is_private_destination(&e) {
                return self.refuse(
                    agent,
                    Outcome::DeniedNotInAllowlist,
                    "private_address",
                    StatusCode::FORBIDDEN,
                    &format!("{host} resolves only to addresses egress may not reach"),
                );
            }
            // Without the query, which may carry an agent-supplied key.
            let target = format!("{}://{host}/{}", self.state.upstream_scheme, self.path);
            tracing::error!(req_id = %self.req_id, %agent, url = %target, error = %e.without_url(), "Upstream request failed");
            self.state.metrics.upstream_error(Surface::Egress);
            Box::new(deny(StatusCode::BAD_GATEWAY, "upstream request failed"))
        })
    }

    /// Stream the upstream's response to the agent while `meter` charges
    /// for it.
    fn relay(&self, response: reqwest::Response, mut meter: Meter) -> Response<Body> {
        let status = response.status();
        let headers = relay_headers::agent_response(response.headers());
        meter.status = status;
        meter.content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let (tx, rx) = tokio::sync::mpsc::channel(RELAY_BUFFER_CHUNKS);
        tokio::spawn(meter.run(response, tx));
        let body_stream =
            futures_util::stream::unfold(
                rx,
                |mut rx| async move { rx.recv().await.map(|i| (i, rx)) },
            );
        let mut relayed = Response::new(Body::from_stream(body_stream));
        *relayed.status_mut() = status;
        *relayed.headers_mut() = headers;
        relayed
    }
}

/// Where and how a request is sent upstream.
struct Upstream<'a> {
    host: &'a str,
    query: Option<&'a str>,
    headers: &'a HeaderMap,
    authorization_is_broker_token: bool,
    credential: Option<&'a Credential>,
}

type ChunkSender = tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>;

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
    credential: Option<Credential>,
    record: RecordMode,
    /// The request's query and body fields of its event.
    request_record: serde_json::Value,
    /// The calendar period the budget's spend limits apply to, if any.
    period: Option<BudgetPeriod>,
    /// Tokens taken from the agent's per-minute bucket on the estimate.
    rate_tokens: u64,
    /// The agent's concurrency slot, held until the response is metered.
    slot: Option<Slot>,
    /// Keeps the reservation alive while the response is relayed.
    _refresher: Option<Refresher>,
}

impl Meter {
    async fn run(mut self, response: reqwest::Response, tx: ChunkSender) {
        let (mut tap, stream_failed) = self.relay(response, &tx).await;
        // Charge before the agent sees the end of the body, so usage read
        // right after a response already includes it.
        let charge = tap.charge(
            &self.estimate,
            self.status.is_success() || stream_failed,
            &self.state.prices,
        );
        self.charge(&tap, &charge);
        if !self.record(&tap, &charge) {
            // The body has been relayed; failing the stream is all that is left.
            let _ = tx
                .send(Err(std::io::Error::other(
                    "the flight recorder could not record this response",
                )))
                .await;
        }
        // Free the slot before the agent sees the end of the body: an agent
        // at its concurrency limit sends its next request right then.
        drop(self.slot.take());
        drop(tx);
    }

    /// Pass the body to the agent, tapping it for metering; whether the
    /// upstream stream failed part way.
    async fn relay(&self, response: reqwest::Response, tx: &ChunkSender) -> (Tap, bool) {
        let event_stream = self
            .content_type
            .as_deref()
            .is_some_and(|ct| ct.contains(EVENT_STREAM));
        let mut tap = Tap::new(event_stream);
        let mut upstream = response.bytes_stream();
        let mut client_gone = false;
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
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    return (tap, true);
                }
            }
        }
        (tap, false)
    }

    /// Record the charge in the ledger, the budget store, the rate limits
    /// and the metrics, and release the reservation.
    fn charge(&self, tap: &Tap, charge: &Charge) {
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
    }

    /// Record the `egress` event. False if a required recorder could not.
    fn record(&self, tap: &Tap, charge: &Charge) -> bool {
        let usage = &charge.usage;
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
            let body = match &self.credential {
                Some(c) => c.redact(&head).into_owned(),
                None => head.into_owned(),
            };
            merge(
                &mut detail,
                &serde_json::json!({
                    "response_body": body,
                    "response_truncated": tap.truncated(),
                }),
            );
        }
        let outcome = if self.over_budget {
            Outcome::AllowedOverBudget
        } else {
            Outcome::Ok
        };
        self.state
            .log(EventKind::Egress, outcome, &self.agent, detail)
    }
}

/// The address an egress host names directly, as the upstream URL reads it:
/// `1.2.3.4`, and also forms such as `127.1` or `0x7f.0.0.1`. No resolver
/// sees these, so the resolver's address check never applies to them.
fn literal_ip(host: &str) -> Option<IpAddr> {
    let url = reqwest::Url::parse(&format!("{TLS_SCHEME}://{host}/")).ok()?;
    url.host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

#[cfg(test)]
mod tests;
