//! One request on `/mcp/{server}`, through the checks `/tools` makes
//! (breaker, recorder, broker token, attribution) and then MCP's: the
//! server grant, the JSON-RPC body, the protocol version and mirrored
//! headers, the method policy, the tool allowlist and argument schema,
//! replay, and `max_tool_calls`, before it is sent.

use super::super::attribution::Registered;
use super::super::inflight::Slot;
use super::super::{BrokerState, UNKNOWN_AGENT, auth, deny_with_detail, next_req_id, replay};
use super::catalog::Known;
use super::jsonrpc::{Kind, Malformed, Message};
use super::policy::{self, Action};
use super::protocol::{self, Era, Negotiated, SESSION_HEADER};
use super::refusal::{Reason, Refusal, json_response};
use super::relay::{Finish, ResultContext, finish_result, set_session, set_stream_headers};
use super::server::McpServer;
use super::sessions::Bound;
use super::sse;
use super::upstream::{FetchError, SendError, Upstream};
use crate::network::metrics::Surface;
use crate::state::budget_store::{Reserve, reserve_waiting};
use crate::state::events::{EventKind, Outcome};
use crate::state::usage::ReservationId;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use serde_json::{Map, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

/// A refusal, already counted and recorded, to return to the agent;
/// boxed, as a response is too large to return by value in a `Result`.
type Refused = Box<Response<Body>>;

/// The HTTP methods the route serves.
const ALLOWED_METHODS: &str = "POST, DELETE";

pub(in super::super) async fn handle_mcp(
    State(state): State<Arc<BrokerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(server): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let exchange = Exchange {
        state: &state,
        server: &server,
        source_ip: peer.ip().to_string(),
    };
    exchange
        .handle(&method, &headers, body)
        .await
        .unwrap_or_else(|refused| *refused)
}

/// A request before it is attributed to an agent.
struct Exchange<'a> {
    state: &'a Arc<BrokerState>,
    server: &'a str,
    source_ip: String,
}

impl Exchange<'_> {
    async fn handle(
        &self,
        method: &Method,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Response<Body>, Refused> {
        self.authenticate(headers)?;
        let policy = self.attribute().await?;
        let mut call = Call {
            state: self.state,
            policy: &policy,
            server: self.server,
            started: Instant::now(),
            fields: Map::new(),
        };
        call.fields.insert("req_id".into(), next_req_id().into());
        call.fields.insert("server".into(), self.server.into());
        let server = call.grant()?;
        if server.is_stdio() {
            call.fields.insert("transport".into(), "stdio".into());
        } else {
            call.fields.insert("url_host".into(), server.host().into());
        }
        if headers.contains_key(header::ORIGIN) {
            return Err(call.deny_http(
                StatusCode::FORBIDDEN,
                "mcp_origin_refused",
                "a request with an Origin header is refused: an agent's MCP client sends none, \
                 a browser does",
            ));
        }
        match *method {
            Method::POST => call.post(server, headers, body).await,
            Method::DELETE => call.delete(server, headers).await,
            _ => {
                let mut refused = call.deny_http(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "mcp_http_method_not_allowed",
                    "the broker's MCP endpoint takes POST, and DELETE to end a legacy session",
                );
                refused
                    .headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static(ALLOWED_METHODS));
                Err(refused)
            }
        }
    }

    /// Let the request past the breaker, the recorder and the broker token,
    /// which come before attribution and so record nothing.
    fn authenticate(&self, headers: &HeaderMap) -> Result<(), Refused> {
        let refused = if self.state.is_tripped() {
            super::super::deny(
                StatusCode::SERVICE_UNAVAILABLE,
                "broker circuit breaker tripped: MCP halted",
            )
        } else if let Some(refused) = self.state.recorder_unavailable() {
            refused
        } else {
            match auth::check(self.state.auth_token.as_deref(), headers) {
                Ok(_) => return Ok(()),
                Err(response) => *response,
            }
        };
        self.state.metrics.denied(Surface::Mcp);
        Err(Box::new(refused))
    }

    async fn attribute(&self) -> Result<Arc<Registered>, Refused> {
        if let Some(policy) = self.state.attribution.policy_for(&self.source_ip).await {
            return Ok(policy);
        }
        self.state.metrics.denied(Surface::Mcp);
        self.state.log(
            EventKind::Mcp,
            Outcome::DeniedUnknownSource,
            UNKNOWN_AGENT,
            serde_json::json!({
                "server": self.server, "source_ip": self.source_ip, "reason": "unknown_source",
            }),
        );
        Err(Box::new(super::super::deny(
            StatusCode::FORBIDDEN,
            "unknown source: no agent registered for this address",
        )))
    }
}

/// A request from an attributed agent.
struct Call<'a> {
    state: &'a Arc<BrokerState>,
    policy: &'a Registered,
    server: &'a str,
    started: Instant,
    /// The fields of every event about the request, as they become known.
    fields: Map<String, Value>,
}

impl<'a> Call<'a> {
    fn agent(&self) -> &str {
        self.policy.agent()
    }

    /// Record the request's `mcp` event. False if a required recorder
    /// could not.
    fn log(&self, outcome: Outcome, extra: Value) -> bool {
        let mut detail = Value::Object(self.fields.clone());
        super::super::merge(&mut detail, &extra);
        super::super::merge(
            &mut detail,
            &serde_json::json!({"duration_ms": self.started.elapsed().as_millis() as u64}),
        );
        self.state
            .log(EventKind::Mcp, outcome, self.agent(), detail)
    }

    /// `response` once the request's event is recorded, else the refusal
    /// of what a required recorder cannot record.
    fn logged(&self, outcome: Outcome, extra: Value, response: Response<Body>) -> Response<Body> {
        if self.log(outcome, extra) {
            response
        } else {
            super::super::recorder_failed()
        }
    }

    /// Refuse with an HTTP status and the qontain denial body, before the
    /// request is understood as MCP.
    fn deny_http(&self, status: StatusCode, reason: &str, message: &str) -> Refused {
        tracing::warn!(agent = %self.agent(), server = %self.server, reason, "MCP request denied");
        self.state.metrics.denied(Surface::Mcp);
        self.log(
            Outcome::DeniedNotAllowed,
            serde_json::json!({"reason": reason, "status": status.as_u16()}),
        );
        Box::new(deny_with_detail(
            status,
            message,
            serde_json::json!({"reason": reason, "server": self.server}),
        ))
    }

    /// Refuse a parsed message with a JSON-RPC error.
    fn refuse(&self, id: Option<&Value>, refusal: Refusal) -> Refused {
        tracing::warn!(
            agent = %self.agent(), server = %self.server, reason = refusal.reason.as_str(),
            "MCP request refused"
        );
        self.state.metrics.denied(Surface::Mcp);
        let response = refusal.response(id, self.server);
        let extra = serde_json::json!({"reason": refusal.reason.as_str()});
        Box::new(self.logged(refusal.reason.outcome(), extra, response))
    }

    /// The server, if the agent was granted it.
    fn grant(&self) -> Result<&'a McpServer, Refused> {
        if let Some(server) = self.policy.mcp_server(self.server) {
            return Ok(server);
        }
        Err(self.deny_http(
            StatusCode::FORBIDDEN,
            "mcp_server_not_allowed",
            "MCP server not in this agent's mcp list",
        ))
    }

    /// The legacy session the request names, if it names one this agent
    /// opened on this server; any other id is `404`, whether or not it
    /// exists.
    fn session(&mut self, headers: &HeaderMap) -> Result<Option<Bound>, Refused> {
        let Some(id) = headers.get(SESSION_HEADER) else {
            return Ok(None);
        };
        let id = id.to_str().unwrap_or_default();
        let bound =
            self.state
                .mcp
                .sessions
                .resolve(id, self.agent(), self.server, self.state.tunnel_idle);
        match bound {
            Some(bound) => {
                self.fields.insert("session".into(), id.into());
                Ok(Some(bound))
            }
            None => Err(self.deny_http(
                StatusCode::NOT_FOUND,
                "mcp_session_not_found",
                "no such MCP session: initialize a new one",
            )),
        }
    }

    async fn post(
        mut self,
        server: &McpServer,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Response<Body>, Refused> {
        let mut message = Message::parse(&body).map_err(|malformed| {
            let refusal = match malformed {
                Malformed::NotJson => Refusal::new(Reason::ParseError, "Parse error: not JSON"),
                Malformed::NotJsonRpc => Refusal::new(
                    Reason::InvalidRequest,
                    "Invalid Request: the body must be one JSON-RPC request or notification",
                ),
            };
            self.refuse(None, refusal)
        })?;
        self.note(&message);
        self.fields.insert(
            "request_sha256".into(),
            protocol::canonical_sha256(&message).into(),
        );
        let id = message.id().cloned();
        let method = message.method().unwrap_or_default().to_string();
        let action = match &message.kind {
            Kind::Request { .. } => policy::request_action(&method),
            Kind::Notification => policy::notification_action(&method),
            Kind::Response { .. } => {
                return Err(self.refuse(
                    None,
                    Refusal::new(
                        Reason::InvalidRequest,
                        "Invalid Request: the broker relays no server request for a response to \
                         answer",
                    ),
                ));
            }
        };
        let session = self.session(headers)?;
        let negotiated =
            protocol::negotiate(&message, headers).map_err(|r| self.refuse(id.as_ref(), r))?;
        self.fields
            .insert("protocol_version".into(), negotiated.version.clone().into());
        protocol::check_headers(&message, headers).map_err(|r| self.refuse(id.as_ref(), r))?;
        let tool = match action {
            Action::Refuse(refusal) => return Err(self.refuse(id.as_ref(), refusal)),
            Action::CallTool => Some(
                policy::check_tool(message.name(), server.tools())
                    .map_err(|r| self.refuse(id.as_ref(), r))?,
            ),
            Action::Forward | Action::ListTools => None,
        };
        let canonical = protocol::canonical_sha256(&message);
        if let Some(cache) = self.state.replay.get() {
            return self.replay(
                cache,
                server,
                &message,
                &method,
                tool.as_deref(),
                &canonical,
            );
        }
        let slot = self.take_slot(id.as_ref())?;
        let upstream = Upstream {
            state: self.state.clone(),
            server: server.clone(),
            session: session
                .filter(|_| negotiated.era == Era::Legacy)
                .and_then(|s| s.upstream),
            negotiated,
        };
        let params = match &tool {
            Some(tool) => self.check_call(&upstream, &message, tool, headers).await?,
            None => Vec::new(),
        };
        protocol::rewrite_request(&mut message);
        let reservation = match &tool {
            Some(_) => Some(self.reserve(id.as_ref()).await?),
            None => None,
        };
        self.record_request(&message, &canonical, server);
        let response = match upstream.post(&message, params).await {
            Ok(response) => response,
            Err(error) => return Err(self.send_failed(id.as_ref(), reservation, &error)),
        };
        let first_page = message.params().is_none_or(|p| !p.contains_key("cursor"));
        let finish = Finish {
            upstream,
            agent: self.agent().to_string(),
            record: self.policy.policy.record,
            reservation,
            id,
            method,
            first_page,
            session: self
                .fields
                .get("session")
                .and_then(Value::as_str)
                .map(String::from),
            started: self.started,
            fields: self.fields,
            slot,
        };
        Ok(finish.respond(response).await)
    }

    /// One of the agent's in-flight slots when its budget caps them
    /// (`budget.max_concurrent_requests`), held until the answer, or its
    /// stream, ends.
    fn take_slot(&self, id: Option<&Value>) -> Result<Option<Slot>, Refused> {
        let Some(budget) = &self.policy.policy.budget else {
            return Ok(None);
        };
        let cap = budget.concurrency_limit();
        match self.state.in_flight.acquire(self.agent(), cap) {
            Some(slot) => Ok(Some(slot)),
            None => Err(self.refuse(
                id,
                Refusal::new(
                    Reason::ConcurrencyLimit,
                    format!(
                        "too many concurrent requests: this agent may have {cap} in flight \
                         (budget.max_concurrent_requests); retry when one completes"
                    ),
                ),
            )),
        }
    }

    /// The method, name and id of the message, for its event.
    fn note(&mut self, message: &Message) {
        if let Some(method) = message.method() {
            self.fields.insert("method".into(), method.into());
        }
        if let Some(name) = message.name() {
            self.fields.insert("name".into(), name.into());
        }
        if let Some(id) = message.id() {
            self.fields.insert("jsonrpc_id".into(), id.clone());
        }
    }

    /// The request as recorded: its canonical hash, the body as sent with
    /// credentials redacted, and whether a credential was set.
    fn record_request(&mut self, message: &Message, canonical: &str, server: &McpServer) {
        super::super::record_body_fields(
            &mut self.fields,
            "request",
            message.to_json().as_bytes(),
            self.policy.policy.record,
            server.credential(),
        );
        self.fields
            .insert("request_sha256".into(), canonical.into());
        self.fields.insert(
            "credential_injected".into(),
            server.credential().is_some().into(),
        );
    }

    /// Check a `tools/call` against the definition the server last listed
    /// (fetching the list if the broker has none): arguments valid for its
    /// `inputSchema`, and mirrored parameter headers that match them.
    /// Returns those headers as the broker sends them.
    async fn check_call(
        &mut self,
        upstream: &Upstream,
        message: &Message,
        tool: &str,
        headers: &HeaderMap,
    ) -> Result<Vec<(axum::http::HeaderName, HeaderValue)>, Refused> {
        let id = message.id();
        let definition = self.definition(upstream, id, tool).await?;
        let arguments = match message.params().and_then(|p| p.get("arguments")) {
            None => Map::new(),
            Some(Value::Object(arguments)) => arguments.clone(),
            Some(_) => {
                let refusal = Refusal::new(
                    Reason::ArgumentsInvalid,
                    format!("Invalid arguments for tool {tool}: arguments must be an object"),
                )
                .with("name", tool);
                return Err(self.refuse(id, refusal));
            }
        };
        self.fields.insert(
            "tool_sha256".into(),
            policy::tool_digest(&definition).into(),
        );
        let schema = definition.get("inputSchema");
        policy::check_arguments(tool, schema, &arguments).map_err(|r| self.refuse(id, r))?;
        protocol::param_headers(headers, schema.unwrap_or(&Value::Null), &arguments)
            .map_err(|r| self.refuse(id, r))
    }

    async fn definition(
        &mut self,
        upstream: &Upstream,
        id: Option<&Value>,
        tool: &str,
    ) -> Result<Map<String, Value>, Refused> {
        let catalog = &self.state.mcp.catalog;
        if let Known::Nothing = catalog.lookup(self.agent(), self.server, tool) {
            self.fields.insert("tools_fetched".into(), true.into());
            let pages = upstream.fetch_tools().await.map_err(|e| {
                let refusal = match e {
                    FetchError::Unauthorized => Refusal::new(
                        Reason::UpstreamUnauthorized,
                        "the MCP server refused the broker's credential",
                    ),
                    FetchError::Failed(why) => Refusal::new(
                        Reason::UpstreamFailed,
                        format!("cannot read the MCP server's tool list: {why}"),
                    ),
                };
                self.refuse(id, refusal)
            })?;
            for (page, mut result) in pages.into_iter().enumerate() {
                let filtered = policy::filter_tools(&mut result, upstream.server.tools());
                catalog.record(self.agent(), self.server, page == 0, &filtered.kept);
            }
        }
        match catalog.lookup(self.agent(), self.server, tool) {
            Known::Listed(definition) => Ok(definition),
            Known::Nothing | Known::Unlisted => {
                let refusal = Refusal::new(
                    Reason::ToolNotAllowed,
                    format!("Unknown tool: {tool} (the MCP server does not list it)"),
                )
                .with("name", tool);
                Err(self.refuse(id, refusal))
            }
        }
    }

    /// Reserve one call against `max_tool_calls`, as `/tools` does.
    async fn reserve(&self, id: Option<&Value>) -> Result<ReservationId, Refused> {
        let agent = self.agent();
        let max_calls = self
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
            Ok(Reserve::Unavailable) => Err(self.refuse(
                id,
                Refusal::new(
                    Reason::BudgetStoreUnavailable,
                    "budget store unavailable: this broker cannot account for the call",
                ),
            )),
            // Tool calls cost nothing, so no store reports the ceiling for one.
            Ok(Reserve::Exhausted | Reserve::CeilingReached) => Err(self.refuse(
                id,
                Refusal::new(
                    Reason::ToolCallsExhausted,
                    "max_tool_calls exhausted: request denied by admission control",
                ),
            )),
            Err(e) => {
                tracing::error!(%agent, error = %e, "Usage store unavailable");
                self.state.metrics.denied(Surface::Mcp);
                Err(Box::new(super::super::deny(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "usage store unavailable",
                )))
            }
        }
    }

    /// The request never reached the server: give the reservation back.
    fn send_failed(
        &self,
        id: Option<&Value>,
        reservation: Option<ReservationId>,
        error: &SendError,
    ) -> Refused {
        tracing::error!(agent = %self.agent(), server = %self.server, %error, "MCP server request failed");
        if let Some(reservation) = reservation {
            self.state
                .budgets()
                .release_tool_call(self.agent(), reservation);
        }
        self.state.metrics.upstream_error(Surface::Mcp);
        let refusal = Refusal::new(
            Reason::UpstreamFailed,
            format!("cannot reach the MCP server: {error}"),
        );
        let response = refusal.response(id, self.server);
        let extra = serde_json::json!({"reason": refusal.reason.as_str()});
        Box::new(self.logged(Outcome::BackendFailed, extra, response))
    }

    /// End a legacy session, at the server too.
    async fn delete(
        mut self,
        server: &McpServer,
        headers: &HeaderMap,
    ) -> Result<Response<Body>, Refused> {
        self.fields.insert("method".into(), "DELETE".into());
        let Some(session) = self.session(headers)? else {
            return Err(self.deny_http(
                StatusCode::METHOD_NOT_ALLOWED,
                "mcp_http_method_not_allowed",
                "DELETE ends a legacy MCP session and needs its Mcp-Session-Id",
            ));
        };
        self.state.mcp.sessions.end(&session.id);
        let status = match (&session.upstream, self.state.replay.get()) {
            (Some(upstream_id), None) => {
                let upstream = Upstream {
                    state: self.state.clone(),
                    server: server.clone(),
                    negotiated: Negotiated {
                        version: headers
                            .get(protocol::PROTOCOL_VERSION_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string(),
                        era: Era::Legacy,
                    },
                    session: Some(upstream_id.clone()),
                };
                match upstream.delete().await {
                    Ok(response) => response.status(),
                    Err(error) => {
                        tracing::warn!(agent = %self.agent(), server = %self.server, %error, "Cannot end the MCP session at the server");
                        StatusCode::BAD_GATEWAY
                    }
                }
            }
            _ => StatusCode::NO_CONTENT,
        };
        self.state.metrics.admitted(Surface::Mcp);
        let mut response = Response::new(Body::empty());
        *response.status_mut() = status;
        let extra = serde_json::json!({"status": status.as_u16()});
        Ok(self.logged(Outcome::Ok, extra, response))
    }

    /// Answer from the recording: replay never contacts the server, reads
    /// no credential and spends no budget.
    fn replay(
        &self,
        cache: &replay::ReplayCache,
        server: &McpServer,
        message: &Message,
        method: &str,
        tool: Option<&str>,
        canonical: &str,
    ) -> Result<Response<Body>, Refused> {
        let id = message.id();
        if message.kind == Kind::Notification {
            let mut accepted = Response::new(Body::empty());
            *accepted.status_mut() = StatusCode::ACCEPTED;
            return Ok(accepted);
        }
        if let Some(tool) = tool
            && let Known::Listed(definition) =
                self.state
                    .mcp
                    .catalog
                    .lookup(self.agent(), self.server, tool)
        {
            let arguments = message
                .params()
                .and_then(|p| p.get("arguments"))
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            policy::check_arguments(tool, definition.get("inputSchema"), &arguments)
                .map_err(|r| self.refuse(id, r))?;
        }
        let name = message.name().unwrap_or_default();
        let request = replay::Request {
            sha256: canonical,
            query: None,
        };
        let found = cache.mcp(self.agent(), self.server, method, name, &request);
        let recorded = match found {
            Ok(recorded) => recorded,
            Err(divergence) => {
                self.state.metrics.denied(Surface::Mcp);
                replay::record_divergence(
                    self.state,
                    self.agent(),
                    serde_json::json!({
                        "surface": "mcp", "server": self.server, "mcp_method": method,
                        "name": name, "request_sha256": canonical,
                    }),
                    &divergence,
                );
                let reason = if divergence.differed == "exhausted" {
                    Reason::ReplayExhausted
                } else {
                    Reason::ReplayDivergence
                };
                let refusal = Refusal::new(
                    reason,
                    format!(
                        "replay: the recording has no response to this MCP request ({})",
                        divergence.differed
                    ),
                )
                .with("differed", divergence.differed)
                .with("expected_sha256", divergence.expected_sha256);
                return Ok(refusal.response(id, self.server));
            }
        };
        self.replayed(server, message, method, recorded)
    }

    /// The recorded answer, as the agent gets it now: its id, the current
    /// allowlist applied again, and a fresh session for a recorded
    /// `initialize` that opened one.
    fn replayed(
        &self,
        server: &McpServer,
        message: &Message,
        method: &str,
        recorded: replay::Recorded,
    ) -> Result<Response<Body>, Refused> {
        let id = message.id();
        let Ok(mut answer) = Message::parse(recorded.body.as_bytes()) else {
            return Err(self.refuse(
                id,
                Refusal::new(
                    Reason::ReplayDivergence,
                    "replay: the recorded response is not a JSON-RPC message",
                ),
            ));
        };
        answer
            .object
            .insert("id".into(), id.cloned().unwrap_or_default());
        let context = ResultContext {
            state: self.state,
            agent: self.agent(),
            server,
            method,
            first_page: message.params().is_none_or(|p| !p.contains_key("cursor")),
        };
        finish_result(&context, &mut answer).map_err(|r| self.refuse(id, r))?;
        self.state.metrics.admitted(Surface::Mcp);
        let session = recorded.session.then(|| {
            self.state
                .mcp
                .sessions
                .open(self.agent(), self.server, None, self.state.tunnel_idle)
        });
        let status = StatusCode::from_u16(recorded.status).unwrap_or(StatusCode::OK);
        let mut response = if recorded
            .content_type
            .as_deref()
            .is_some_and(|ct| ct.contains(super::EVENT_STREAM))
        {
            let mut text: String = recorded
                .notifications
                .iter()
                .map(|n| sse::Event::data(n.to_string()).encode())
                .collect();
            text.push_str(&sse::Event::data(answer.to_json()).encode());
            let mut response = Response::new(Body::from(text));
            set_stream_headers(&mut response);
            response
        } else {
            json_response(status, &Value::Object(answer.object))
        };
        response
            .headers_mut()
            .insert(replay::REPLAY_HEADER, HeaderValue::from_static("1"));
        set_session(&mut response, session.as_deref());
        Ok(response)
    }
}
