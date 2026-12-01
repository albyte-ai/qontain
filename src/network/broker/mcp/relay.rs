//! A server's answer to one request, on its way to the agent: classified,
//! filtered, recorded and charged. A JSON answer is read whole; an event
//! stream is relayed event by event, each parsed before it is forwarded,
//! and the broker fails closed on anything it cannot classify.

use super::super::inflight::Slot;
use super::super::{
    BrokerState, RelayError, deny, merge, read_capped, record_body_fields, recorder_failed,
};
use super::jsonrpc::{Kind, Message};
use super::policy::{self, TOOLS_CALL, TOOLS_LIST};
use super::protocol::{self, INITIALIZE, SESSION_HEADER};
use super::refusal::{Reason, Refusal, json_response};
use super::server::McpServer;
use super::sse;
use super::upstream::Upstream;
use super::{EVENT_STREAM, JSON_CONTENT_TYPE};
use crate::network::metrics::Surface;
use crate::spec::RecordMode;
use crate::state::events::{EventKind, Outcome};
use crate::state::usage::ReservationId;
use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, Response, StatusCode, header};
use futures_util::StreamExt;
use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::Instant;

/// Response chunks buffered between the server and the agent.
const RELAY_BUFFER_CHUNKS: usize = 16;
/// Asks a proxy in front of the agent not to buffer the stream.
const NO_BUFFERING_HEADER: &str = "x-accel-buffering";

type ChunkSender = tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>;

/// What a result is checked and filtered against.
pub(super) struct ResultContext<'a> {
    pub state: &'a BrokerState,
    pub agent: &'a str,
    pub server: &'a McpServer,
    pub method: &'a str,
    /// A `tools/list` request without a cursor, which starts the list over.
    pub first_page: bool,
}

/// Check and filter a server's final response for the agent: an MRTR
/// `InputRequiredResult` is refused, a `tools/list` page is cut to the
/// allowlist (and remembered for checking calls), and capabilities the
/// broker does not relay are removed. Returns the fields this adds to the
/// request's event.
pub(super) fn finish_result(
    context: &ResultContext,
    answer: &mut Message,
) -> Result<Map<String, Value>, Refusal> {
    let mut fields = Map::new();
    let Some(result) = answer.result_mut() else {
        fields.insert("result_type".into(), "error".into());
        return Ok(fields);
    };
    if policy::is_input_required(result) {
        return Err(Refusal::new(
            Reason::ServerRequestDenied,
            "the MCP server asked for input (sampling, elicitation or roots), which the qontain \
             broker does not relay",
        ));
    }
    fields.insert("result_type".into(), "complete".into());
    match context.method {
        TOOLS_LIST => {
            let filtered = policy::filter_tools(result, context.server.tools());
            context.state.mcp.catalog.record(
                context.agent,
                context.server.name(),
                context.first_page,
                &filtered.kept,
            );
            context
                .state
                .metrics
                .mcp_tools_filtered(filtered.removed.len() as u64);
            let tools: Vec<Value> = filtered
                .kept
                .iter()
                .map(
                    |(name, d)| serde_json::json!({"name": name, "sha256": policy::tool_digest(d)}),
                )
                .collect();
            let removed: Vec<Value> = filtered
                .removed
                .iter()
                .map(|name| serde_json::json!({"name": name, "why": "not_allowed"}))
                .collect();
            fields.insert("tools".into(), tools.into());
            fields.insert("filtered".into(), removed.into());
        }
        TOOLS_CALL => {
            let is_error = result.get("isError").and_then(Value::as_bool) == Some(true);
            fields.insert("is_error".into(), is_error.into());
        }
        _ => protocol::strip_server_capabilities(result),
    }
    Ok(fields)
}

/// One request sent to the server, waiting for its answer.
pub(super) struct Finish {
    pub upstream: Upstream,
    pub agent: String,
    pub record: RecordMode,
    /// The event fields known before the answer.
    pub fields: Map<String, Value>,
    pub reservation: Option<ReservationId>,
    /// The agent's JSON-RPC id; `None` for a notification.
    pub id: Option<Value>,
    pub method: String,
    pub first_page: bool,
    /// The broker's id of the legacy session the request is in.
    pub session: Option<String>,
    pub started: Instant,
    /// The agent's in-flight slot, freed once the server's answer is read,
    /// before the agent sees its end: an agent at its cap sends its next
    /// request right then.
    pub slot: Option<Slot>,
}

/// How an event stream ended.
enum End {
    /// The final response, and the event that carried it.
    Final(Message, sse::Event),
    /// The agent closed the stream.
    Cancelled,
    TooLarge,
    /// The server's stream failed.
    Broken,
    /// The server's stream ended without a final response.
    Incomplete,
    /// An event the broker cannot classify.
    Malformed,
}

/// What to do with one item of the server's stream.
enum Step {
    Forward(String),
    Skip,
    Final(Message, sse::Event),
    Malformed,
}

/// What a stream carried besides its final response.
#[derive(Default)]
struct Seen {
    bytes: usize,
    notifications: Vec<Value>,
    dropped: Vec<String>,
    server_requests: Vec<String>,
}

impl Finish {
    fn state(&self) -> &Arc<BrokerState> {
        &self.upstream.state
    }

    fn server(&self) -> &McpServer {
        &self.upstream.server
    }

    /// Commit the reservation, if the request holds one, when the server
    /// did work for it; else give it back.
    fn settle(&mut self, worked: bool) {
        let Some(id) = self.reservation.take() else {
            return;
        };
        let budgets = self.upstream.state.budgets();
        if worked {
            budgets.commit_tool_call(&self.agent, id);
        } else {
            budgets.release_tool_call(&self.agent, id);
        }
    }

    /// The agent's JSON-RPC id; null for a notification, which gets no
    /// JSON-RPC answer.
    fn request_id(&self) -> Value {
        self.id.clone().unwrap_or_default()
    }

    /// Record the request's `mcp` event. False if a required recorder
    /// could not.
    fn log(&self, outcome: Outcome, extra: Map<String, Value>) -> bool {
        let mut detail = Value::Object(self.fields.clone());
        merge(&mut detail, &Value::Object(extra));
        merge(
            &mut detail,
            &serde_json::json!({"duration_ms": self.started.elapsed().as_millis() as u64}),
        );
        self.state()
            .log(EventKind::Mcp, outcome, &self.agent, detail)
    }

    /// `response` once the request's event is recorded, else the refusal
    /// of what a required recorder cannot record.
    fn logged(
        &self,
        outcome: Outcome,
        extra: Map<String, Value>,
        response: Response<Body>,
    ) -> Response<Body> {
        if self.log(outcome, extra) {
            response
        } else {
            recorder_failed()
        }
    }

    /// The last event of a stream, `text`, once the request's event is
    /// recorded; else an error that cuts the stream.
    fn last_event(
        &self,
        outcome: Outcome,
        extra: Map<String, Value>,
        event: sse::Event,
    ) -> Result<Bytes, std::io::Error> {
        if self.log(outcome, extra) {
            Ok(event.encode().into())
        } else {
            Err(std::io::Error::other(
                "the flight recorder could not record this response",
            ))
        }
    }

    /// `text` as the recorded `response_*` fields.
    fn response_fields(&self, text: &str, fields: &mut Map<String, Value>) {
        record_body_fields(
            fields,
            "response",
            text.as_bytes(),
            self.record,
            self.server().credential(),
        );
    }

    /// Whether `message` answers the agent's request: a response to its
    /// id, or an error to a request whose id the server could not read
    /// (only an error can have a null id).
    fn answers(&self, message: &Message) -> bool {
        match &message.kind {
            Kind::Response { id } => id.is_null() || Some(id) == self.id.as_ref(),
            Kind::Request { .. } | Kind::Notification => false,
        }
    }

    /// Refuse with `refusal` after the server was reached: the reservation
    /// is committed when the server did work for it, else released.
    fn refuse(
        mut self,
        refusal: Refusal,
        committed: bool,
        mut extra: Map<String, Value>,
    ) -> Response<Body> {
        self.settle(committed);
        let metrics = &self.state().metrics;
        match refusal.reason.outcome() {
            Outcome::BackendFailed => metrics.upstream_error(Surface::Mcp),
            _ => metrics.denied(Surface::Mcp),
        }
        tracing::warn!(
            agent = %self.agent, server = %self.server().name(), method = %self.method,
            reason = refusal.reason.as_str(), "MCP request refused"
        );
        extra.insert("reason".into(), refusal.reason.as_str().into());
        let response = refusal.response(self.id.as_ref(), self.server().name());
        self.logged(refusal.reason.outcome(), extra, response)
    }

    /// Hand the server's answer to the agent.
    pub async fn respond(mut self, response: reqwest::Response) -> Response<Body> {
        let status = response.status();
        let mut extra = Map::new();
        extra.insert("status".into(), status.as_u16().into());
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            let challenge = response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok());
            extra.insert("www_authenticate".into(), challenge.into());
            let refusal = Refusal::new(
                Reason::UpstreamUnauthorized,
                format!("the MCP server refused the broker's credential ({status})"),
            );
            return self.refuse(refusal, true, extra);
        }
        if status == StatusCode::NOT_FOUND
            && let Some(session) = self.session.clone()
        {
            self.state().mcp.sessions.end(&session);
            return self.session_ended(extra);
        }
        if status.is_redirection() {
            let refusal = Refusal::new(
                Reason::UpstreamFailed,
                "the MCP server answered with a redirect, which the broker does not follow",
            );
            return self.refuse(refusal, true, extra);
        }
        if self.id.is_none() {
            return self.accepted(status, extra);
        }
        let minted = self.mint_session(&response, status);
        if let Some(id) = &minted {
            self.fields.insert("session".into(), id.as_str().into());
            self.fields.insert("session_opened".into(), true.into());
        }
        let content_type = response.headers().get(header::CONTENT_TYPE);
        if status.is_success() && protocol::is_event_stream(content_type) {
            return self.stream_response(response, minted);
        }
        let body = match read_capped(response, self.state().max_body_bytes).await {
            Ok(body) => body,
            Err(e) => {
                let (committed, what) = match e {
                    RelayError::TooLarge => (true, "exceeded the broker's size limit"),
                    RelayError::Read(_) => (false, "could not be read"),
                };
                let refusal = Refusal::new(
                    Reason::UpstreamFailed,
                    format!("the MCP server's response {what}"),
                );
                return self.refuse(refusal, committed, extra);
            }
        };
        let Some(mut answer) = Message::parse(&body).ok().filter(|m| self.answers(m)) else {
            let refusal = Refusal::new(
                Reason::UpstreamFailed,
                format!(
                    "the MCP server answered {status} without a JSON-RPC response to the request"
                ),
            );
            return self.refuse(refusal, true, extra);
        };
        answer.object.insert("id".into(), self.request_id());
        if status.is_success() {
            match self.result_fields(&mut answer) {
                Ok(fields) => extra.extend(fields),
                Err(refusal) => return self.refuse(refusal, true, extra),
            }
        }
        extra.insert("content_type".into(), JSON_CONTENT_TYPE.into());
        let text = answer.to_json();
        self.response_fields(&text, &mut extra);
        self.settle(true);
        self.state().metrics.admitted(Surface::Mcp);
        let mut relayed = json_response(status, &Value::Object(answer.object));
        set_session(&mut relayed, minted.as_deref());
        self.logged(Outcome::Ok, extra, relayed)
    }

    fn result_fields(&self, answer: &mut Message) -> Result<Map<String, Value>, Refusal> {
        let context = ResultContext {
            state: self.state(),
            agent: &self.agent,
            server: self.server(),
            method: &self.method,
            first_page: self.first_page,
        };
        finish_result(&context, answer)
    }

    /// The server ended the agent's legacy session: so does the broker, and
    /// the agent's client initializes again.
    fn session_ended(mut self, mut extra: Map<String, Value>) -> Response<Body> {
        self.settle(true);
        self.state().metrics.admitted(Surface::Mcp);
        extra.insert("session_ended".into(), true.into());
        let ended = deny(
            StatusCode::NOT_FOUND,
            "the MCP session ended: initialize a new one",
        );
        self.logged(Outcome::Ok, extra, ended)
    }

    /// A notification the server took (`202`), or refused.
    fn accepted(self, status: StatusCode, extra: Map<String, Value>) -> Response<Body> {
        if !status.is_success() {
            let refusal = Refusal::new(
                Reason::UpstreamFailed,
                format!("the MCP server refused the notification ({status})"),
            );
            return self.refuse(refusal, true, extra);
        }
        self.state().metrics.admitted(Surface::Mcp);
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::ACCEPTED;
        self.logged(Outcome::Ok, extra, response)
    }

    /// For an `initialize` the server opened a session for: the broker's
    /// own id for it, bound to this agent and server.
    fn mint_session(&self, response: &reqwest::Response, status: StatusCode) -> Option<String> {
        if self.method != INITIALIZE || !status.is_success() {
            return None;
        }
        let upstream = response.headers().get(SESSION_HEADER)?;
        let state = self.state();
        Some(state.mcp.sessions.open(
            &self.agent,
            self.server().name(),
            Some(String::from_utf8_lossy(upstream.as_bytes()).into_owned()),
            state.tunnel_idle,
        ))
    }

    fn stream_response(
        self,
        response: reqwest::Response,
        session: Option<String>,
    ) -> Response<Body> {
        let (tx, rx) = tokio::sync::mpsc::channel(RELAY_BUFFER_CHUNKS);
        tokio::spawn(self.stream(response, tx));
        let body = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let mut relayed = Response::new(Body::from_stream(body));
        set_stream_headers(&mut relayed);
        set_session(&mut relayed, session.as_deref());
        relayed
    }

    async fn stream(self, response: reqwest::Response, tx: ChunkSender) {
        let mut parser = sse::Parser::default();
        let mut upstream = response.bytes_stream();
        let mut seen = Seen::default();
        let limit = self.state().max_body_bytes;
        let end = 'read: loop {
            // The agent may close the stream while the server is silent.
            let next = tokio::select! {
                biased;
                () = tx.closed() => break End::Cancelled,
                next = upstream.next() => next,
            };
            let chunk = match next {
                Some(Ok(chunk)) => chunk,
                Some(Err(_)) => break End::Broken,
                None => break End::Incomplete,
            };
            seen.bytes += chunk.len();
            if exceeds(seen.bytes, limit) {
                break End::TooLarge;
            }
            for item in parser.push(&chunk) {
                match self.classify(item, &mut seen).await {
                    // A send fails only once the agent has gone, which the
                    // next read sees.
                    Step::Forward(text) => {
                        let _ = tx.send(Ok(text.into())).await;
                    }
                    Step::Skip => {}
                    Step::Final(message, event) => break 'read End::Final(message, event),
                    Step::Malformed => break 'read End::Malformed,
                }
            }
        };
        drop(upstream);
        self.end_stream(end, seen, tx).await;
    }

    async fn classify(&self, item: sse::Item, seen: &mut Seen) -> Step {
        let event = match item {
            sse::Item::Comment(text) => return Step::Forward(sse::encode_comment(&text)),
            sse::Item::Event(event) => event,
        };
        let Some(data) = &event.data else {
            return Step::Forward(event.encode());
        };
        let Ok(message) = Message::parse(data.as_bytes()) else {
            return Step::Malformed;
        };
        let method = message.method().unwrap_or_default().to_string();
        match &message.kind {
            Kind::Notification if policy::relays_server_notification(&method) => {
                seen.notifications
                    .push(Value::Object(message.object.clone()));
                Step::Forward(event.encode())
            }
            Kind::Notification => {
                seen.dropped.push(method);
                Step::Skip
            }
            Kind::Request { id } => {
                tracing::warn!(
                    agent = %self.agent, server = %self.server().name(), %method,
                    "MCP server sent a request; refused on the agent's behalf"
                );
                // The stream goes on whether or not the server took it.
                let _ = self.upstream.refuse_server_request(id, &method).await;
                seen.server_requests.push(method);
                Step::Skip
            }
            Kind::Response { .. } if self.answers(&message) => Step::Final(message, event),
            Kind::Response { .. } => Step::Malformed,
        }
    }

    async fn end_stream(mut self, end: End, seen: Seen, tx: ChunkSender) {
        drop(self.slot.take());
        let mut extra = Map::new();
        extra.insert("status".into(), StatusCode::OK.as_u16().into());
        extra.insert("content_type".into(), EVENT_STREAM.into());
        let summary: Vec<Value> = seen
            .notifications
            .iter()
            .map(|n| {
                serde_json::json!({
                    "method": n.get("method"),
                    "sha256": crate::state::events::sha256_hex(n.to_string().as_bytes()),
                })
            })
            .collect();
        extra.insert("notifications".into(), summary.into());
        if self.record.is_full() {
            extra.insert("notifications_body".into(), seen.notifications.into());
        }
        extra.insert("dropped_notifications".into(), seen.dropped.into());
        extra.insert(
            "server_requests".into(),
            seen.server_requests.clone().into(),
        );
        let failure = match end {
            End::Final(message, event) => {
                return self
                    .end_with(message, event, extra, !seen.server_requests.is_empty(), tx)
                    .await;
            }
            End::Cancelled => {
                let _ = self.upstream.cancel(&self.request_id()).await;
                self.settle(seen.bytes > 0);
                self.state().metrics.admitted(Surface::Mcp);
                self.log(Outcome::Cancelled, extra);
                return;
            }
            End::TooLarge => "exceeded the broker's size limit",
            End::Broken => "failed part way",
            End::Incomplete => "ended without a response to the request",
            End::Malformed => "carried an event that is not a JSON-RPC message for this request",
        };
        self.settle(seen.bytes > 0);
        self.state().metrics.upstream_error(Surface::Mcp);
        extra.insert("reason".into(), Reason::UpstreamFailed.as_str().into());
        let refusal = Refusal::new(
            Reason::UpstreamFailed,
            format!("the MCP server's event stream {failure}"),
        );
        let text = refusal
            .body(self.id.as_ref(), self.server().name())
            .to_string();
        self.response_fields(&text, &mut extra);
        let last = self.last_event(Outcome::BackendFailed, extra, sse::Event::data(text));
        let _ = tx.send(last).await;
    }

    /// Relay the final response (or the refusal it turned into) as the
    /// stream's last event, once it is recorded.
    async fn end_with(
        mut self,
        mut message: Message,
        event: sse::Event,
        mut extra: Map<String, Value>,
        server_asked: bool,
        tx: ChunkSender,
    ) {
        message.object.insert("id".into(), self.request_id());
        let (outcome, text) = match self.result_fields(&mut message) {
            Ok(fields) if server_asked => {
                extra.extend(fields);
                extra.insert("reason".into(), Reason::ServerRequestDenied.as_str().into());
                (Outcome::DeniedNotAllowed, message.to_json())
            }
            Ok(fields) => {
                extra.extend(fields);
                (Outcome::Ok, message.to_json())
            }
            Err(refusal) => {
                extra.insert("reason".into(), refusal.reason.as_str().into());
                let body = refusal.body(self.id.as_ref(), self.server().name());
                (refusal.reason.outcome(), body.to_string())
            }
        };
        self.settle(true);
        let metrics = &self.state().metrics;
        match outcome {
            Outcome::Ok => metrics.admitted(Surface::Mcp),
            _ => metrics.denied(Surface::Mcp),
        }
        self.response_fields(&text, &mut extra);
        let event = sse::Event {
            data: Some(text),
            ..event
        };
        let last = self.last_event(outcome, extra, event);
        let _ = tx.send(last).await;
    }
}

/// Whether `received` bytes of a stream are over `limit`; a stream of
/// exactly the limit is relayed, as a JSON answer of that size is.
fn exceeds(received: usize, limit: usize) -> bool {
    received > limit
}

/// The headers of an event stream relayed to the agent.
pub(super) fn set_stream_headers(response: &mut Response<Body>) {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(EVENT_STREAM));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(NO_BUFFERING_HEADER, HeaderValue::from_static("no"));
}

/// Give the agent its broker session id, never the server's.
pub(super) fn set_session(response: &mut Response<Body>, session: Option<&str>) {
    if let Some(value) = session.and_then(|s| HeaderValue::from_str(s).ok()) {
        response.headers_mut().insert(SESSION_HEADER, value);
    }
}

#[cfg(test)]
mod tests;
