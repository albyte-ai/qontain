//! Replay: `qontain compose replay` answers egress and tool calls from a
//! recorded run instead of the live upstream or tool backend: free and
//! offline, and nothing is ever sent onward.
//!
//! Strict replay (the default) answers a request only with a recorded
//! response to the same request: same agent and target, same query and
//! the same body (by SHA-256), in recorded order among identical requests.
//! Anything else is a divergence, refused and recorded. Loose replay
//! answers each target's recorded responses in order, whatever was sent.

use super::{BrokerState, deny, deny_with_detail};
use crate::state::events::{Event, EventKind, Outcome};
use axum::body::Body;
use axum::http::{Response, StatusCode, header};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// Set on every replayed response.
pub(super) const REPLAY_HEADER: &str = "x-qontain-replay";
/// Recordings made before the method was recorded were all POSTs.
const RECORDED_METHOD_DEFAULT: &str = "POST";
/// The status and content type of a recording that names none.
const RECORDED_STATUS_DEFAULT: StatusCode = StatusCode::OK;
const RECORDED_CONTENT_TYPE_DEFAULT: &str = "application/json";

/// How replayed requests are matched to the recording.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReplayMode {
    /// By target, query and request body.
    #[default]
    Strict,
    /// By target only, in recorded order.
    Loose,
}

/// One recorded response, and what it answered.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Recorded {
    pub status: u16,
    pub body: String,
    pub content_type: Option<String>,
    /// The recorder kept only the start of the body.
    pub truncated: bool,
    pub request_sha256: Option<String>,
    pub query: Option<String>,
    /// MCP: the notifications an event stream carried before its response.
    pub notifications: Vec<serde_json::Value>,
    /// MCP: the request opened a legacy session.
    pub session: bool,
    /// MCP: the server sent a request during the call, which replay cannot
    /// play back.
    pub server_request: bool,
}

/// What a replayed request is matched on besides its target.
pub(super) struct Request<'a> {
    pub sha256: &'a str,
    pub query: Option<&'a str>,
}

/// Why strict replay has no response for a request.
#[derive(Debug, PartialEq)]
pub(super) struct Divergence {
    /// `no_recording`, `exhausted`, `unhashed_recording`, `query` or
    /// `request_body`.
    pub differed: &'static str,
    /// The next recorded request for this target, if there is one.
    pub expected_sha256: Option<String>,
    pub expected_query: Option<String>,
}

/// (agent, method, host, path)
type EgressKey = (String, String, String, String);
/// (agent, tool)
type ToolKey = (String, String);
/// (agent, server, JSON-RPC method, tool name or URI)
type McpKey = (String, String, String, String);

/// Recorded egress and tool responses.
#[derive(Debug, Default)]
pub struct ReplayCache {
    mode: ReplayMode,
    egress: Mutex<HashMap<EgressKey, VecDeque<Recorded>>>,
    tools: Mutex<HashMap<ToolKey, VecDeque<Recorded>>>,
    mcp: Mutex<HashMap<McpKey, VecDeque<Recorded>>>,
}

fn egress_key(agent: &str, method: &str, host: &str, path: &str) -> EgressKey {
    (
        agent.to_string(),
        method.to_ascii_uppercase(),
        host.to_string(),
        path.trim_start_matches('/').to_string(),
    )
}

fn recorded(event: &Event, body: &str) -> Recorded {
    let d = &event.detail;
    let text = |k: &str| d.get(k).and_then(|v| v.as_str()).map(String::from);
    Recorded {
        status: d
            .get("status")
            .and_then(|v| v.as_u64())
            .and_then(|s| u16::try_from(s).ok())
            .unwrap_or(RECORDED_STATUS_DEFAULT.as_u16()),
        body: body.to_string(),
        content_type: text("content_type"),
        truncated: d
            .get("response_truncated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        request_sha256: text("request_sha256"),
        query: text("query"),
        notifications: d
            .get("notifications_body")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default(),
        session: d.get("session_opened").and_then(|v| v.as_bool()) == Some(true),
        server_request: has_server_requests(d),
    }
}

/// Whether strict replay can answer with an `mcp` event: a relayed answer,
/// or a call the server sent a request in, which replay refuses by name.
fn is_replayable_mcp(event: &Event) -> bool {
    event.outcome() == Some(Outcome::Ok) || has_server_requests(&event.detail)
}

fn has_server_requests(detail: &serde_json::Value) -> bool {
    detail
        .get("server_requests")
        .and_then(|v| v.as_array())
        .is_some_and(|r| !r.is_empty())
}

impl ReplayCache {
    /// Build a replay cache from a recorded event log. Recordings made
    /// before the method was recorded replay as POST. Events without a
    /// response body (`record: metadata`, or bodies dropped at the byte
    /// cap) cannot be answered.
    pub fn from_events(events: &[Event], mode: ReplayMode) -> Self {
        let mut egress: HashMap<EgressKey, VecDeque<Recorded>> = HashMap::new();
        let mut tools: HashMap<ToolKey, VecDeque<Recorded>> = HashMap::new();
        let mut mcp: HashMap<McpKey, VecDeque<Recorded>> = HashMap::new();
        for event in events {
            let d = &event.detail;
            let text = |k: &str| d.get(k).and_then(|v| v.as_str());
            let Some(body) = text("response_body") else {
                continue;
            };
            match event.kind {
                EventKind::Egress => {
                    let key = egress_key(
                        &event.agent,
                        text("method").unwrap_or(RECORDED_METHOD_DEFAULT),
                        text("host").unwrap_or_default(),
                        text("path").unwrap_or_default(),
                    );
                    egress
                        .entry(key)
                        .or_default()
                        .push_back(recorded(event, body));
                }
                EventKind::ToolCall if event.outcome() == Some(Outcome::Ok) => {
                    let key = (event.agent.clone(), text("tool").unwrap_or_default().into());
                    tools
                        .entry(key)
                        .or_default()
                        .push_back(recorded(event, body));
                }
                EventKind::Mcp if is_replayable_mcp(event) => {
                    let key = (
                        event.agent.clone(),
                        text("server").unwrap_or_default().into(),
                        text("method").unwrap_or_default().into(),
                        text("name").unwrap_or_default().into(),
                    );
                    mcp.entry(key).or_default().push_back(recorded(event, body));
                }
                _ => {}
            }
        }
        Self {
            mode,
            egress: Mutex::new(egress),
            tools: Mutex::new(tools),
            mcp: Mutex::new(mcp),
        }
    }

    /// How it matches requests to the recording.
    pub fn mode(&self) -> ReplayMode {
        self.mode
    }

    /// The recorded response for this egress request.
    pub(super) fn egress(
        &self,
        agent: &str,
        method: &str,
        host: &str,
        path: &str,
        request: &Request,
    ) -> Result<Recorded, Divergence> {
        let mut egress = self.egress.lock().unwrap_or_else(|p| p.into_inner());
        take(
            egress.get_mut(&egress_key(agent, method, host, path)),
            self.mode,
            request,
        )
    }

    /// The recorded result of this tool call.
    pub(super) fn tool(
        &self,
        agent: &str,
        tool: &str,
        request: &Request,
    ) -> Result<Recorded, Divergence> {
        let mut tools = self.tools.lock().unwrap_or_else(|p| p.into_inner());
        take(
            tools.get_mut(&(agent.to_string(), tool.to_string())),
            self.mode,
            request,
        )
    }
}

impl ReplayCache {
    /// The recorded answer to this MCP request. A recording made while the
    /// server sent a request of its own diverges as `server_request`, and
    /// one the recorder truncated as `truncated`.
    pub(super) fn mcp(
        &self,
        agent: &str,
        server: &str,
        method: &str,
        name: &str,
        request: &Request,
    ) -> Result<Recorded, Divergence> {
        let key = (agent.into(), server.into(), method.into(), name.into());
        let mut mcp = self.mcp.lock().unwrap_or_else(|p| p.into_inner());
        let recorded = take(mcp.get_mut(&key), self.mode, request)?;
        let differed = match (recorded.server_request, recorded.truncated) {
            (true, _) => "server_request",
            (false, true) => "truncated",
            (false, false) => return Ok(recorded),
        };
        Err(Divergence {
            differed,
            expected_sha256: recorded.request_sha256,
            expected_query: None,
        })
    }
}

fn take(
    queue: Option<&mut VecDeque<Recorded>>,
    mode: ReplayMode,
    request: &Request,
) -> Result<Recorded, Divergence> {
    let miss = |differed, next: Option<&Recorded>| Divergence {
        differed,
        expected_sha256: next.and_then(|r| r.request_sha256.clone()),
        expected_query: next.and_then(|r| r.query.clone()),
    };
    if mode == ReplayMode::Loose {
        return queue
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| miss("exhausted", None));
    }
    let Some(queue) = queue.filter(|q| !q.is_empty()) else {
        return Err(miss("no_recording", None));
    };
    let same_body = |r: &Recorded| r.request_sha256.as_deref() == Some(request.sha256);
    if let Some(at) = queue
        .iter()
        .position(|r| same_body(r) && r.query.as_deref() == request.query)
    {
        return Ok(queue.remove(at).expect("position is in range"));
    }
    let differed = if queue.iter().all(|r| r.request_sha256.is_none()) {
        "unhashed_recording"
    } else if queue.iter().any(same_body) {
        "query"
    } else {
        "request_body"
    };
    Err(miss(differed, queue.front()))
}

/// Record a strict-replay miss as a `replay_divergence` event naming what
/// differed. `detail` says which request it was.
pub(super) fn record_divergence(
    state: &BrokerState,
    agent: &str,
    mut detail: serde_json::Value,
    divergence: &Divergence,
) {
    if divergence.differed == "exhausted" {
        return;
    }
    tracing::warn!(%agent, differed = divergence.differed, "Replay diverged from the recording");
    super::merge(
        &mut detail,
        &serde_json::json!({
            "differed": divergence.differed,
            "expected_sha256": divergence.expected_sha256,
            "expected_query": divergence.expected_query,
        }),
    );
    state.log(
        EventKind::ReplayDivergence,
        Outcome::ReplayDiverged,
        agent,
        detail,
    );
}

/// The response replay gives the agent: the recording, or a refusal.
pub(super) fn respond(found: Result<Recorded, Divergence>) -> Response<Body> {
    let recorded = match found {
        Ok(recorded) => recorded,
        Err(divergence) if divergence.differed == "exhausted" => {
            return deny(
                StatusCode::GONE,
                "replay cache exhausted: no more recorded responses for this request",
            );
        }
        Err(divergence) => {
            return deny_with_detail(
                StatusCode::CONFLICT,
                &format!(
                    "replay divergence: the recording has no response to this request ({}); \
                     `qontain compose replay --loose` answers in recorded order instead",
                    divergence.differed
                ),
                serde_json::json!({
                    "differed": divergence.differed,
                    "expected_sha256": divergence.expected_sha256,
                    "expected_query": divergence.expected_query,
                }),
            );
        }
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
        .unwrap_or(axum::http::HeaderValue::from_static(
            RECORDED_CONTENT_TYPE_DEFAULT,
        ));
    let mut response = Response::new(Body::from(recorded.body));
    *response.status_mut() =
        StatusCode::from_u16(recorded.status).unwrap_or(RECORDED_STATUS_DEFAULT);
    let h = response.headers_mut();
    h.insert(header::CONTENT_TYPE, content_type);
    h.insert(REPLAY_HEADER, axum::http::HeaderValue::from_static("1"));
    response
}

#[cfg(test)]
mod tests;
