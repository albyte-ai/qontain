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

/// Recorded egress and tool responses.
#[derive(Debug, Default)]
pub struct ReplayCache {
    mode: ReplayMode,
    egress: Mutex<HashMap<EgressKey, VecDeque<Recorded>>>,
    tools: Mutex<HashMap<ToolKey, VecDeque<Recorded>>>,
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
        status: d.get("status").and_then(|v| v.as_u64()).unwrap_or(200) as u16,
        body: body.to_string(),
        content_type: text("content_type"),
        truncated: d
            .get("response_truncated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        request_sha256: text("request_sha256"),
        query: text("query"),
    }
}

impl ReplayCache {
    /// Build a replay cache from a recorded event log. Recordings made
    /// before the method was recorded replay as POST. Events without a
    /// response body (`record: metadata`, or bodies dropped at the byte
    /// cap) cannot be answered.
    pub fn from_events(events: &[Event], mode: ReplayMode) -> Self {
        let mut egress: HashMap<EgressKey, VecDeque<Recorded>> = HashMap::new();
        let mut tools: HashMap<ToolKey, VecDeque<Recorded>> = HashMap::new();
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
                        text("method").unwrap_or("POST"),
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
                _ => {}
            }
        }
        Self {
            mode,
            egress: Mutex::new(egress),
            tools: Mutex::new(tools),
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: EventKind, agent: &str, detail: serde_json::Value) -> Event {
        Event {
            seq: 0,
            ts_ms: 0,
            kind,
            agent: agent.into(),
            detail,
            prev_hash: None,
        }
    }

    fn egress(agent: &str, detail: serde_json::Value) -> Event {
        event(EventKind::Egress, agent, detail)
    }

    fn request(sha256: &str) -> Request<'_> {
        Request {
            sha256,
            query: None,
        }
    }

    #[test]
    fn loose_replay_answers_per_target_in_recorded_order() {
        let cache = ReplayCache::from_events(
            &[
                egress(
                    "a",
                    serde_json::json!({"method":"POST","host":"h","path":"v1/messages","response_body":"1","content_type":"text/event-stream"}),
                ),
                egress(
                    "a",
                    serde_json::json!({"method":"GET","host":"h","path":"v1/models","response_body":"models"}),
                ),
                egress(
                    "a",
                    serde_json::json!({"host":"h","path":"v1/messages","response_body":"2","status":500,"response_truncated":true}),
                ),
                egress("b", serde_json::json!({"host":"h","path":"v1/messages"})),
            ],
            ReplayMode::Loose,
        );
        let any = request("whatever");
        let first = cache
            .egress("a", "post", "h", "/v1/messages", &any)
            .unwrap();
        assert_eq!(first.body, "1");
        assert_eq!(first.content_type.as_deref(), Some("text/event-stream"));
        assert_eq!(
            cache
                .egress("a", "GET", "h", "v1/models", &any)
                .unwrap()
                .body,
            "models"
        );
        let second = cache.egress("a", "POST", "h", "v1/messages", &any).unwrap();
        assert_eq!((second.status, second.truncated), (500, true));
        assert!(cache.egress("a", "POST", "h", "v1/messages", &any).is_err());
        assert!(cache.egress("b", "POST", "h", "v1/messages", &any).is_err());
    }

    #[test]
    fn strict_replay_matches_the_request_body_and_query() {
        let recorded = |sha: &str, query: Option<&str>, body: &str| {
            egress(
                "a",
                serde_json::json!({"method":"POST","host":"h","path":"p","request_sha256":sha,"query":query,"response_body":body}),
            )
        };
        let cache = ReplayCache::from_events(
            &[
                recorded("s1", None, "one"),
                recorded("s2", Some("x=1"), "two"),
                recorded("s1", None, "three"),
            ],
            ReplayMode::Strict,
        );
        let ask = |sha: &str, query: Option<&str>| {
            cache.egress("a", "POST", "h", "p", &Request { sha256: sha, query })
        };
        assert_eq!(ask("s2", Some("x=1")).unwrap().body, "two");
        assert_eq!(ask("s1", None).unwrap().body, "one");
        let wrong_body = ask("s9", None).unwrap_err();
        assert_eq!(wrong_body.differed, "request_body");
        assert_eq!(wrong_body.expected_sha256.as_deref(), Some("s1"));
        assert_eq!(ask("s1", Some("y=2")).unwrap_err().differed, "query");
        assert_eq!(ask("s1", None).unwrap().body, "three");
        assert_eq!(ask("s1", None).unwrap_err().differed, "no_recording");
        assert_eq!(
            cache
                .egress("a", "POST", "h", "other", &request("s1"))
                .unwrap_err()
                .differed,
            "no_recording"
        );
    }

    #[test]
    fn recordings_without_hashes_only_replay_loosely() {
        let events = [egress(
            "a",
            serde_json::json!({"host":"h","path":"p","response_body":"old"}),
        )];
        let strict = ReplayCache::from_events(&events, ReplayMode::Strict);
        assert_eq!(
            strict
                .egress("a", "POST", "h", "p", &request("s"))
                .unwrap_err()
                .differed,
            "unhashed_recording"
        );
        let loose = ReplayCache::from_events(&events, ReplayMode::Loose);
        assert!(loose.egress("a", "POST", "h", "p", &request("s")).is_ok());
    }

    #[test]
    fn only_successful_tool_calls_with_results_are_replayed() {
        let tool = |outcome: &str, body: Option<&str>| {
            event(
                EventKind::ToolCall,
                "a",
                serde_json::json!({"tool":"search","outcome":outcome,"request_sha256":"s","response_body":body}),
            )
        };
        let cache = ReplayCache::from_events(
            &[
                tool("denied_budget", Some("no")),
                tool("ok", Some("hits")),
                tool("ok", None),
            ],
            ReplayMode::Strict,
        );
        assert_eq!(
            cache.tool("a", "search", &request("s")).unwrap().body,
            "hits"
        );
        assert_eq!(
            cache
                .tool("a", "search", &request("s"))
                .unwrap_err()
                .differed,
            "no_recording"
        );
    }
}
