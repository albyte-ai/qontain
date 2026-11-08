//! Replay: `qontain compose replay` answers egress from a recorded run
//! instead of the live upstream: deterministic, free and offline.

use crate::state::events::{Event, EventKind};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// One recorded response.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Recorded {
    pub status: u16,
    pub body: String,
    pub content_type: Option<String>,
    /// The recorder kept only the start of the body.
    pub truncated: bool,
}

/// (agent, method, host, path)
type Key = (String, String, String, String);

/// Recorded egress responses, answered in recorded order per agent and
/// request target.
#[derive(Debug, Default)]
pub struct ReplayCache {
    responses: Mutex<HashMap<Key, VecDeque<Recorded>>>,
}

fn key(agent: &str, method: &str, host: &str, path: &str) -> Key {
    (
        agent.to_string(),
        method.to_ascii_uppercase(),
        host.to_string(),
        path.trim_start_matches('/').to_string(),
    )
}

impl ReplayCache {
    /// Build a replay cache from a recorded event log. Recordings made
    /// before the method was recorded replay as POST.
    pub fn from_events(events: &[Event]) -> Self {
        let mut responses: HashMap<Key, VecDeque<Recorded>> = HashMap::new();
        for event in events.iter().filter(|e| e.kind == EventKind::Egress) {
            let d = &event.detail;
            let text = |k: &str| d.get(k).and_then(|v| v.as_str());
            let Some(body) = text("response_body") else {
                continue;
            };
            let k = key(
                &event.agent,
                text("method").unwrap_or("POST"),
                text("host").unwrap_or_default(),
                text("path").unwrap_or_default(),
            );
            responses.entry(k).or_default().push_back(Recorded {
                status: d.get("status").and_then(|v| v.as_u64()).unwrap_or(200) as u16,
                body: body.to_string(),
                content_type: text("content_type").map(String::from),
                truncated: d
                    .get("response_truncated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            });
        }
        Self {
            responses: Mutex::new(responses),
        }
    }

    /// The next recorded response for this request, if any is left.
    pub(super) fn next(
        &self,
        agent: &str,
        method: &str,
        host: &str,
        path: &str,
    ) -> Option<Recorded> {
        self.responses
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&key(agent, method, host, path))?
            .pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn egress(agent: &str, detail: serde_json::Value) -> Event {
        Event {
            seq: 0,
            ts_ms: 0,
            kind: EventKind::Egress,
            agent: agent.into(),
            detail,
            prev_hash: None,
        }
    }

    #[test]
    fn responses_replay_per_target_in_recorded_order() {
        let cache = ReplayCache::from_events(&[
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
        ]);
        let first = cache.next("a", "post", "h", "/v1/messages").unwrap();
        assert_eq!(first.body, "1");
        assert_eq!(first.content_type.as_deref(), Some("text/event-stream"));
        assert_eq!(
            cache.next("a", "GET", "h", "v1/models").unwrap().body,
            "models"
        );
        let second = cache.next("a", "POST", "h", "v1/messages").unwrap();
        assert_eq!((second.status, second.truncated), (500, true));
        assert!(cache.next("a", "POST", "h", "v1/messages").is_none());
        assert!(cache.next("b", "POST", "h", "v1/messages").is_none());
    }
}
