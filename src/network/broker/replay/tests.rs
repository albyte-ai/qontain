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
