use super::*;
use rstest::rstest;
use serde_json::json;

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

fn tool_call(outcome: &str, body: Option<&str>) -> Event {
    event(
        EventKind::ToolCall,
        "a",
        json!({"tool":"search","outcome":outcome,"request_sha256":"s","response_body":body}),
    )
}

fn mcp(outcome: &str, detail: serde_json::Value) -> Event {
    let mut detail = detail;
    detail["outcome"] = outcome.into();
    detail["server"] = "issues".into();
    detail["request_sha256"] = "s".into();
    event(EventKind::Mcp, "a", detail)
}

fn request(sha256: &str) -> Request<'_> {
    Request {
        sha256,
        query: None,
    }
}

fn hashed(sha: &str, query: Option<&str>, body: &str) -> Event {
    egress(
        "a",
        json!({"method":"POST","host":"h","path":"p","request_sha256":sha,"query":query,"response_body":body}),
    )
}

fn recording(body: &str) -> Recorded {
    Recorded {
        status: 201,
        body: body.into(),
        content_type: Some("text/event-stream".into()),
        truncated: false,
        request_sha256: None,
        query: None,
        notifications: Vec::new(),
        session: false,
        server_request: false,
    }
}

async fn body_of(response: Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn a_cache_keeps_the_mode_it_was_built_with() {
    assert_eq!(
        ReplayCache::from_events(&[], ReplayMode::Loose).mode(),
        ReplayMode::Loose
    );
    assert_eq!(
        ReplayCache::from_events(&[], ReplayMode::default()).mode(),
        ReplayMode::Strict
    );
}

#[test]
fn loose_replay_answers_per_target_in_recorded_order() {
    let cache = ReplayCache::from_events(
        &[
            egress(
                "a",
                json!({"method":"POST","host":"h","path":"v1/messages","response_body":"1","content_type":"text/event-stream"}),
            ),
            egress(
                "a",
                json!({"method":"GET","host":"h","path":"v1/models","response_body":"models"}),
            ),
            egress(
                "a",
                json!({"host":"h","path":"v1/messages","response_body":"2","status":500,"response_truncated":true}),
            ),
        ],
        ReplayMode::Loose,
    );
    let any = request("whatever");
    let first = cache
        .egress("a", "post", "h", "/v1/messages", &any)
        .unwrap();
    assert_eq!(first.body, "1");
    assert_eq!(first.content_type.as_deref(), Some("text/event-stream"));
    assert_eq!((first.status, first.truncated), (200, false));
    assert_eq!(
        cache
            .egress("a", "GET", "h", "v1/models", &any)
            .unwrap()
            .body,
        "models"
    );
    let second = cache.egress("a", "POST", "h", "v1/messages", &any).unwrap();
    assert_eq!(second.body, "2", "a recording without a method was a POST");
    assert_eq!((second.status, second.truncated), (500, true));
    assert_eq!(second.content_type, None);
    assert_eq!(
        cache.egress("a", "POST", "h", "v1/messages", &any),
        Err(Divergence {
            differed: "exhausted",
            expected_sha256: None,
            expected_query: None,
        })
    );
}

#[rstest]
#[case::without_a_response_body(egress("a", json!({"host":"h","path":"p"})))]
#[case::other_agent(egress("b", json!({"host":"h","path":"p","response_body":"x"})))]
#[case::other_kind(event(EventKind::ReplayDivergence, "a", json!({"host":"h","path":"p","response_body":"x"})))]
fn loose_replay_has_nothing_for_a_request_never_answered(#[case] recorded: Event) {
    let cache = ReplayCache::from_events(&[recorded], ReplayMode::Loose);
    assert_eq!(
        cache
            .egress("a", "POST", "h", "p", &request("s"))
            .unwrap_err()
            .differed,
        "exhausted"
    );
}

#[rstest]
#[case::too_large(json!(70_000), 200)]
#[case::not_a_number(json!("500"), 200)]
#[case::recorded(json!(404), 404)]
fn a_recorded_status_that_is_not_a_status_code_replays_as_ok(
    #[case] status: serde_json::Value,
    #[case] replayed: u16,
) {
    let cache = ReplayCache::from_events(
        &[egress(
            "a",
            json!({"host":"h","path":"p","status":status,"response_body":"x"}),
        )],
        ReplayMode::Loose,
    );
    assert_eq!(
        cache
            .egress("a", "POST", "h", "p", &request("s"))
            .unwrap()
            .status,
        replayed
    );
}

#[test]
fn strict_replay_answers_the_first_recording_of_the_same_request() {
    let cache = ReplayCache::from_events(
        &[
            hashed("s1", None, "one"),
            hashed("s2", Some("x=1"), "two"),
            hashed("s1", None, "three"),
        ],
        ReplayMode::Strict,
    );
    let ask = |sha: &str, query: Option<&str>| {
        cache.egress("a", "POST", "h", "p", &Request { sha256: sha, query })
    };
    let two = ask("s2", Some("x=1")).unwrap();
    assert_eq!(two.body, "two");
    assert_eq!(two.request_sha256.as_deref(), Some("s2"));
    assert_eq!(two.query.as_deref(), Some("x=1"));
    assert_eq!(ask("s1", None).unwrap().body, "one");
    assert_eq!(ask("s1", None).unwrap().body, "three");
    assert_eq!(ask("s1", None).unwrap_err().differed, "no_recording");
}

#[rstest]
#[case::other_body("s9", None, "request_body")]
#[case::other_query("s1", Some("y=2"), "query")]
#[case::query_missing("s2", None, "query")]
fn strict_replay_names_what_differs_from_the_next_recording(
    #[case] sha: &str,
    #[case] query: Option<&str>,
    #[case] differed: &'static str,
) {
    let cache = ReplayCache::from_events(
        &[hashed("s1", None, "one"), hashed("s2", Some("x=1"), "two")],
        ReplayMode::Strict,
    );
    assert_eq!(
        cache.egress("a", "POST", "h", "p", &Request { sha256: sha, query }),
        Err(Divergence {
            differed,
            expected_sha256: Some("s1".into()),
            expected_query: None,
        })
    );
    assert_eq!(
        cache
            .egress("a", "POST", "h", "p", &request("s1"))
            .unwrap()
            .body,
        "one",
        "a divergence takes nothing from the recording"
    );
}

#[test]
fn strict_replay_names_the_next_recordings_query() {
    let cache = ReplayCache::from_events(&[hashed("s2", Some("x=1"), "two")], ReplayMode::Strict);
    assert_eq!(
        cache.egress("a", "POST", "h", "p", &request("s9")),
        Err(Divergence {
            differed: "request_body",
            expected_sha256: Some("s2".into()),
            expected_query: Some("x=1".into()),
        })
    );
}

#[test]
fn strict_replay_has_no_recording_for_another_target() {
    let cache = ReplayCache::from_events(&[hashed("s1", None, "one")], ReplayMode::Strict);
    for (agent, method, path) in [
        ("b", "POST", "p"),
        ("a", "GET", "p"),
        ("a", "POST", "other"),
    ] {
        assert_eq!(
            cache.egress(agent, method, "h", path, &request("s1")),
            Err(Divergence {
                differed: "no_recording",
                expected_sha256: None,
                expected_query: None,
            }),
            "{agent} {method} {path}"
        );
    }
}

#[test]
fn recordings_without_hashes_only_replay_loosely() {
    let events = [egress(
        "a",
        json!({"host":"h","path":"p","response_body":"old"}),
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
    assert_eq!(
        loose
            .egress("a", "POST", "h", "p", &request("s"))
            .unwrap()
            .body,
        "old"
    );
}

#[test]
fn only_successful_tool_calls_with_results_are_replayed() {
    let cache = ReplayCache::from_events(
        &[
            tool_call("denied_budget", Some("no")),
            tool_call("ok", Some("hits")),
            tool_call("ok", None),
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

#[test]
fn tool_results_are_kept_per_agent_and_tool() {
    let cache = ReplayCache::from_events(&[tool_call("ok", Some("hits"))], ReplayMode::Loose);
    assert!(cache.tool("b", "search", &request("s")).is_err());
    assert!(cache.tool("a", "fetch", &request("s")).is_err());
    assert_eq!(
        cache.tool("a", "search", &request("other")).unwrap().body,
        "hits",
        "loose replay ignores the request"
    );
}

#[tokio::test]
async fn a_replayed_response_carries_the_recorded_status_body_and_content_type() {
    let response = respond(Ok(recording("data: 1")));
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );
    assert_eq!(response.headers()[REPLAY_HEADER], "1");
    assert_eq!(body_of(response).await, "data: 1");
}

#[rstest]
#[case::none(None)]
#[case::not_a_header_value(Some("bad\ntype"))]
fn a_replayed_response_without_a_usable_content_type_is_json(#[case] content_type: Option<&str>) {
    let response = respond(Ok(Recorded {
        content_type: content_type.map(String::from),
        ..recording("{}")
    }));
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        RECORDED_CONTENT_TYPE_DEFAULT
    );
}

#[test]
fn a_recorded_status_out_of_range_replays_as_ok() {
    let response = respond(Ok(Recorded {
        status: 42,
        ..recording("{}")
    }));
    assert_eq!(response.status(), RECORDED_STATUS_DEFAULT);
}

#[tokio::test]
async fn a_truncated_recording_is_refused_rather_than_replayed_in_part() {
    let response = respond(Ok(Recorded {
        truncated: true,
        ..recording("partial")
    }));
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(response.headers().get(REPLAY_HEADER).is_none());
    let body = body_of(response).await;
    assert!(body.contains("truncated"), "{body}");
    assert!(!body.contains("partial"), "{body}");
}

#[tokio::test]
async fn an_exhausted_recording_is_gone() {
    let response = respond(Err(Divergence {
        differed: "exhausted",
        expected_sha256: None,
        expected_query: None,
    }));
    assert_eq!(response.status(), StatusCode::GONE);
    assert!(body_of(response).await.contains("replay cache exhausted"));
}

#[tokio::test]
async fn a_divergence_is_a_conflict_naming_what_the_recording_expected() {
    let response = respond(Err(Divergence {
        differed: "query",
        expected_sha256: Some("s1".into()),
        expected_query: Some("x=1".into()),
    }));
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(response.headers().get(REPLAY_HEADER).is_none());
    let body: serde_json::Value = serde_json::from_str(&body_of(response).await).unwrap();
    assert_eq!(
        body["error"]["detail"],
        json!({"differed":"query","expected_sha256":"s1","expected_query":"x=1"})
    );
    let message = body["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("(query)") && message.contains("--loose"),
        "{message}"
    );
}

#[test]
fn mcp_answers_are_kept_per_agent_server_method_and_name() {
    let events = [
        mcp(
            "ok",
            json!({"method":"tools/call","name":"search","response_body":"first"}),
        ),
        mcp(
            "ok",
            json!({"method":"tools/call","name":"get","response_body":"other tool"}),
        ),
        mcp("ok", json!({"method":"tools/list","response_body":"list"})),
        mcp(
            "ok",
            json!({"method":"tools/call","name":"search","response_body":"second"}),
        ),
        mcp(
            "denied_not_allowed",
            json!({"method":"tools/call","name":"search","response_body":"refused"}),
        ),
        mcp("ok", json!({"method":"tools/call","name":"search"})),
    ];
    let cache = ReplayCache::from_events(&events, ReplayMode::Strict);
    let body = |method, name| {
        cache
            .mcp("a", "issues", method, name, &request("s"))
            .map(|r| r.body)
    };

    assert_eq!(body("tools/call", "search"), Ok("first".into()));
    assert_eq!(body("tools/list", ""), Ok("list".into()));
    assert_eq!(body("tools/call", "search"), Ok("second".into()));
    assert_eq!(body("tools/call", "get"), Ok("other tool".into()));
    assert_eq!(
        body("tools/call", "search").unwrap_err().differed,
        "no_recording"
    );
    assert_eq!(
        cache
            .mcp("b", "issues", "tools/list", "", &request("s"))
            .unwrap_err()
            .differed,
        "no_recording"
    );
}

#[test]
fn an_mcp_recording_keeps_its_notifications_and_whether_it_opened_a_session() {
    let events = [
        mcp(
            "ok",
            json!({"method":"initialize","session":"qms-1","session_opened":true,"response_body":"{}"}),
        ),
        mcp(
            "ok",
            json!({"method":"tools/call","name":"t","session":"qms-1","response_body":"{}",
                   "content_type":"text/event-stream","notifications_body":[{"method":"p"}]}),
        ),
    ];
    let cache = ReplayCache::from_events(&events, ReplayMode::Strict);

    let opened = cache
        .mcp("a", "issues", "initialize", "", &request("s"))
        .unwrap();
    let in_session = cache
        .mcp("a", "issues", "tools/call", "t", &request("s"))
        .unwrap();

    assert!(opened.session);
    assert!(opened.notifications.is_empty());
    assert!(
        !in_session.session,
        "a request in a session did not open one"
    );
    assert_eq!(in_session.notifications, [json!({"method":"p"})]);
    assert_eq!(
        in_session.content_type.as_deref(),
        Some("text/event-stream")
    );
}

#[rstest]
#[case::a_server_request(
    "denied_not_allowed",
    json!({"server_requests":["sampling/createMessage"]}),
    "server_request"
)]
#[case::a_truncated_answer("ok", json!({"response_truncated":true}), "truncated")]
fn an_mcp_recording_replay_cannot_play_back_diverges_by_name(
    #[case] outcome: &str,
    #[case] extra: serde_json::Value,
    #[case] differed: &str,
) {
    let mut detail = json!({"method":"ping","response_body":"{}"});
    super::super::merge(&mut detail, &extra);
    let cache = ReplayCache::from_events(&[mcp(outcome, detail)], ReplayMode::Strict);

    let divergence = cache
        .mcp("a", "issues", "ping", "", &request("s"))
        .unwrap_err();

    assert_eq!(divergence.differed, differed);
    assert_eq!(divergence.expected_sha256.as_deref(), Some("s"));
}

#[test]
fn a_denied_mcp_call_without_server_requests_is_not_replayed() {
    let refused = mcp(
        "denied_not_allowed",
        json!({"method":"ping","response_body":"{}","server_requests":[]}),
    );
    let cache = ReplayCache::from_events(&[refused], ReplayMode::Strict);
    assert_eq!(
        cache
            .mcp("a", "issues", "ping", "", &request("s"))
            .unwrap_err()
            .differed,
        "no_recording"
    );
}

#[test]
fn an_mcp_recording_whose_lock_was_poisoned_still_replays() {
    let events = [mcp("ok", json!({"method":"ping","response_body":"{}"}))];
    let cache = ReplayCache::from_events(&events, ReplayMode::Strict);
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = cache.mcp.lock().unwrap();
        panic!("a request handler panicked while replaying");
    }));
    assert!(poisoned.is_err());

    assert!(cache.mcp("a", "issues", "ping", "", &request("s")).is_ok());
}
