//! Replay: a broker built from a recorded run answers egress and tool calls
//! from the recording and never reaches the upstream or the tool backend.
//! Loose replay answers each target's recorded responses in order; strict
//! replay answers only identical requests and records every divergence.

mod common {
    pub mod network;
    pub mod upstreams;
}

use common::network::{AGENT, LOOPBACK_IP, RunningBroker, upstream_host};
use common::upstreams::{RecordingUpstream, Reply};
use qontain::network::broker::{AgentPolicy, ReplayCache, ReplayMode};
use qontain::state::events::{Event, EventKind, Outcome};

const TOOL: &str = "search";
const RECORDED_ANSWER: &str = r#"{"model":"claude-sonnet-4-5","content":[{"type":"text","text":"recorded answer"}],"usage":{"input_tokens":10,"output_tokens":5}}"#;
/// `410 Gone`: nothing (more) was recorded for this request.
const NOT_RECORDED: u16 = 410;
/// `409 Conflict`: the recording cannot answer this request.
const CANNOT_REPLAY: u16 = 409;

fn policy(host: &str) -> AgentPolicy {
    AgentPolicy {
        agent_name: AGENT.into(),
        source_ips: vec![LOOPBACK_IP.into()],
        allowed_hosts: vec![host.into()],
        tools_allowed: vec![TOOL.into()],
        ..Default::default()
    }
}

async fn post(url: &str, body: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(url)
        .body(body.to_string())
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn loose_replay_serves_each_recorded_response_once_without_reaching_the_upstream() {
    let upstream = RecordingUpstream::start(Reply::json(RECORDED_ANSWER)).await;
    let host = upstream_host(upstream.addr);
    let live = RunningBroker::start(vec![policy(&host)], |b| b).await;
    let sent = post(&live.egress_url(&host, "v1/messages"), "{}").await;
    assert_eq!(sent.status(), 200);
    let _ = sent.text().await.unwrap();
    let recorded = live.events();
    let egress: Vec<_> = recorded
        .iter()
        .filter(|e| e.kind == EventKind::Egress)
        .collect();
    assert_eq!(egress.len(), 1);
    assert!(
        egress[0].detail["response_body"]
            .as_str()
            .unwrap()
            .contains("recorded answer")
    );

    let replay = RunningBroker::start(vec![policy(&host)], |b| {
        b.with_replay(ReplayCache::from_events(&recorded, ReplayMode::Loose))
    })
    .await;
    let other_path = post(&replay.egress_url(&host, "v1/other"), "{}").await;
    let replayed = post(&replay.egress_url(&host, "v1/messages"), "a different body").await;
    let replay_status = replayed.status();
    let replay_header = replayed.headers().get("x-qontain-replay").cloned();
    let content_type = replayed.headers()["content-type"].clone();
    let answer = replayed.text().await.unwrap();
    let exhausted = post(&replay.egress_url(&host, "v1/messages"), "{}").await;

    assert_eq!(other_path.status(), NOT_RECORDED);
    assert_eq!(replay_status, 200);
    assert_eq!(replay_header.unwrap(), "1");
    assert_eq!(content_type, "application/json");
    assert!(answer.contains("recorded answer"), "{answer}");
    assert_eq!(exhausted.status(), NOT_RECORDED);
    assert_eq!(upstream.hits(), 1, "replay reached the upstream");
}

#[tokio::test]
async fn replay_serves_the_recorded_content_type_and_refuses_a_truncated_recording() {
    const HOST: &str = "api.example.com";
    let recorded = |body: &str, truncated: bool| Event {
        seq: 0,
        ts_ms: 0,
        kind: EventKind::Egress,
        agent: AGENT.into(),
        detail: serde_json::json!({
            "method": "POST", "host": HOST, "path": "v1/messages",
            "status": 200, "content_type": "text/event-stream",
            "response_body": body, "response_truncated": truncated,
        }),
        prev_hash: None,
    };
    let cache = ReplayCache::from_events(
        &[
            recorded("data: one\n\n", false),
            recorded("data: partial", true),
        ],
        ReplayMode::Loose,
    );
    let replay = RunningBroker::start(vec![policy(HOST)], |b| b.with_replay(cache)).await;
    let url = replay.egress_url(HOST, "v1/messages");

    let first = post(&url, "{}").await;
    assert_eq!(first.status(), 200);
    assert_eq!(first.headers()["content-type"], "text/event-stream");
    assert_eq!(first.text().await.unwrap(), "data: one\n\n");

    let truncated = post(&url, "{}").await;
    assert_eq!(truncated.status(), CANNOT_REPLAY);
    let refusal = truncated.text().await.unwrap();
    assert!(!refusal.contains("data: partial"), "{refusal}");

    let get = reqwest::get(&url).await.unwrap();
    assert_eq!(get.status(), NOT_RECORDED, "a GET was never recorded");
}

#[tokio::test]
async fn strict_replay_serves_identical_requests_offline_and_records_each_divergence() {
    const PROMPT: &str = r#"{"messages":[{"role":"user","content":"hi"}]}"#;
    const ARGUMENTS: &str = r#"{"q":"rust"}"#;
    let upstream = RecordingUpstream::start(Reply::json(RECORDED_ANSWER)).await;
    let backend =
        RecordingUpstream::start(Reply::new("application/x-tool-result", "tool-result")).await;
    let host = upstream_host(upstream.addr);
    let live = RunningBroker::start(vec![policy(&host)], |b| {
        b.with_tool_endpoint(TOOL, &format!("http://{}/", backend.addr))
    })
    .await;
    let sent = post(&live.egress_url(&host, "v1/messages?beta=1"), PROMPT).await;
    assert_eq!(sent.status(), 200);
    let _ = sent.text().await.unwrap();
    let live_result = post(&live.url(&format!("/tools/{TOOL}")), ARGUMENTS)
        .await
        .text()
        .await
        .unwrap();
    assert_eq!(live_result, "tool-result");

    // No tool endpoint: a call that went live would fail with 501.
    let replay = RunningBroker::start(vec![policy(&host)], |b| {
        b.with_replay(ReplayCache::from_events(&live.events(), ReplayMode::Strict))
    })
    .await;
    let egress = |path: &str| replay.egress_url(&host, path);
    let tool_url = replay.url(&format!("/tools/{TOOL}"));

    let tool = post(&tool_url, ARGUMENTS).await;
    assert_eq!(tool.status(), 200);
    assert_eq!(tool.headers()["x-qontain-replay"], "1");
    assert_eq!(tool.text().await.unwrap(), live_result);

    let changed = post(
        &egress("v1/messages?beta=1"),
        r#"{"messages":[{"role":"user","content":"a new prompt"}]}"#,
    )
    .await;
    assert_eq!(changed.status(), CANNOT_REPLAY);
    let refusal: serde_json::Value = changed.json().await.unwrap();
    assert_eq!(refusal["error"]["type"], "qontain_egress_denied");
    assert_eq!(refusal["error"]["detail"]["differed"], "request_body");

    let other_query = post(&egress("v1/messages?beta=2"), PROMPT).await;
    assert_eq!(other_query.status(), CANNOT_REPLAY);

    let same = post(&egress("v1/messages?beta=1"), PROMPT).await;
    assert_eq!(same.status(), 200);
    assert!(same.text().await.unwrap().contains("recorded answer"));

    let other_tool_call = post(&tool_url, r#"{"q":"go"}"#).await;
    assert_eq!(other_tool_call.status(), CANNOT_REPLAY);

    assert_eq!(upstream.hits(), 1, "replay reached the upstream");
    assert_eq!(backend.hits(), 1, "replay reached the tool backend");
    let divergences: Vec<_> = replay
        .events()
        .into_iter()
        .filter(|e| e.kind == EventKind::ReplayDivergence)
        .collect();
    assert_eq!(divergences.len(), 3);
    assert_eq!(divergences[0].outcome(), Some(Outcome::ReplayDiverged));
    assert_eq!(divergences[0].detail["surface"], "egress");
    assert_eq!(divergences[0].detail["differed"], "request_body");
    assert_eq!(divergences[1].detail["differed"], "query");
    assert_eq!(divergences[2].detail["surface"], "tool");
    assert_eq!(divergences[2].detail["tool"], TOOL);
    assert_eq!(
        divergences[2].detail["expected_sha256"],
        serde_json::Value::Null,
        "the only recorded call was answered already"
    );
    assert_eq!(replay.usage(AGENT).tool_calls, 0, "replay spent the budget");
}
