//! The broker streams responses to the agent as chunks arrive, and meters
//! them from what it kept of the stream, before the agent sees its end.

use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Upstream that sends 3 SSE chunks 300ms apart, then closes.
async fn slow_sse_upstream() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                // read request (ignore)
                let mut buf = [0u8; 1024];
                use tokio::io::AsyncReadExt;
                let _ = sock.read(&mut buf).await;
                // chunked/streamed response
                let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.flush().await;
                for i in 0..3 {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let chunk = format!("data: chunk{i}\n\n");
                    let _ = sock.write_all(chunk.as_bytes()).await;
                    let _ = sock.flush().await;
                }
            });
        }
    });
    a
}

#[tokio::test]
async fn streaming_response_arrives_incrementally() {
    let dir = tempfile::tempdir().unwrap();
    let up = slow_sse_upstream().await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    );
    broker
        .try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: None,
            tools_allowed: vec![],
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let start = Instant::now();
    let resp = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();

    // Time-to-first-chunk. If the broker streams, first bytes arrive ~300ms.
    // If it buffers, nothing arrives until all 3 chunks (~900ms+).
    use futures_util::StreamExt;
    let mut stream = resp.bytes_stream();
    let first = stream.next().await;
    let ttfb = start.elapsed();
    assert!(first.is_some(), "no data received");

    eprintln!("TTFB: {:?}", ttfb);
    assert!(
        ttfb < Duration::from_millis(700),
        "first chunk took {ttfb:?} — broker buffered the whole stream instead of streaming"
    );
}

/// Upstream that streams an Anthropic-style SSE with the usage event last.
async fn sse_with_usage_upstream() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                let events = [
                    "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":700,\"output_tokens\":1}}}\n\n",
                    "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi\"}}\n\n",
                    "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":250}}\n\n",
                ];
                for e in events {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let _ = sock.write_all(e.as_bytes()).await;
                    let _ = sock.flush().await;
                }
            });
        }
    });
    a
}

#[tokio::test]
async fn streamed_sse_usage_is_metered_from_tail() {
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("u.json");
    let up = sse_with_usage_upstream().await;
    let broker =
        EgressBroker::new_insecure_for_tests(UsageStore::with_path(usage_path.clone()).unwrap());
    broker
        .try_register(AgentPolicy {
            agent_name: "s".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: None,
            tools_allowed: vec![],
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let resp = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body("{}")
        .send()
        .await
        .unwrap();
    // Drain the whole stream.
    let body = resp.text().await.unwrap();
    assert!(body.contains("message_delta"));

    let usage = UsageStore::with_path(usage_path).unwrap().get("s").unwrap();
    assert_eq!(
        usage.prompt_tokens, 700,
        "input tokens not metered from SSE"
    );
    assert_eq!(
        usage.completion_tokens, 250,
        "output tokens not metered from SSE tail"
    );
}

/// An upstream answering every request with `body` as `content_type`, sent
/// in 16 KB chunks.
async fn serving(content_type: &'static str, body: String) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let body = std::sync::Arc::new(body);
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = l.accept().await.unwrap();
            let body = body.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\nconnection: close\r\n\r\n"
                );
                let _ = sock.write_all(head.as_bytes()).await;
                for chunk in body.as_bytes().chunks(16 * 1024) {
                    let _ = sock.write_all(chunk).await;
                }
            });
        }
    });
    a
}

struct Metered {
    usage: qontain::state::usage::AgentUsage,
    event: qontain::state::events::Event,
    metrics: String,
    agent_body_len: usize,
}

async fn meter(up: SocketAddr, request_body: &'static str) -> Metered {
    use qontain::state::events::EventLog;
    let dir = tempfile::tempdir().unwrap();
    let usage_path = dir.path().join("u.json");
    let events_path = dir.path().join("run.jsonl");
    let broker =
        EgressBroker::new_insecure_for_tests(UsageStore::with_path(usage_path.clone()).unwrap());
    broker
        .attach_event_log(std::sync::Arc::new(
            EventLog::create_at("run", events_path.clone()).unwrap(),
        ))
        .await;
    broker
        .try_register(AgentPolicy {
            agent_name: "m".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: None,
            tools_allowed: vec![],
            ..Default::default()
        })
        .await
        .unwrap();
    let metrics = broker.metrics();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = bound.serve().await;
    });
    let body = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body(request_body)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    Metered {
        usage: UsageStore::with_path(usage_path).unwrap().get("m").unwrap(),
        event: EventLog::read_at(&events_path).unwrap().remove(0),
        metrics: metrics.render_prometheus(),
        agent_body_len: body.len(),
    }
}

fn anthropic_stream(deltas: usize) -> String {
    let mut body = String::from(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-haiku-4-5\",\"usage\":{\"input_tokens\":700,\"cache_read_input_tokens\":300,\"output_tokens\":1}}}\n\n",
    );
    for i in 0..deltas {
        body.push_str(&format!(
            "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"chunk {i} \u{00e9}\u{00e9}\"}}}}\n\n"
        ));
    }
    body.push_str("event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":250}}\n\n");
    body.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
    body
}

#[tokio::test]
async fn a_long_stream_is_metered_from_its_start_and_its_end() {
    // ~1 MB: message_start is only in the head, message_delta only in the
    // tail, and the cut points fall inside multi-byte characters.
    let stream = anthropic_stream(10_000);
    assert!(stream.len() > 512 * 1024);
    let up = serving("text/event-stream", stream.clone()).await;
    let m = meter(up, r#"{"model":"claude-haiku-4-5","stream":true}"#).await;

    assert_eq!(m.agent_body_len, stream.len());
    assert_eq!(
        m.usage.prompt_tokens, 1000,
        "input tokens from message_start lost"
    );
    assert_eq!(m.usage.completion_tokens, 250);
    // 700 input at $1/M, 300 cache reads at $0.10/M, 250 output at $5/M.
    let expected = (700.0 * 1.0 + 300.0 * 0.1 + 250.0 * 5.0) / 1e6;
    assert!(
        (m.usage.cost_usd - expected).abs() < 1e-12,
        "{}",
        m.usage.cost_usd
    );
    assert_eq!(m.event.detail["metering"], "metered");
    assert_eq!(m.event.detail["response_truncated"], true);
}

#[tokio::test]
async fn openai_streams_are_metered_from_their_usage_chunk() {
    let mut stream = String::new();
    for i in 0..3 {
        stream.push_str(&format!(
            "data:{{\"id\":\"c\",\"model\":\"gpt-4o-mini\",\"choices\":[{{\"delta\":{{\"content\":\"{i}\"}}}}],\"usage\":null}}\n\n"
        ));
    }
    stream.push_str("data:{\"id\":\"c\",\"model\":\"gpt-4o-mini\",\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":30,\"total_tokens\":150}}\n\n");
    stream.push_str("data: [DONE]\n\n");
    let up = serving("text/event-stream", stream).await;
    let m = meter(up, r#"{"model":"gpt-4o-mini","stream":true}"#).await;
    assert_eq!(
        (m.usage.prompt_tokens, m.usage.completion_tokens),
        (120, 30)
    );
    let expected = (120.0 * 0.15 + 30.0 * 0.60) / 1e6;
    assert!((m.usage.cost_usd - expected).abs() < 1e-12);
}

#[tokio::test]
async fn a_json_response_larger_than_the_recorder_keeps_is_still_metered() {
    let text = "x".repeat(600 * 1024);
    let body = format!(
        r#"{{"id":"msg","model":"claude-sonnet-4-5","content":[{{"type":"text","text":"{text}"}}],"usage":{{"input_tokens":4000,"output_tokens":9000}}}}"#
    );
    let up = serving("application/json", body).await;
    let m = meter(up, r#"{"model":"claude-sonnet-4-5"}"#).await;
    assert_eq!(
        (m.usage.prompt_tokens, m.usage.completion_tokens),
        (4000, 9000)
    );
    let expected = (4000.0 * 3.0 + 9000.0 * 15.0) / 1e6;
    assert!((m.usage.cost_usd - expected).abs() < 1e-12);
}

#[tokio::test]
async fn an_llm_response_without_readable_usage_is_charged_its_estimate() {
    // A generation request whose response carries no usage (an unknown
    // shape, or a body the broker cannot decode) still cost money.
    let up = serving("application/json", r#"{"result":"opaque"}"#.into()).await;
    let m = meter(up, r#"{"model":"claude-haiku-4-5","max_tokens":200}"#).await;
    assert_eq!(
        m.usage.completion_tokens, 200,
        "charged nothing for an unmetered generation"
    );
    assert!(m.usage.prompt_tokens > 0);
    assert!(m.usage.cost_usd > 0.0);
    assert_eq!(m.event.detail["metering"], "failed");
    assert!(
        m.metrics.contains("qontain_metering_failures_total 1"),
        "{}",
        m.metrics
    );
}

#[tokio::test]
async fn responses_to_non_generation_requests_are_not_charged() {
    let up = serving("application/json", r#"{"data":[{"id":"m"}]}"#.into()).await;
    let m = meter(up, "").await;
    assert_eq!(m.usage.total_tokens(), 0);
    assert_eq!(m.usage.requests, 1);
    assert_eq!(m.event.detail["metering"], "not_llm");
}
