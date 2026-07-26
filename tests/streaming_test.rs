//! Regression: the broker must STREAM SSE responses to the agent as
//! chunks arrive, not buffer the whole body (which broke stream:true —
//! the primary LLM usage). Also verifies usage is metered from the stream
//! tail after completion.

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
        .register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: None,
            tools_allowed: vec![],
        })
        .await;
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
        .register(AgentPolicy {
            agent_name: "s".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            budget: None,
            tools_allowed: vec![],
        })
        .await;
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

    // Give the meter task a moment to record after stream end.
    tokio::time::sleep(Duration::from_millis(200)).await;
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
