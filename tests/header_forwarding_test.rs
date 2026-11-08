//! Which headers cross the broker: the broker's own token never reaches the
//! upstream, the agent's credentials always do, and hop-by-hop or spoofable
//! headers are dropped in both directions.
use qontain::network::broker::{AgentPolicy, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// An upstream that records the request headers it received and answers
/// with hop-by-hop headers of its own.
async fn recording_upstream(seen: Seen) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = l.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = sock.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                let text = String::from_utf8_lossy(&request).to_string();
                {
                    let mut s = seen.lock().unwrap();
                    for line in text.split("\r\n").skip(1).take_while(|l| !l.is_empty()) {
                        let (k, v) = line.split_once(':').unwrap();
                        s.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                    }
                }
                let response = "HTTP/1.1 200 OK\r\n\
                    content-type: application/json\r\n\
                    connection: close, x-upstream-hop\r\n\
                    x-upstream-hop: secret\r\n\
                    keep-alive: timeout=5\r\n\
                    proxy-authenticate: Basic\r\n\
                    x-request-id: abc\r\n\
                    content-length: 2\r\n\r\n{}";
                let _ = sock.write_all(response.as_bytes()).await;
            });
        }
    });
    a
}

struct Exchange {
    status: u16,
    upstream_saw: Vec<(String, String)>,
    agent_got: reqwest::header::HeaderMap,
}

async fn exchange(auth: Option<&str>, headers: &[(&str, &str)]) -> Exchange {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = recording_upstream(seen.clone()).await;
    let broker = EgressBroker::new_insecure_for_tests(
        UsageStore::with_path(dir.path().join("u.json")).unwrap(),
    )
    .with_auth_token(auth.map(String::from));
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

    let mut req = reqwest::Client::new()
        .post(format!(
            "http://{}/egress/127.0.0.1:{}/v1/messages",
            addr,
            up.port()
        ))
        .body("{}");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let agent_got = resp.headers().clone();
    let _ = resp.bytes().await;
    let upstream_saw = seen.lock().unwrap().clone();
    Exchange {
        status,
        upstream_saw,
        agent_got,
    }
}

fn header<'a>(seen: &'a [(String, String)], name: &str) -> Option<&'a str> {
    seen.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn with_the_dedicated_header_authorization_is_the_agents_own_credential() {
    let x = exchange(
        Some("qontain-secret"),
        &[
            ("x-qontain-token", "qontain-secret"),
            ("authorization", "Bearer sk-openai-key"),
            ("x-api-key", "real-anthropic-key"),
        ],
    )
    .await;
    assert_eq!(x.status, 200);
    assert_eq!(
        header(&x.upstream_saw, "authorization"),
        Some("Bearer sk-openai-key")
    );
    assert_eq!(
        header(&x.upstream_saw, "x-api-key"),
        Some("real-anthropic-key")
    );
    assert_eq!(
        header(&x.upstream_saw, "x-qontain-token"),
        None,
        "broker token leaked"
    );
}

#[tokio::test]
async fn a_broker_token_sent_as_bearer_is_accepted_and_not_forwarded() {
    let x = exchange(
        Some("qontain-secret"),
        &[
            ("authorization", "bearer qontain-secret"),
            ("x-api-key", "real-anthropic-key"),
        ],
    )
    .await;
    assert_eq!(x.status, 200);
    assert_eq!(
        header(&x.upstream_saw, "authorization"),
        None,
        "broker token leaked"
    );
    assert_eq!(
        header(&x.upstream_saw, "x-api-key"),
        Some("real-anthropic-key")
    );
}

#[tokio::test]
async fn an_upstream_credential_is_not_mistaken_for_the_broker_token() {
    let x = exchange(
        Some("qontain-secret"),
        &[("authorization", "Bearer sk-openai-key")],
    )
    .await;
    assert_eq!(x.status, 401);
    assert!(
        x.upstream_saw.is_empty(),
        "an unauthenticated request reached the upstream"
    );
}

#[tokio::test]
async fn with_auth_off_authorization_passes_through() {
    let x = exchange(None, &[("authorization", "Bearer sk-openai-key")]).await;
    assert_eq!(x.status, 200);
    assert_eq!(
        header(&x.upstream_saw, "authorization"),
        Some("Bearer sk-openai-key")
    );
}

#[tokio::test]
async fn hop_by_hop_and_spoofable_headers_are_dropped_both_ways() {
    let x = exchange(
        None,
        &[
            ("connection", "x-agent-hop"),
            ("x-agent-hop", "1"),
            ("te", "trailers"),
            ("proxy-authorization", "Basic c2VjcmV0"),
            ("x-forwarded-for", "10.0.0.1"),
            ("forwarded", "for=10.0.0.1"),
            ("x-real-ip", "10.0.0.1"),
            ("accept-encoding", "gzip"),
            ("x-custom", "kept"),
        ],
    )
    .await;
    assert_eq!(x.status, 200);
    for dropped in [
        "x-agent-hop",
        "te",
        "proxy-authorization",
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
    ] {
        assert_eq!(
            header(&x.upstream_saw, dropped),
            None,
            "{dropped} reached the upstream"
        );
    }
    assert_eq!(header(&x.upstream_saw, "x-custom"), Some("kept"));
    // Responses are requested unencoded so the broker can meter them.
    assert_eq!(header(&x.upstream_saw, "accept-encoding"), Some("identity"));

    for dropped in ["x-upstream-hop", "keep-alive", "proxy-authenticate"] {
        assert!(
            !x.agent_got.contains_key(dropped),
            "{dropped} reached the agent"
        );
    }
    assert_eq!(x.agent_got["x-request-id"], "abc");
    assert_eq!(x.agent_got["content-type"], "application/json");
}
