//! Which headers cross the broker (src/network/broker/headers.rs): the
//! broker's own token never reaches the upstream, the agent's credentials
//! do, and hop-by-hop or spoofable headers are dropped in both directions.

mod common {
    pub mod network;
}

use common::network::{AGENT, LOOPBACK_ANY_PORT, RunningBroker, loopback_policy, upstream_host};
use rstest::rstest;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BROKER_TOKEN: &str = "qontain-secret";
const OPENAI_KEY: &str = "Bearer sk-openai-key";
const ANTHROPIC_KEY: &str = "real-anthropic-key";

/// What the upstream answers: hop-by-hop headers, one the `Connection`
/// header names, and end-to-end headers. Written raw because an HTTP
/// server library would drop the hop-by-hop ones itself.
const UPSTREAM_RESPONSE: &str = "HTTP/1.1 200 OK\r\n\
    content-type: application/json\r\n\
    connection: close, x-upstream-hop\r\n\
    x-upstream-hop: secret\r\n\
    keep-alive: timeout=5\r\n\
    proxy-authenticate: Basic\r\n\
    x-request-id: abc\r\n\
    content-length: 2\r\n\r\n{}";

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// An upstream that records the request headers it receives, lowercased,
/// and answers with [`UPSTREAM_RESPONSE`].
async fn recording_upstream(seen: Seen) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(LOOPBACK_ANY_PORT)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = socket.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                let text = String::from_utf8_lossy(&request).into_owned();
                seen.lock().unwrap().extend(
                    text.split("\r\n")
                        .skip(1)
                        .take_while(|line| !line.is_empty())
                        .map(|line| {
                            let (name, value) = line.split_once(':').unwrap();
                            (name.trim().to_ascii_lowercase(), value.trim().to_string())
                        }),
                );
                let _ = socket.write_all(UPSTREAM_RESPONSE.as_bytes()).await;
            });
        }
    });
    addr
}

struct Exchange {
    status: u16,
    upstream_saw: Vec<(String, String)>,
    agent_got: reqwest::header::HeaderMap,
}

impl Exchange {
    fn upstream_header(&self, name: &str) -> Option<&str> {
        self.upstream_saw
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Send one egress request with `headers` through a broker requiring
/// `token`.
async fn exchange(token: Option<&str>, headers: &[(&str, &str)]) -> Exchange {
    let seen: Seen = Arc::default();
    let upstream = recording_upstream(seen.clone()).await;
    let token = token.map(String::from);
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[upstream_host(upstream)])],
        |b| b.with_auth_token(token),
    )
    .await;
    let mut request = reqwest::Client::new()
        .post(broker.egress_url(&upstream_host(upstream), "v1/messages"))
        .body("{}");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let agent_got = response.headers().clone();
    let _ = response.bytes().await;
    let upstream_saw = seen.lock().unwrap().clone();
    Exchange {
        status,
        upstream_saw,
        agent_got,
    }
}

#[rstest]
#[case::broker_token_in_its_own_header(
    Some(BROKER_TOKEN),
    &[("x-qontain-token", BROKER_TOKEN), ("authorization", OPENAI_KEY), ("x-api-key", ANTHROPIC_KEY)],
    Some(OPENAI_KEY),
)]
#[case::broker_token_as_bearer(
    Some(BROKER_TOKEN),
    &[("authorization", "bearer qontain-secret"), ("x-api-key", ANTHROPIC_KEY)],
    None,
)]
#[case::auth_off(None, &[("authorization", OPENAI_KEY), ("x-api-key", ANTHROPIC_KEY)], Some(OPENAI_KEY))]
#[tokio::test]
async fn the_agents_credentials_reach_the_upstream_and_the_broker_token_never_does(
    #[case] token: Option<&str>,
    #[case] sent: &[(&str, &str)],
    #[case] authorization: Option<&str>,
) {
    let x = exchange(token, sent).await;

    assert_eq!(x.status, 200);
    assert_eq!(x.upstream_header("authorization"), authorization);
    assert_eq!(x.upstream_header("x-api-key"), Some(ANTHROPIC_KEY));
    assert_eq!(
        x.upstream_header("x-qontain-token"),
        None,
        "broker token leaked"
    );
    assert!(
        x.upstream_saw
            .iter()
            .all(|(_, v)| !v.contains(BROKER_TOKEN)),
        "broker token leaked: {:?}",
        x.upstream_saw
    );
}

#[tokio::test]
async fn an_upstream_credential_is_not_mistaken_for_the_broker_token() {
    let x = exchange(Some(BROKER_TOKEN), &[("authorization", OPENAI_KEY)]).await;

    assert_eq!(x.status, 401);
    assert!(
        x.upstream_saw.is_empty(),
        "an unauthenticated request reached the upstream"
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
            x.upstream_header(dropped),
            None,
            "{dropped} reached the upstream"
        );
    }
    assert_eq!(x.upstream_header("x-custom"), Some("kept"));
    // Responses are requested unencoded so the broker can meter them.
    assert_eq!(x.upstream_header("accept-encoding"), Some("identity"));
    for dropped in ["x-upstream-hop", "keep-alive", "proxy-authenticate"] {
        assert!(
            !x.agent_got.contains_key(dropped),
            "{dropped} reached the agent"
        );
    }
    assert_eq!(x.agent_got["x-request-id"], "abc");
    assert_eq!(x.agent_got["content-type"], "application/json");
}
