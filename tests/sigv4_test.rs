//! A broker-held SigV4 credential: the agent's signature is dropped and
//! the request the broker sends is signed, so the upstream can verify it.

use axum::http::HeaderMap;
use qontain::network::broker::sigv4::{AwsKeys, Scope, sign};
use qontain::network::broker::{AgentPolicy, Credential, EgressBroker};
use qontain::spec::credentials::{CredentialMap, resolve_credentials};
use qontain::state::events::{EventKind, EventLog};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Seen {
    method: String,
    path_and_query: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

async fn recording_upstream(seen: Arc<Mutex<Seen>>) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().fallback(
            move |method: axum::http::Method,
                  uri: axum::http::Uri,
                  headers: HeaderMap,
                  body: axum::body::Bytes| {
                let seen = seen.clone();
                async move {
                    *seen.lock().unwrap() = Seen {
                        method: method.to_string(),
                        path_and_query: uri.path_and_query().unwrap().to_string(),
                        headers,
                        body: body.to_vec(),
                    };
                    // Reflects the token, as an echo service would.
                    "echo AKIDBROKER and session-token-xyz"
                }
            },
        );
        axum::serve(l, app).await.unwrap();
    });
    a
}

#[tokio::test]
async fn the_broker_re_signs_what_it_sends_and_drops_the_agents_signature() {
    // SAFETY: the variable names are unique to this test.
    unsafe {
        std::env::set_var("QONTAIN_SIGV4_IT_ID", "AKIDBROKER");
        std::env::set_var("QONTAIN_SIGV4_IT_SECRET", "broker-secret-key");
        std::env::set_var("QONTAIN_SIGV4_IT_TOKEN", "session-token-xyz");
    }
    let credentials: CredentialMap = serde_yaml::from_str(
        "127.0.0.1: {sigv4: {service: bedrock, region: us-east-1, from_env: {access_key_id: QONTAIN_SIGV4_IT_ID, secret_access_key: QONTAIN_SIGV4_IT_SECRET, session_token: QONTAIN_SIGV4_IT_TOKEN}}}",
    )
    .unwrap();
    let credential =
        Credential::from_resolved(&resolve_credentials(&credentials).unwrap()[0]).unwrap();
    assert!(!format!("{credential:?}").contains("broker-secret-key"));

    let seen = Arc::new(Mutex::new(Seen::default()));
    let up = recording_upstream(seen.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("run.jsonl");
    let broker =
        EgressBroker::new_insecure_for_tests(UsageStore::with_path(dir.path().join("u")).unwrap());
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("run", events.clone()).unwrap(),
        ))
        .await;
    broker
        .try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![format!("127.0.0.1:{}", up.port())],
            credentials: vec![credential],
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(bound.serve());

    let body = br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#;
    let response = reqwest::Client::new()
        .post(format!(
            "http://{addr}/egress/127.0.0.1:{}/model/anthropic.claude-3-haiku-20240307-v1%3A0/converse?b=2&X-Amz-Signature=agent&a=1",
            up.port()
        ))
        .header("authorization", "AWS4-HMAC-SHA256 Credential=AGENTKEY/x, Signature=agent")
        .header("x-amz-date", "20000101T000000Z")
        .header("x-amz-security-token", "agent-token")
        .header("x-amz-content-sha256", "agent")
        .header("x-amzn-bedrock-trace", "ENABLED")
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();

    let seen = seen.lock().unwrap().clone();
    let h = &seen.headers;
    assert_eq!(
        h["x-amzn-bedrock-trace"], "ENABLED",
        "non-auth headers pass"
    );
    assert_eq!(h["x-amz-security-token"], "session-token-xyz");
    assert!(h.get("x-amz-content-sha256").is_none());
    assert!(!seen.path_and_query.contains("X-Amz-Signature"));
    let auth = h["authorization"].to_str().unwrap();
    assert!(
        auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDBROKER/")
            && auth.contains("/us-east-1/bedrock/aws4_request")
            && auth.contains("SignedHeaders=host;x-amz-date;x-amz-security-token,"),
        "{auth}"
    );
    assert_eq!(seen.body, body);

    // Recompute the signature for exactly what arrived.
    let date = h["x-amz-date"].to_str().unwrap();
    assert_ne!(date, "20000101T000000Z");
    let url = reqwest::Url::parse(&format!(
        "http://127.0.0.1:{}{}",
        up.port(),
        seen.path_and_query
    ))
    .unwrap();
    let keys = AwsKeys {
        access_key_id: "AKIDBROKER".into(),
        secret_access_key: "broker-secret-key".into(),
        session_token: Some("session-token-xyz".into()),
    };
    let secs = parse_amz_date(date);
    let mut expected = HeaderMap::new();
    sign(
        &keys,
        &Scope {
            region: "us-east-1",
            service: "bedrock",
            time: secs,
        },
        &seen.method,
        &url,
        &mut expected,
        &seen.body,
    );
    assert_eq!(expected["authorization"], h["authorization"]);

    let recorded = EventLog::read_at(&events)
        .unwrap()
        .into_iter()
        .find(|e| e.kind == EventKind::Egress)
        .unwrap();
    assert_eq!(recorded.detail["credential_injected"], true);
    let body = recorded.detail["response_body"].as_str().unwrap();
    assert!(
        !body.contains("AKIDBROKER") && !body.contains("session-token-xyz"),
        "{body}"
    );
}

/// Seconds since the epoch of a `YYYYMMDDTHHMMSSZ` timestamp.
fn parse_amz_date(s: &str) -> u64 {
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().unwrap();
    let (y, m, d) = (n(0..4), n(4..6), n(6..8));
    // days_from_civil, from Howard Hinnant's date algorithms.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + n(9..11) * 3600 + n(11..13) * 60 + n(13..15)) as u64
}
