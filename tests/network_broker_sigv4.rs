//! A broker-held SigV4 credential: the agent's signature and AWS headers
//! are dropped and the request the broker sends is signed, so the upstream
//! can verify exactly what arrived.

mod common {
    pub mod network;
    pub mod upstreams;
}

use common::network::{AGENT, LOOPBACK_IP, RunningBroker, loopback_policy, upstream_host};
use common::upstreams::{RecordingUpstream, Reply};
use qontain::network::broker::Credential;
use qontain::network::broker::sigv4::{AwsKeys, Scope, sign};
use qontain::spec::credentials::{CredentialMap, resolve_credentials};
use qontain::state::events::EventKind;

const ACCESS_KEY_ID: &str = "AKIDBROKER";
const SECRET_ACCESS_KEY: &str = "broker-secret-key";
const SESSION_TOKEN: &str = "session-token-xyz";
const REGION: &str = "us-east-1";
const SERVICE: &str = "bedrock";
const AGENT_DATE: &str = "20000101T000000Z";

#[tokio::test]
async fn the_broker_re_signs_what_it_sends_and_drops_the_agents_signature() {
    // SAFETY: the variable names are unique to this test.
    unsafe {
        std::env::set_var("QONTAIN_SIGV4_IT_ID", ACCESS_KEY_ID);
        std::env::set_var("QONTAIN_SIGV4_IT_SECRET", SECRET_ACCESS_KEY);
        std::env::set_var("QONTAIN_SIGV4_IT_TOKEN", SESSION_TOKEN);
    }
    let credentials: CredentialMap = serde_yaml::from_str(&format!(
        "{LOOPBACK_IP}: {{sigv4: {{service: {SERVICE}, region: {REGION}, from_env: {{access_key_id: QONTAIN_SIGV4_IT_ID, secret_access_key: QONTAIN_SIGV4_IT_SECRET, session_token: QONTAIN_SIGV4_IT_TOKEN}}}}}}",
    ))
    .unwrap();
    let credential =
        Credential::from_resolved(&resolve_credentials(&credentials).unwrap()[0]).unwrap();
    assert!(!format!("{credential:?}").contains(SECRET_ACCESS_KEY));

    // Echoes the broker's key id and token, as an echo service would.
    let upstream = RecordingUpstream::start(Reply::new(
        "text/plain",
        format!("echo {ACCESS_KEY_ID} and {SESSION_TOKEN}"),
    ))
    .await;
    let host = upstream_host(upstream.addr);
    let mut policy = loopback_policy(AGENT, std::slice::from_ref(&host));
    policy.credentials = vec![credential];
    let broker = RunningBroker::start(vec![policy], |b| b).await;

    let body = br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#;
    let response = reqwest::Client::new()
        .post(broker.egress_url(
            &host,
            "model/anthropic.claude-3-haiku-20240307-v1%3A0/converse?b=2&X-Amz-Signature=agent&a=1",
        ))
        .header(
            "authorization",
            "AWS4-HMAC-SHA256 Credential=AGENTKEY/x, Signature=agent",
        )
        .header("x-amz-date", AGENT_DATE)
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

    let received = upstream.received();
    assert_eq!(received.len(), 1);
    let seen = &received[0];
    let h = &seen.headers;
    assert_eq!(
        h["x-amzn-bedrock-trace"], "ENABLED",
        "non-auth headers pass"
    );
    assert_eq!(h["x-amz-security-token"], SESSION_TOKEN);
    assert!(h.get("x-amz-content-sha256").is_none());
    assert!(!seen.target.contains("X-Amz-Signature"), "{}", seen.target);
    assert!(
        !format!("{h:?}").contains("AGENTKEY") && !format!("{h:?}").contains("agent-token"),
        "an agent credential reached the upstream: {h:?}"
    );
    let auth = h["authorization"].to_str().unwrap();
    assert!(
        auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={ACCESS_KEY_ID}/"))
            && auth.contains(&format!("/{REGION}/{SERVICE}/aws4_request"))
            && auth.contains("SignedHeaders=host;x-amz-date;x-amz-security-token,"),
        "{auth}"
    );
    assert_eq!(seen.body.as_ref(), body);

    let date = h["x-amz-date"].to_str().unwrap();
    assert_ne!(date, AGENT_DATE);
    let url = reqwest::Url::parse(&format!("http://{host}{}", seen.target)).unwrap();
    let keys = AwsKeys {
        access_key_id: ACCESS_KEY_ID.into(),
        secret_access_key: SECRET_ACCESS_KEY.into(),
        session_token: Some(SESSION_TOKEN.into()),
    };
    let mut expected = axum::http::HeaderMap::new();
    sign(
        &keys,
        &Scope {
            region: REGION,
            service: SERVICE,
            time: parse_amz_date(date),
        },
        &seen.method,
        &url,
        &mut expected,
        &seen.body,
    );
    assert_eq!(expected["authorization"], h["authorization"]);

    let recorded = broker
        .events()
        .into_iter()
        .find(|e| e.kind == EventKind::Egress)
        .unwrap();
    assert_eq!(recorded.detail["credential_injected"], true);
    let recorded_body = recorded.detail["response_body"].as_str().unwrap();
    assert!(
        !recorded_body.contains(ACCESS_KEY_ID) && !recorded_body.contains(SESSION_TOKEN),
        "{recorded_body}"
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
