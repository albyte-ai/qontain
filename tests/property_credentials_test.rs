//! For generated header sets and query strings sent through a live broker
//! to a host it holds a credential for, the upstream sees the operator's
//! credential and nothing the agent could authenticate with: none of the
//! agent credential headers, no `key`/`api_key`/`api-key` query parameter,
//! and no attacker value anywhere. Unrelated headers and parameters still
//! pass.
//!
//! PROPTEST_CASES raises the number of cases (the nightly workflow does).

use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use qontain::network::broker::{AgentPolicy, Credential, EgressBroker};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

/// The headers and query parameters an agent authenticates with, as
/// documented in src/network/broker/headers.rs.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "proxy-authorization",
];
const CREDENTIAL_PARAMS: &[&str] = &["key", "api_key", "api-key"];

const HOST: &str = "llm.example.test";
const OPERATOR: &str = "sk-operator-0000";

#[derive(Debug, Clone)]
struct Case {
    /// The header the operator's credential goes in.
    credential_header: String,
    /// (name, value): agent credentials, carrying "attacker-<n>" values,
    /// and unrelated `x-test-*` headers.
    headers: Vec<(String, String)>,
    params: Vec<(String, String)>,
}

fn random_case(name: String) -> impl Strategy<Value = String> {
    prop::collection::vec(any::<bool>(), name.len()).prop_map(move |upper| {
        name.chars()
            .zip(upper)
            .map(|(c, u)| if u { c.to_ascii_uppercase() } else { c })
            .collect()
    })
}

fn case() -> impl Strategy<Value = Case> {
    let credential_header = prop_oneof![
        Just("x-api-key".to_string()),
        Just("authorization".to_string()),
        Just("x-goog-api-key".to_string()),
        Just("api-key".to_string()),
        Just("x-custom-key".to_string()),
    ];
    credential_header.prop_flat_map(|credential_header| {
        let mut names: Vec<String> = CREDENTIAL_HEADERS.iter().map(|h| h.to_string()).collect();
        names.push(credential_header.clone());
        let agent_header = prop::sample::select(names).prop_flat_map(random_case);
        let header = prop_oneof![
            3 => (agent_header, 0u32..1000).prop_map(|(n, i)| (n, format!("Bearer attacker-{i}"))),
            2 => ("x-test-[a-z]{1,8}", "[a-zA-Z0-9 ]{0,16}"),
        ];
        let param = prop_oneof![
            3 => (prop::sample::select(CREDENTIAL_PARAMS).prop_flat_map(|n| random_case(n.to_string())), 0u32..1000)
                .prop_map(|(n, i)| (n, format!("attacker-{i}"))),
            2 => ("p[a-z]{0,6}", "[a-z0-9]{0,8}"),
        ];
        (
            prop::collection::vec(header, 0..8),
            prop::collection::vec(param, 0..6),
        )
            .prop_map(move |(headers, params)| Case {
                credential_header: credential_header.clone(),
                headers,
                params,
            })
    })
}

type Seen = Arc<Mutex<Option<(Vec<(String, String)>, Option<String>)>>>;

async fn recording_upstream(seen: Seen) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(
        move |headers: axum::http::HeaderMap, uri: axum::http::Uri| {
            let seen = seen.clone();
            async move {
                let headers = headers
                    .iter()
                    .map(|(n, v)| {
                        (
                            n.as_str().to_string(),
                            String::from_utf8_lossy(v.as_bytes()).into_owned(),
                        )
                    })
                    .collect();
                *seen.lock().unwrap() = Some((headers, uri.query().map(str::to_string)));
                "{}"
            }
        },
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

#[test]
fn no_agent_credential_reaches_an_upstream_the_broker_holds_one_for() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let seen: Seen = Arc::default();
    let upstream = rt.block_on(recording_upstream(seen.clone()));
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(128);
    let mut runner = TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&case(), |case| {
            rt.block_on(async {
                let dir = tempfile::tempdir().unwrap();
                let broker = EgressBroker::new_insecure_for_tests(
                    UsageStore::with_path(dir.path().join("usage.json")).unwrap(),
                )
                .with_test_resolution(HOST, upstream);
                let credential_value = if case.credential_header == "authorization" {
                    format!("Bearer {OPERATOR}")
                } else {
                    OPERATOR.to_string()
                };
                broker
                    .try_register(AgentPolicy {
                        agent_name: "agent".into(),
                        source_ips: vec!["127.0.0.1".into()],
                        allowed_hosts: vec![format!("{HOST}:{}", upstream.port())],
                        credentials: vec![
                            Credential::new(HOST, &case.credential_header, &credential_value)
                                .unwrap(),
                        ],
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                let (addr, bound) = broker
                    .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                    .await
                    .unwrap();
                let server = tokio::spawn(async move {
                    let _ = bound.serve().await;
                });

                let query: Vec<String> = case
                    .params
                    .iter()
                    .map(|(n, v)| format!("{n}={v}"))
                    .collect();
                let mut url = format!("http://{addr}/egress/{HOST}:{}/v1/x", upstream.port());
                if !query.is_empty() {
                    url = format!("{url}?{}", query.join("&"));
                }
                let mut request = reqwest::Client::new().post(&url).body("{}");
                for (name, value) in &case.headers {
                    request = request.header(name.as_str(), value.as_str());
                }
                *seen.lock().unwrap() = None;
                let status = request.send().await.unwrap().status();
                server.abort();
                prop_assert_eq!(status.as_u16(), 200);

                let (headers, query) = seen.lock().unwrap().take().expect("upstream reached");
                for (name, value) in &headers {
                    prop_assert!(
                        !value.contains("attacker"),
                        "{name}: {value} reached upstream"
                    );
                    if CREDENTIAL_HEADERS.contains(&name.as_str())
                        || *name == case.credential_header
                    {
                        prop_assert_eq!(name, &case.credential_header);
                        prop_assert_eq!(value, &credential_value);
                    }
                }
                prop_assert_eq!(
                    headers
                        .iter()
                        .filter(|(n, _)| *n == case.credential_header)
                        .count(),
                    1
                );
                for (name, value) in case
                    .headers
                    .iter()
                    .filter(|(n, _)| n.starts_with("x-test-"))
                {
                    prop_assert!(
                        headers.iter().any(|(n, v)| n == name && v == value.trim()),
                        "{name} was dropped"
                    );
                }
                let sent: Vec<(String, String)> = query
                    .as_deref()
                    .unwrap_or_default()
                    .split('&')
                    .filter(|p| !p.is_empty())
                    .map(|p| {
                        let (n, v) = p.split_once('=').unwrap_or((p, ""));
                        (n.to_string(), v.to_string())
                    })
                    .collect();
                for (name, value) in &sent {
                    prop_assert!(
                        !CREDENTIAL_PARAMS
                            .iter()
                            .any(|p| name.eq_ignore_ascii_case(p)),
                        "query parameter {name} reached upstream"
                    );
                    prop_assert!(!value.contains("attacker"));
                }
                let kept: Vec<&(String, String)> = case
                    .params
                    .iter()
                    .filter(|(n, _)| !CREDENTIAL_PARAMS.iter().any(|p| n.eq_ignore_ascii_case(p)))
                    .collect();
                prop_assert_eq!(sent.len(), kept.len());
                Ok(())
            })
        })
        .unwrap();
}
