//! Egress policy end to end: exact, wildcard and structured outbound
//! entries.

use qontain::network::broker::{AgentPolicy, EgressBroker, connect_allowed};
use qontain::spec::broker::BrokerConfig;
use qontain::spec::outbound::{OutboundEntry, split};
use qontain::state::events::{EventKind, EventLog};
use qontain::state::usage::UsageStore;
use std::net::SocketAddr;
use std::sync::Arc;

async fn upstream() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().fallback(|| async { "ok" });
        axum::serve(l, app).await.unwrap();
    });
    a
}

struct Broker {
    url: String,
    events: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

async fn broker(outbound: &[OutboundEntry]) -> Broker {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("run.jsonl");
    let broker =
        EgressBroker::new_insecure_for_tests(UsageStore::with_path(dir.path().join("u")).unwrap());
    broker
        .attach_event_log(Arc::new(
            EventLog::create_at("run", events.clone()).unwrap(),
        ))
        .await;
    let (allowed_hosts, outbound_rules) = split(outbound);
    broker
        .try_register(AgentPolicy {
            agent_name: "a".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts,
            outbound_rules,
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::spawn(bound.serve());
    Broker {
        url: format!("http://{addr}/egress"),
        events,
        _dir: dir,
    }
}

fn denial_reasons(path: &std::path::Path) -> Vec<String> {
    EventLog::read_at(&path.to_path_buf())
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == EventKind::EgressDenied)
        .map(|e| e.detail["reason"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[tokio::test]
async fn structured_entries_restrict_methods_and_paths() {
    let up = upstream().await;
    let outbound: Vec<OutboundEntry> = serde_yaml::from_str(&format!(
        "[{{host: \"=127.0.0.1:{}\", methods: [GET], paths: [/repos/]}}]",
        up.port()
    ))
    .unwrap();
    let b = broker(&outbound).await;
    let client = reqwest::Client::new();
    let target = format!("{}/127.0.0.1:{}", b.url, up.port());
    let status = |r: reqwest::Response| r.status().as_u16();

    assert_eq!(
        status(
            client
                .get(format!("{target}/repos/o/r"))
                .send()
                .await
                .unwrap()
        ),
        200
    );
    assert_eq!(
        status(
            client
                .post(format!("{target}/repos/o/r"))
                .send()
                .await
                .unwrap()
        ),
        403
    );
    assert_eq!(
        status(client.get(format!("{target}/admin")).send().await.unwrap()),
        403
    );
    assert_eq!(
        status(
            client
                .get(format!("{target}/repos/%2e%2e/admin"))
                .send()
                .await
                .unwrap()
        ),
        403,
        "an encoded dot segment cannot climb out of the prefix"
    );
    assert_eq!(
        status(
            client
                .get(format!("{}/localhost:{}/repos/x", b.url, up.port()))
                .send()
                .await
                .unwrap()
        ),
        403
    );
    assert_eq!(
        denial_reasons(&b.events),
        [
            "outside_outbound_rules",
            "outside_outbound_rules",
            "outside_outbound_rules",
            "not_in_allowlist"
        ]
    );
}

#[tokio::test]
async fn an_exact_entry_does_not_open_subdomains() {
    let up = upstream().await;
    let b = broker(&[format!("=127.0.0.1:{}", up.port()).into()]).await;
    let client = reqwest::Client::new();
    let ok = client
        .get(format!("{}/127.0.0.1:{}/x", b.url, up.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let sub = client
        .get(format!("{}/a.127.0.0.1:{}/x", b.url, up.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(sub.status(), 403);
}

#[test]
fn the_broker_config_takes_every_entry_form_and_refuses_bad_ones() {
    let config = BrokerConfig::parse(
        "agents:\n  - name: a\n    source_ips: [127.0.0.1]\n    outbound:\n      - api.anthropic.com\n      - =api.openai.com\n      - \"*.example.org\"\n      - {host: api.github.com, methods: [GET], paths: [/repos/]}\n    credentials:\n      api.github.com: {header: authorization, scheme: Bearer, from_env: GH}\n",
    )
    .unwrap();
    let (hosts, rules) = split(&config.agents[0].outbound);
    let policy = AgentPolicy {
        allowed_hosts: hosts,
        outbound_rules: rules,
        ..Default::default()
    };
    assert!(connect_allowed(&policy, "api.anthropic.com", 443));
    assert!(connect_allowed(&policy, "a.example.org", 443));
    assert!(!connect_allowed(&policy, "example.org", 443));
    assert!(!connect_allowed(&policy, "x.api.openai.com", 443));
    assert!(
        !connect_allowed(&policy, "api.github.com", 443),
        "a tunnel would bypass the method and path rules"
    );

    for (entry, needle) in [
        ("{host: a.com, method: [GET]}", "unknown field `method`"),
        ("{host: a.com, paths: [/a/../b]}", "plain segments"),
        ("\"bad host\"", "not a host name"),
    ] {
        let err = BrokerConfig::parse(&format!(
            "agents:\n  - name: a\n    source_ips: [127.0.0.1]\n    outbound: [{entry}]\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains(needle), "{entry}: {err}");
    }
}
