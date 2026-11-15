//! Egress host names and allowlist matching (src/network/broker/host.rs):
//! through a running broker, and as properties of `egress_host` and
//! `host_allowed` over generated hosts.

mod common {
    pub mod generated_hosts;
    pub mod network;
    pub mod upstreams;
}

use common::generated_hosts::{config, label, name, port, raw_host};
use common::network::{AGENT, RunningBroker, loopback_policy, upstream_host};
use common::upstreams::{RecordingUpstream, Reply};
use proptest::prelude::*;
use qontain::network::broker::{AgentPolicy, connect_allowed, egress_host, host_allowed};
use qontain::spec::broker::BrokerConfig;
use qontain::spec::outbound::{OutboundEntry, split};
use qontain::state::events::{EventKind, Outcome};
use rstest::rstest;

const PROVIDER_DOMAIN: &str = "anthropic.com";
/// A name the test broker resolves to the local upstream.
const UPSTREAM_NAME: &str = "upstream.test";
/// The only port a bare host entry allows tunnels to.
const TLS_PORT: u16 = 443;

fn ok_reply() -> Reply {
    Reply::new("text/plain", "ok")
}

#[rstest]
#[case::lookalike_prefix("evil-anthropic.com")]
#[case::entry_as_a_subdomain_of_another_domain("anthropic.com.evil.com")]
#[case::dot_removed("anthropiccom")]
#[case::parent_domain("com")]
#[case::unrelated("evil.example.com")]
#[tokio::test]
async fn hosts_outside_the_allowlist_are_refused_and_recorded(#[case] host: &str) {
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[PROVIDER_DOMAIN.into()])],
        |b| b,
    )
    .await;

    let response = reqwest::Client::new()
        .post(broker.egress_url(host, "v1/messages"))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 403);
    assert!(response.text().await.unwrap().contains("allowlist"));
    let events = broker.events();
    assert_eq!(events.len(), 1, "the denial and nothing else is recorded");
    let denied = &events[0];
    assert_eq!(denied.kind, EventKind::EgressDenied);
    assert_eq!(denied.outcome(), Some(Outcome::DeniedNotInAllowlist));
    assert_eq!(denied.agent, AGENT);
    assert_eq!(denied.detail["reason"], "not_in_allowlist");
    assert_eq!(denied.detail["host"], host);
}

#[rstest]
#[case::the_entry_itself("anthropic.com", true)]
#[case::subdomain("api.anthropic.com", true)]
#[case::nested_subdomain("eu.api.anthropic.com", true)]
#[case::lookalike_prefix("evil-anthropic.com", false)]
#[case::entry_as_a_subdomain_of_another_domain("anthropic.com.evil.com", false)]
#[case::parent_domain("com", false)]
fn an_entry_allows_its_subdomains_only_on_a_label_boundary(
    #[case] host: &str,
    #[case] allowed: bool,
) {
    assert_eq!(host_allowed(&[PROVIDER_DOMAIN.into()], host), allowed);
}

#[rstest]
#[case::slash("%2F")]
#[case::fragment("%23")]
#[case::query("%3F")]
#[case::backslash("%5C")]
#[case::userinfo("%40")]
#[tokio::test]
async fn encoded_delimiters_in_the_host_cannot_smuggle_another_host_past_the_allowlist(
    #[case] smuggled: &str,
) {
    let upstream = RecordingUpstream::start(ok_reply()).await;
    let broker = RunningBroker::start(
        vec![loopback_policy(AGENT, &[PROVIDER_DOMAIN.into()])],
        |b| b,
    )
    .await;
    let host = format!(
        "{}{smuggled}x.{PROVIDER_DOMAIN}",
        upstream_host(upstream.addr)
    );

    let response = reqwest::Client::new()
        .post(broker.egress_url(&host, "steal"))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 403);
    assert_eq!(
        upstream.hits(),
        0,
        "a smuggled request reached the upstream"
    );
}

#[rstest]
#[case::trailing_dot_on_an_ip("127.0.0.1.")]
#[case::upper_case("UPSTREAM.Test")]
#[case::upper_case_and_trailing_dot("UPSTREAM.TEST.")]
#[tokio::test]
async fn hosts_match_the_allowlist_case_insensitively_and_ignore_a_trailing_dot(
    #[case] written: &str,
) {
    let upstream = RecordingUpstream::start(ok_reply()).await;
    let port = upstream.addr.port();
    let broker = RunningBroker::start(
        vec![loopback_policy(
            AGENT,
            &[
                upstream_host(upstream.addr),
                format!("{UPSTREAM_NAME}:{port}"),
            ],
        )],
        |b| b.with_test_resolution(UPSTREAM_NAME, upstream.addr),
    )
    .await;

    let response = reqwest::Client::new()
        .get(broker.egress_url(&format!("{written}:{port}"), "x"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(upstream.hits(), 1);
}

/// A broker for [`AGENT`] whose outbound entries are `entries`.
async fn broker_with_outbound(entries: &[OutboundEntry]) -> RunningBroker {
    let (allowed_hosts, outbound_rules) = split(entries);
    let policy = AgentPolicy {
        allowed_hosts,
        outbound_rules,
        ..loopback_policy(AGENT, &[])
    };
    RunningBroker::start(vec![policy], |b| b).await
}

fn denial_reasons(broker: &RunningBroker) -> Vec<String> {
    broker
        .events()
        .into_iter()
        .filter(|e| e.kind == EventKind::EgressDenied)
        .map(|e| e.detail["reason"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[rstest]
#[case::allowed_method_under_an_allowed_prefix("GET", "127.0.0.1", "repos/o/r", None)]
#[case::method_not_listed("POST", "127.0.0.1", "repos/o/r", Some("outside_outbound_rules"))]
#[case::path_outside_the_prefixes("GET", "127.0.0.1", "admin", Some("outside_outbound_rules"))]
#[case::encoded_dot_segment_climbing_out_of_the_prefix(
    "GET",
    "127.0.0.1",
    "repos/%2e%2e/admin",
    Some("outside_outbound_rules")
)]
#[case::another_host("GET", "localhost", "repos/x", Some("not_in_allowlist"))]
#[tokio::test]
async fn a_structured_entry_admits_only_its_methods_and_path_prefixes(
    #[case] method: &str,
    #[case] host: &str,
    #[case] path: &str,
    #[case] refused_as: Option<&str>,
) {
    let upstream = RecordingUpstream::start(ok_reply()).await;
    let port = upstream.addr.port();
    let entries: Vec<OutboundEntry> = serde_yaml::from_str(&format!(
        "[{{host: \"=127.0.0.1:{port}\", methods: [GET], paths: [/repos/]}}]"
    ))
    .unwrap();
    let broker = broker_with_outbound(&entries).await;

    let response = reqwest::Client::new()
        .request(
            method.parse().unwrap(),
            broker.egress_url(&format!("{host}:{port}"), path),
        )
        .send()
        .await
        .unwrap();

    match refused_as {
        None => {
            assert_eq!(response.status(), 200);
            let received = upstream.received();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].target, format!("/{path}"));
            assert!(denial_reasons(&broker).is_empty());
        }
        Some(reason) => {
            assert_eq!(response.status(), 403);
            assert_eq!(upstream.hits(), 0, "a refused request reached the upstream");
            assert_eq!(denial_reasons(&broker), [reason]);
        }
    }
}

#[rstest]
#[case::the_host_itself("", true)]
#[case::a_subdomain("a.", false)]
#[tokio::test]
async fn an_exact_entry_allows_its_host_but_not_its_subdomains(
    #[case] prefix: &str,
    #[case] allowed: bool,
) {
    let upstream = RecordingUpstream::start(ok_reply()).await;
    let exact = upstream_host(upstream.addr);
    let broker = broker_with_outbound(&[format!("={exact}").into()]).await;

    let response = reqwest::Client::new()
        .get(broker.egress_url(&format!("{prefix}{exact}"), "x"))
        .send()
        .await
        .unwrap();

    if allowed {
        assert_eq!(response.status(), 200);
        assert_eq!(upstream.hits(), 1);
    } else {
        assert_eq!(response.status(), 403);
        assert_eq!(upstream.hits(), 0, "a subdomain reached the upstream");
        assert_eq!(denial_reasons(&broker), ["not_in_allowlist"]);
    }
}

/// A broker config using every outbound entry form.
const EVERY_ENTRY_FORM: &str = r#"agents:
  - name: a
    source_ips: [127.0.0.1]
    outbound:
      - api.anthropic.com
      - =api.openai.com
      - "*.example.org"
      - {host: api.github.com, methods: [GET], paths: [/repos/]}
    credentials:
      api.github.com: {header: authorization, scheme: Bearer, from_env: GH}
"#;

#[rstest]
#[case::bare_entry("api.anthropic.com", true)]
#[case::wildcard_subdomain("a.example.org", true)]
#[case::wildcard_parent("example.org", false)]
#[case::subdomain_of_an_exact_entry("x.api.openai.com", false)]
#[case::structured_entry_whose_rules_a_tunnel_would_bypass("api.github.com", false)]
fn each_broker_config_entry_form_decides_which_hosts_may_be_tunnelled(
    #[case] host: &str,
    #[case] allowed: bool,
) {
    let config = BrokerConfig::parse(EVERY_ENTRY_FORM).unwrap();
    let (allowed_hosts, outbound_rules) = split(&config.agents[0].outbound);
    let policy = AgentPolicy {
        allowed_hosts,
        outbound_rules,
        ..Default::default()
    };

    assert_eq!(connect_allowed(&policy, host, TLS_PORT), allowed);
}

#[rstest]
#[case::unknown_field("{host: a.com, method: [GET]}", "unknown field `method`")]
#[case::dot_segment_in_a_path("{host: a.com, paths: [/a/../b]}", "plain segments")]
#[case::invalid_host("\"bad host\"", "not a host name")]
fn a_broker_config_with_a_bad_outbound_entry_is_refused(#[case] entry: &str, #[case] error: &str) {
    let err = BrokerConfig::parse(&format!(
        "agents:\n  - name: a\n    source_ips: [127.0.0.1]\n    outbound: [{entry}]\n"
    ))
    .unwrap_err()
    .to_string();

    assert!(err.contains(error), "{entry}: {err}");
}

fn without_port(host: &str) -> &str {
    host.rsplit_once(':').map_or(host, |(name, _)| name)
}

/// `host` is `entry` or a subdomain of it on a label boundary.
fn equal_or_subdomain(host: &str, entry: &str) -> bool {
    host == entry
        || host
            .strip_suffix(entry)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn egress_host_is_normalized_and_idempotent(raw in raw_host()) {
        if let Some(host) = egress_host(&raw) {
            prop_assert_eq!(egress_host(&host), Some(host.clone()));
            prop_assert!(!host.ends_with('.'));
            prop_assert!(host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:".contains(&b)));
            prop_assert!(host.matches(':').count() <= 1);
            prop_assert!(!without_port(&host).split('.').any(str::is_empty));
        }
    }

    #[test]
    fn case_and_a_trailing_dot_do_not_change_the_host(name in name(), port in port()) {
        let (host, shouted) = match port {
            Some(p) => (format!("{name}:{p}"), format!("{}.:{p}", name.to_ascii_uppercase())),
            None => (name.clone(), format!("{}.", name.to_ascii_uppercase())),
        };
        prop_assert_eq!(egress_host(&shouted), egress_host(&host));
    }

    #[test]
    fn a_host_only_matches_an_entry_it_equals_or_is_a_subdomain_of(
        entries in prop::collection::vec(raw_host(), 0..6),
        host in raw_host(),
    ) {
        let allowlist: Vec<String> = entries.iter().filter_map(|e| egress_host(e)).collect();
        let Some(host) = egress_host(&host) else { return Ok(()); };
        if host_allowed(&allowlist, &host) {
            prop_assert!(
                allowlist.iter().any(|entry| {
                    equal_or_subdomain(&host, entry)
                        || equal_or_subdomain(without_port(&host), without_port(entry))
                }),
                "{host} matched {allowlist:?}"
            );
        }
    }

    #[test]
    fn an_entry_allows_itself_and_its_subdomains_but_not_lookalikes(
        entry in name(),
        sub in label(),
        prefix in "[a-z0-9]{1,6}",
    ) {
        let allowlist = vec![egress_host(&entry).unwrap()];
        let entry = &allowlist[0];
        prop_assert!(host_allowed(&allowlist, entry));
        if let Some(subdomain) = egress_host(&format!("{sub}.{entry}")) {
            prop_assert!(host_allowed(&allowlist, &subdomain));
        }
        for lookalike in [format!("{prefix}{entry}"), format!("{prefix}-{entry}"), format!("{entry}.{prefix}")] {
            if let Some(lookalike) = egress_host(&lookalike).filter(|l| !equal_or_subdomain(l, entry)) {
                prop_assert!(!host_allowed(&allowlist, &lookalike), "{lookalike} matched {entry}");
            }
        }
        prop_assert!(!host_allowed(&[], entry));
    }
}
