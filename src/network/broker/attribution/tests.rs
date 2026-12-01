use super::*;
use proptest::prelude::*;
use rstest::rstest;

const IP: &str = "10.0.0.1";
const OTHER_IP: &str = "10.0.0.2";
/// Longer than any wait a test expects to end early.
const SOON: std::time::Duration = std::time::Duration::from_secs(2);

fn policy(agent: &str, ips: &[&str]) -> AgentPolicy {
    AgentPolicy {
        agent_name: agent.into(),
        source_ips: ips.iter().map(|ip| ip.to_string()).collect(),
        ..Default::default()
    }
}

async fn agent_at(attribution: &Attribution, ip: &str) -> Option<String> {
    attribution
        .policy_for(ip)
        .await
        .map(|p| p.agent().to_string())
}

fn segment() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => prop::sample::select(vec!["v1", "files", "batches", "messages", "a", "ab"])
            .prop_map(str::to_string),
        1 => prop::sample::select(vec![".", "..", "", "%2e", ".%2E", "%2e%2e", "a\\b"])
            .prop_map(str::to_string),
        1 => "[a-z0-9.]{1,4}",
    ]
}

fn path() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec!["", "/", "//"]),
        prop::collection::vec(segment(), 0..5),
        any::<bool>(),
    )
        .prop_map(|(lead, segments, trailing)| {
            let mut path = format!("{lead}{}", segments.join("/"));
            if trailing {
                path.push('/');
            }
            path
        })
}

fn entry() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![
            "api.anthropic.com",
            "api.anthropic.com:443",
            "api.openai.com",
        ]),
        prop::collection::vec(
            prop::sample::select(vec!["v1", "files", "batches", "a"]).prop_map(str::to_string),
            0..3,
        ),
        any::<bool>(),
    )
        .prop_map(|(host, prefix, trailing)| {
            let mut entry = host.to_string();
            if !prefix.is_empty() {
                entry = format!("{entry}/{}", prefix.join("/"));
            }
            if trailing {
                entry.push('/');
            }
            entry
        })
}

fn name(host: &str) -> &str {
    host.rsplit_once(':').map_or(host, |(name, _)| name)
}

/// Segments a URL parser resolves away or splits: `.` and `..` with any dot
/// written as `%2e`, and anything with a backslash.
fn rewritten(segment: &str) -> bool {
    const DOT_SEGMENTS: [&str; 6] = [".", "..", "%2e", ".%2e", "%2e.", "%2e%2e"];
    DOT_SEGMENTS.iter().any(|d| segment.eq_ignore_ascii_case(d)) || segment.contains('\\')
}

/// The documented rule, stated on segments: an entry for the host (any
/// port) whose prefix is a whole-segment prefix of the path, and never a
/// path with a segment the upstream rewrites.
fn oracle(entries: &[String], host: &str, path: &str) -> bool {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segments.iter().any(|s| rewritten(s)) {
        return false;
    }
    entries.iter().any(|entry| {
        let (entry_host, prefix) = entry.split_once('/').unwrap_or((entry, ""));
        let prefix = prefix.trim_end_matches('/');
        name(entry_host) == name(host)
            && (prefix.is_empty() || {
                let wanted: Vec<&str> = prefix.split('/').collect();
                segments.len() >= wanted.len() && segments[..wanted.len()] == wanted[..]
            })
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(512),
        ..ProptestConfig::default()
    })]

    #[test]
    fn unmetered_prefixes_match_whole_segments_and_refuse_rewritten_segments(
        entries in prop::collection::vec(entry(), 0..4),
        host in prop::sample::select(vec!["api.anthropic.com", "api.anthropic.com:8443", "api.openai.com"]),
        path in path(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let registered = rt.block_on(async {
            let attribution = Attribution::default();
            attribution
                .register(AgentPolicy {
                    agent_name: "a".into(),
                    source_ips: vec!["10.0.0.1".into()],
                    unmetered: entries.clone(),
                    ..Default::default()
                })
                .await
                .unwrap();
            attribution.policy_for("10.0.0.1").await.unwrap()
        });
        prop_assert_eq!(
            registered.allows_unmetered(host, &path),
            oracle(&entries, host, &path),
            "entries {:?}, {} {}", entries, host, path
        );
    }
}

#[rstest]
#[case::port_on_the_request("api.anthropic.com:443", "v1/files", true)]
#[case::port_on_the_entry_only("api.openai.com", "v1/files/x", true)]
#[case::leading_slash("api.openai.com", "/v1/files", true)]
#[case::other_prefix("api.openai.com", "v1/batches", false)]
#[case::other_host("api.example.com", "v1/files", false)]
#[case::rewritten_segment("api.openai.com", "v1/files/../batches", false)]
fn an_unmetered_entry_matches_its_host_on_any_port_and_whole_segments(
    #[case] host: &str,
    #[case] path: &str,
    #[case] allowed: bool,
) {
    let registered = Registered {
        policy: AgentPolicy::default(),
        allowlist: host::Allowlist::default(),
        unmetered: vec![
            ("api.anthropic.com".into(), "v1/files/".into()),
            ("api.openai.com:443".into(), "v1/files".into()),
        ],
    };
    assert_eq!(registered.allows_unmetered(host, path), allowed);
}

#[tokio::test]
async fn a_registered_policy_answers_for_its_allowlist_and_credentials() {
    let attribution = Attribution::default();
    attribution
        .register(AgentPolicy {
            allowed_hosts: vec!["=api.example.com".into()],
            credentials: vec![Credential::new("api.example.com", "x-api-key", "sk-1").unwrap()],
            ..policy("a", &[IP])
        })
        .await
        .unwrap();
    let registered = attribution.policy_for(IP).await.unwrap();
    assert_eq!(
        registered.check("api.example.com", "GET", "/"),
        host::Verdict::Allowed
    );
    assert_eq!(
        registered.check("x.api.example.com", "GET", "/"),
        host::Verdict::HostNotAllowed
    );
    assert_eq!(
        registered
            .credential_for("api.example.com:443")
            .map(Credential::host),
        Some("api.example.com")
    );
    assert!(registered.credential_for("other.example.com").is_none());
}

#[tokio::test]
async fn the_unknown_agent_name_is_reserved() {
    let attribution = Attribution::default();
    let err = attribution
        .register(policy(UNKNOWN_AGENT, &[IP]))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("is reserved"), "{err}");
    assert_eq!(agent_at(&attribution, IP).await, None);
}

#[tokio::test]
async fn two_credentials_for_one_host_are_refused() {
    let attribution = Attribution::default();
    let credential = || Credential::new("api.example.com", "x-api-key", "sk-1").unwrap();
    let err = attribution
        .register(AgentPolicy {
            credentials: vec![credential(), credential()],
            ..policy("a", &[IP])
        })
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "agent 'a' has two credentials for api.example.com"
    );
    assert!(!err.to_string().contains("sk-1"));
    assert_eq!(agent_at(&attribution, IP).await, None);
}

#[tokio::test]
async fn an_invalid_unmetered_entry_is_refused() {
    let attribution = Attribution::default();
    let err = attribution
        .register(AgentPolicy {
            unmetered: vec!["api.openai.com/v1/files".into(), "bad host/v1".into()],
            ..policy("a", &[IP])
        })
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "agent 'a': invalid unmetered entry \"bad host/v1\""
    );
    assert_eq!(agent_at(&attribution, IP).await, None);
}

#[tokio::test]
async fn an_address_of_another_agent_is_refused_and_both_registrations_stay_as_they_were() {
    let attribution = Attribution::default();
    attribution.register(policy("a", &[IP])).await.unwrap();
    let err = attribution
        .register(policy("b", &[OTHER_IP, IP]))
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("Address {IP} is already attributed to agent 'a'")
    );
    assert_eq!(agent_at(&attribution, IP).await.as_deref(), Some("a"));
    assert_eq!(agent_at(&attribution, OTHER_IP).await, None);
}

#[tokio::test]
async fn registering_an_agent_again_replaces_its_addresses() {
    let attribution = Attribution::default();
    attribution.register(policy("a", &[IP])).await.unwrap();
    attribution
        .register(policy("b", &["10.0.0.9"]))
        .await
        .unwrap();
    attribution
        .register(AgentPolicy {
            allowed_hosts: vec!["example.com".into()],
            ..policy("a", &[IP, OTHER_IP])
        })
        .await
        .unwrap();
    let at_ip = attribution.policy_for(IP).await.unwrap();
    assert_eq!(at_ip.policy.allowed_hosts, ["example.com"]);
    assert_eq!(agent_at(&attribution, OTHER_IP).await.as_deref(), Some("a"));

    attribution
        .register(policy("a", &[OTHER_IP]))
        .await
        .unwrap();
    assert_eq!(agent_at(&attribution, IP).await, None);
    assert_eq!(agent_at(&attribution, OTHER_IP).await.as_deref(), Some("a"));
    assert_eq!(
        agent_at(&attribution, "10.0.0.9").await.as_deref(),
        Some("b")
    );
}

#[tokio::test]
async fn unregistering_an_agent_frees_only_its_addresses() {
    let attribution = Attribution::default();
    attribution.register(policy("a", &[IP])).await.unwrap();
    attribution
        .register(policy("b", &[OTHER_IP]))
        .await
        .unwrap();
    attribution.unregister("a").await;
    assert_eq!(agent_at(&attribution, IP).await, None);
    assert_eq!(agent_at(&attribution, OTHER_IP).await.as_deref(), Some("b"));
    attribution.register(policy("c", &[IP])).await.unwrap();
    assert_eq!(agent_at(&attribution, IP).await.as_deref(), Some("c"));
}

#[test]
fn the_pending_count_never_goes_below_zero() {
    let attribution = Attribution::default();
    attribution.done();
    assert_eq!(attribution.pending.load(Ordering::SeqCst), 0);
    attribution.expect();
    attribution.expect();
    attribution.done();
    assert_eq!(attribution.pending.load(Ordering::SeqCst), 1);
    attribution.done();
    attribution.done();
    assert_eq!(attribution.pending.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_unknown_address_is_answered_at_once_when_no_start_is_pending() {
    let attribution = Attribution::default();
    let started = tokio::time::Instant::now();
    assert!(attribution.policy_for(IP).await.is_none());
    assert!(started.elapsed() < SOON);
}

#[tokio::test]
async fn an_unknown_address_waits_for_a_pending_agents_registration() {
    let attribution = Arc::new(Attribution::default());
    attribution.expect();
    let waiting = tokio::spawn({
        let attribution = attribution.clone();
        async move { agent_at(&attribution, IP).await }
    });
    tokio::task::yield_now().await;
    attribution
        .register(policy("other", &[OTHER_IP]))
        .await
        .unwrap();
    attribution.register(policy("a", &[IP])).await.unwrap();
    attribution.done();
    let found = tokio::time::timeout(SOON, waiting).await.unwrap().unwrap();
    assert_eq!(found.as_deref(), Some("a"));
}

#[tokio::test]
async fn an_unknown_address_stops_waiting_when_the_pending_start_ends() {
    let attribution = Arc::new(Attribution::default());
    attribution.expect();
    let waiting = tokio::spawn({
        let attribution = attribution.clone();
        async move { attribution.policy_for(IP).await.is_none() }
    });
    tokio::task::yield_now().await;
    attribution.done();
    assert!(tokio::time::timeout(SOON, waiting).await.unwrap().unwrap());
}

#[tokio::test]
async fn an_unknown_address_waits_no_longer_than_the_registration_grace() {
    let attribution = Attribution::default();
    attribution.expect();
    let started = tokio::time::Instant::now();
    assert!(attribution.policy_for(IP).await.is_none());
    assert!(started.elapsed() >= REGISTRATION_GRACE);
    assert_eq!(attribution.pending.load(Ordering::SeqCst), 1);
}

#[test]
fn a_registration_guard_announces_a_start_until_it_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let usage = crate::state::usage::UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    let state = super::super::EgressBroker::new_insecure_for_tests(usage)
        .state
        .clone();
    let first = RegistrationGuard::new(state.clone());
    let second = RegistrationGuard::new(state.clone());
    assert_eq!(state.attribution.pending.load(Ordering::SeqCst), 2);
    drop(first);
    assert_eq!(state.attribution.pending.load(Ordering::SeqCst), 1);
    drop(second);
    assert_eq!(state.attribution.pending.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_agents_mcp_servers_are_found_by_name_and_named_once() {
    let attribution = Attribution::default();
    let server = |name: &str| {
        super::super::McpServer::new(name, "https://mcp.example.com/mcp", false, &[]).unwrap()
    };

    let err = attribution
        .register(AgentPolicy {
            mcp: vec![server("issues"), server("issues")],
            ..policy("a", &[IP])
        })
        .await
        .unwrap_err();
    attribution
        .register(AgentPolicy {
            mcp: vec![server("issues"), server("wiki")],
            ..policy("b", &[OTHER_IP])
        })
        .await
        .unwrap();

    assert_eq!(
        err.to_string(),
        "agent 'a' has two MCP servers named issues"
    );
    assert_eq!(agent_at(&attribution, IP).await, None);
    let registered = attribution.policy_for(OTHER_IP).await.unwrap();
    assert_eq!(
        registered.mcp_server("wiki").map(|s| s.name()),
        Some("wiki")
    );
    assert!(registered.mcp_server("other").is_none());
}
