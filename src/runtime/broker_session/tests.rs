use super::*;
use rstest::rstest;

fn compose(yaml: &str) -> ComposeSpec {
    crate::runtime::testing::trace_everything();
    ComposeSpec::parse(yaml).unwrap()
}

fn ip(ip: &str) -> IpAddr {
    ip.parse().unwrap()
}

#[rstest]
#[case::loopback_v4("127.0.0.1", false, true)]
#[case::loopback_v6("::1", false, true)]
#[case::wildcard_without_a_token("0.0.0.0", false, false)]
#[case::a_lan_address_without_a_token("10.1.2.3", false, false)]
#[case::wildcard_with_a_token("0.0.0.0", true, true)]
fn a_broker_bind_beyond_loopback_needs_a_token(
    #[case] bind: &str,
    #[case] auth_on: bool,
    #[case] allowed: bool,
) {
    match check_bind(ip(bind), auth_on) {
        Ok(()) => assert!(allowed, "{bind} allowed without a token"),
        Err(e) => {
            assert!(!allowed, "{bind} refused: {e}");
            let message = e.to_string();
            assert!(
                message.contains(BROKER_TOKEN_ENV) && message.contains(BROKER_BIND_ENV),
                "{message}"
            );
        }
    }
}

#[rstest]
#[case::unset(None, Some("127.0.0.1"))]
#[case::wildcard(Some("0.0.0.0"), Some("0.0.0.0"))]
#[case::v6(Some("::"), Some("::"))]
#[case::not_an_address(Some("not-an-ip"), None)]
fn the_bind_address_is_loopback_unless_set_to_an_ip(
    #[case] value: Option<&str>,
    #[case] expected: Option<&str>,
) {
    match (broker_bind_ip(value.map(String::from)), expected) {
        (Ok(bind), Some(expected)) => assert_eq!(bind, ip(expected)),
        (Err(e), None) => assert!(format!("{e:#}").contains("\"not-an-ip\""), "{e:#}"),
        (got, expected) => panic!("{got:?}, expected {expected:?}"),
    }
}

#[rstest]
#[case::unset(None, None)]
#[case::empty(Some(""), None)]
#[case::set(Some("s3cret"), Some("s3cret"))]
fn an_empty_broker_token_is_no_token(#[case] value: Option<&str>, #[case] token: Option<&str>) {
    assert_eq!(broker_token(value.map(String::from)).as_deref(), token);
}

#[rstest]
#[case::docker0(
    "4: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever",
    Some("172.17.0.1")
)]
#[case::no_such_device("", None)]
#[case::not_an_address("4: docker0    inet garbage/16", None)]
fn the_docker_bridge_address_is_read_from_ip(#[case] output: &str, #[case] address: Option<&str>) {
    assert_eq!(first_inet_address(output), address.map(ip));
}

#[test]
fn run_ids_are_fresh_and_short() {
    let id = run_id();
    let digits = id.strip_prefix(RUN_ID_PREFIX).unwrap();
    assert_eq!(digits.len(), RUN_ID_DIGITS);
    assert!(digits.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
    assert_ne!(run_id(), id);
}

#[test]
fn wires_go_to_the_targets_first_published_port() {
    let compose = compose(
        "agents:\n  a:\n    image: a\n  b:\n    image: b\n    ports: [\"18202:8080\", \"18203:9\"]\n\
         wires:\n  - from: a.findings\n    to: b\n",
    );
    let wires = wire_targets(&compose).unwrap();
    assert_eq!(wires.len(), 1);
    assert_eq!(wires[0].to_addr, "127.0.0.1:18202");
    assert_eq!(wires[0].to_agent, "b");
    assert_eq!(
        (wires[0].from_agent.as_str(), wires[0].channel.as_str()),
        ("a", "findings")
    );
}

#[test]
fn each_destination_gets_one_fresh_key_for_every_wire_to_it() {
    let compose = compose(
        "agents:\n  a:\n    image: a\n    ports: [\"18210:8080\"]\n  b:\n    image: b\n    \
         ports: [\"18211:8080\"]\nwires:\n  - from: a.x\n    to: b\n  - from: a.y\n    to: b\n  \
         - from: b.z\n    to: a\n",
    );
    let wires = wire_targets(&compose).unwrap();
    assert_eq!(wires[0].key.expose(), wires[1].key.expose());
    assert_ne!(wires[0].key.expose(), wires[2].key.expose());
    assert_ne!(
        wire_targets(&compose).unwrap()[0].key.expose(),
        wires[0].key.expose(),
        "a new key per run"
    );
}

#[rstest]
#[case::to_an_agent_without_a_port(
    "agents:\n  a:\n    image: a\n  b:\n    image: b\nwires:\n  - from: a.x\n    to: b\n",
    "publishes no port"
)]
#[case::to_an_agent_with_a_bad_port(
    "agents:\n  a:\n    image: a\n  b:\n    image: b\n    ports: [\"x:1\"]\nwires:\n  - from: a.x\n    to: b\n",
    "wire a.x -> b"
)]
fn a_wire_that_cannot_be_delivered_is_refused(#[case] yaml: &str, #[case] message: &str) {
    let mut compose = ComposeSpec::parse(
        "agents:\n  a:\n    image: a\n  b:\n    image: b\n    ports: [\"1:1\"]\nwires:\n  - from: a.x\n    to: b\n",
    )
    .unwrap();
    let broken: ComposeSpec = serde_yaml::from_str(yaml).unwrap();
    compose.agents = broken.agents;
    let err = format!("{:#}", wire_targets(&compose).unwrap_err());
    assert!(err.contains(message), "{err}");
}

#[test]
fn a_wire_to_an_unknown_agent_is_refused() {
    let mut compose = compose(
        "agents:\n  a:\n    image: a\n  b:\n    image: b\n    ports: [\"1:1\"]\nwires:\n  - from: a.x\n    to: b\n",
    );
    compose.agents.remove("b");
    let err = format!("{:#}", wire_targets(&compose).unwrap_err());
    assert!(err.contains("unknown agent b"), "{err}");
}

#[test]
fn an_agents_policy_carries_its_allowlist_budget_tools_and_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("key");
    std::fs::write(&secret, "sk-file\n").unwrap();
    let spec = AgentSpec::parse(&format!(
        "name: a\nversion: \"1\"\nruntime: {{base: busybox}}\nmodel: m\nentrypoint: x\n\
         tools: [search]\nbudget: {{max_tokens: 5}}\npermissions:\n  network:\n    \
         outbound: [api.anthropic.com]\n    credentials:\n      api.anthropic.com: \
         {{header: x-api-key, from_file: {}}}\n",
        secret.display()
    ))
    .unwrap();
    let policy = agent_policy("a", &spec, &["MODE=x".into()]).unwrap();
    assert_eq!(policy.agent_name, "a");
    assert!(policy.source_ips.is_empty(), "registered by address later");
    assert_eq!(policy.allowed_hosts, ["api.anthropic.com"]);
    assert_eq!(policy.budget.unwrap().max_tokens, Some(5));
    assert_eq!(policy.tools_allowed, ["search"]);
    assert_eq!(policy.credentials.len(), 1);
}

#[test]
fn an_unreadable_credential_fails_the_policy_naming_the_agent() {
    let spec = AgentSpec::parse(
        "name: a\nversion: \"1\"\nruntime: {base: busybox}\nmodel: m\nentrypoint: x\n\
         permissions:\n  network:\n    outbound: [api.anthropic.com]\n    credentials:\n      \
         api.anthropic.com: {header: x-api-key, from_file: /nonexistent/qontain-key}\n",
    )
    .unwrap();
    let err = format!("{:#}", agent_policy("writer", &spec, &[]).unwrap_err());
    assert!(err.contains("agent writer"), "{err}");
    assert!(err.contains("/nonexistent/qontain-key"), "{err}");
}

#[test]
fn a_credential_variable_in_the_agents_environment_is_only_warned_about() {
    let spec = AgentSpec::parse(
        "name: a\nversion: \"1\"\nruntime: {base: busybox}\nmodel: m\nentrypoint: x\n\
         permissions:\n  network:\n    outbound: [api.anthropic.com]\n    credentials:\n      \
         api.anthropic.com: {header: x-api-key, from_env: PATH}\n",
    )
    .unwrap();
    let policy = agent_policy("a", &spec, &["PATH".into(), "OTHER=1".into()]).unwrap();
    assert_eq!(policy.credentials.len(), 1);
}

fn usage(costs: &[(&str, f64)]) -> (UsageStore, tempfile::TempDir) {
    crate::runtime::testing::trace_everything();
    let dir = tempfile::tempdir().unwrap();
    let store = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    for (agent, cost) in costs {
        store.record(agent, 0, 0, *cost, 0, 0).unwrap();
    }
    store.flush().unwrap();
    (store, dir)
}

#[rstest]
#[case::under(&[("a", 0.4), ("b", 0.5)], false)]
#[case::at(&[("a", 0.5), ("b", 0.5)], true)]
#[case::over(&[("a", 0.6), ("b", 0.5)], true)]
#[case::others_do_not_count(&[("a", 0.1), ("outsider", 100.0)], false)]
fn the_breaker_trips_at_the_ceiling_on_the_runs_agents_spend(
    #[case] costs: &[(&str, f64)],
    #[case] over: bool,
) {
    let (store, _dir) = usage(costs);
    let breaker = AtomicBool::new(false);
    let agents = ["a".to_string(), "b".to_string()];
    assert_eq!(check_and_trip_breaker(&store, &agents, 1.0, &breaker), over);
    assert_eq!(breaker.load(Ordering::Relaxed), over);
}

#[test]
fn a_trip_is_logged_once_however_often_the_spend_is_checked() {
    let (store, _dir) = usage(&[("a", 2.0)]);
    let breaker = AtomicBool::new(false);
    let logs = crate::runtime::testing::logs_of(|| {
        for _ in 0..3 {
            assert!(check_and_trip_breaker(&store, &["a".into()], 1.0, &breaker));
        }
    });
    assert_eq!(logs.matches("circuit breaker tripped").count(), 1, "{logs}");
}

#[test]
fn a_reset_breaker_trips_again_while_spend_is_over() {
    let (store, _dir) = usage(&[("a", 2.0)]);
    let breaker = AtomicBool::new(true);
    assert!(check_and_trip_breaker(&store, &["a".into()], 1.0, &breaker));
    breaker.store(false, Ordering::Relaxed);
    assert!(check_and_trip_breaker(&store, &["a".into()], 1.0, &breaker));
    assert!(breaker.load(Ordering::Relaxed));
}

#[test]
fn an_agent_given_a_stdio_servers_secret_variable_is_warned() {
    let spec = crate::spec::AgentSpec::parse(
        "name: a\nversion: \"1\"\nruntime: {base: b}\nmodel: m\nentrypoint: /e\n\
         permissions: {mcp: {files: {command: /bin/f, env: {T: {from_env: FILES_TOKEN}}}}}\n",
    )
    .unwrap();
    let logs = crate::runtime::testing::logs_of(|| {
        agent_policy("a", &spec, &["FILES_TOKEN=leaked".into()]).unwrap();
    });
    assert!(
        logs.contains("is given FILES_TOKEN") && logs.contains("stdio MCP servers"),
        "{logs}"
    );
    let quiet = crate::runtime::testing::logs_of(|| {
        agent_policy("a", &spec, &["OTHER=x".into()]).unwrap();
    });
    assert!(!quiet.contains("stdio MCP servers"), "{quiet}");
}
