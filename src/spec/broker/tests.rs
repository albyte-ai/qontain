use super::BrokerConfig;

fn err(yaml: &str) -> String {
    BrokerConfig::parse(yaml).unwrap_err().to_string()
}

#[test]
fn accepts_agents_and_wires() {
    let cfg = BrokerConfig::parse(
        r#"
max_total_cost_usd: 42.5
agents:
  - name: researcher
    source_ips: ["127.0.0.1", "10.0.0.5"]
    outbound: ["api.anthropic.com"]
    tools: ["web-search"]
    budget:
      max_tokens: 1000
  - name: coder
    source_ips: ["10.0.0.6"]
wires:
  - from: researcher.findings
    to: coder
    to_addr: "10.0.0.6:8080"
    key: {from_env: CODER_WIRE_KEY}
"#,
    )
    .unwrap();
    assert_eq!(cfg.agents.len(), 2);
    assert_eq!(cfg.max_total_cost_usd, Some(42.5));
    assert_eq!(cfg.wires[0].to, "coder");
}

#[test]
fn rejects_unknown_keys() {
    assert!(err("agents: []\nmax_total_cost: 5\n").contains("max_total_cost"));
    assert!(
        err("agents:\n  - name: a\n    source_ips: [127.0.0.1]\n    outbund: [x]\n")
            .contains("outbund")
    );
}

#[test]
fn rejects_duplicate_and_ownerless_source_ips() {
    let e = err(
        "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: b\n    source_ips: [10.0.0.1]\n",
    );
    assert!(e.contains("claimed by both 'a' and 'b'"), "{e}");
    assert!(err("agents:\n  - name: a\n    source_ips: []\n").contains("no source_ips"));
    assert!(
        err("agents:\n  - name: a\n    source_ips: [localhost]\n").contains("invalid source IP")
    );
}

#[test]
fn rejects_duplicate_and_invalid_agent_names() {
    assert!(
        err("agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: a\n    source_ips: [10.0.0.2]\n")
            .contains("declared twice")
    );
    assert!(
        err("agents:\n  - name: ../a\n    source_ips: [10.0.0.1]\n").contains("Invalid agent name")
    );
}

#[test]
fn wires_must_reference_declared_agents() {
    let e = err(
        "agents:\n  - name: a\n    source_ips: [10.0.0.1]\nwires:\n  - from: a.out\n    to: ghost\n    to_addr: 10.0.0.9:80\n    key: {from_env: K}\n",
    );
    assert!(e.contains("'ghost' which is not defined"), "{e}");
    let e = err(
        "agents:\n  - name: a\n    source_ips: [10.0.0.1]\nwires:\n  - from: a.out\n    to: a\n    to_addr: nowhere\n    key: {from_env: K}\n",
    );
    assert!(e.contains("host:port"), "{e}");
}

#[test]
fn wires_need_one_key_source_per_destination() {
    let wires = |rest: &str| {
        format!(
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: b\n    \
             source_ips: [10.0.0.2]\nwires:\n{rest}"
        )
    };
    let e = err(&wires(
        "  - from: a.x\n    to: b\n    to_addr: 10.0.0.2:80\n",
    ));
    assert!(e.contains("key"), "{e}");
    let e = err(&wires(
        "  - from: a.x\n    to: b\n    to_addr: 10.0.0.2:80\n    key: {from_env: K, from_file: /k}\n",
    ));
    assert!(e.contains("one of from_env"), "{e}");
    let e = err(&wires(
        "  - from: a.x\n    to: b\n    to_addr: 10.0.0.2:80\n    key: {from_env: K}\n  \
         - from: a.y\n    to: b\n    to_addr: 10.0.0.2:80\n    key: {from_env: L}\n",
    ));
    assert!(e.contains("different keys"), "{e}");
    let source = super::WireKeySource {
        from_env: Some("QONTAIN_TEST_UNSET_WIRE_KEY".into()),
        from_file: None,
    };
    let e = format!("{:#}", source.resolve().unwrap_err());
    assert!(e.contains("QONTAIN_TEST_UNSET_WIRE_KEY"), "{e}");
}

#[test]
fn credentials_and_unmetered_need_an_allowlisted_host() {
    let cfg = BrokerConfig::parse(
        "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    outbound: [api.openai.com]\n    credentials:\n      api.openai.com: {header: authorization, scheme: Bearer, from_env: OPENAI_API_KEY}\n    unmetered: [api.openai.com/v1/batches]\n",
    )
    .unwrap();
    assert_eq!(
        cfg.agents[0].credentials["api.openai.com"].header,
        "authorization"
    );
    let e = err(
        "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    credentials:\n      api.openai.com: {header: authorization, from_env: K}\n",
    );
    assert!(
        e.contains("agent 'a'") && e.contains("outbound allowlist"),
        "{e}"
    );
    let e = err(
        "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    unmetered: [api.openai.com/v1]\n",
    );
    assert!(e.contains("outbound allowlist"), "{e}");
}

#[test]
fn a_budget_store_needs_a_redis_url_without_a_password() {
    let store = |fields: &str| {
        format!(
            "budget_store:\n  group: research-prod\n{fields}agents:\n  - name: a\n    \
             source_ips: [10.0.0.1]\n    budget: {{max_tokens: 10}}\n"
        )
    };
    let cfg = BrokerConfig::parse(&store(
        "  url: rediss://user@store:6380/2\n  password_env: REDIS_PASSWORD\n  run: r1\n  \
         on_store_loss: local\n",
    ))
    .unwrap();
    let s = cfg.budget_store.unwrap();
    assert_eq!(
        s.on_store_loss,
        crate::state::budget_store::StoreLoss::Local
    );
    assert_eq!(s.run, "r1");
    let e = err(&store("  url: redis://:hunter2@store/0\n"));
    assert!(
        e.contains("must not hold a password") && !e.contains("hunter2"),
        "{e}"
    );
    assert!(err(&store("  url: dynamodb://table\n")).contains("not supported"));
    assert!(
        err(&store(
            "  url: redis://store\n  password_env: A\n  password_file: /p\n"
        ))
        .contains("at most one")
    );
    assert!(err(&store("  url: redis://store\n  grup: x\n")).contains("grup"));
    assert!(err(&store("  url: not a url\n")).contains("not a URL"));
    let e = err("budget_store: {url: \"redis://s\", group: \"a/b\"}\nagents: []\n");
    assert!(e.contains("group"), "{e}");
    let e = err(&store("  url: redis://store\n").replace(
        "budget: {max_tokens: 10}",
        "budget: {max_tokens: 10, period: day}",
    ));
    assert!(e.contains("period"), "{e}");
}

#[test]
fn the_store_password_comes_from_a_file_or_the_environment() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pw");
    std::fs::write(&file, "  s3cret\n").unwrap();
    let path = file.to_string_lossy().into_owned();
    let config = |file: Option<&str>, env: Option<&str>| super::BudgetStoreConfig {
        url: "redis://store".into(),
        group: "g".into(),
        password_file: file.map(String::from),
        password_env: env.map(String::from),
        ca_file: None,
        run: String::new(),
        on_store_loss: Default::default(),
    };
    assert_eq!(
        config(Some(&path), None).password().unwrap().as_deref(),
        Some("s3cret")
    );
    assert_eq!(config(None, None).password().unwrap(), None);
    let e = config(None, Some("QONTAIN_TEST_UNSET_STORE_PW"))
        .password()
        .unwrap_err()
        .to_string();
    assert!(e.contains("QONTAIN_TEST_UNSET_STORE_PW"), "{e}");
    std::fs::write(&file, "\n").unwrap();
    let e = config(Some(&path), None)
        .password()
        .unwrap_err()
        .to_string();
    assert!(e.contains("empty"), "{e}");
    assert!(config(Some("/nonexistent/pw"), None).password().is_err());
}

#[test]
fn rejects_bad_ceilings_and_budgets() {
    assert!(err("max_total_cost_usd: .nan\n").contains("max_total_cost_usd"));
    assert!(err("max_total_cost_usd: 0\n").contains("max_total_cost_usd"));
    assert!(
        err("agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    budget:\n      max_cost_usd: .inf\n")
            .contains("max_cost_usd")
    );
}
