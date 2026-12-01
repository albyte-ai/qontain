use super::*;
use rstest::rstest;

fn broker(url: &str) -> BrokerEnv<'_> {
    BrokerEnv { url, token: None }
}

/// Every value `env` gives `name`, in order.
fn values<'a>(env: &'a [String], name: &str) -> Vec<&'a str> {
    env.iter()
        .filter_map(|e| e.split_once('='))
        .filter(|(n, _)| *n == name)
        .map(|(_, v)| v)
        .collect()
}

fn network(yaml: &str) -> NetworkPermissions {
    serde_yaml::from_str(yaml).unwrap()
}

#[test]
fn brokered_agents_get_placeholder_keys_that_explicit_keys_replace() {
    let brokered = agent_env(&[], &HashMap::new(), Some(broker("http://b")));
    for var in PLACEHOLDER_KEY_VARS {
        assert_eq!(values(&brokered, var), [PLACEHOLDER_SECRET], "{var}");
    }
    let explicit = agent_env(
        &["ANTHROPIC_API_KEY=sk-real".into()],
        &HashMap::new(),
        Some(broker("http://b")),
    );
    assert_eq!(values(&explicit, "ANTHROPIC_API_KEY"), ["sk-real"]);
    assert_eq!(
        values(&explicit, "OPENAI_API_KEY"),
        [PLACEHOLDER_SECRET],
        "only the explicit key is replaced"
    );
}

#[test]
fn an_unbrokered_agent_gets_only_its_own_variables() {
    let spec = HashMap::from([("B".to_string(), "2".to_string())]);
    assert_eq!(agent_env(&["A=1".into()], &spec, None), ["A=1", "B=2"]);
}

#[test]
fn run_then_spec_then_broker_variables_with_the_last_one_winning() {
    let spec = HashMap::from([
        ("B".to_string(), "spec".to_string()),
        ("A".to_string(), "spec".to_string()),
    ]);
    let env = agent_env(
        &["A=run".into(), "C=run".into()],
        &spec,
        Some(broker("http://10.0.0.1:9")),
    );
    let defaults = placeholder_keys()
        .into_iter()
        .chain(proxy_env("http://10.0.0.1:9", None))
        .collect::<Vec<_>>();
    assert_eq!(env[..defaults.len()], defaults[..]);
    assert_eq!(env[defaults.len()..][..3], ["C=run", "A=spec", "B=spec"]);
    assert_eq!(
        env[defaults.len() + 3..],
        broker_env(broker("http://10.0.0.1:9"))[..]
    );
}

#[test]
fn the_broker_token_given_last_replaces_a_forged_one() {
    let env = agent_env(
        &["QONTAIN_BROKER_TOKEN=forged".into()],
        &HashMap::from([("QONTAIN_BROKER_TOKEN".into(), "forged too".into())]),
        Some(BrokerEnv {
            url: "http://b",
            token: Some("t0ken"),
        }),
    );
    assert_eq!(values(&env, "QONTAIN_BROKER_TOKEN"), ["t0ken"]);
    assert!(
        broker_env(broker("http://b"))
            .iter()
            .all(|e| !e.starts_with("QONTAIN_BROKER_TOKEN="))
    );
}

#[test]
fn broker_variables_point_every_sdk_at_the_broker() {
    assert_eq!(
        broker_env(BrokerEnv {
            url: "http://b:1",
            token: Some("t"),
        }),
        [
            "ANTHROPIC_BASE_URL=http://b:1/egress/api.anthropic.com",
            "OPENAI_BASE_URL=http://b:1/egress/api.openai.com/v1",
            "QONTAIN_EGRESS=http://b:1/egress",
            "QONTAIN_BROKER=http://b:1",
            "QONTAIN_BROKER_TOKEN=t",
        ]
    );
}

#[rstest]
#[case::loopback_broker(
    "http://127.0.0.1:9118",
    None,
    "http://127.0.0.1:9118",
    "127.0.0.1,localhost,::1"
)]
#[case::localhost_broker(
    "http://localhost:9118",
    None,
    "http://localhost:9118",
    "localhost,127.0.0.1,::1"
)]
#[case::bridge_broker(
    "http://169.254.169.253",
    None,
    "http://169.254.169.253",
    "169.254.169.253,127.0.0.1,localhost,::1"
)]
#[case::token_is_escaped_userinfo(
    "http://10.0.0.1:9/x",
    Some("a b/c~"),
    "http://qontain:a%20b%2Fc~@10.0.0.1:9/x",
    "10.0.0.1,127.0.0.1,localhost,::1"
)]
#[case::a_url_without_a_scheme_is_http(
    "10.0.0.1:9",
    Some("t"),
    "http://qontain:t@10.0.0.1:9",
    "10.0.0.1,127.0.0.1,localhost,::1"
)]
fn the_proxy_goes_through_the_broker_but_never_for_the_broker_or_loopback(
    #[case] base_url: &str,
    #[case] token: Option<&str>,
    #[case] proxy: &str,
    #[case] no_proxy: &str,
) {
    assert_eq!(
        proxy_env(base_url, token),
        [
            format!("HTTPS_PROXY={proxy}"),
            format!("https_proxy={proxy}"),
            format!("NO_PROXY={no_proxy}"),
            format!("no_proxy={no_proxy}"),
        ]
    );
}

#[test]
fn proxy_variables_yield_to_the_agents_own_and_plain_http_is_never_proxied() {
    let env = agent_env(
        &["HTTPS_PROXY=http://corp:3128".into()],
        &HashMap::from([("no_proxy".to_string(), "internal".to_string())]),
        Some(broker("http://172.17.0.1:9000")),
    );
    assert_eq!(values(&env, "HTTPS_PROXY"), ["http://corp:3128"]);
    assert_eq!(values(&env, "https_proxy"), ["http://172.17.0.1:9000"]);
    assert_eq!(values(&env, "no_proxy"), ["internal"]);
    assert_eq!(
        values(&env, "NO_PROXY"),
        ["172.17.0.1,127.0.0.1,localhost,::1"]
    );
    assert!(
        !env.iter()
            .any(|e| e.to_ascii_lowercase().starts_with("http_proxy="))
    );
}

#[test]
fn without_provider_permissions_only_gemini_is_pointed_at_the_broker() {
    assert_eq!(
        provider_env("http://b", &NetworkPermissions::default()),
        ["GOOGLE_GEMINI_BASE_URL=http://b/egress/generativelanguage.googleapis.com"]
    );
}

#[test]
fn a_gemini_credential_gets_a_placeholder_key() {
    let env = provider_env(
        "http://b",
        &network(
            "credentials:\n  generativelanguage.googleapis.com: {header: x-goog-api-key, from_env: K}\n",
        ),
    );
    assert_eq!(values(&env, "GEMINI_API_KEY"), [PLACEHOLDER_SECRET]);
}

#[rstest]
#[case::one_exact_resource("outbound: [=myres.openai.azure.com]", Some("myres.openai.azure.com"))]
#[case::one_resource_and_its_subdomains(
    "outbound: [res.cognitiveservices.azure.com]",
    Some("res.cognitiveservices.azure.com")
)]
#[case::listed_twice(
    "outbound: [r.services.ai.azure.com, r.services.ai.azure.com]",
    Some("r.services.ai.azure.com")
)]
#[case::two_resources("outbound: [a.openai.azure.com, b.openai.azure.com]", None)]
#[case::the_suffix_itself("outbound: [openai.azure.com]", None)]
#[case::subdomains_only("outbound: [\"*.openai.azure.com\"]", None)]
#[case::not_azure("outbound: [api.openai.com]", None)]
#[case::a_long_host_that_is_not_azure("outbound: [=generativelanguage.googleapis.com]", None)]
fn azure_openai_is_pointed_at_the_one_resource_the_allowlist_names(
    #[case] yaml: &str,
    #[case] resource: Option<&str>,
) {
    let env = provider_env("http://b", &network(yaml));
    let expected: Vec<String> = resource
        .map(|host| format!("http://b/egress/{host}"))
        .into_iter()
        .collect();
    assert_eq!(values(&env, "AZURE_OPENAI_ENDPOINT"), expected);
    assert!(
        values(&env, "AZURE_OPENAI_API_KEY").is_empty(),
        "no credential"
    );
}

#[test]
fn an_azure_credential_matching_the_resource_in_any_case_gets_a_placeholder_key() {
    let env = provider_env(
        "http://b",
        &network(
            "outbound: [=myres.openai.azure.com]\ncredentials:\n  MyRes.OpenAI.Azure.com: {header: api-key, from_env: K}\n",
        ),
    );
    assert_eq!(values(&env, "AZURE_OPENAI_API_KEY"), [PLACEHOLDER_SECRET]);
}

#[test]
fn bedrock_hosts_the_broker_signs_for_get_endpoints_and_one_region() {
    let env = provider_env(
        "http://b",
        &network(
            "credentials:\n  Bedrock-Runtime.eu-west-1.amazonaws.com: {sigv4: {service: bedrock}}\n  \
             bedrock.us-east-1.amazonaws.com: {sigv4: {service: bedrock}}\n  \
             s3.us-east-2.amazonaws.com: {sigv4: {service: s3}}\n  \
             bedrock.example.com: {header: x-api-key, from_env: K}\n",
        ),
    );
    assert_eq!(
        values(&env, "AWS_ENDPOINT_URL_BEDROCK_RUNTIME"),
        ["http://b/egress/bedrock-runtime.eu-west-1.amazonaws.com"]
    );
    assert_eq!(
        values(&env, "AWS_ENDPOINT_URL_BEDROCK"),
        ["http://b/egress/bedrock.us-east-1.amazonaws.com"]
    );
    let regions = values(&env, "AWS_REGION");
    assert_eq!(regions.len(), 1, "{env:?}");
    assert!(["eu-west-1", "us-east-1"].contains(&regions[0]), "{env:?}");
    assert_eq!(values(&env, "AWS_DEFAULT_REGION"), regions);
    for key in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"] {
        assert_eq!(values(&env, key), [PLACEHOLDER_SECRET], "{key}");
    }
    assert!(
        !env.iter()
            .any(|e| e.contains("s3.") || e.contains("example.com"))
    );
}

#[test]
fn a_bedrock_host_without_a_known_region_gets_an_endpoint_but_no_region() {
    let env = provider_env(
        "http://b",
        &network("credentials:\n  bedrock.internal: {sigv4: {service: bedrock}}\n"),
    );
    assert_eq!(
        values(&env, "AWS_ENDPOINT_URL_BEDROCK"),
        ["http://b/egress/bedrock.internal"]
    );
    assert!(values(&env, "AWS_REGION").is_empty());
    assert!(values(&env, "AWS_ACCESS_KEY_ID").is_empty());
}

#[test]
fn provider_variables_are_only_for_brokered_agents_and_yield_to_explicit_ones() {
    let mut spec: crate::spec::AgentSpec = serde_yaml::from_str(
        "name: a\nversion: \"1\"\nruntime: {base: busybox}\nmodel: m\nentrypoint: x\n",
    )
    .unwrap();
    spec.permissions.network = network(
        "credentials:\n  bedrock-runtime.eu-west-1.amazonaws.com: {sigv4: {service: bedrock}}\n",
    );
    let env = agent_env_for(
        &["AWS_REGION=us-west-2".into()],
        &spec,
        Some(broker("http://b")),
    );
    assert_eq!(values(&env, "AWS_REGION"), ["us-west-2"]);
    assert_eq!(values(&env, "AWS_DEFAULT_REGION"), ["eu-west-1"]);
    assert_eq!(agent_env_for(&["A=1".into()], &spec, None), ["A=1"]);
}

#[rstest]
#[case::agent_overrides_image(
    &["PATH=/usr/local/bin:/usr/bin", "LANG=C.UTF-8"],
    &["LANG=en_US.UTF-8", "QONTAIN_BROKER=x"],
    &["PATH=/usr/local/bin:/usr/bin", "LANG=en_US.UTF-8", "QONTAIN_BROKER=x"]
)]
#[case::agent_path_wins(&["PATH=/image"], &["PATH=/agent"], &["PATH=/agent"])]
#[case::default_path_first(&["LANG=C"], &["A=1"], &[DEFAULT_PATH, "LANG=C", "A=1"])]
fn the_agents_variables_override_the_images_and_a_path_is_always_set(
    #[case] image: &[&str],
    #[case] agent: &[&str],
    #[case] expected: &[&str],
) {
    let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(with_image_env(own(image), own(agent)), expected);
}

#[test]
fn each_mcp_server_gets_its_broker_url_and_only_brokered_agents_get_them() {
    let mut spec: crate::spec::AgentSpec = serde_yaml::from_str(
        "name: a\nversion: \"1\"\nruntime: {base: busybox}\nmodel: m\nentrypoint: x\n\
         permissions:\n  mcp:\n    issues: {url: \"https://mcp.example.com/mcp\"}\n    \
         code-search: {url: \"https://code.example.com/mcp\"}\n",
    )
    .unwrap();

    let env = agent_env_for(&[], &spec, Some(broker("http://b:9900")));

    assert_eq!(
        values(&env, "QONTAIN_MCP_ISSUES"),
        ["http://b:9900/mcp/issues"]
    );
    assert_eq!(
        values(&env, "QONTAIN_MCP_CODE_SEARCH"),
        ["http://b:9900/mcp/code-search"]
    );
    assert!(agent_env_for(&[], &spec, None).is_empty());
    spec.env
        .insert("QONTAIN_MCP_ISSUES".into(), "http://elsewhere".into());
    let overridden = agent_env_for(&[], &spec, Some(broker("http://b:9900")));
    assert_eq!(
        values(&overridden, "QONTAIN_MCP_ISSUES"),
        ["http://elsewhere"],
        "the agent's own spec may point its client elsewhere"
    );
}
