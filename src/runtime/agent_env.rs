//! The environment an agent starts with, shared by every backend.

use std::collections::HashMap;

/// The egress broker an agent is pointed at: where it reaches it from
/// inside the sandbox, and the token it must present, if any.
#[derive(Clone, Copy)]
pub struct BrokerEnv<'a> {
    pub url: &'a str,
    pub token: Option<&'a str>,
}

/// Variables that point standard LLM SDKs, and qontain's own SDK, at the
/// egress broker, with the broker token the qontain SDKs send.
pub fn broker_env(broker: BrokerEnv) -> Vec<String> {
    let base_url = broker.url;
    let mut env = vec![
        format!("ANTHROPIC_BASE_URL={base_url}/egress/api.anthropic.com"),
        format!("OPENAI_BASE_URL={base_url}/egress/api.openai.com/v1"),
        format!("QONTAIN_EGRESS={base_url}/egress"),
        format!("QONTAIN_BROKER={base_url}"),
    ];
    env.extend(broker.token.map(|t| format!("QONTAIN_BROKER_TOKEN={t}")));
    env
}

/// Stand-in API keys for brokered agents. The SDKs refuse to build a client
/// without a key, and the broker replaces this one with the real credential
/// on hosts that have one configured.
pub const PLACEHOLDER_KEYS: [&str; 2] = [
    "ANTHROPIC_API_KEY=injected-by-the-qontain-broker",
    "OPENAI_API_KEY=injected-by-the-qontain-broker",
];

/// Forward-proxy variables, so tools without a base-URL variable (pip, npm,
/// curl and the like) reach allowlisted hosts through the broker's CONNECT
/// mode. The broker itself and loopback are never proxied.
pub fn proxy_env(base_url: &str, token: Option<&str>) -> Vec<String> {
    let (scheme, rest) = base_url.split_once("://").unwrap_or(("http", base_url));
    let proxy_url = match token {
        Some(token) => format!("{scheme}://qontain:{}@{rest}", percent_encode(token)),
        None => base_url.to_string(),
    };
    let authority = rest;
    let authority = authority.split('/').next().unwrap_or_default();
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    let mut no_proxy = vec![host, "127.0.0.1", "localhost", "::1"];
    no_proxy.dedup();
    let no_proxy = no_proxy.join(",");
    ["HTTPS_PROXY", "https_proxy"]
        .iter()
        .map(|name| format!("{name}={proxy_url}"))
        .chain(
            ["NO_PROXY", "no_proxy"]
                .iter()
                .map(|name| format!("{name}={no_proxy}")),
        )
        .collect()
}

/// The token as URL userinfo: everything but unreserved characters escaped.
fn percent_encode(token: &str) -> String {
    token
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The agent's own variables: placeholder keys and proxy variables when
/// brokered, then the
/// run's (`--env`, compose `env:`), then the spec's, then the broker's.
/// Later entries win, so an explicit key replaces a placeholder.
pub fn agent_env(
    run_env: &[String],
    spec_env: &HashMap<String, String>,
    broker: Option<BrokerEnv>,
) -> Vec<String> {
    let mut spec: Vec<String> = spec_env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    spec.sort();
    let placeholders: Vec<String> = broker
        .map(|broker| {
            PLACEHOLDER_KEYS
                .iter()
                .map(|k| k.to_string())
                .chain(proxy_env(broker.url, broker.token))
                .collect()
        })
        .unwrap_or_default();
    let merged: Vec<String> = placeholders
        .into_iter()
        .chain(run_env.iter().cloned())
        .chain(spec)
        .chain(broker.map(broker_env).unwrap_or_default())
        .collect();
    let key = |entry: &String| entry.split('=').next().unwrap_or_default().to_string();
    let mut seen = std::collections::HashSet::new();
    let mut env: Vec<String> = merged
        .into_iter()
        .rev()
        .filter(|entry| seen.insert(key(entry)))
        .collect();
    env.reverse();
    env
}

/// [`agent_env`] plus [`provider_env`] for the spec's network permissions,
/// under the run's and spec's own variables.
pub fn agent_env_for(
    run_env: &[String],
    spec: &crate::spec::AgentSpec,
    broker: Option<BrokerEnv<'_>>,
) -> Vec<String> {
    let mut run: Vec<String> = broker
        .as_ref()
        .map(|b| provider_env(b.url, &spec.permissions.network))
        .unwrap_or_default();
    run.extend_from_slice(run_env);
    agent_env(&run, &spec.env, broker)
}

const AZURE_SUFFIXES: [&str; 3] = [
    ".openai.azure.com",
    ".cognitiveservices.azure.com",
    ".services.ai.azure.com",
];

/// Base-URL variables for SDKs whose endpoint depends on the agent's
/// permissions: Gemini always; Azure OpenAI when the allowlist names
/// exactly one resource host; Bedrock (with placeholder AWS keys and the
/// region) when the broker holds a `sigv4` credential for a
/// `bedrock-runtime` or `bedrock` host, whose requests it re-signs.
pub fn provider_env(
    base_url: &str,
    network: &crate::spec::agent::NetworkPermissions,
) -> Vec<String> {
    const PLACEHOLDER: &str = "injected-by-the-qontain-broker";
    const GEMINI: &str = "generativelanguage.googleapis.com";
    let mut env = vec![format!("GOOGLE_GEMINI_BASE_URL={base_url}/egress/{GEMINI}")];
    if network.credentials.contains_key(GEMINI) {
        env.push(format!("GEMINI_API_KEY={PLACEHOLDER}"));
    }
    let mut azure: Vec<String> = network
        .outbound
        .iter()
        .filter_map(|e| e.compile().ok())
        .filter(|e| e.host_pattern().scope() != crate::network::broker::HostScope::Subdomains)
        .map(|e| e.host_pattern().name().to_string())
        .filter(|name| {
            AZURE_SUFFIXES
                .iter()
                .any(|s| name.ends_with(s) && name.len() > s.len())
        })
        .collect();
    azure.dedup();
    if let [host] = &azure[..] {
        env.push(format!("AZURE_OPENAI_ENDPOINT={base_url}/egress/{host}"));
        if network
            .credentials
            .keys()
            .any(|k| k.eq_ignore_ascii_case(host))
        {
            env.push(format!("AZURE_OPENAI_API_KEY={PLACEHOLDER}"));
        }
    }
    let mut aws = false;
    for (host, credential) in &network.credentials {
        let Some(sigv4) = &credential.sigv4 else {
            continue;
        };
        let host = host.to_ascii_lowercase();
        let var = match host.split('.').next() {
            Some("bedrock-runtime") => "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
            Some("bedrock") => "AWS_ENDPOINT_URL_BEDROCK",
            _ => continue,
        };
        env.push(format!("{var}={base_url}/egress/{host}"));
        if !aws && let Some(region) = sigv4.region_for(&host) {
            env.push(format!("AWS_REGION={region}"));
            env.push(format!("AWS_DEFAULT_REGION={region}"));
            env.push(format!("AWS_ACCESS_KEY_ID={PLACEHOLDER}"));
            env.push(format!("AWS_SECRET_ACCESS_KEY={PLACEHOLDER}"));
            aws = true;
        }
    }
    env
}

/// The image's configured environment under the agent's own: an agent
/// variable replaces the image's variable of the same name. Without a PATH
/// from either, Docker's default applies. Docker merges the image
/// environment itself, so only the native and microVM backends use this.
pub fn with_image_env(image: Vec<String>, agent: Vec<String>) -> Vec<String> {
    const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    let key = |entry: &String| entry.split('=').next().unwrap_or_default().to_string();
    let overridden: std::collections::HashSet<String> = agent.iter().map(key).collect();
    let mut env: Vec<String> = image
        .into_iter()
        .filter(|entry| !overridden.contains(&key(entry)))
        .chain(agent)
        .collect();
    if !env.iter().any(|entry| key(entry) == "PATH") {
        env.insert(0, DEFAULT_PATH.to_string());
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brokered_agents_get_placeholder_keys_that_explicit_keys_replace() {
        let get = |env: &[String], k: &str| {
            env.iter()
                .filter_map(|e| e.split_once('='))
                .filter(|(name, _)| *name == k)
                .map(|(_, v)| v.to_string())
                .collect::<Vec<_>>()
        };
        let brokered = agent_env(&[], &HashMap::new(), Some(url("http://b")));
        assert_eq!(
            get(&brokered, "ANTHROPIC_API_KEY"),
            ["injected-by-the-qontain-broker"]
        );
        let explicit = agent_env(
            &["ANTHROPIC_API_KEY=sk-real".into()],
            &HashMap::new(),
            Some(url("http://b")),
        );
        assert_eq!(
            get(&explicit, "ANTHROPIC_API_KEY"),
            ["sk-real"],
            "one entry, the explicit one"
        );
        assert!(get(&agent_env(&[], &HashMap::new(), None), "ANTHROPIC_API_KEY").is_empty());
    }

    #[test]
    fn brokered_agents_proxy_through_the_broker_unless_told_otherwise() {
        assert_eq!(
            proxy_env("http://127.0.0.1:9118", None),
            [
                "HTTPS_PROXY=http://127.0.0.1:9118",
                "https_proxy=http://127.0.0.1:9118",
                "NO_PROXY=127.0.0.1,localhost,::1",
                "no_proxy=127.0.0.1,localhost,::1",
            ]
        );
        assert!(
            proxy_env("http://169.254.169.253", None)
                .contains(&"NO_PROXY=169.254.169.253,127.0.0.1,localhost,::1".to_string())
        );
        let env = agent_env(
            &["HTTPS_PROXY=http://corp:3128".into()],
            &HashMap::from([("no_proxy".to_string(), "internal".to_string())]),
            Some(url("http://172.17.0.1:9000")),
        );
        assert!(env.contains(&"HTTPS_PROXY=http://corp:3128".into()));
        assert!(env.contains(&"https_proxy=http://172.17.0.1:9000".into()));
        assert!(
            !env.iter()
                .any(|e| e.starts_with("http_proxy=") || e.starts_with("HTTP_PROXY="))
        );
        assert!(env.contains(&"no_proxy=internal".into()));
        assert!(env.contains(&"NO_PROXY=172.17.0.1,127.0.0.1,localhost,::1".into()));
        assert!(
            !agent_env(&[], &HashMap::new(), None)
                .iter()
                .any(|e| e.to_ascii_lowercase().contains("proxy"))
        );
    }

    #[test]
    fn provider_variables_follow_the_permissions_and_yield_to_explicit_ones() {
        let network: crate::spec::agent::NetworkPermissions = serde_yaml::from_str(
            "outbound: [=myres.openai.azure.com, openai.azure.com, bedrock-runtime.eu-west-1.amazonaws.com, generativelanguage.googleapis.com]\n\
             credentials:\n  bedrock-runtime.eu-west-1.amazonaws.com: {sigv4: {service: bedrock}}\n  myres.openai.azure.com: {header: api-key, from_env: K}\n",
        )
        .unwrap();
        let env = provider_env("http://b", &network);
        for expected in [
            "GOOGLE_GEMINI_BASE_URL=http://b/egress/generativelanguage.googleapis.com",
            "AZURE_OPENAI_ENDPOINT=http://b/egress/myres.openai.azure.com",
            "AZURE_OPENAI_API_KEY=injected-by-the-qontain-broker",
            "AWS_ENDPOINT_URL_BEDROCK_RUNTIME=http://b/egress/bedrock-runtime.eu-west-1.amazonaws.com",
            "AWS_REGION=eu-west-1",
            "AWS_ACCESS_KEY_ID=injected-by-the-qontain-broker",
        ] {
            assert!(env.contains(&expected.to_string()), "{expected}: {env:?}");
        }
        assert!(!env.iter().any(|e| e.starts_with("GEMINI_API_KEY=")));

        let plain = provider_env("http://b", &Default::default());
        assert_eq!(
            plain,
            ["GOOGLE_GEMINI_BASE_URL=http://b/egress/generativelanguage.googleapis.com"]
        );

        let mut spec: crate::spec::AgentSpec = serde_yaml::from_str(
            "name: a\nversion: \"1\"\nruntime: {base: busybox}\nmodel: m\nentrypoint: x\n",
        )
        .unwrap();
        spec.permissions.network = network;
        let env = agent_env_for(
            &["AWS_REGION=us-west-2".into()],
            &spec,
            Some(url("http://b")),
        );
        let regions: Vec<_> = env
            .iter()
            .filter(|e| e.starts_with("AWS_REGION="))
            .collect();
        assert_eq!(regions, ["AWS_REGION=us-west-2"]);
        assert!(agent_env_for(&[], &spec, None).is_empty());
    }

    #[test]
    fn agent_env_overrides_the_image_env() {
        let env = with_image_env(
            vec!["PATH=/usr/local/bin:/usr/bin".into(), "LANG=C.UTF-8".into()],
            vec!["LANG=en_US.UTF-8".into(), "QONTAIN_BROKER=x".into()],
        );
        assert_eq!(
            env,
            [
                "PATH=/usr/local/bin:/usr/bin",
                "LANG=en_US.UTF-8",
                "QONTAIN_BROKER=x"
            ]
        );
        let env = with_image_env(vec![], vec!["A=1".into()]);
        assert!(
            env[0].starts_with("PATH=/usr/local/sbin:/usr/local/bin:"),
            "{env:?}"
        );
        assert_eq!(env[1], "A=1");
    }

    #[test]
    fn run_then_spec_then_broker_variables() {
        let spec = HashMap::from([("B".to_string(), "2".to_string())]);
        let env = agent_env(&["A=1".into()], &spec, Some(url("http://10.0.0.1:9")));
        assert_eq!(env[..2], PLACEHOLDER_KEYS);
        assert_eq!(env[2..6], proxy_env("http://10.0.0.1:9", None)[..]);
        assert_eq!(env[6..8], ["A=1", "B=2"]);
        assert!(
            env.contains(&"ANTHROPIC_BASE_URL=http://10.0.0.1:9/egress/api.anthropic.com".into())
        );
        assert!(env.contains(&"QONTAIN_BROKER=http://10.0.0.1:9".into()));
        assert_eq!(agent_env(&[], &spec, None), ["B=2"]);
        assert!(!env.iter().any(|e| e.starts_with("QONTAIN_BROKER_TOKEN=")));
    }

    #[test]
    fn brokered_agents_get_the_broker_token_last() {
        let broker = BrokerEnv {
            url: "http://b",
            token: Some("t0ken"),
        };
        let env = agent_env(
            &["QONTAIN_BROKER_TOKEN=forged".into()],
            &HashMap::new(),
            Some(broker),
        );
        let tokens: Vec<&String> = env
            .iter()
            .filter(|e| e.starts_with("QONTAIN_BROKER_TOKEN="))
            .collect();
        assert_eq!(tokens, ["QONTAIN_BROKER_TOKEN=t0ken"]);
    }

    #[test]
    fn the_proxy_url_carries_the_broker_token_escaped() {
        let env = proxy_env("http://10.0.0.1:9", Some("a b/c"));
        assert_eq!(env[0], "HTTPS_PROXY=http://qontain:a%20b%2Fc@10.0.0.1:9");
        assert!(env.contains(&"NO_PROXY=10.0.0.1,127.0.0.1,localhost,::1".to_string()));
    }

    fn url(url: &str) -> BrokerEnv<'_> {
        BrokerEnv { url, token: None }
    }
}
