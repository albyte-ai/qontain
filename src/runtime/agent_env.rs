//! The environment an agent starts with, shared by every backend.

use std::collections::HashMap;

/// Variables that point standard LLM SDKs, and qontain's own SDK, at the
/// egress broker reachable at `base_url` from inside the sandbox.
pub fn broker_env(base_url: &str) -> Vec<String> {
    vec![
        format!("ANTHROPIC_BASE_URL={base_url}/egress/api.anthropic.com"),
        format!("OPENAI_BASE_URL={base_url}/egress/api.openai.com/v1"),
        format!("QONTAIN_EGRESS={base_url}/egress"),
        format!("QONTAIN_BROKER={base_url}"),
    ]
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
pub fn proxy_env(base_url: &str) -> Vec<String> {
    let authority = base_url
        .split_once("://")
        .map_or(base_url, |(_, rest)| rest);
    let authority = authority.split('/').next().unwrap_or_default();
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    let mut no_proxy = vec![host, "127.0.0.1", "localhost", "::1"];
    no_proxy.dedup();
    let no_proxy = no_proxy.join(",");
    ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"]
        .iter()
        .map(|name| format!("{name}={base_url}"))
        .chain(
            ["NO_PROXY", "no_proxy"]
                .iter()
                .map(|name| format!("{name}={no_proxy}")),
        )
        .collect()
}

/// The agent's own variables: placeholder keys and proxy variables when
/// brokered, then the
/// run's (`--env`, compose `env:`), then the spec's, then the broker's.
/// Later entries win, so an explicit key replaces a placeholder.
pub fn agent_env(
    run_env: &[String],
    spec_env: &HashMap<String, String>,
    broker_url: Option<&str>,
) -> Vec<String> {
    let mut spec: Vec<String> = spec_env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    spec.sort();
    let placeholders: Vec<String> = broker_url
        .map(|url| {
            PLACEHOLDER_KEYS
                .iter()
                .map(|k| k.to_string())
                .chain(proxy_env(url))
                .collect()
        })
        .unwrap_or_default();
    let merged: Vec<String> = placeholders
        .into_iter()
        .chain(run_env.iter().cloned())
        .chain(spec)
        .chain(broker_url.map(broker_env).unwrap_or_default())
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
        let brokered = agent_env(&[], &HashMap::new(), Some("http://b"));
        assert_eq!(
            get(&brokered, "ANTHROPIC_API_KEY"),
            ["injected-by-the-qontain-broker"]
        );
        let explicit = agent_env(
            &["ANTHROPIC_API_KEY=sk-real".into()],
            &HashMap::new(),
            Some("http://b"),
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
            proxy_env("http://127.0.0.1:9118"),
            [
                "HTTPS_PROXY=http://127.0.0.1:9118",
                "HTTP_PROXY=http://127.0.0.1:9118",
                "https_proxy=http://127.0.0.1:9118",
                "http_proxy=http://127.0.0.1:9118",
                "NO_PROXY=127.0.0.1,localhost,::1",
                "no_proxy=127.0.0.1,localhost,::1",
            ]
        );
        assert!(
            proxy_env("http://169.254.169.253")
                .contains(&"NO_PROXY=169.254.169.253,127.0.0.1,localhost,::1".to_string())
        );
        let env = agent_env(
            &["HTTPS_PROXY=http://corp:3128".into()],
            &HashMap::from([("no_proxy".to_string(), "internal".to_string())]),
            Some("http://172.17.0.1:9000"),
        );
        assert!(env.contains(&"HTTPS_PROXY=http://corp:3128".into()));
        assert!(env.contains(&"http_proxy=http://172.17.0.1:9000".into()));
        assert!(env.contains(&"no_proxy=internal".into()));
        assert!(env.contains(&"NO_PROXY=172.17.0.1,127.0.0.1,localhost,::1".into()));
        assert!(
            !agent_env(&[], &HashMap::new(), None)
                .iter()
                .any(|e| e.to_ascii_lowercase().contains("proxy"))
        );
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
        let env = agent_env(&["A=1".into()], &spec, Some("http://10.0.0.1:9"));
        assert_eq!(env[..2], PLACEHOLDER_KEYS);
        assert_eq!(env[2..8], proxy_env("http://10.0.0.1:9")[..]);
        assert_eq!(env[8..10], ["A=1", "B=2"]);
        assert!(
            env.contains(&"ANTHROPIC_BASE_URL=http://10.0.0.1:9/egress/api.anthropic.com".into())
        );
        assert!(env.contains(&"QONTAIN_BROKER=http://10.0.0.1:9".into()));
        assert_eq!(agent_env(&[], &spec, None), ["B=2"]);
    }
}
