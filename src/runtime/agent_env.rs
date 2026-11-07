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

/// The agent's own variables: the run's (`--env`, compose `env:`), then the
/// spec's, then the broker's when one is given. Later entries win.
pub fn agent_env(
    run_env: &[String],
    spec_env: &HashMap<String, String>,
    broker_url: Option<&str>,
) -> Vec<String> {
    let mut spec: Vec<String> = spec_env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    spec.sort();
    run_env
        .iter()
        .cloned()
        .chain(spec)
        .chain(broker_url.map(broker_env).unwrap_or_default())
        .collect()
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
        assert_eq!(env[..2], ["A=1", "B=2"]);
        assert!(
            env.contains(&"ANTHROPIC_BASE_URL=http://10.0.0.1:9/egress/api.anthropic.com".into())
        );
        assert!(env.contains(&"QONTAIN_BROKER=http://10.0.0.1:9".into()));
        assert_eq!(agent_env(&[], &spec, None), ["B=2"]);
    }
}
