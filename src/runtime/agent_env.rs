//! The environment an agent starts with, shared by every backend.

use crate::spec::agent::NetworkPermissions;
use std::collections::{HashMap, HashSet};

/// What a brokered agent is given in place of an API key. The SDKs refuse
/// to build a client without a key, and the broker replaces this one with
/// the real credential on hosts that have one configured.
pub const PLACEHOLDER_SECRET: &str = "injected-by-the-qontain-broker";

/// The SDK key variables every brokered agent gets a placeholder for.
const PLACEHOLDER_KEY_VARS: [&str; 2] = ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"];

/// The user name the broker token is sent as in proxy URLs.
const PROXY_USER: &str = "qontain";

/// Never proxied: the broker itself is added to these.
const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "::1"];

const GEMINI_HOST: &str = "generativelanguage.googleapis.com";

/// Host name suffixes of Azure OpenAI resources.
const AZURE_SUFFIXES: [&str; 3] = [
    ".openai.azure.com",
    ".cognitiveservices.azure.com",
    ".services.ai.azure.com",
];

/// Each MCP server's broker URL is in this prefix and the server's name,
/// uppercased with `-` as `_`.
const MCP_ENV_PREFIX: &str = "QONTAIN_MCP_";

/// Docker's default, for an image and agent that set no PATH.
const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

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

/// `KEY=<placeholder>` for each SDK key variable a brokered agent is given.
pub fn placeholder_keys() -> Vec<String> {
    PLACEHOLDER_KEY_VARS
        .iter()
        .map(|var| format!("{var}={PLACEHOLDER_SECRET}"))
        .collect()
}

/// Forward-proxy variables, so tools without a base-URL variable (pip, npm,
/// curl and the like) reach allowlisted hosts through the broker's CONNECT
/// mode. The broker itself and loopback are never proxied.
pub fn proxy_env(base_url: &str, token: Option<&str>) -> Vec<String> {
    let (scheme, rest) = base_url.split_once("://").unwrap_or(("http", base_url));
    let proxy_url = match token {
        Some(token) => format!("{scheme}://{PROXY_USER}:{}@{rest}", percent_encode(token)),
        None => base_url.to_string(),
    };
    let no_proxy = no_proxy_hosts(rest).join(",");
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

/// The broker's host (from `host[:port][/path]`), then loopback, once each.
fn no_proxy_hosts(authority_and_path: &str) -> Vec<&str> {
    let authority = authority_and_path.split('/').next().unwrap_or_default();
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    std::iter::once(host)
        .chain(LOOPBACK_HOSTS.into_iter().filter(|h| *h != host))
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

/// The name of a `NAME=value` entry.
fn var_name(entry: &str) -> &str {
    entry.split('=').next().unwrap_or_default()
}

/// The agent's own variables: placeholder keys and proxy variables when
/// brokered, then the run's (`--env`, compose `env:`), then the spec's, then
/// the broker's. Later entries win, so an explicit key replaces a
/// placeholder.
pub fn agent_env(
    run_env: &[String],
    spec_env: &HashMap<String, String>,
    broker: Option<BrokerEnv>,
) -> Vec<String> {
    let mut spec: Vec<String> = spec_env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    spec.sort();
    let defaults: Vec<String> = broker
        .map(|broker| {
            placeholder_keys()
                .into_iter()
                .chain(proxy_env(broker.url, broker.token))
                .collect()
        })
        .unwrap_or_default();
    let merged: Vec<String> = defaults
        .into_iter()
        .chain(run_env.iter().cloned())
        .chain(spec)
        .chain(broker.map(broker_env).unwrap_or_default())
        .collect();
    last_wins(merged)
}

/// One entry per variable, the last one given, in the order the winners
/// were given.
fn last_wins(entries: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut env: Vec<String> = entries
        .into_iter()
        .rev()
        .filter(|entry| seen.insert(var_name(entry).to_string()))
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
        .map(|b| {
            let mut env = provider_env(b.url, &spec.permissions.network);
            env.extend(mcp_env(b.url, &spec.permissions.mcp));
            env
        })
        .unwrap_or_default();
    run.extend_from_slice(run_env);
    agent_env(&run, &spec.env, broker)
}

/// `QONTAIN_MCP_<SERVER>=<broker>/mcp/<server>` for each MCP server the
/// agent is granted: the URL its MCP client connects to instead of the
/// server's.
pub fn mcp_env(base_url: &str, servers: &crate::spec::mcp::McpMap) -> Vec<String> {
    servers
        .keys()
        .map(|name| {
            let var = name.to_ascii_uppercase().replace('-', "_");
            format!("{MCP_ENV_PREFIX}{var}={base_url}/mcp/{name}")
        })
        .collect()
}

/// Base-URL variables for SDKs whose endpoint depends on the agent's
/// permissions: Gemini always; Azure OpenAI when the allowlist names
/// exactly one resource host; Bedrock (with placeholder AWS keys and the
/// region) when the broker holds a `sigv4` credential for a
/// `bedrock-runtime` or `bedrock` host, whose requests it re-signs.
pub fn provider_env(base_url: &str, network: &NetworkPermissions) -> Vec<String> {
    let mut env = gemini_env(base_url, network);
    env.extend(azure_env(base_url, network));
    env.extend(bedrock_env(base_url, network));
    env
}

fn gemini_env(base_url: &str, network: &NetworkPermissions) -> Vec<String> {
    let mut env = vec![format!(
        "GOOGLE_GEMINI_BASE_URL={base_url}/egress/{GEMINI_HOST}"
    )];
    if network.credentials.contains_key(GEMINI_HOST) {
        env.push(format!("GEMINI_API_KEY={PLACEHOLDER_SECRET}"));
    }
    env
}

/// Whether `host` names one Azure OpenAI resource: a name under one of the
/// suffixes, not the suffix itself.
fn is_azure_resource(host: &str) -> bool {
    AZURE_SUFFIXES.iter().any(|suffix| {
        host.strip_suffix(suffix)
            .is_some_and(|resource| !resource.is_empty())
    })
}

/// The Azure resource the allowlist names exactly, if it names only one.
fn azure_resource(network: &NetworkPermissions) -> Option<String> {
    let mut hosts: Vec<String> = network
        .outbound
        .iter()
        .filter_map(|entry| entry.compile().ok())
        .filter(|entry| {
            entry.host_pattern().scope() != crate::network::broker::HostScope::Subdomains
        })
        .map(|entry| entry.host_pattern().name().to_string())
        .filter(|host| is_azure_resource(host))
        .collect();
    hosts.dedup();
    match <[String; 1]>::try_from(hosts) {
        Ok([host]) => Some(host),
        Err(_) => None,
    }
}

fn azure_env(base_url: &str, network: &NetworkPermissions) -> Vec<String> {
    let Some(host) = azure_resource(network) else {
        return Vec::new();
    };
    let mut env = vec![format!("AZURE_OPENAI_ENDPOINT={base_url}/egress/{host}")];
    if network
        .credentials
        .keys()
        .any(|k| k.eq_ignore_ascii_case(&host))
    {
        env.push(format!("AZURE_OPENAI_API_KEY={PLACEHOLDER_SECRET}"));
    }
    env
}

/// The AWS SDK endpoint variable for a Bedrock host, by its first label.
fn bedrock_endpoint_var(host: &str) -> Option<&'static str> {
    match host.split('.').next() {
        Some("bedrock-runtime") => Some("AWS_ENDPOINT_URL_BEDROCK_RUNTIME"),
        Some("bedrock") => Some("AWS_ENDPOINT_URL_BEDROCK"),
        _ => None,
    }
}

/// An endpoint variable for each Bedrock host the broker signs for, and
/// the region and placeholder keys of the first whose region is known.
fn bedrock_env(base_url: &str, network: &NetworkPermissions) -> Vec<String> {
    let mut env = Vec::new();
    let mut has_region = false;
    for (host, credential) in &network.credentials {
        let Some(sigv4) = &credential.sigv4 else {
            continue;
        };
        let host = host.to_ascii_lowercase();
        let Some(var) = bedrock_endpoint_var(&host) else {
            continue;
        };
        env.push(format!("{var}={base_url}/egress/{host}"));
        if has_region {
            continue;
        }
        if let Some(region) = sigv4.region_for(&host) {
            env.extend([
                format!("AWS_REGION={region}"),
                format!("AWS_DEFAULT_REGION={region}"),
                format!("AWS_ACCESS_KEY_ID={PLACEHOLDER_SECRET}"),
                format!("AWS_SECRET_ACCESS_KEY={PLACEHOLDER_SECRET}"),
            ]);
            has_region = true;
        }
    }
    env
}

/// The image's configured environment under the agent's own: an agent
/// variable replaces the image's variable of the same name. Without a PATH
/// from either, Docker's default applies. Docker merges the image
/// environment itself, so only the native and microVM backends use this.
pub fn with_image_env(image: Vec<String>, agent: Vec<String>) -> Vec<String> {
    let overridden: HashSet<String> = agent.iter().map(|e| var_name(e).to_string()).collect();
    let mut env: Vec<String> = image
        .into_iter()
        .filter(|entry| !overridden.contains(var_name(entry)))
        .chain(agent)
        .collect();
    if !env.iter().any(|entry| var_name(entry) == "PATH") {
        env.insert(0, DEFAULT_PATH.to_string());
    }
    env
}

#[cfg(test)]
mod tests;
