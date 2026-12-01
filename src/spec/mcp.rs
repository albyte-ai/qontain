//! MCP servers an agent reaches through the broker's `/mcp/{server}` route
//! (`permissions.mcp` in a Qontainfile, `mcp` on a compose service and on
//! an agent of the broker config), keyed by a server name that follows the
//! agent name rules, since it appears in a URL path and a variable name.
//!
//! A server's `url`, `credential` and `private` come only from the local
//! invocation: an image naming them could point the operator's secret at a
//! host of its choosing (see `AgentSpec::strip_host_access`).

use super::credentials::CredentialSpec;
use super::name::AgentName;
use super::outbound::OutboundEntry;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

/// Server name -> the server and what the agent may use of it.
pub type McpMap = BTreeMap<String, McpServerSpec>;

/// The scheme every MCP server URL uses, unless the server is `private`.
const TLS_SCHEME: &str = "https";
/// The scheme a `private` server may use as well.
const PLAIN_SCHEME: &str = "http";

/// The server-initiated interactions `server_requests` may name.
pub const SERVER_REQUEST_KINDS: [&str; 3] = ["sampling", "elicitation", "roots"];

/// One MCP server an agent may reach, and which of its tools.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpServerSpec {
    /// The server's Streamable HTTP endpoint: `https`, or `http` with
    /// `private`; no user name, password or fragment.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// The credential the broker sets on every request to `url`; the agent
    /// never holds it, and any credential the agent sends is dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialSpec>,
    /// Allow a private or loopback address, and `http`, for this server.
    /// Link-local addresses are refused even then.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// The tools the agent sees in `tools/list` and may call. Empty: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<McpTool>,
    /// Not supported yet; a non-empty list is refused by validation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    /// Not supported yet; a non-empty list is refused by validation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prompts: Vec<String>,
    /// Not supported yet: the broker refuses every server-initiated
    /// request, so a non-empty list is refused by validation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_requests: Vec<String>,
    /// A stdio server qontain would launch. Not supported yet; refused by
    /// validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<serde_json::Value>,
}

/// An allowlisted tool: its name, and a definition digest to pin it to
/// (not supported yet; refused by validation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpTool {
    pub name: String,
    pub sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedTool {
    name: String,
    #[serde(default)]
    sha256: Option<String>,
}

impl From<&str> for McpTool {
    fn from(name: &str) -> Self {
        Self {
            name: name.to_string(),
            sha256: None,
        }
    }
}

/// How a tool is written: its name alone unless it is pinned.
#[derive(Serialize)]
#[serde(untagged)]
enum WrittenTool<'a> {
    Name(&'a str),
    Pinned { name: &'a str, sha256: &'a str },
}

impl Serialize for McpTool {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let written = match &self.sha256 {
            Some(sha256) => WrittenTool::Pinned {
                name: &self.name,
                sha256,
            },
            None => WrittenTool::Name(&self.name),
        };
        written.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for McpTool {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = McpTool;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a tool name or a map {name, sha256}")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<McpTool, E> {
                Ok(McpTool::from(v))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<McpTool, A::Error> {
                let pinned =
                    PinnedTool::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(McpTool {
                    name: pinned.name,
                    sha256: pinned.sha256,
                })
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

impl McpServerSpec {
    /// The tool names the agent may use.
    pub fn tool_names(&self) -> Vec<String> {
        self.tools.iter().map(|t| t.name.clone()).collect()
    }

    /// Checks that need only this server: a usable URL and credential, and
    /// nothing a later qontain version will support. Returns the URL.
    pub fn validate(&self) -> anyhow::Result<reqwest::Url> {
        if self.command.is_some() {
            anyhow::bail!(
                "command (a stdio server qontain launches) is not supported yet; run the server \
                 behind Streamable HTTP and set url"
            );
        }
        let url = self.checked_url()?;
        if let Some(credential) = &self.credential {
            let host = url_host(&url);
            if crate::network::broker::egress_host(&host).is_none() {
                anyhow::bail!(
                    "credential: the broker holds credentials for host names and IPv4 addresses \
                     only, and {host} is neither"
                );
            }
            credential.validate(&host)?;
        }
        let mut seen = HashSet::new();
        for tool in &self.tools {
            if tool.name.trim().is_empty() {
                anyhow::bail!("a tool name is empty");
            }
            if !seen.insert(tool.name.as_str()) {
                anyhow::bail!("tool {} is listed twice", tool.name);
            }
            if tool.sha256.is_some() {
                anyhow::bail!(
                    "tool {}: definition pins (sha256) are not supported yet",
                    tool.name
                );
            }
        }
        if !self.resources.is_empty() || !self.prompts.is_empty() {
            anyhow::bail!(
                "resources and prompts are not supported yet: the broker refuses every resources/* \
                 and prompts/* method"
            );
        }
        for kind in &self.server_requests {
            if !SERVER_REQUEST_KINDS.contains(&kind.as_str()) {
                anyhow::bail!(
                    "server_requests: {kind:?} is not one of {}",
                    SERVER_REQUEST_KINDS.join(", ")
                );
            }
        }
        if !self.server_requests.is_empty() {
            anyhow::bail!(
                "server_requests is not supported yet: the broker refuses every sampling, \
                 elicitation and roots request a server sends"
            );
        }
        Ok(url)
    }

    /// `url`, once it passes the URL rules.
    fn checked_url(&self) -> anyhow::Result<reqwest::Url> {
        let url = reqwest::Url::parse(&self.url)
            .map_err(|_| anyhow::anyhow!("url {:?} is not a URL", self.url))?;
        match url.scheme() {
            TLS_SCHEME => {}
            PLAIN_SCHEME if self.private => {}
            PLAIN_SCHEME => {
                anyhow::bail!("url {}: http needs private: true; use https", self.url)
            }
            other => anyhow::bail!("url {}: {other}:// is not supported; use https", self.url),
        }
        if !url.username().is_empty() || url.password().is_some() {
            anyhow::bail!(
                "url {}: a user name or password does not belong in the URL; use credential",
                self.url
            );
        }
        if url.fragment().is_some() {
            anyhow::bail!("url {}: a fragment is not allowed", self.url);
        }
        Ok(url)
    }
}

/// The host of a server URL, without the brackets of an IPv6 address.
/// Every `http` and `https` URL has one.
pub fn url_host(url: &reqwest::Url) -> String {
    url.host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

/// Refuse a server name that cannot appear in `/mcp/{server}` and in a
/// variable name: the agent name rules apply.
pub fn validate_server_name(name: &str) -> anyhow::Result<()> {
    AgentName::parse(name).map(|_| ()).map_err(|_| {
        anyhow::anyhow!(
            "server name {name:?} is invalid: use lowercase letters, digits, '-' and '_', \
             starting with a letter or digit"
        )
    })
}

/// Validate an agent's MCP servers: valid names, each server well-formed,
/// and no server's host also reachable through the agent's `outbound`
/// entries or `direct` openings, which would let it skip the MCP
/// allowlist. `outbound` is `None` where the allowlist is not known yet (a
/// compose service whose outbound comes from its image).
pub fn validate_mcp(
    servers: &McpMap,
    outbound: Option<&[OutboundEntry]>,
    direct: &[String],
) -> anyhow::Result<()> {
    for (name, server) in servers {
        validate_server_name(name)?;
        let context = |e: anyhow::Error| anyhow::anyhow!("server {name}: {e}");
        let host = url_host(&server.validate().map_err(context)?);
        if let Some(entry) = outbound.and_then(|o| covering_outbound(o, &host)) {
            anyhow::bail!(
                "server {name}: {host} is also covered by outbound entry {}, so the agent could \
                 reach the server through /egress and skip the MCP allowlist; remove it from \
                 outbound",
                entry.host()
            );
        }
        if let Some(cidr) = covering_direct(direct, &host) {
            anyhow::bail!(
                "server {name}: {host} is also opened by direct entry {cidr}, so the agent could \
                 reach the server directly and skip the MCP allowlist; remove it from direct"
            );
        }
    }
    Ok(())
}

/// The first outbound entry that covers `host`, whatever its port, methods
/// and paths.
fn covering_outbound<'a>(outbound: &'a [OutboundEntry], host: &str) -> Option<&'a OutboundEntry> {
    outbound
        .iter()
        .find(|entry| super::outbound::covers_host(std::slice::from_ref(*entry), host))
}

/// The first `direct` entry whose address or CIDR contains `host`, when
/// `host` is an IP address.
fn covering_direct<'a>(direct: &'a [String], host: &str) -> Option<&'a str> {
    let ip: IpAddr = host.parse().ok()?;
    direct
        .iter()
        .map(String::as_str)
        .find(|entry| match entry.parse::<ipnet::IpNet>() {
            Ok(net) => net.contains(&ip),
            Err(_) => entry.parse::<IpAddr>().is_ok_and(|a| a == ip),
        })
}

/// `name (host: tool, tool)` for each server, for the grants an operator
/// reviews.
pub fn describe(servers: &McpMap) -> Vec<String> {
    servers
        .iter()
        .map(|(name, server)| {
            let host = reqwest::Url::parse(&server.url)
                .map(|u| url_host(&u))
                .unwrap_or_default();
            format!("{name} ({host}: {})", server.tool_names().join(", "))
        })
        .collect()
}

#[cfg(test)]
mod tests;
