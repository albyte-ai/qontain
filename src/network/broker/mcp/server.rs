//! An MCP server as an agent's policy holds it: where it is, which tools
//! the agent may use, and the credential the broker sends it.

use super::super::Credential;
use crate::spec::mcp::{McpServerSpec, url_host, validate_server_name};

/// An MCP server an agent reaches at `/mcp/{name}`.
#[derive(Debug, Clone)]
pub struct McpServer {
    name: String,
    url: reqwest::Url,
    host: String,
    private: bool,
    tools: Vec<String>,
    credential: Option<Credential>,
}

impl McpServer {
    /// A server at `url` (`https`, or `http` when `private`) whose `tools`
    /// the agent may list and call; validated as a spec's server is.
    pub fn new(name: &str, url: &str, private: bool, tools: &[&str]) -> anyhow::Result<Self> {
        let spec = McpServerSpec {
            url: url.to_string(),
            private,
            tools: tools.iter().map(|t| (*t).into()).collect(),
            ..Default::default()
        };
        Self::checked(name, &spec)
    }

    /// The server a spec declares, its credential read now from qontain's
    /// environment or a file. Errors name the server and the source, never
    /// the secret.
    pub fn from_spec(name: &str, spec: &McpServerSpec) -> anyhow::Result<Self> {
        let mut server = Self::checked(name, spec)?;
        if let Some(credential) = &spec.credential {
            let map = crate::spec::credentials::CredentialMap::from([(
                server.host.clone(),
                credential.clone(),
            )]);
            let resolved = crate::spec::credentials::resolve_credentials(&map)
                .map_err(|e| anyhow::anyhow!("MCP server {name}: {e}"))?;
            server.credential = resolved.first().map(|resolved| {
                Credential::from_resolved(resolved).expect(
                    "a resolved credential has the host, header and value it was validated with",
                )
            });
        }
        Ok(server)
    }

    fn checked(name: &str, spec: &McpServerSpec) -> anyhow::Result<Self> {
        validate_server_name(name).map_err(|e| anyhow::anyhow!("MCP {e}"))?;
        let url = spec
            .validate()
            .map_err(|e| anyhow::anyhow!("MCP server {name}: {e}"))?;
        Ok(Self {
            name: name.to_string(),
            host: url_host(&url),
            url,
            private: spec.private,
            tools: spec.tool_names(),
            credential: None,
        })
    }

    /// This server with `credential` set on every request to it.
    pub fn with_credential(mut self, credential: Credential) -> Self {
        self.credential = Some(credential);
        self
    }

    /// The name in `/mcp/{name}`.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub(in super::super) fn url(&self) -> &reqwest::Url {
        &self.url
    }

    /// The URL's host, without brackets around an IPv6 address.
    pub(in super::super) fn host(&self) -> &str {
        &self.host
    }

    pub(in super::super) fn is_private(&self) -> bool {
        self.private
    }

    pub(in super::super) fn tools(&self) -> &[String] {
        &self.tools
    }

    pub(in super::super) fn credential(&self) -> Option<&Credential> {
        self.credential.as_ref()
    }
}

#[cfg(test)]
mod tests;
