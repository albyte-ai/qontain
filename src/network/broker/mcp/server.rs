//! An MCP server as an agent's policy holds it: where it is (a URL, or the
//! pipes of a stdio server qontain launched), which tools the agent may
//! use, and the credential the broker sends it.

use super::super::Credential;
use super::stdio::StdioConnection;
use crate::spec::mcp::{McpServerSpec, url_host, validate_server_name};

/// An MCP server an agent reaches at `/mcp/{name}`.
#[derive(Debug, Clone)]
pub struct McpServer {
    name: String,
    tools: Vec<String>,
    credential: Option<Credential>,
    endpoint: Endpoint,
}

#[derive(Debug, Clone)]
enum Endpoint {
    Http {
        url: reqwest::Url,
        host: String,
        private: bool,
    },
    /// The server's pipes, once it is running.
    Stdio(Option<StdioConnection>),
}

/// Where a request to a server goes.
pub(in super::super) enum Target<'a> {
    Http(&'a reqwest::Url),
    /// A stdio server, or `None` when it is not running.
    Stdio(Option<&'a StdioConnection>),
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

    /// A stdio server qontain launched, spoken to over `connection`, whose
    /// `tools` the agent may list and call.
    pub fn stdio(name: &str, tools: &[&str], connection: StdioConnection) -> anyhow::Result<Self> {
        validate_server_name(name).map_err(|e| anyhow::anyhow!("MCP {e}"))?;
        Ok(Self {
            name: name.to_string(),
            tools: tools.iter().map(|t| t.to_string()).collect(),
            credential: None,
            endpoint: Endpoint::Stdio(Some(connection)),
        })
    }

    /// The server a spec declares, its credential read now from qontain's
    /// environment or a file. A stdio server is not running until
    /// [`Self::with_connection`]. Errors name the server and the source,
    /// never the secret.
    pub fn from_spec(name: &str, spec: &McpServerSpec) -> anyhow::Result<Self> {
        let mut server = Self::checked(name, spec)?;
        if let (Some(credential), Endpoint::Http { host, .. }) =
            (&spec.credential, &server.endpoint)
        {
            let map =
                crate::spec::credentials::CredentialMap::from([(host.clone(), credential.clone())]);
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
        let endpoint = match url {
            Some(url) => Endpoint::Http {
                host: url_host(&url),
                url,
                private: spec.private,
            },
            None => Endpoint::Stdio(None),
        };
        Ok(Self {
            name: name.to_string(),
            tools: spec.tool_names(),
            credential: None,
            endpoint,
        })
    }

    /// This server with `credential` set on every request to it.
    pub fn with_credential(mut self, credential: Credential) -> Self {
        self.credential = Some(credential);
        self
    }

    /// This stdio server, running and spoken to over `connection`. A server
    /// at a URL is returned unchanged.
    pub fn with_connection(mut self, connection: StdioConnection) -> Self {
        if let Endpoint::Stdio(slot) = &mut self.endpoint {
            *slot = Some(connection);
        }
        self
    }

    /// The name in `/mcp/{name}`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether qontain launched this server and speaks stdio to it.
    pub fn is_stdio(&self) -> bool {
        matches!(self.endpoint, Endpoint::Stdio(_))
    }

    pub(in super::super) fn target(&self) -> Target<'_> {
        match &self.endpoint {
            Endpoint::Http { url, .. } => Target::Http(url),
            Endpoint::Stdio(connection) => Target::Stdio(connection.as_ref()),
        }
    }

    /// The URL's host, without brackets around an IPv6 address; empty for
    /// a stdio server.
    pub(in super::super) fn host(&self) -> &str {
        match &self.endpoint {
            Endpoint::Http { host, .. } => host,
            Endpoint::Stdio(_) => "",
        }
    }

    pub(in super::super) fn is_private(&self) -> bool {
        matches!(self.endpoint, Endpoint::Http { private: true, .. })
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
