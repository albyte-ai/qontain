//! Validated identifiers used in specs: agent names, channel names and
//! versions. Agent names become file names (`run-<name>.log`), network and
//! container names, and broker policy keys, so they are restricted to a
//! small ASCII alphabet that is safe in all of those places.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Longest agent name: the DNS label limit.
pub const MAX_AGENT_NAME_LEN: usize = 63;
const MAX_CHANNEL_NAME_LEN: usize = 63;
const MAX_VERSION_LEN: usize = 128;

/// An agent name: `[a-z0-9][a-z0-9_-]{0,62}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AgentName(String);

impl AgentName {
    /// Check `name` against the agent name alphabet and length.
    pub fn parse(name: &str) -> anyhow::Result<Self> {
        if name.is_empty() {
            anyhow::bail!("agent name is required");
        }
        if name.len() > MAX_AGENT_NAME_LEN {
            anyhow::bail!(
                "agent name must be {MAX_AGENT_NAME_LEN} characters or fewer, got {}",
                name.len()
            );
        }
        let mut chars = name.chars();
        let first = chars.next().unwrap_or_default();
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            anyhow::bail!(
                "invalid agent name {:?}: must start with a lowercase letter or digit",
                name
            );
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
            anyhow::bail!(
                "invalid agent name {:?}: only lowercase letters, digits, '-' and '_' are allowed",
                name
            );
        }
        Ok(Self(name.to_string()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AgentName {
    type Error = anyhow::Error;
    fn try_from(name: String) -> anyhow::Result<Self> {
        Self::parse(&name)
    }
}

impl From<AgentName> for String {
    fn from(name: AgentName) -> Self {
        name.0
    }
}

impl AsRef<str> for AgentName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AgentName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A wire channel name: `[a-z0-9_-]{1,63}`.
pub fn validate_channel_name(channel: &str) -> anyhow::Result<()> {
    if channel.is_empty() {
        anyhow::bail!("channel name is empty");
    }
    if channel.len() > MAX_CHANNEL_NAME_LEN {
        anyhow::bail!(
            "channel name {:?} is longer than {MAX_CHANNEL_NAME_LEN} characters",
            channel
        );
    }
    if !channel
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        anyhow::bail!(
            "invalid channel name {:?}: only lowercase letters, digits, '-' and '_' are allowed",
            channel
        );
    }
    Ok(())
}

/// A wire source `agent.channel`, split and validated.
pub fn parse_wire_source(from: &str) -> anyhow::Result<(AgentName, String)> {
    let (agent, channel) = from
        .split_once('.')
        .ok_or_else(|| anyhow::anyhow!("wire 'from' must be 'agent.channel', got '{from}'"))?;
    let agent = AgentName::parse(agent).map_err(|e| anyhow::anyhow!("wire '{from}': {e}"))?;
    validate_channel_name(channel).map_err(|e| anyhow::anyhow!("wire '{from}': {e}"))?;
    Ok((agent, channel.to_string()))
}

/// Whether `name` can be an environment variable's name: not empty, and
/// without `=` or NUL, which the environment cannot hold.
pub fn is_env_var_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['=', '\0'])
}

/// An agent version, which becomes an image tag: `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`.
pub fn validate_version(version: &str) -> anyhow::Result<()> {
    let mut chars = version.chars();
    let Some(first) = chars.next() else {
        anyhow::bail!("version is required");
    };
    if version.len() > MAX_VERSION_LEN {
        anyhow::bail!("version must be {MAX_VERSION_LEN} characters or fewer");
    }
    if !(first.is_ascii_alphanumeric() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        anyhow::bail!(
            "invalid version {:?}: use letters, digits, '.', '_' and '-' (it becomes the image tag)",
            version
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
