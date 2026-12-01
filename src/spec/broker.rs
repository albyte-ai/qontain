//! The standalone broker's config file (`qontain broker --config`): agents
//! identified by source IP, and the wires between them.

use super::compose::{WireSpec, validate_wires};
use super::credentials::{CredentialMap, validate_credentials, validate_unmetered};
use super::mcp::{McpMap, validate_mcp};
use super::name::{AgentName, is_env_var_name};
use super::{Budget, RecordMode};
use crate::network::provider::prices::{PriceMap, validate_prices};
use crate::state::budget_store::StoreLoss;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Longest `budget_store.run`.
const MAX_RUN_LEN: usize = 128;

/// The standalone broker's config file (`qontain broker --config`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
    #[serde(default)]
    pub wires: Vec<WireConfig>,
    /// Aggregate USD ceiling across ALL agents. Whenever total metered
    /// spend is at or over it, the broker's circuit breaker is tripped and
    /// every egress, channel and tool request is denied (503). None = no
    /// aggregate cap.
    #[serde(default)]
    pub max_total_cost_usd: Option<f64>,
    /// Price overrides, over `~/.qontain/prices.yaml`.
    #[serde(default)]
    pub prices: PriceMap,
    /// Share budgets and the breaker with other brokers in a group.
    #[serde(default)]
    pub budget_store: Option<BudgetStoreConfig>,
}

/// Where brokers sharing budgets keep them (docs/operations.md).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetStoreConfig {
    /// `redis://host:port/db`, or `rediss://` for TLS. A user name may be
    /// in it, a password may not.
    pub url: String,
    /// Brokers with the same group share one budget per agent name.
    pub group: String,
    /// A file holding the store's password (surrounding whitespace is
    /// trimmed).
    #[serde(default)]
    pub password_file: Option<String>,
    /// A variable of the broker's environment holding the password.
    #[serde(default)]
    pub password_env: Option<String>,
    /// A PEM bundle of CAs to verify a `rediss://` store with, instead of
    /// the system's roots.
    #[serde(default)]
    pub ca_file: Option<String>,
    /// Registering a budget under another run resets its counters; brokers
    /// of one group use the same run.
    #[serde(default)]
    pub run: String,
    #[serde(default)]
    pub on_store_loss: StoreLoss,
}

impl BudgetStoreConfig {
    fn validate(&self) -> anyhow::Result<()> {
        crate::state::budget_store::validate_group(&self.group)?;
        let url = reqwest::Url::parse(&self.url)
            .map_err(|_| anyhow::anyhow!("budget_store.url is not a URL"))?;
        if !matches!(url.scheme(), "redis" | "rediss") {
            anyhow::bail!(
                "budget_store.url: {}:// stores are not supported; use redis:// or rediss://",
                url.scheme()
            );
        }
        if url.password().is_some() {
            anyhow::bail!(
                "budget_store.url must not hold a password: use password_file or password_env"
            );
        }
        if self.password_file.is_some() && self.password_env.is_some() {
            anyhow::bail!("budget_store: set at most one of password_file and password_env");
        }
        if self.run.len() > MAX_RUN_LEN {
            anyhow::bail!("budget_store.run must be {MAX_RUN_LEN} characters or fewer");
        }
        Ok(())
    }

    /// The store's password, if one is configured. Errors name the
    /// source, never the password.
    pub fn password(&self) -> anyhow::Result<Option<String>> {
        let secret = match (&self.password_file, &self.password_env) {
            (Some(path), _) => std::fs::read_to_string(path).map_err(|e| {
                anyhow::anyhow!("budget_store: cannot read password_file {path}: {e}")
            })?,
            (None, Some(var)) => std::env::var(var).map_err(|_| {
                anyhow::anyhow!("budget_store: environment variable {var} is not set")
            })?,
            (None, None) => return Ok(None),
        };
        let secret = secret.trim();
        if secret.is_empty() {
            anyhow::bail!("budget_store: the password is empty");
        }
        Ok(Some(secret.to_string()))
    }
}

/// An agent the standalone broker serves, recognised by its source IPs.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Validated with [`AgentName::parse`].
    pub name: String,
    /// Source IPs attributed to this agent (the agent container/pod IP, or
    /// 127.0.0.1 for a co-located sidecar). Each IP belongs to one agent.
    pub source_ips: Vec<String>,
    #[serde(default)]
    pub outbound: Vec<crate::spec::outbound::OutboundEntry>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub budget: Option<Budget>,
    /// Upstream credentials the broker injects, by allowlisted host; the
    /// secrets are read from the broker's environment or files at start.
    #[serde(default)]
    pub credentials: CredentialMap,
    /// Provider endpoints allowed under a budget although unmetered.
    #[serde(default)]
    pub unmetered: Vec<String>,
    /// What the flight recorder keeps of this agent's traffic.
    #[serde(default)]
    pub record: RecordMode,
    /// MCP servers the agent reaches through `/mcp/{server}`; credentials
    /// are read from the broker's environment or files at start.
    #[serde(default)]
    pub mcp: McpMap,
}

/// A channel the standalone broker delivers, signed with its key.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireConfig {
    /// The source, `agent.channel`.
    pub from: String,
    /// The destination agent.
    pub to: String,
    /// The destination's address, `host:port`.
    pub to_addr: String,
    #[serde(default)]
    pub schema: Option<serde_json::Value>,
    /// Where the key that signs deliveries is read from. The destination
    /// agent must be given the same key as `QONTAIN_WIRE_KEY`.
    pub key: WireKeySource,
}

/// A wire key's source, exactly one of the two.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireKeySource {
    /// A variable of the broker's own environment.
    #[serde(default)]
    pub from_env: Option<String>,
    /// A file holding the key (surrounding whitespace is trimmed).
    #[serde(default)]
    pub from_file: Option<String>,
}

impl WireKeySource {
    fn validate(&self) -> anyhow::Result<()> {
        match (&self.from_env, &self.from_file) {
            (Some(var), None) if is_env_var_name(var) => Ok(()),
            (None, Some(path)) if !path.trim().is_empty() => Ok(()),
            _ => anyhow::bail!("key: set one of from_env (a variable name) and from_file"),
        }
    }

    /// Read the key. Errors name the source, never the key.
    pub fn resolve(&self) -> anyhow::Result<crate::network::broker::WireKey> {
        self.validate()?;
        let secret = match (&self.from_env, &self.from_file) {
            (Some(var), _) => std::env::var(var)
                .map_err(|_| anyhow::anyhow!("key: environment variable {var} is not set"))?,
            (None, Some(path)) => std::fs::read_to_string(path)
                .map_err(|e| anyhow::anyhow!("key: cannot read from_file {path}: {e}"))?,
            (None, None) => unreachable!("validated"),
        };
        crate::network::broker::WireKey::from_secret(&secret).map_err(|e| {
            let source = self.from_env.as_deref().or(self.from_file.as_deref());
            anyhow::anyhow!("key from {}: {e}", source.unwrap_or_default())
        })
    }
}

impl WireConfig {
    /// The compose form of this wire, which shares its validation.
    pub fn wire_spec(&self) -> WireSpec {
        WireSpec {
            from: self.from.clone(),
            to: self.to.clone(),
            schema: self.schema.clone(),
        }
    }
}

impl BrokerConfig {
    /// Parse and validate a broker config from YAML text.
    pub fn parse(yaml: &str) -> anyhow::Result<Self> {
        let config: BrokerConfig = serde_yaml::from_str(yaml)
            .map_err(|e| anyhow::anyhow!("cannot parse broker config: {e}"))?;
        config.validate()?;
        Ok(config)
    }

    /// Check agents, wires, prices and the budget store against each other.
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(ceiling) = self.max_total_cost_usd
            && !(ceiling.is_finite() && ceiling > 0.0)
        {
            anyhow::bail!("max_total_cost_usd must be positive and finite, got {ceiling}");
        }
        validate_prices(&self.prices)?;
        if let Some(store) = &self.budget_store {
            store.validate()?;
        }
        let mut names = HashSet::new();
        let mut owners: HashMap<IpAddr, &str> = HashMap::new();
        for agent in &self.agents {
            let context = |e: anyhow::Error| anyhow::anyhow!("agent '{}': {e}", agent.name);
            AgentName::parse(&agent.name).map_err(context)?;
            if !names.insert(agent.name.as_str()) {
                anyhow::bail!("agent '{}' is declared twice", agent.name);
            }
            if agent.source_ips.is_empty() {
                anyhow::bail!(
                    "agent '{}' has no source_ips, so no request could be attributed to it",
                    agent.name
                );
            }
            for ip in &agent.source_ips {
                let addr: IpAddr = ip.parse().map_err(|_| {
                    anyhow::anyhow!("agent '{}': invalid source IP '{ip}'", agent.name)
                })?;
                if let Some(other) = owners.insert(addr, &agent.name) {
                    anyhow::bail!(
                        "source IP {addr} is claimed by both '{other}' and '{}'; requests from it \
                         could not be attributed",
                        agent.name
                    );
                }
            }
            if let Some(budget) = &agent.budget {
                budget.validate().map_err(context)?;
                if budget.period.is_some() && self.budget_store.is_some() {
                    return Err(context(anyhow::anyhow!(
                        "budget period is not supported with a budget_store yet"
                    )));
                }
            }
            validate_credentials(&agent.credentials, &agent.outbound).map_err(context)?;
            validate_unmetered(&agent.unmetered, Some(&agent.outbound)).map_err(context)?;
            validate_mcp(&agent.mcp, Some(&agent.outbound), &[])
                .map_err(|e| context(anyhow::anyhow!("mcp: {e}")))?;
            if let Some((server, _)) = agent.mcp.iter().find(|(_, s)| s.is_stdio()) {
                return Err(context(anyhow::anyhow!(
                    "mcp: server {server}: the standalone broker does not launch stdio servers; \
                     `qontain run` and `qontain compose up` do. Run the server behind Streamable \
                     HTTP and set url"
                )));
            }
        }
        let wires: Vec<WireSpec> = self.wires.iter().map(WireConfig::wire_spec).collect();
        validate_wires(&wires, |agent| names.contains(agent))?;
        let mut keys: HashMap<&str, &WireKeySource> = HashMap::new();
        for wire in &self.wires {
            wire.key
                .validate()
                .map_err(|e| anyhow::anyhow!("wire '{}': {e}", wire.from))?;
            if keys
                .insert(&wire.to, &wire.key)
                .is_some_and(|other| other != &wire.key)
            {
                anyhow::bail!(
                    "wires to '{}' use different keys; the agent verifies deliveries with one",
                    wire.to
                );
            }
            let port = wire
                .to_addr
                .rsplit_once(':')
                .filter(|(host, _)| !host.is_empty())
                .and_then(|(_, port)| port.parse::<u16>().ok())
                .filter(|p| *p != 0);
            if port.is_none() {
                anyhow::bail!(
                    "wire '{}': to_addr '{}' must be host:port",
                    wire.from,
                    wire.to_addr
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
