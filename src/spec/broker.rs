//! The standalone broker's config file (`qontain broker --config`): agents
//! identified by source IP, and the wires between them.

use super::compose::{WireSpec, validate_wires};
use super::credentials::{CredentialMap, validate_credentials, validate_unmetered};
use super::name::AgentName;
use super::{Budget, RecordMode};
use crate::network::provider::prices::{PriceMap, validate_prices};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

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
}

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
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireConfig {
    /// "agent.channel"
    pub from: String,
    /// destination agent name
    pub to: String,
    /// destination address "host:port"
    pub to_addr: String,
    #[serde(default)]
    pub schema: Option<serde_json::Value>,
    /// Where the key deliveries are signed with is read from. The
    /// destination agent must be given the same key as `QONTAIN_WIRE_KEY`.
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
            (Some(var), None) if !var.is_empty() && !var.contains('=') => Ok(()),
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
            .map_err(|e| anyhow::anyhow!("Failed to parse broker config: {e}"))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(ceiling) = self.max_total_cost_usd
            && !(ceiling.is_finite() && ceiling > 0.0)
        {
            anyhow::bail!("max_total_cost_usd must be positive and finite, got {ceiling}");
        }
        validate_prices(&self.prices)?;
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
            }
            validate_credentials(&agent.credentials, &agent.outbound).map_err(context)?;
            validate_unmetered(&agent.unmetered, Some(&agent.outbound)).map_err(context)?;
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
mod tests {
    use super::BrokerConfig;

    fn err(yaml: &str) -> String {
        BrokerConfig::parse(yaml).unwrap_err().to_string()
    }

    #[test]
    fn accepts_agents_and_wires() {
        let cfg = BrokerConfig::parse(
            r#"
max_total_cost_usd: 42.5
agents:
  - name: researcher
    source_ips: ["127.0.0.1", "10.0.0.5"]
    outbound: ["api.anthropic.com"]
    tools: ["web-search"]
    budget:
      max_tokens: 1000
  - name: coder
    source_ips: ["10.0.0.6"]
wires:
  - from: researcher.findings
    to: coder
    to_addr: "10.0.0.6:8080"
    key: {from_env: CODER_WIRE_KEY}
"#,
        )
        .unwrap();
        assert_eq!(cfg.agents.len(), 2);
        assert_eq!(cfg.max_total_cost_usd, Some(42.5));
        assert_eq!(cfg.wires[0].to, "coder");
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(err("agents: []\nmax_total_cost: 5\n").contains("max_total_cost"));
        assert!(
            err("agents:\n  - name: a\n    source_ips: [127.0.0.1]\n    outbund: [x]\n")
                .contains("outbund")
        );
    }

    #[test]
    fn rejects_duplicate_and_ownerless_source_ips() {
        let e = err(
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: b\n    source_ips: [10.0.0.1]\n",
        );
        assert!(e.contains("claimed by both 'a' and 'b'"), "{e}");
        assert!(err("agents:\n  - name: a\n    source_ips: []\n").contains("no source_ips"));
        assert!(
            err("agents:\n  - name: a\n    source_ips: [localhost]\n")
                .contains("invalid source IP")
        );
    }

    #[test]
    fn rejects_duplicate_and_invalid_agent_names() {
        assert!(
            err("agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: a\n    source_ips: [10.0.0.2]\n")
                .contains("declared twice")
        );
        assert!(
            err("agents:\n  - name: ../a\n    source_ips: [10.0.0.1]\n")
                .contains("Invalid agent name")
        );
    }

    #[test]
    fn wires_must_reference_declared_agents() {
        let e = err(
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\nwires:\n  - from: a.out\n    to: ghost\n    to_addr: 10.0.0.9:80\n    key: {from_env: K}\n",
        );
        assert!(e.contains("'ghost' which is not defined"), "{e}");
        let e = err(
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\nwires:\n  - from: a.out\n    to: a\n    to_addr: nowhere\n    key: {from_env: K}\n",
        );
        assert!(e.contains("host:port"), "{e}");
    }

    #[test]
    fn wires_need_one_key_source_per_destination() {
        let wires = |rest: &str| {
            format!(
                "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n  - name: b\n    \
                 source_ips: [10.0.0.2]\nwires:\n{rest}"
            )
        };
        let e = err(&wires(
            "  - from: a.x\n    to: b\n    to_addr: 10.0.0.2:80\n",
        ));
        assert!(e.contains("key"), "{e}");
        let e = err(&wires(
            "  - from: a.x\n    to: b\n    to_addr: 10.0.0.2:80\n    key: {from_env: K, from_file: /k}\n",
        ));
        assert!(e.contains("one of from_env"), "{e}");
        let e = err(&wires(
            "  - from: a.x\n    to: b\n    to_addr: 10.0.0.2:80\n    key: {from_env: K}\n  \
             - from: a.y\n    to: b\n    to_addr: 10.0.0.2:80\n    key: {from_env: L}\n",
        ));
        assert!(e.contains("different keys"), "{e}");
        let source = super::WireKeySource {
            from_env: Some("QONTAIN_TEST_UNSET_WIRE_KEY".into()),
            from_file: None,
        };
        let e = format!("{:#}", source.resolve().unwrap_err());
        assert!(e.contains("QONTAIN_TEST_UNSET_WIRE_KEY"), "{e}");
    }

    #[test]
    fn credentials_and_unmetered_need_an_allowlisted_host() {
        let cfg = BrokerConfig::parse(
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    outbound: [api.openai.com]\n    credentials:\n      api.openai.com: {header: authorization, scheme: Bearer, from_env: OPENAI_API_KEY}\n    unmetered: [api.openai.com/v1/batches]\n",
        )
        .unwrap();
        assert_eq!(
            cfg.agents[0].credentials["api.openai.com"].header,
            "authorization"
        );
        let e = err(
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    credentials:\n      api.openai.com: {header: authorization, from_env: K}\n",
        );
        assert!(
            e.contains("agent 'a'") && e.contains("outbound allowlist"),
            "{e}"
        );
        let e = err(
            "agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    unmetered: [api.openai.com/v1]\n",
        );
        assert!(e.contains("outbound allowlist"), "{e}");
    }

    #[test]
    fn rejects_bad_ceilings_and_budgets() {
        assert!(err("max_total_cost_usd: .nan\n").contains("max_total_cost_usd"));
        assert!(err("max_total_cost_usd: 0\n").contains("max_total_cost_usd"));
        assert!(
            err("agents:\n  - name: a\n    source_ips: [10.0.0.1]\n    budget:\n      max_cost_usd: .inf\n")
                .contains("max_cost_usd")
        );
    }
}
