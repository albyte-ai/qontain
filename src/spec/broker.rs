//! The standalone broker's config file (`qontain broker --config`): agents
//! identified by source IP, and the wires between them.

use super::compose::{WireSpec, validate_wires};
use super::credentials::{CredentialMap, validate_credentials, validate_unmetered};
use super::name::AgentName;
use super::{Budget, RecordMode};
use crate::network::provider::prices::{PriceMap, validate_prices};
use crate::state::budget_store::StoreLoss;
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
        if self.run.len() > 128 {
            anyhow::bail!("budget_store.run must be 128 characters or fewer");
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
    fn a_budget_store_needs_a_redis_url_without_a_password() {
        let store = |fields: &str| {
            format!(
                "budget_store:\n  group: research-prod\n{fields}agents:\n  - name: a\n    \
                 source_ips: [10.0.0.1]\n    budget: {{max_tokens: 10}}\n"
            )
        };
        let cfg = BrokerConfig::parse(&store(
            "  url: rediss://user@store:6380/2\n  password_env: REDIS_PASSWORD\n  run: r1\n  \
             on_store_loss: local\n",
        ))
        .unwrap();
        let s = cfg.budget_store.unwrap();
        assert_eq!(
            s.on_store_loss,
            crate::state::budget_store::StoreLoss::Local
        );
        assert_eq!(s.run, "r1");
        let e = err(&store("  url: redis://:hunter2@store/0\n"));
        assert!(
            e.contains("must not hold a password") && !e.contains("hunter2"),
            "{e}"
        );
        assert!(err(&store("  url: dynamodb://table\n")).contains("not supported"));
        assert!(
            err(&store(
                "  url: redis://store\n  password_env: A\n  password_file: /p\n"
            ))
            .contains("at most one")
        );
        assert!(err(&store("  url: redis://store\n  grup: x\n")).contains("grup"));
        assert!(err(&store("  url: not a url\n")).contains("not a URL"));
        let e = err("budget_store: {url: \"redis://s\", group: \"a/b\"}\nagents: []\n");
        assert!(e.contains("group"), "{e}");
        let e = err(&store("  url: redis://store\n").replace(
            "budget: {max_tokens: 10}",
            "budget: {max_tokens: 10, period: day}",
        ));
        assert!(e.contains("period"), "{e}");
    }

    #[test]
    fn the_store_password_comes_from_a_file_or_the_environment() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pw");
        std::fs::write(&file, "  s3cret\n").unwrap();
        let path = file.to_string_lossy().into_owned();
        let config = |file: Option<&str>, env: Option<&str>| super::BudgetStoreConfig {
            url: "redis://store".into(),
            group: "g".into(),
            password_file: file.map(String::from),
            password_env: env.map(String::from),
            ca_file: None,
            run: String::new(),
            on_store_loss: Default::default(),
        };
        assert_eq!(
            config(Some(&path), None).password().unwrap().as_deref(),
            Some("s3cret")
        );
        assert_eq!(config(None, None).password().unwrap(), None);
        let e = config(None, Some("QONTAIN_TEST_UNSET_STORE_PW"))
            .password()
            .unwrap_err()
            .to_string();
        assert!(e.contains("QONTAIN_TEST_UNSET_STORE_PW"), "{e}");
        std::fs::write(&file, "\n").unwrap();
        let e = config(Some(&path), None)
            .password()
            .unwrap_err()
            .to_string();
        assert!(e.contains("empty"), "{e}");
        assert!(config(Some("/nonexistent/pw"), None).password().is_err());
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
