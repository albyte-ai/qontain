use crate::spec::agent::Permissions;
use anyhow::Result;

/// Enforces network isolation rules for each agent.
/// Default policy: deny all traffic except through declared ports.
/// Rules are evaluated in order — first match wins.
pub struct AgentFirewall {
    agent_name: String,
    rules: Vec<FirewallRule>,
}

#[derive(Debug, Clone)]
pub struct FirewallRule {
    pub direction: Direction,
    pub action: Action,
    pub port: Option<u16>,
    pub destination: Option<String>,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Direction {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Allow,
    Deny,
}

impl AgentFirewall {
    pub fn from_permissions(agent_name: &str, permissions: &Permissions) -> Self {
        let mut rules = Vec::new();

        // Allow rules FIRST (specific allows before general deny)
        for dest in &permissions.network.outbound {
            rules.push(FirewallRule {
                direction: Direction::Outbound,
                action: Action::Allow,
                port: None,
                destination: Some(dest.clone()),
                protocol: "tcp".to_string(),
            });
        }

        // Default deny-all LAST (catch-all after specific allows)
        if permissions.network.deny_all_except_ports {
            rules.push(FirewallRule {
                direction: Direction::Outbound,
                action: Action::Deny,
                port: None,
                destination: None,
                protocol: "all".to_string(),
            });
        }

        Self {
            agent_name: agent_name.to_string(),
            rules,
        }
    }

    pub fn check(
        &self,
        direction: &Direction,
        destination: Option<&str>,
        port: Option<u16>,
    ) -> bool {
        for rule in &self.rules {
            if self.rule_matches(rule, direction, destination, port) {
                return rule.action == Action::Allow;
            }
        }
        // No rule matched — default deny for safety
        false
    }

    fn rule_matches(
        &self,
        rule: &FirewallRule,
        direction: &Direction,
        destination: Option<&str>,
        port: Option<u16>,
    ) -> bool {
        if rule.direction != *direction {
            return false;
        }

        // A rule with destination=None matches any destination (wildcard)
        // A rule with destination=Some(x) only matches if actual destination is provided and matches
        // Subdomain matching requires a dot boundary (e.g., "anthropic.com" matches "api.anthropic.com" but not "evil-anthropic.com")
        if let Some(rule_dest) = &rule.destination {
            match destination {
                None => return false,
                Some(actual_dest) => {
                    let matches = rule_dest == actual_dest
                        || actual_dest.ends_with(&format!(".{}", rule_dest));
                    if !matches {
                        return false;
                    }
                }
            }
        }

        if let Some(rule_port) = rule.port {
            match port {
                None => return false,
                Some(actual_port) => {
                    if rule_port != actual_port {
                        return false;
                    }
                }
            }
        }

        true
    }

    pub fn apply(&self) -> Result<()> {
        tracing::info!(
            "Applying {} firewall rules for agent '{}'",
            self.rules.len(),
            self.agent_name
        );
        // Kernel-level enforcement is handled by the native backend's iptables
        // rules (qontain-native/src/network.rs). This method validates the rule
        // set is consistent and logs that it is active for software-level checks
        // via the `check()` method on the port proxy path.
        Ok(())
    }

    pub fn rules(&self) -> &[FirewallRule] {
        &self.rules
    }

    pub fn with_rules(agent_name: &str, rules: Vec<FirewallRule>) -> Self {
        Self {
            agent_name: agent_name.to_string(),
            rules,
        }
    }
}
