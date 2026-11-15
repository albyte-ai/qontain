//! Host-side firewall for docker agents on Linux: an agent on an internal
//! network can still reach every service listening on its bridge's gateway
//! address, so only the broker port is let through.
//!
//! Every rule carries `-m comment --comment qontain:<instance>`, the id of
//! the agent start that added it. Removal and crash cleanup match on that
//! tag, never on the bridge: a bridge name comes back when a network of the
//! same name is recreated, and matching on it removed another live agent's
//! rules.
//!
//! While the agent lives its rules are checked as a native agent's are
//! (see [`qontain_firewall::guard`]) and put back in order when removed.

use anyhow::Result;
use qontain_firewall::{Family, FirewallGuard, Item, Place};
use std::process::Command;

pub(crate) const TAG_PREFIX: &str = "qontain:";

const IPTABLES: &str = "iptables";
const TABLE: &str = "filter";
const CHAIN: &str = "INPUT";
/// Where a network's interfaces are listed.
const SYS_CLASS_NET: &str = "/sys/class/net";

/// iptables INPUT rules for one agent, removed when dropped.
pub(crate) struct HostFirewall {
    bridge: String,
    rules: Vec<Vec<String>>,
}

impl HostFirewall {
    /// Allow replies and the broker on `gateway:broker_port` from `bridge`;
    /// reject everything else that arrives from it for the host. Blocking.
    pub(crate) fn lock(bridge: &str, gateway: &str, broker_port: u16, tag: &str) -> Result<Self> {
        let mut firewall = Self {
            bridge: bridge.to_string(),
            rules: Vec::new(),
        };
        // -I puts each rule first, so insert the catch-all reject first.
        for rule in rules(bridge, gateway, broker_port, tag).iter().rev() {
            iptables("-I", rule)?;
            firewall.rules.push(rule.clone());
        }
        Ok(firewall)
    }

    /// What keeps these rules installed once the agent exists.
    pub(crate) fn watch(&self) -> Watch {
        Watch {
            bridge: self.bridge.clone(),
            items: items(&self.rules),
        }
    }
}

/// A docker agent's host firewall, to be guarded once the agent exists.
pub(crate) struct Watch {
    bridge: String,
    items: Vec<Item>,
}

impl Watch {
    /// Check the rules every [`qontain_firewall::FIREWALL_CHECK_INTERVAL`]
    /// until the guard is dropped (before the firewall is), calling
    /// `fail_closed` to stop the agent if they cannot be put back.
    pub(crate) fn start(
        self,
        fail_closed: impl FnOnce() + Send + 'static,
    ) -> Result<FirewallGuard> {
        qontain_firewall::guard(&self.bridge, self.items, fail_closed)
    }
}

/// Installed rules (each `INPUT` then its arguments, in the order they
/// were inserted at the top) as firewall items.
fn items(installed: &[Vec<String>]) -> Vec<Item> {
    installed
        .iter()
        .map(|rule| Item::Rule {
            family: Family::V4,
            table: TABLE,
            chain: rule[0].clone(),
            at: Place::Stack,
            args: rule[1..].to_vec(),
        })
        .collect()
}

impl Drop for HostFirewall {
    fn drop(&mut self) {
        for rule in &self.rules {
            let _ = iptables("-D", rule);
        }
    }
}

fn rules(bridge: &str, gateway: &str, broker_port: u16, tag: &str) -> Vec<Vec<String>> {
    let comment = format!("{TAG_PREFIX}{tag}");
    let rule = |parts: &[&str]| -> Vec<String> {
        [CHAIN, "-i", bridge, "-m", "comment", "--comment", &comment]
            .iter()
            .chain(parts)
            .map(|s| s.to_string())
            .collect()
    };
    let port = broker_port.to_string();
    vec![
        rule(&[
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]),
        rule(&["-d", gateway, "-p", "tcp", "--dport", &port, "-j", "ACCEPT"]),
        rule(&["-j", "REJECT"]),
    ]
}

/// A qontain rule found in `iptables -S INPUT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TaggedRule {
    pub tag: String,
    pub bridge: Option<String>,
    pub args: Vec<String>,
}

/// The qontain-tagged rules in an `iptables -S INPUT` listing.
pub(crate) fn tagged_rules(listing: &str) -> Vec<TaggedRule> {
    listing
        .lines()
        .filter_map(|line| line.strip_prefix("-A "))
        .filter_map(|rule| {
            // Tags never contain spaces, so a quoted comment is one token.
            let args: Vec<String> = rule
                .split_whitespace()
                .map(|t| t.trim_matches('"').to_string())
                .collect();
            let value_of =
                |flag: &str| args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone());
            let tag = value_of("--comment")?.strip_prefix(TAG_PREFIX)?.to_string();
            Some(TaggedRule {
                tag,
                bridge: value_of("-i"),
                args,
            })
        })
        .collect()
}

/// Rules to remove: tagged by an agent start that is no longer live, or on
/// a bridge that no longer exists.
pub(crate) fn stale_rules(
    listing: &str,
    is_live: impl Fn(&str) -> bool,
    bridge_exists: impl Fn(&str) -> bool,
) -> Vec<TaggedRule> {
    tagged_rules(listing)
        .into_iter()
        .filter(|r| !is_live(&r.tag) || r.bridge.as_deref().is_some_and(|b| !bridge_exists(b)))
        .collect()
}

/// Delete stale qontain rules. Blocking; needs root.
pub(crate) fn remove_stale(is_live: impl Fn(&str) -> bool) {
    let Ok(output) = Command::new(IPTABLES).args(["-S", CHAIN]).output() else {
        return;
    };
    let listing = String::from_utf8_lossy(&output.stdout);
    let bridge_exists = |bridge: &str| std::path::Path::new(SYS_CLASS_NET).join(bridge).exists();
    for rule in stale_rules(&listing, is_live, bridge_exists) {
        tracing::info!(tag = %rule.tag, "Removing a stale host firewall rule");
        let _ = iptables("-D", &rule.args);
    }
}

fn iptables(action: &str, rule: &[String]) -> Result<()> {
    let output = Command::new(IPTABLES).arg(action).args(rule).output()?;
    anyhow::ensure!(
        output.status.success(),
        "iptables {action} {}: {}",
        rule.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

#[cfg(test)]
mod tests;
