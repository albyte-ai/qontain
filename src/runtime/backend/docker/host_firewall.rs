//! Host-side firewall for docker agents on Linux: an agent on an internal
//! network can still reach every service listening on its bridge's gateway
//! address, so only the broker port is let through.
//!
//! Every rule carries `-m comment --comment qontain:<instance>`, the id of
//! the agent start that added it. Removal and crash cleanup match on that
//! tag, never on the bridge: a bridge name comes back when a network of the
//! same name is recreated, and matching on it removed another live agent's
//! rules.

use anyhow::Result;
use std::process::Command;

pub(crate) const TAG_PREFIX: &str = "qontain:";

/// iptables INPUT rules for one agent, removed when dropped.
pub(crate) struct HostFirewall {
    rules: Vec<Vec<String>>,
}

impl HostFirewall {
    /// Allow replies and the broker on `gateway:broker_port` from `bridge`;
    /// reject everything else that arrives from it for the host. Blocking.
    pub(crate) fn lock(bridge: &str, gateway: &str, broker_port: u16, tag: &str) -> Result<Self> {
        let mut firewall = Self { rules: Vec::new() };
        // -I puts each rule first, so insert the catch-all reject first.
        for rule in rules(bridge, gateway, broker_port, tag).iter().rev() {
            iptables("-I", rule)?;
            firewall.rules.push(rule.clone());
        }
        Ok(firewall)
    }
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
        [
            "INPUT",
            "-i",
            bridge,
            "-m",
            "comment",
            "--comment",
            &comment,
        ]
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
    let Ok(output) = Command::new("iptables").args(["-S", "INPUT"]).output() else {
        return;
    };
    let listing = String::from_utf8_lossy(&output.stdout);
    let bridge_exists = |bridge: &str| std::path::Path::new("/sys/class/net").join(bridge).exists();
    for rule in stale_rules(&listing, is_live, bridge_exists) {
        tracing::info!(tag = %rule.tag, "Removing a stale host firewall rule");
        let _ = iptables("-D", &rule.args);
    }
}

fn iptables(action: &str, rule: &[String]) -> Result<()> {
    let output = Command::new("iptables").arg(action).args(rule).output()?;
    anyhow::ensure!(
        output.status.success(),
        "iptables {action} {}: {}",
        rule.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_broker_port_is_let_through() {
        let rules = rules("br-0123456789ab", "240.11.4.1", 41000, "abc");
        assert_eq!(rules.len(), 3);
        for rule in &rules {
            assert_eq!(
                rule[..7],
                [
                    "INPUT",
                    "-i",
                    "br-0123456789ab",
                    "-m",
                    "comment",
                    "--comment",
                    "qontain:abc"
                ]
            );
        }
        assert_eq!(
            rules[1][7..],
            [
                "-d",
                "240.11.4.1",
                "-p",
                "tcp",
                "--dport",
                "41000",
                "-j",
                "ACCEPT"
            ]
        );
        assert_eq!(rules[2][7..], ["-j", "REJECT"]);
    }

    const LISTING: &str = "-P INPUT ACCEPT\n\
        -A INPUT -i br-aaa -m comment --comment qontain:live -j REJECT --reject-with icmp-port-unreachable\n\
        -A INPUT -i br-aaa -m comment --comment \"qontain:dead\" -j REJECT --reject-with icmp-port-unreachable\n\
        -A INPUT -i br-gone -m comment --comment qontain:live2 -j REJECT --reject-with icmp-port-unreachable\n\
        -A INPUT -i br-aaa -j REJECT --reject-with icmp-port-unreachable\n\
        -A INPUT -s 10.200.1.0/24 -m comment --comment other -j REJECT\n";

    #[test]
    fn only_qontain_tagged_rules_are_considered() {
        let tags: Vec<String> = tagged_rules(LISTING).into_iter().map(|r| r.tag).collect();
        assert_eq!(tags, ["live", "dead", "live2"]);
    }

    #[test]
    fn a_live_agents_rules_on_a_reused_bridge_are_kept() {
        let stale = stale_rules(
            LISTING,
            |tag| tag.starts_with("live"),
            |bridge| bridge == "br-aaa",
        );
        let tags: Vec<&str> = stale.iter().map(|r| r.tag.as_str()).collect();
        assert_eq!(tags, ["dead", "live2"]);
        assert_eq!(stale[0].args[..3], ["INPUT", "-i", "br-aaa"]);
    }
}
