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
            table: "filter",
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

    /// The agent's rules as installed: reject inserted first, so last.
    fn installed() -> Vec<Item> {
        items(
            &rules("br-0123456789ab", "240.11.4.1", 41000, "abc")
                .into_iter()
                .rev()
                .collect::<Vec<_>>(),
        )
    }

    /// `iptables -S INPUT` with the agent's rules as iptables prints them:
    /// basic matches first in its own order, `-m tcp` after `-p tcp`, the
    /// default reject type, and (on older iptables) the comment quoted.
    fn printed(quote: bool) -> Vec<String> {
        let tag = if quote {
            "\"qontain:abc\""
        } else {
            "qontain:abc"
        };
        vec![
            format!(
                "-A INPUT -i br-0123456789ab -m comment --comment {tag} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
            ),
            format!(
                "-A INPUT -d 240.11.4.1/32 -i br-0123456789ab -p tcp -m comment --comment {tag} -m tcp --dport 41000 -j ACCEPT"
            ),
            format!(
                "-A INPUT -i br-0123456789ab -m comment --comment {tag} -j REJECT --reject-with icmp-port-unreachable"
            ),
        ]
    }

    fn listing(lines: &[String]) -> qontain_firewall::Listings {
        let text = format!(
            "-P INPUT ACCEPT\n-A INPUT -i docker0 -j ACCEPT\n{}\n-A INPUT -j ACCEPT\n",
            lines.join("\n")
        );
        qontain_firewall::Listings::from([(
            (Family::V4, "filter"),
            qontain_firewall::Listing::parse(&text),
        )])
    }

    /// The INPUT chain after running `plan` on `chain`, each rule as
    /// normalized arguments.
    fn apply(chain: &[String], plan: &[(Family, Vec<String>)]) -> Vec<Vec<String>> {
        let mut chain: Vec<Vec<String>> = chain
            .iter()
            .map(|l| {
                let args: Vec<String> = l.split_whitespace().skip(2).map(String::from).collect();
                qontain_firewall::normalize(&args)
            })
            .collect();
        for (_, cmd) in plan {
            if cmd[..5] == ["-t", "filter", "-I", "INPUT", "1"] {
                chain.insert(0, qontain_firewall::normalize(&cmd[5..]));
            } else {
                assert_eq!(cmd[..4], ["-t", "filter", "-D", "INPUT"], "{cmd:?}");
                let rule = qontain_firewall::normalize(&cmd[4..]);
                let at = chain
                    .iter()
                    .position(|r| *r == rule)
                    .expect("rule to delete");
                chain.remove(at);
            }
        }
        chain
    }

    #[test]
    fn an_intact_firewall_matches_as_iptables_prints_it() {
        for quote in [false, true] {
            let plan = qontain_firewall::repair_plan(&installed(), &listing(&printed(quote)));
            assert!(plan.is_empty(), "{plan:?}");
        }
    }

    #[test]
    fn a_deleted_rule_goes_back_in_its_place() {
        let intact = apply(&printed(false), &[]);
        for deleted in 0..3 {
            let mut lines = printed(deleted == 1);
            lines.remove(deleted);
            let plan = qontain_firewall::repair_plan(&installed(), &listing(&lines));
            assert!(!plan.is_empty(), "rule {deleted} not missed");
            assert_eq!(apply(&lines, &plan), intact, "rule {deleted}");
            // The reject is never taken out to restore the others.
            let reject = &installed()[0];
            assert!(!plan.iter().any(|(_, cmd)| *cmd == reject.remove_args()[0]));
        }
        let plan = qontain_firewall::repair_plan(&installed(), &listing(&[]));
        assert_eq!(apply(&[], &plan), intact);
        assert_eq!(
            plan[0].1,
            [
                "-t",
                "filter",
                "-I",
                "INPUT",
                "1",
                "-i",
                "br-0123456789ab",
                "-m",
                "comment",
                "--comment",
                "qontain:abc",
                "-j",
                "REJECT"
            ]
        );
    }
}
