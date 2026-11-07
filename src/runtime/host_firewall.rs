//! Host-side firewall for docker agents on Linux: an agent on an internal
//! network can still reach every service listening on its bridge's gateway
//! address, so only the broker port is let through.

use anyhow::Result;
use std::process::Command;

/// iptables INPUT rules for one bridge, removed when dropped.
pub struct HostFirewall {
    rules: Vec<Vec<String>>,
}

impl HostFirewall {
    /// Allow replies and the broker on `gateway:broker_port` from `bridge`;
    /// reject everything else that arrives from it for the host.
    pub fn lock(bridge: &str, gateway: &str, broker_port: u16) -> Result<Self> {
        purge(bridge);
        let rules = rules(bridge, gateway, broker_port);
        let mut firewall = Self { rules: Vec::new() };
        // -I puts each rule first, so insert the catch-all reject first.
        for rule in rules.iter().rev() {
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

fn rules(bridge: &str, gateway: &str, broker_port: u16) -> Vec<Vec<String>> {
    let rule = |parts: &[&str]| -> Vec<String> {
        ["INPUT", "-i", bridge]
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

/// Rules for `bridge` left by a qontain process that died before removing
/// them; the network outlives it, so its name comes back on the next start.
fn purge(bridge: &str) {
    let Ok(output) = Command::new("iptables").args(["-S", "INPUT"]).output() else {
        return;
    };
    for rule in bridge_rules(&String::from_utf8_lossy(&output.stdout), bridge) {
        let _ = iptables("-D", &rule);
    }
}

fn bridge_rules(listing: &str, bridge: &str) -> Vec<Vec<String>> {
    listing
        .lines()
        .filter_map(|line| line.strip_prefix("-A "))
        .map(|rule| {
            rule.split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .filter(|args| args.windows(2).any(|w| w[0] == "-i" && w[1] == bridge))
        .collect()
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
        let rules = rules("br-0123456789ab", "240.11.4.1", 41000);
        assert_eq!(rules.len(), 3);
        assert!(
            rules
                .iter()
                .all(|r| r[..3] == ["INPUT", "-i", "br-0123456789ab"])
        );
        assert_eq!(
            rules[1][3..],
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
        assert_eq!(rules[2][3..], ["-j", "REJECT"]);
    }

    #[test]
    fn stale_rules_are_found_by_bridge() {
        let listing = "-P INPUT ACCEPT\n\
            -A INPUT -i br-aaa -j REJECT --reject-with icmp-port-unreachable\n\
            -A INPUT -i br-bbb -j REJECT --reject-with icmp-port-unreachable\n\
            -A INPUT -s 10.200.1.0/24 -j REJECT\n";
        let stale = bridge_rules(listing, "br-aaa");
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0][..3], ["INPUT", "-i", "br-aaa"]);
    }
}
