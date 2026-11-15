//! An agent's firewall as iptables items, the names it uses, and how the
//! leftovers of a dead run are recognised.

use super::range::{Ipv4Cidr, Subnet};
use qontain_firewall::{Family, Item, Place, strings};
use std::collections::HashSet;

/// Fixed virtual address agents use to reach the qontain egress broker.
/// Link-local (RFC 3927) so it can never collide with a real destination;
/// same pattern as cloud metadata services. Per-container DNAT rewrites it
/// to the host-side broker, so it is knowable before the container starts.
pub const BROKER_VIRTUAL_IP: &str = "169.254.169.253";
/// Link-local addresses (instance metadata at 169.254.169.254), which no
/// agent traffic is forwarded to, like the agent range itself.
const LINK_LOCAL: &str = "169.254.0.0/16";
pub(super) const VETH_HOST_PREFIX: &str = "qvh-";
const VETH_CONTAINER_PREFIX: &str = "qvc-";
const INPUT_CHAIN_PREFIX: &str = "QONTAIN-IN-";
const FORWARD_CHAIN_PREFIX: &str = "QONTAIN-FWD-";
/// The tables a run's rules live in, which a purge searches.
pub(super) const AGENT_TABLES: [(Family, &str); 3] = [
    (Family::V4, "filter"),
    (Family::V4, "nat"),
    (Family::V6, "filter"),
];
/// FNV-1a, 64-bit.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
/// 11 hex digits: `qvh-` and the digits fit IFNAMSIZ (15 characters), and
/// `QONTAIN-FWD-` and the digits the 28 of an iptables chain name.
const VETH_SUFFIX_MASK: u64 = 0xfff_ffff_ffff;

/// What one agent's firewall is built from.
pub(super) struct AgentFirewall<'a> {
    pub(super) veth: &'a str,
    pub(super) subnet: Subnet,
    pub(super) broker_port: Option<u16>,
    pub(super) direct: &'a [Ipv4Cidr],
}

impl AgentFirewall<'_> {
    /// The whole firewall, in installation order: chains are filled before
    /// anything jumps to them.
    pub(super) fn items(&self) -> Vec<Item> {
        let id = self.veth.trim_start_matches(VETH_HOST_PREFIX);
        let input = format!("{INPUT_CHAIN_PREFIX}{id}");
        let forward = format!("{FORWARD_CHAIN_PREFIX}{id}");
        let mut items = vec![filter_chain(&input), filter_chain(&forward)];
        items.extend(self.input_rules(&input));
        items.extend(self.forward_rules(&forward));
        items.extend(self.nat_rules());
        items.extend(self.jumps(&input, &forward));
        items
    }

    fn container(&self) -> String {
        format!("{}/32", self.subnet.container_ip())
    }

    /// The host itself: replies on connections it opened (port forwarding)
    /// and the broker. REJECT rather than DROP: a microVM's connect() is
    /// made by the VMM, and a dropped SYN stalls it.
    fn input_rules(&self, input: &str) -> Vec<Item> {
        let mut rules = vec![append(input, established())];
        if let Some(port) = self.broker_port {
            let broker = format!("{}/32", self.subnet.range.broker_ip());
            rules.push(append(
                input,
                strings(&[
                    "-s",
                    &self.container(),
                    "-d",
                    &broker,
                    "-p",
                    "tcp",
                    "--dport",
                    &port.to_string(),
                    "-j",
                    "ACCEPT",
                ]),
            ));
        }
        rules.push(append(input, strings(&["-j", "REJECT"])));
        rules
    }

    /// Forwarded traffic both ways: replies, the direct destinations, then
    /// nothing. FORWARD's policy is DROP on Docker hosts, so the replies
    /// need accepting explicitly. Even a `direct` entry as broad as
    /// 0.0.0.0/0 must not reach other agents or link-local services such as
    /// cloud instance metadata; the jumps of whichever agent started last
    /// are evaluated first.
    fn forward_rules(&self, forward: &str) -> Vec<Item> {
        let mut rules = vec![append(forward, established())];
        for blocked in [self.subnet.range.to_string(), LINK_LOCAL.to_string()] {
            rules.push(append(forward, strings(&["-d", &blocked, "-j", "REJECT"])));
        }
        for dest in self.direct {
            rules.push(append(
                forward,
                strings(&[
                    "-i",
                    self.veth,
                    "-s",
                    &self.container(),
                    "-d",
                    &dest.to_string(),
                    "-j",
                    "ACCEPT",
                ]),
            ));
        }
        rules.push(append(forward, strings(&["-j", "REJECT"])));
        rules
    }

    /// DNAT preserves the source address, so the broker can attribute
    /// requests to this container by its IP.
    fn nat_rules(&self) -> Vec<Item> {
        let subnet = self.subnet.cidr();
        let mut rules = Vec::new();
        if let Some(port) = self.broker_port {
            let broker = format!("{}:{port}", self.subnet.range.broker_ip());
            rules.push(Item::Rule {
                family: Family::V4,
                table: "nat",
                chain: "PREROUTING".into(),
                at: Place::Top,
                args: strings(&[
                    "-i",
                    self.veth,
                    "-s",
                    &subnet,
                    "-d",
                    &format!("{BROKER_VIRTUAL_IP}/32"),
                    "-p",
                    "tcp",
                    "-j",
                    "DNAT",
                    "--to-destination",
                    &broker,
                ]),
            });
        }
        if !self.direct.is_empty() {
            rules.push(Item::Rule {
                family: Family::V4,
                table: "nat",
                chain: "POSTROUTING".into(),
                at: Place::End,
                args: strings(&["-s", &subnet, "!", "-o", self.veth, "-j", "MASQUERADE"]),
            });
        }
        rules
    }

    /// The jumps into the agent's chains, at the top of INPUT and FORWARD so
    /// rules other software adds later cannot land in front of them, and
    /// ip6tables drops of anything through the veth.
    fn jumps(&self, input: &str, forward: &str) -> Vec<Item> {
        let mut jumps = vec![insert(
            Family::V4,
            "INPUT",
            strings(&["-i", self.veth, "-j", input]),
        )];
        for direction in ["-i", "-o"] {
            jumps.push(insert(
                Family::V4,
                "FORWARD",
                strings(&[direction, self.veth, "-j", forward]),
            ));
        }
        for (chain, direction) in [("INPUT", "-i"), ("FORWARD", "-i"), ("FORWARD", "-o")] {
            jumps.push(insert(
                Family::V6,
                chain,
                strings(&[direction, self.veth, "-j", "DROP"]),
            ));
        }
        jumps
    }
}

fn established() -> Vec<String> {
    strings(&[
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ])
}

fn filter_chain(name: &str) -> Item {
    Item::Chain {
        family: Family::V4,
        table: "filter",
        name: name.to_string(),
    }
}

/// A rule appended to an agent's own iptables filter chain.
fn append(chain: &str, args: Vec<String>) -> Item {
    Item::Rule {
        family: Family::V4,
        table: "filter",
        chain: chain.to_string(),
        at: Place::End,
        args,
    }
}

/// A rule inserted at the top of a shared filter chain.
fn insert(family: Family, chain: &str, args: Vec<String>) -> Item {
    Item::Rule {
        family,
        table: "filter",
        chain: chain.to_string(),
        at: Place::Top,
        args,
    }
}

/// The host end of a sandbox's veth.
pub(super) fn veth_host_name(container_name: &str) -> String {
    format!("{VETH_HOST_PREFIX}{}", veth_suffix(container_name))
}

/// The sandbox end of its veth.
pub(super) fn veth_container_name(container_name: &str) -> String {
    format!("{VETH_CONTAINER_PREFIX}{}", veth_suffix(container_name))
}

/// 11 hex chars of an FNV-1a hash of the full name: agent names share long
/// prefixes (`probe-<uuid>`), so truncating them collides, while a hash keeps
/// the name deterministic for orphan cleanup and within IFNAMSIZ (15).
fn veth_suffix(container_name: &str) -> String {
    let hash = container_name.bytes().fold(FNV_OFFSET_BASIS, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(FNV_PRIME)
    });
    format!("{:011x}", hash & VETH_SUFFIX_MASK)
}

/// Interface names in `ip -o link show` output (`7: qvh-x@if6: <...>`).
pub(super) fn live_interfaces(ip_link_output: &str) -> HashSet<String> {
    ip_link_output
        .lines()
        .filter_map(|line| line.split_once(": ")?.1.split(':').next())
        .map(|name| name.split('@').next().unwrap_or(name).to_string())
        .collect()
}

/// The commands (arguments after the tool name) that remove what a dead
/// run left in one table's `iptables -S` listing: rules naming `subnet`
/// (free, so any rule naming it would misroute the next agent given it),
/// rules on qontain veths that no longer exist, then the chains of those
/// veths, each flushed before it is deleted.
pub(super) fn purge_commands(
    table: &str,
    listing: &str,
    subnet: Option<&str>,
    live: &HashSet<String>,
) -> Vec<Vec<String>> {
    let mut commands: Vec<Vec<String>> = stale_rules(listing, subnet, live)
        .into_iter()
        .map(|rule| {
            let mut args = strings(&["-t", table, "-D"]);
            args.extend(rule);
            args
        })
        .collect();
    for chain in stale_chains(listing, live) {
        commands.push(strings(&["-t", table, "-F", &chain]));
        commands.push(strings(&["-t", table, "-X", &chain]));
    }
    commands
}

/// The chain and arguments of each `iptables -S` rule that names `subnet`
/// as source or destination, or a qontain veth that does not exist.
fn stale_rules(listing: &str, subnet: Option<&str>, live: &HashSet<String>) -> Vec<Vec<String>> {
    listing
        .lines()
        .filter_map(|line| line.strip_prefix("-A "))
        .map(|rule| {
            rule.split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .filter(|args| {
            args.windows(2).any(|w| {
                let names_subnet = (w[0] == "-s" || w[0] == "-d") && Some(w[1].as_str()) == subnet;
                let dead_veth = (w[0] == "-i" || w[0] == "-o")
                    && w[1].starts_with(VETH_HOST_PREFIX)
                    && !live.contains(&w[1]);
                names_subnet || dead_veth
            })
        })
        .collect()
}

/// qontain chains in an `iptables -S` listing whose veth does not exist.
fn stale_chains(listing: &str, live: &HashSet<String>) -> Vec<String> {
    listing
        .lines()
        .filter_map(|line| line.strip_prefix("-N "))
        .map(str::trim)
        .filter(|chain| {
            [INPUT_CHAIN_PREFIX, FORWARD_CHAIN_PREFIX]
                .iter()
                .any(|prefix| {
                    chain
                        .strip_prefix(prefix)
                        .is_some_and(|id| !live.contains(&format!("{VETH_HOST_PREFIX}{id}")))
                })
        })
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests;
