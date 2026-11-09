//! Agent networking: a veth pair per sandbox and a firewall that lets the
//! agent reach only the egress broker and its `direct` destinations.
//!
//! Each agent's filter rules live in its own chains, entered from the top
//! of INPUT and FORWARD by matching the agent's host-side interface, so a
//! spoofed source address cannot dodge them and rules added later by other
//! software cannot land in front of the final REJECT. IPv6 is switched off
//! inside the sandbox and on the host veth, and ip6tables drops anything
//! from or to the veth regardless.

use anyhow::{Result, anyhow, bail};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const BROKER_INTERFACE: &str = "qontain0";

/// Fixed virtual address agents use to reach the qontain egress broker.
/// Link-local (RFC 3927) so it can never collide with a real destination;
/// same pattern as cloud metadata services. Per-container DNAT rewrites it
/// to the host-side broker, so it is knowable before the container starts.
pub const BROKER_VIRTUAL_IP: &str = "169.254.169.253";

/// The /16 agents get their addresses from.
pub const SUBNET_ENV: &str = "QONTAIN_SUBNET";
const DEFAULT_SUBNET: [u8; 2] = [10, 200];
const SUBNET_PREFIX_LEN: u8 = 24;
/// Link-local addresses (instance metadata at 169.254.169.254), which no
/// agent traffic is forwarded to, like the agent range itself.
const LINK_LOCAL: &str = "169.254.0.0/16";
const HOST_OCTET: u8 = 1;
const CONTAINER_OCTET: u8 = 2;

/// Host-wide lock serialising subnet allocation across qontain processes.
const SUBNET_LOCK_PATH: &str = "/run/qontain-network.lock";
const VETH_HOST_PREFIX: &str = "qvh-";
const VETH_CONTAINER_PREFIX: &str = "qvc-";
const INPUT_CHAIN_PREFIX: &str = "QONTAIN-IN-";
const FORWARD_CHAIN_PREFIX: &str = "QONTAIN-FWD-";

/// How often a live agent's firewall is checked for rules removed behind
/// qontain's back (`iptables -F`, `firewall-cmd --reload`).
pub const FIREWALL_CHECK_INTERVAL: Duration = Duration::from_secs(2);
/// Restore attempts before a damaged firewall stops the agent.
const RESTORE_ATTEMPTS: u32 = 3;

/// The /16 agent addresses come from: `<a>.<b>.<slot>.0/24` per agent for
/// slot 1..=254, and `<a>.<b>.0.1` the host address agents' broker traffic
/// is redirected to. That address lives on the `qontain0` dummy interface,
/// outside every agent subnet, so the broker can listen on it before any
/// agent starts and never on a public interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentRange {
    prefix: [u8; 2],
}

impl Default for AgentRange {
    fn default() -> Self {
        Self {
            prefix: DEFAULT_SUBNET,
        }
    }
}

impl AgentRange {
    /// [`SUBNET_ENV`], or 10.200.0.0/16 when it is unset.
    pub fn from_env() -> Result<Self> {
        match std::env::var(SUBNET_ENV) {
            Ok(text) => Self::parse(&text),
            Err(_) => Ok(Self::default()),
        }
    }

    /// A /16 such as `10.200.0.0/16` that is neither loopback, link-local,
    /// multicast nor reserved.
    pub fn parse(text: &str) -> Result<Self> {
        let invalid = |why: &str| anyhow!("{SUBNET_ENV}={text:?} {why}");
        let (addr, prefix) = text
            .trim()
            .split_once('/')
            .ok_or_else(|| invalid("must be a /16, e.g. 10.200.0.0/16"))?;
        let addr: Ipv4Addr = addr
            .parse()
            .map_err(|_| invalid("is not an IPv4 network, e.g. 10.200.0.0/16"))?;
        if prefix != "16" {
            return Err(invalid("must be a /16, e.g. 10.200.0.0/16"));
        }
        let [a, b, c, d] = addr.octets();
        if c != 0 || d != 0 {
            return Err(invalid(&format!("has host bits set; use {a}.{b}.0.0/16")));
        }
        if a == 0 || a == 127 || a >= 224 || (a == 169 && b == 254) {
            return Err(invalid(
                "is not usable for agents: pick a private range such as 10.200.0.0/16 or \
                 172.31.0.0/16",
            ));
        }
        Ok(Self { prefix: [a, b] })
    }

    /// The host address agents reach the broker at.
    pub fn broker_ip(&self) -> Ipv4Addr {
        Ipv4Addr::new(self.prefix[0], self.prefix[1], 0, 1)
    }

    fn network(&self) -> u32 {
        u32::from(Ipv4Addr::new(self.prefix[0], self.prefix[1], 0, 0))
    }

    fn agent(&self, slot: u8) -> Subnet {
        Subnet { range: *self, slot }
    }

    /// Refuse a range the host already routes somewhere else: agents would
    /// shadow those destinations. Routes over qontain's own interfaces and
    /// the default route do not count.
    fn ensure_unrouted(&self, proc_net_route: &str) -> Result<()> {
        if let Some(route) = overlapping_route(self, proc_net_route) {
            bail!(
                "the agent subnet {self} overlaps the host route {route}; set {SUBNET_ENV} to a \
                 /16 this host does not use (e.g. {SUBNET_ENV}=172.31.0.0/16)"
            );
        }
        Ok(())
    }

    /// [`Self::ensure_unrouted`] against this host's routing table.
    pub fn check_host_routes(&self) -> Result<()> {
        let routes = std::fs::read_to_string("/proc/net/route")
            .map_err(|e| anyhow!("Failed to read /proc/net/route: {e}"))?;
        self.ensure_unrouted(&routes)
    }
}

impl fmt::Display for AgentRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.0.0/16", self.prefix[0], self.prefix[1])
    }
}

/// The first route in a `/proc/net/route` listing whose destination
/// overlaps `range`, as `network/prefix on interface`.
fn overlapping_route(range: &AgentRange, proc_net_route: &str) -> Option<String> {
    let ours = range.network();
    let our_mask = u32::MAX << 16;
    proc_net_route.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (iface, dest, mask) = (fields.first()?, fields.get(1)?, fields.get(7)?);
        if iface.starts_with(VETH_HOST_PREFIX) || *iface == BROKER_INTERFACE {
            return None;
        }
        let word = |hex: &str| {
            u32::from_str_radix(hex, 16)
                .ok()
                .map(|v| u32::from_be_bytes(v.to_ne_bytes()))
        };
        let (dest, mask) = (word(dest)?, word(mask)?);
        if mask == 0 {
            return None;
        }
        let common = mask & our_mask;
        (dest & common == ours & common)
            .then(|| format!("{}/{} on {iface}", Ipv4Addr::from(dest), mask.count_ones()))
    })
}

/// Create `qontain0` with the broker address of [`AgentRange::from_env`]
/// if it does not exist yet.
pub fn ensure_broker_address() -> Result<Ipv4Addr> {
    let range = AgentRange::from_env()?;
    let ip = range.broker_ip();
    let exists = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", BROKER_INTERFACE])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(&format!("inet {ip}/")))
        .unwrap_or(false);
    if !exists {
        range.check_host_routes()?;
        let _ = run_cmd("ip", &["link", "add", BROKER_INTERFACE, "type", "dummy"]);
        run_cmd(
            "ip",
            &[
                "addr",
                "replace",
                &format!("{ip}/32"),
                "dev",
                BROKER_INTERFACE,
            ],
        )?;
        run_cmd("ip", &["link", "set", BROKER_INTERFACE, "up"])?;
    }
    Ok(ip)
}

/// An IPv4 address or CIDR block an agent may reach directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Cidr {
    pub fn parse(text: &str) -> Result<Self> {
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok().filter(|p| *p <= 32)),
            None => (text, Some(32)),
        };
        let addr: Ipv4Addr = match (addr.parse::<IpAddr>(), prefix) {
            (Ok(IpAddr::V4(addr)), Some(_)) => addr,
            (Ok(IpAddr::V6(_)), _) => {
                bail!("direct destination {text:?} is IPv6, which the sandbox does not route")
            }
            _ => bail!(
                "direct destination {text:?} is not an IPv4 address or CIDR; hostnames \
                 belong in the egress broker's allowlist, not the firewall"
            ),
        };
        let prefix = prefix.unwrap_or(32);
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        Ok(Self {
            network: Ipv4Addr::from(u32::from(addr) & mask),
            prefix,
        })
    }

    fn network(&self) -> Ipv4Addr {
        self.network
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// Validate a spec's `direct` entries: IPv4 addresses and CIDRs only.
pub fn parse_direct_destinations(entries: &[String]) -> Result<Vec<Ipv4Cidr>> {
    entries.iter().map(|e| Ipv4Cidr::parse(e.trim())).collect()
}

/// One agent's /24.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Subnet {
    range: AgentRange,
    slot: u8,
}

impl Subnet {
    fn address(&self, host: u8) -> Ipv4Addr {
        let [a, b] = self.range.prefix;
        Ipv4Addr::new(a, b, self.slot, host)
    }

    fn host_ip(&self) -> Ipv4Addr {
        self.address(HOST_OCTET)
    }

    fn container_ip(&self) -> Ipv4Addr {
        self.address(CONTAINER_OCTET)
    }

    fn cidr(&self) -> String {
        format!("{}/{SUBNET_PREFIX_LEN}", self.address(0))
    }
}

pub struct NetworkConfig {
    pub container_name: String,
    /// IPv4 addresses or CIDRs the agent may reach directly.
    pub allowed_outbound: Vec<String>,
    /// When set, traffic from this container to BROKER_VIRTUAL_IP is
    /// DNAT'd to the host-side egress broker at this port.
    pub broker_port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn tool(self) -> &'static str {
        match self {
            Family::V4 => "iptables",
            Family::V6 => "ip6tables",
        }
    }
}

/// A chain or rule the firewall adds, and knows how to take away.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Chain {
        family: Family,
        table: &'static str,
        name: String,
    },
    Rule {
        family: Family,
        table: &'static str,
        chain: String,
        /// Insert at the top of the chain rather than append.
        first: bool,
        args: Vec<String>,
    },
}

impl Item {
    fn family(&self) -> Family {
        match self {
            Item::Chain { family, .. } | Item::Rule { family, .. } => *family,
        }
    }

    fn install_args(&self) -> Vec<String> {
        match self {
            Item::Chain { table, name, .. } => strings(&["-t", table, "-N", name]),
            Item::Rule {
                table,
                chain,
                first,
                args,
                ..
            } => {
                let mut cmd = strings(&["-t", table]);
                cmd.extend(if *first {
                    strings(&["-I", chain, "1"])
                } else {
                    strings(&["-A", chain])
                });
                cmd.extend(args.iter().cloned());
                cmd
            }
        }
    }

    fn table(&self) -> (Family, &'static str) {
        match self {
            Item::Chain { family, table, .. } | Item::Rule { family, table, .. } => {
                (*family, table)
            }
        }
    }

    /// Whether `listings` hold this item. A table that could not be listed
    /// counts as holding it: only a listing proves a rule gone.
    fn present(&self, listings: &Listings) -> bool {
        let Some(listing) = listings.get(&self.table()) else {
            return true;
        };
        match self {
            Item::Chain { name, .. } => listing.chains.contains(name),
            Item::Rule { chain, args, .. } => {
                listing.rules.contains(&(chain.clone(), normalize(args)))
            }
        }
    }

    fn remove_args(&self) -> Vec<Vec<String>> {
        match self {
            Item::Chain { table, name, .. } => vec![
                strings(&["-t", table, "-F", name]),
                strings(&["-t", table, "-X", name]),
            ],
            Item::Rule {
                table, chain, args, ..
            } => {
                let mut cmd = strings(&["-t", table, "-D", chain]);
                cmd.extend(args.iter().cloned());
                vec![cmd]
            }
        }
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// One table's `iptables -S` listing: the chains it defines and its rules
/// by chain, normalised with [`normalize`].
#[derive(Debug, Default)]
struct Listing {
    chains: HashSet<String>,
    rules: HashSet<(String, Vec<String>)>,
}

type Listings = HashMap<(Family, &'static str), Listing>;

impl Listing {
    fn parse(text: &str) -> Self {
        let mut listing = Self::default();
        for line in text.lines() {
            let mut tokens = line.split_whitespace();
            match (tokens.next(), tokens.next()) {
                (Some("-N"), Some(chain)) => {
                    listing.chains.insert(chain.to_string());
                }
                (Some("-A"), Some(chain)) => {
                    let args: Vec<String> = tokens.map(String::from).collect();
                    listing.rules.insert((chain.to_string(), normalize(&args)));
                }
                _ => {}
            }
        }
        listing
    }
}

/// Rule arguments as `iptables -S` prints them back, so that a rule as
/// installed and as listed compare equal: the basic matches (`-s`, `-d`,
/// `-i`, `-o`, `-p`, possibly negated) sorted, since iptables prints them in
/// its own order, addresses with their prefix length, without the `-m tcp`
/// that `--dport` implies and the default `--reject-with`, and with
/// conntrack states sorted.
fn normalize(args: &[String]) -> Vec<String> {
    const BASIC: [&str; 5] = ["-s", "-d", "-i", "-o", "-p"];
    let mut basic: Vec<Vec<String>> = Vec::new();
    let mut out: Vec<String> = Vec::with_capacity(args.len());
    let mut tokens = args.iter().peekable();
    while let Some(token) = tokens.next() {
        let negated = token == "!" && tokens.peek().is_some_and(|t| BASIC.contains(&t.as_str()));
        let flag = if negated { tokens.next() } else { Some(token) };
        if let Some(flag) = flag
            && BASIC.contains(&flag.as_str())
        {
            let Some(value) = tokens.next() else {
                out.push(flag.clone());
                continue;
            };
            let value = match flag.as_str() {
                "-s" | "-d" if !value.contains('/') => {
                    format!("{value}/{}", if value.contains(':') { 128 } else { 32 })
                }
                _ => value.clone(),
            };
            let mut pair = Vec::with_capacity(3);
            if negated {
                pair.push("!".to_string());
            }
            pair.push(flag.clone());
            pair.push(value);
            basic.push(pair);
            continue;
        }
        let implied = match token.as_str() {
            "-m" => tokens.peek().is_some_and(|t| *t == "tcp"),
            "--reject-with" => tokens
                .peek()
                .is_some_and(|t| *t == "icmp-port-unreachable" || *t == "icmp6-port-unreachable"),
            _ => false,
        };
        if implied {
            tokens.next();
            continue;
        }
        out.push(token.clone());
        if token == "--ctstate"
            && let Some(states) = tokens.next()
        {
            let mut states: Vec<&str> = states.split(',').collect();
            states.sort_unstable();
            out.push(states.join(","));
        }
    }
    basic.sort_by(|a, b| a[a.len() - 2].cmp(&b[b.len() - 2]));
    basic.into_iter().flatten().chain(out).collect()
}

/// The commands that put `items` (an agent's installed firewall, in
/// installation order) back as installed, given what the tables hold now;
/// empty when nothing is missing. A chain of the agent's own that lost
/// anything is refilled from scratch, so its rules keep their order (a
/// REJECT appended in front of an ACCEPT, or an ACCEPT after the final
/// REJECT, would change what it lets through); a missing rule in a shared
/// chain goes back where it was installed, the top or the end.
fn repair_plan(items: &[Item], listings: &Listings) -> Vec<(Family, Vec<String>)> {
    let own: HashSet<&str> = items
        .iter()
        .filter_map(|item| match item {
            Item::Chain { name, .. } => Some(name.as_str()),
            Item::Rule { .. } => None,
        })
        .collect();
    let damaged: HashSet<&str> = items
        .iter()
        .filter(|item| !item.present(listings))
        .filter_map(|item| match item {
            Item::Chain { name, .. } => Some(name.as_str()),
            Item::Rule { chain, .. } => own.contains(chain.as_str()).then_some(chain.as_str()),
        })
        .collect();
    let mut plan = Vec::new();
    for item in items {
        match item {
            Item::Chain {
                family,
                table,
                name,
            } if damaged.contains(name.as_str()) => {
                let action = if item.present(listings) { "-F" } else { "-N" };
                plan.push((*family, strings(&["-t", table, action, name])));
            }
            Item::Rule { chain, .. }
                if damaged.contains(chain.as_str())
                    || (!own.contains(chain.as_str()) && !item.present(listings)) =>
            {
                plan.push((item.family(), item.install_args()));
            }
            _ => {}
        }
    }
    plan
}

/// The live listing of every table `items` use. A table whose listing
/// fails is left out (and so not judged).
fn list_tables(items: &[Item]) -> Listings {
    let mut listings = Listings::new();
    for (family, table) in items.iter().map(Item::table) {
        if listings.contains_key(&(family, table)) {
            continue;
        }
        match Command::new(family.tool())
            .args(["-w", "-t", table, "-S"])
            .output()
        {
            Ok(output) if output.status.success() => {
                let text = String::from_utf8_lossy(&output.stdout);
                listings.insert((family, table), Listing::parse(&text));
            }
            Ok(output) => tracing::warn!(
                table,
                error = %String::from_utf8_lossy(&output.stderr).trim(),
                "Cannot list {} rules to check agent firewalls",
                family.tool()
            ),
            Err(e) => {
                tracing::warn!(table, error = %e, "Cannot list {} rules to check agent firewalls", family.tool())
            }
        }
    }
    listings
}

/// Put back whatever of `items` the live tables lost. Fails if it is still
/// missing after [`RESTORE_ATTEMPTS`] tries.
fn enforce(veth: &str, items: &[Item]) -> Result<()> {
    let mut plan = repair_plan(items, &list_tables(items));
    if plan.is_empty() {
        return Ok(());
    }
    tracing::error!(
        veth,
        missing = %describe(&plan),
        "Agent firewall rules were removed outside qontain; restoring them"
    );
    for _ in 0..RESTORE_ATTEMPTS {
        for (family, args) in &plan {
            let mut cmd = vec!["-w".to_string()];
            cmd.extend(args.iter().cloned());
            if let Err(e) = run_cmd(family.tool(), &cmd) {
                tracing::error!(veth, rule = %args.join(" "), error = %e, "Failed to restore a firewall rule");
            }
        }
        plan = repair_plan(items, &list_tables(items));
        if plan.is_empty() {
            tracing::warn!(veth, "Agent firewall restored");
            return Ok(());
        }
    }
    bail!(
        "still missing after {RESTORE_ATTEMPTS} attempts to restore it: {}",
        describe(&plan)
    )
}

fn describe(plan: &[(Family, Vec<String>)]) -> String {
    plan.iter()
        .map(|(family, args)| format!("{} {}", family.tool(), args.join(" ")))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Keeps an agent's firewall as installed while it lives; see
/// [`ContainerNetwork::guard`]. Dropping it stops the checks.
pub(crate) struct FirewallGuard {
    stop: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FirewallGuard {
    fn drop(&mut self) {
        let (stopped, wake) = &*self.stop;
        *stopped.lock().unwrap_or_else(|e| e.into_inner()) = true;
        wake.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// What one agent's firewall is built from.
struct AgentFirewall<'a> {
    veth: &'a str,
    subnet: Subnet,
    broker_port: Option<u16>,
    direct: &'a [Ipv4Cidr],
}

/// An agent's whole firewall, in installation order: chains are filled
/// before anything jumps to them.
struct RuleSet {
    items: Vec<Item>,
}

impl RuleSet {
    fn for_agent(fw: &AgentFirewall) -> Self {
        let id = fw.veth.trim_start_matches(VETH_HOST_PREFIX);
        let (input, forward) = (
            format!("{INPUT_CHAIN_PREFIX}{id}"),
            format!("{FORWARD_CHAIN_PREFIX}{id}"),
        );
        let container = format!("{}/32", fw.subnet.container_ip());
        let subnet = fw.subnet.cidr();
        let established = strings(&[
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]);
        let chain = |name: &str| Item::Chain {
            family: Family::V4,
            table: "filter",
            name: name.to_string(),
        };
        let rule = |family, table, chain: &str, first, args: Vec<String>| Item::Rule {
            family,
            table,
            chain: chain.to_string(),
            first,
            args,
        };

        let mut items = vec![chain(&input), chain(&forward)];
        // The host itself: replies on connections it opened (port
        // forwarding) and the broker. REJECT rather than DROP: a microVM's
        // connect() is made by the VMM, and a dropped SYN stalls it.
        items.push(rule(
            Family::V4,
            "filter",
            &input,
            false,
            established.clone(),
        ));
        let broker_ip = fw.subnet.range.broker_ip();
        if let Some(port) = fw.broker_port {
            let mut args = strings(&["-s", &container, "-d", &format!("{broker_ip}/32")]);
            args.extend(strings(&[
                "-p",
                "tcp",
                "--dport",
                &port.to_string(),
                "-j",
                "ACCEPT",
            ]));
            items.push(rule(Family::V4, "filter", &input, false, args));
        }
        items.push(rule(
            Family::V4,
            "filter",
            &input,
            false,
            strings(&["-j", "REJECT"]),
        ));

        // Forwarded traffic both ways: replies, the direct destinations,
        // then nothing. FORWARD's policy is DROP on Docker hosts, so the
        // replies need accepting explicitly.
        items.push(rule(Family::V4, "filter", &forward, false, established));
        // Even a `direct` entry as broad as 0.0.0.0/0 must not reach other
        // agents or link-local services such as cloud instance metadata;
        // the jumps of whichever agent started last are evaluated first.
        for blocked in [fw.subnet.range.to_string(), LINK_LOCAL.to_string()] {
            let args = strings(&["-d", &blocked, "-j", "REJECT"]);
            items.push(rule(Family::V4, "filter", &forward, false, args));
        }
        for dest in fw.direct {
            let args = strings(&[
                "-i",
                fw.veth,
                "-s",
                &container,
                "-d",
                &dest.to_string(),
                "-j",
                "ACCEPT",
            ]);
            items.push(rule(Family::V4, "filter", &forward, false, args));
        }
        items.push(rule(
            Family::V4,
            "filter",
            &forward,
            false,
            strings(&["-j", "REJECT"]),
        ));

        // DNAT preserves the source address, so the broker can attribute
        // requests to this container by its IP.
        if let Some(port) = fw.broker_port {
            let mut args = strings(&[
                "-i",
                fw.veth,
                "-s",
                &subnet,
                "-d",
                &format!("{BROKER_VIRTUAL_IP}/32"),
            ]);
            args.extend(strings(&["-p", "tcp", "-j", "DNAT", "--to-destination"]));
            args.push(format!("{broker_ip}:{port}"));
            items.push(rule(Family::V4, "nat", "PREROUTING", true, args));
        }
        if !fw.direct.is_empty() {
            items.push(rule(
                Family::V4,
                "nat",
                "POSTROUTING",
                false,
                strings(&["-s", &subnet, "!", "-o", fw.veth, "-j", "MASQUERADE"]),
            ));
        }

        items.push(rule(
            Family::V4,
            "filter",
            "INPUT",
            true,
            strings(&["-i", fw.veth, "-j", &input]),
        ));
        for direction in ["-i", "-o"] {
            items.push(rule(
                Family::V4,
                "filter",
                "FORWARD",
                true,
                strings(&[direction, fw.veth, "-j", &forward]),
            ));
        }
        for (chain, direction) in [("INPUT", "-i"), ("FORWARD", "-i"), ("FORWARD", "-o")] {
            items.push(rule(
                Family::V6,
                "filter",
                chain,
                true,
                strings(&[direction, fw.veth, "-j", "DROP"]),
            ));
        }
        Self { items }
    }
}

/// All the state needed to cleanly tear down networking on drop.
pub struct ContainerNetwork {
    veth_host: String,
    veth_container: String,
    subnet: Subnet,
    /// Installed firewall items, removed in reverse on drop.
    installed: Vec<Item>,
    /// IPv6 state of the host veth.
    host_ipv6: Ipv6,
}

impl ContainerNetwork {
    /// Pick a /24 of the agent range not assigned to any interface on the
    /// host, refusing a range the host routes elsewhere. The kernel's
    /// address table is the source of truth, so a crashed run never leaves
    /// a stale reservation behind. Call with `SubnetLock` held until the
    /// host address is assigned.
    fn allocate_subnet() -> Result<Subnet> {
        let range = AgentRange::from_env()?;
        range.check_host_routes()?;
        let output = Command::new("ip")
            .args(["-4", "-o", "addr", "show"])
            .output()
            .map_err(|e| anyhow!("Failed to run 'ip addr show': {e}"))?;
        let used = used_subnet_ids(&range, &String::from_utf8_lossy(&output.stdout));
        let slot = pick_free_subnet_id(&used).ok_or_else(|| {
            anyhow!("No free /24 left in the agent subnet {range} ({SUBNET_ENV}) on this host")
        })?;
        Ok(range.agent(slot))
    }

    /// Create the veth pair, address the host end and install the
    /// firewall. The container end moves into the sandbox in `attach`.
    pub fn setup_host_side(config: &NetworkConfig) -> Result<Self> {
        let direct = parse_direct_destinations(&config.allowed_outbound)?;
        let veth_host = veth_host_name(&config.container_name);
        let veth_container = veth_container_name(&config.container_name);
        let subnet_lock = SubnetLock::acquire()?;
        let subnet = Self::allocate_subnet()?;
        purge_stale_rules(Some(subnet));

        run_cmd(
            "ip",
            &[
                "link",
                "add",
                &veth_host,
                "type",
                "veth",
                "peer",
                "name",
                &veth_container,
            ],
        )?;
        // From here on, an early return drops `net`, whose Drop removes the
        // veth pair and every firewall item installed so far.
        let mut net = Self {
            veth_host: veth_host.clone(),
            veth_container,
            subnet,
            installed: Vec::new(),
            host_ipv6: Ipv6::Unsupported,
        };
        run_cmd(
            "ip",
            &[
                "addr",
                "add",
                &format!("{}/{SUBNET_PREFIX_LEN}", subnet.host_ip()),
                "dev",
                &veth_host,
            ],
        )?;
        drop(subnet_lock);
        net.host_ipv6 = disable_ipv6(&[&veth_host])?;
        run_cmd("ip", &["link", "set", &veth_host, "up"])?;
        if !direct.is_empty() {
            enable_forwarding(&veth_host, &direct)?;
        }

        let rules = RuleSet::for_agent(&AgentFirewall {
            veth: &veth_host,
            subnet,
            broker_port: config.broker_port,
            direct: &direct,
        });
        for item in rules.items {
            net.install(item)?;
        }

        tracing::info!(
            veth_host = %veth_host,
            container_ip = %subnet.container_ip(),
            "Host-side network configured"
        );
        Ok(net)
    }

    /// Check this firewall every [`FIREWALL_CHECK_INTERVAL`] from a thread
    /// of its own until the guard is dropped (before the network is): a
    /// missing rule or chain is logged at error and put back, and if that
    /// fails `fail_closed` is called to stop the agent, and checking ends.
    pub(crate) fn guard(
        &self,
        fail_closed: impl FnOnce() + Send + 'static,
    ) -> Result<FirewallGuard> {
        let items = self.installed.clone();
        let veth = self.veth_host.clone();
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let signal = stop.clone();
        let thread = std::thread::Builder::new()
            .name(format!("fw-{veth}"))
            .spawn(move || {
                let (stopped, wake) = &*signal;
                loop {
                    let guard = stopped.lock().unwrap_or_else(|e| e.into_inner());
                    let (guard, _) = wake
                        .wait_timeout_while(guard, FIREWALL_CHECK_INTERVAL, |stop| !*stop)
                        .unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        return;
                    }
                    drop(guard);
                    if let Err(e) = enforce(&veth, &items) {
                        tracing::error!(veth = %veth, error = %e, "Cannot restore the agent's firewall; stopping the agent");
                        fail_closed();
                        return;
                    }
                }
            })
            .map_err(|e| anyhow!("Failed to start the firewall check: {e}"))?;
        Ok(FirewallGuard {
            stop,
            thread: Some(thread),
        })
    }

    fn install(&mut self, item: Item) -> Result<()> {
        let v6 = item.family() == Family::V6;
        if v6 && self.host_ipv6 == Ipv6::Unsupported {
            // No IPv6 in this kernel: nothing for ip6tables to filter.
            return Ok(());
        }
        match run_cmd(item.family().tool(), &item.install_args()) {
            Ok(()) => {
                self.installed.push(item);
                Ok(())
            }
            // IPv6 is already off on the veth, and attach() turns it off in
            // the sandbox or fails, so the ip6tables rules are a second line.
            Err(e) if v6 => {
                let reason = if tool_missing(Family::V6) {
                    "ip6tables is not installed".to_string()
                } else {
                    e.to_string()
                };
                tracing::warn!(
                    veth = %self.veth_host,
                    reason = %reason,
                    "No ip6tables rules for this agent; relying on IPv6 being disabled on the veth and in the sandbox"
                );
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Move the container end of the veth into the sandbox's network
    /// namespace (that of `child_pid`), address it, route through the host
    /// end, and disable IPv6 in the namespace.
    pub fn attach(&self, child_pid: u32) -> Result<()> {
        let veth = &self.veth_container;
        run_cmd(
            "ip",
            &["link", "set", veth, "netns", &child_pid.to_string()],
        )?;
        let netns = format!("--net=/proc/{child_pid}/ns/net");
        let address = format!("{}/{SUBNET_PREFIX_LEN}", self.subnet.container_ip());
        let gateway = self.subnet.host_ip().to_string();
        for ip_args in [
            vec!["addr", "add", &address, "dev", veth],
            vec!["link", "set", veth, "up"],
            vec!["link", "set", "lo", "up"],
            vec!["route", "add", "default", "via", &gateway],
        ] {
            let mut args = vec![netns.as_str(), "--", "ip"];
            args.extend(ip_args);
            run_cmd("nsenter", &args)?;
        }
        disable_ipv6_in_netns(child_pid)?;
        tracing::info!(child_pid, veth = %veth, ip = %self.subnet.container_ip(), "Veth attached to the sandbox");
        Ok(())
    }

    /// The container's IP address (e.g. "10.200.3.2").
    pub fn container_ip(&self) -> String {
        self.subnet.container_ip().to_string()
    }

    /// The sandbox's slot (its subnet's third octet), unique among live
    /// sandboxes on this host.
    pub fn slot(&self) -> u8 {
        self.subnet.slot
    }
}

impl Drop for ContainerNetwork {
    fn drop(&mut self) {
        for item in self.installed.iter().rev() {
            for args in item.remove_args() {
                if let Err(e) = run_cmd(item.family().tool(), &args) {
                    tracing::warn!(rule = %args.join(" "), error = %e, "Failed to remove firewall rule");
                }
            }
        }
        if let Err(e) = run_cmd("ip", &["link", "del", &self.veth_host]) {
            tracing::warn!(veth = %self.veth_host, error = %e, "Failed to delete veth pair during cleanup");
        }
        tracing::info!(veth = %self.veth_host, subnet = %self.subnet.cidr(), "Network cleaned up");
    }
}

/// Best-effort teardown of a container's host-side veth and firewall
/// chains by name, for reconciling leaks left by a crashed or SIGKILL'd run
/// (where `Drop` never ran). Returns true if a veth was actually removed.
pub fn cleanup_orphaned_veth(container_name: &str) -> bool {
    let veth = veth_host_name(container_name);
    let exists = Command::new("ip")
        .args(["link", "show", &veth])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if exists {
        let _ = run_cmd("ip", &["link", "del", &veth]);
        tracing::info!(veth = %veth, "Removed orphaned veth during reconcile");
        if let Ok(_lock) = SubnetLock::acquire() {
            purge_stale_rules(None);
        }
    }
    exists
}

#[derive(Debug, PartialEq, Eq)]
enum Ipv6 {
    Disabled,
    /// The kernel has no IPv6 (built without it, or `ipv6.disable=1`).
    Unsupported,
}

/// Set disable_ipv6 for each interface (or "all"/"default") of the calling
/// thread's network namespace, and check it took.
fn disable_ipv6(interfaces: &[&str]) -> Result<Ipv6> {
    let conf = std::path::Path::new("/proc/sys/net/ipv6/conf");
    if !conf.exists() {
        return Ok(Ipv6::Unsupported);
    }
    for interface in interfaces {
        let path = conf.join(interface).join("disable_ipv6");
        std::fs::write(&path, "1")
            .map_err(|e| anyhow!("Failed to disable IPv6 via {}: {e}", path.display()))?;
        let value = std::fs::read_to_string(&path)?;
        if value.trim() != "1" {
            bail!("IPv6 is still enabled: {} reads {value:?}", path.display());
        }
    }
    Ok(Ipv6::Disabled)
}

/// Disable IPv6 for every interface in `pid`'s network namespace, from a
/// short-lived thread that joins it (setns on one thread leaves the rest of
/// this process where it was).
fn disable_ipv6_in_netns(pid: u32) -> Result<()> {
    let netns = std::fs::File::open(format!("/proc/{pid}/ns/net"))
        .map_err(|e| anyhow!("Failed to open the sandbox network namespace: {e}"))?;
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                if unsafe { libc::setns(netns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    bail!(
                        "Failed to enter the sandbox network namespace: {}",
                        std::io::Error::last_os_error()
                    );
                }
                disable_ipv6(&["all", "default"]).map(|_| ())
            })
            .join()
            .map_err(|_| anyhow!("IPv6 setup thread panicked"))?
    })
}

/// Enable IPv4 forwarding on just the interfaces direct traffic crosses:
/// the agent's veth, and each host interface that routes to a direct
/// destination (replies arrive there). The host-wide ip_forward switch is
/// left alone; any egress interface this turns on is logged, and stays on.
fn enable_forwarding(veth: &str, direct: &[Ipv4Cidr]) -> Result<()> {
    let mut interfaces = vec![veth.to_string()];
    for dest in direct {
        let output = Command::new("ip")
            .args(["-4", "route", "get", &dest.network().to_string()])
            .output()
            .map_err(|e| anyhow!("Failed to run 'ip route get': {e}"))?;
        let route = String::from_utf8_lossy(&output.stdout);
        let device = route_device(&route)
            .ok_or_else(|| anyhow!("no route to direct destination {dest}: {}", route.trim()))?;
        if !interfaces.contains(&device) {
            interfaces.push(device);
        }
    }
    for interface in interfaces {
        let path = format!("/proc/sys/net/ipv4/conf/{interface}/forwarding");
        let current =
            std::fs::read_to_string(&path).map_err(|e| anyhow!("Failed to read {path}: {e}"))?;
        if current.trim() == "1" {
            continue;
        }
        std::fs::write(&path, "1")
            .map_err(|e| anyhow!("Failed to enable forwarding via {path}: {e}"))?;
        if interface != veth {
            tracing::warn!(interface = %interface, "Enabled IPv4 forwarding on this host interface for an agent's direct destinations");
        }
    }
    Ok(())
}

/// The `dev` of an `ip route get` answer.
fn route_device(route: &str) -> Option<String> {
    let mut tokens = route.split_whitespace();
    tokens.find(|t| *t == "dev")?;
    tokens.next().map(String::from)
}

fn tool_missing(family: Family) -> bool {
    matches!(
        Command::new(family.tool()).arg("--version").output(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// Exclusive flock on SUBNET_LOCK_PATH; released when dropped.
struct SubnetLock {
    _file: std::fs::File,
}

impl SubnetLock {
    fn acquire() -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(SUBNET_LOCK_PATH)
            .map_err(|e| anyhow!("Failed to open {SUBNET_LOCK_PATH}: {e}"))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            bail!(
                "Failed to lock {SUBNET_LOCK_PATH}: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(Self { _file: file })
    }
}

/// Third octets of every address of `range` in `ip -4 -o addr show` output.
fn used_subnet_ids(range: &AgentRange, ip_addr_output: &str) -> HashSet<u8> {
    let prefix = format!("{}.{}.", range.prefix[0], range.prefix[1]);
    ip_addr_output
        .split_whitespace()
        .filter_map(|token| token.strip_prefix(prefix.as_str()))
        .filter_map(|rest| rest.split('.').next()?.parse().ok())
        .collect()
}

fn pick_free_subnet_id(used: &HashSet<u8>) -> Option<u8> {
    (1..=254).find(|id| !used.contains(id))
}

/// Interface names in `ip -o link show` output (`7: qvh-x@if6: <...>`).
fn live_interfaces(ip_link_output: &str) -> HashSet<String> {
    ip_link_output
        .lines()
        .filter_map(|line| line.split_once(": ")?.1.split(':').next())
        .map(|name| name.split('@').next().unwrap_or(name).to_string())
        .collect()
}

/// Remove firewall state a qontain process that died without cleaning up
/// (SIGKILL, OOM) left behind: rules naming `subnet` (free, so any rule
/// naming it would misroute the next agent given it), rules on qontain
/// veths that no longer exist, and the chains of those veths.
fn purge_stale_rules(subnet: Option<Subnet>) {
    let live = Command::new("ip")
        .args(["-o", "link", "show"])
        .output()
        .map(|o| live_interfaces(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    if live.is_empty() {
        return;
    }
    let subnet = subnet.map(|s| s.cidr());
    for (family, table) in [
        (Family::V4, "filter"),
        (Family::V4, "nat"),
        (Family::V6, "filter"),
    ] {
        let Ok(output) = Command::new(family.tool())
            .args(["-t", table, "-S"])
            .output()
        else {
            continue;
        };
        let listing = String::from_utf8_lossy(&output.stdout);
        let subnet = if family == Family::V4 {
            subnet.as_deref()
        } else {
            None
        };
        for rule in stale_rules(&listing, subnet, &live) {
            let mut args = vec!["-t", table, "-D"];
            args.extend(rule.iter().map(String::as_str));
            if run_cmd(family.tool(), &args).is_ok() {
                tracing::warn!(table, rule = %rule.join(" "), "Removed a stale rule left by a crashed run");
            }
        }
        for chain in stale_chains(&listing, &live) {
            let _ = run_cmd(family.tool(), &["-t", table, "-F", &chain]);
            if run_cmd(family.tool(), &["-t", table, "-X", &chain]).is_ok() {
                tracing::warn!(table, chain = %chain, "Removed a stale chain left by a crashed run");
            }
        }
    }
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

fn veth_host_name(container_name: &str) -> String {
    format!("{VETH_HOST_PREFIX}{}", veth_suffix(container_name))
}

fn veth_container_name(container_name: &str) -> String {
    format!("{VETH_CONTAINER_PREFIX}{}", veth_suffix(container_name))
}

/// 11 hex chars of an FNV-1a hash of the full name: agent names share long
/// prefixes (`probe-<uuid>`), so truncating them collides, while a hash keeps
/// the name deterministic for orphan cleanup and within IFNAMSIZ (15).
fn veth_suffix(container_name: &str) -> String {
    let hash = container_name.bytes().fold(0xcbf29ce484222325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    format!("{:011x}", hash & 0xfff_ffff_ffff)
}

fn run_cmd<S: AsRef<str>>(cmd: &str, args: &[S]) -> Result<()> {
    let output = Command::new(cmd)
        .args(args.iter().map(AsRef::as_ref))
        .output()
        .map_err(|e| anyhow!("Failed to run '{cmd}': {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("'{cmd}' failed: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_rules(broker: Option<u16>, direct: &[Ipv4Cidr]) -> Vec<Vec<String>> {
        RuleSet::for_agent(&AgentFirewall {
            veth: "qvh-0123456789a",
            subnet: AgentRange::default().agent(7),
            broker_port: broker,
            direct,
        })
        .items
        .iter()
        .map(|item| {
            let mut cmd = vec![item.family().tool().to_string()];
            cmd.extend(item.install_args());
            cmd
        })
        .collect()
    }

    fn joined(rules: &[Vec<String>]) -> Vec<String> {
        rules.iter().map(|r| r.join(" ")).collect()
    }

    #[test]
    fn agent_chains_are_jumped_to_by_interface_from_the_top() {
        let direct = [Ipv4Cidr::parse("1.2.3.0/24").unwrap()];
        let rules = joined(&agent_rules(Some(4000), &direct));
        let index = |needle: &str| {
            rules
                .iter()
                .position(|r| r == needle)
                .unwrap_or_else(|| panic!("missing {needle:?} in {rules:#?}"))
        };
        let jump_in =
            index("iptables -t filter -I INPUT 1 -i qvh-0123456789a -j QONTAIN-IN-0123456789a");
        index("iptables -t filter -I FORWARD 1 -i qvh-0123456789a -j QONTAIN-FWD-0123456789a");
        index("iptables -t filter -I FORWARD 1 -o qvh-0123456789a -j QONTAIN-FWD-0123456789a");
        let reject_in = index("iptables -t filter -A QONTAIN-IN-0123456789a -j REJECT");
        let broker = index(
            "iptables -t filter -A QONTAIN-IN-0123456789a -s 10.200.7.2/32 -d 10.200.0.1/32 -p tcp --dport 4000 -j ACCEPT",
        );
        let allow = index(
            "iptables -t filter -A QONTAIN-FWD-0123456789a -i qvh-0123456789a -s 10.200.7.2/32 -d 1.2.3.0/24 -j ACCEPT",
        );
        let reject_fwd = index("iptables -t filter -A QONTAIN-FWD-0123456789a -j REJECT");
        assert!(broker < reject_in && allow < reject_fwd && reject_in < jump_in);
        for blocked in ["10.200.0.0/16", "169.254.0.0/16"] {
            let reject = index(&format!(
                "iptables -t filter -A QONTAIN-FWD-0123456789a -d {blocked} -j REJECT"
            ));
            assert!(
                reject < allow,
                "{blocked} must be rejected before any direct allow"
            );
        }
        index(
            "iptables -t nat -I PREROUTING 1 -i qvh-0123456789a -s 10.200.7.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 10.200.0.1:4000",
        );
        // Nothing is appended to a shared chain, where another rule could
        // sit in front of it.
        assert!(
            !rules
                .iter()
                .any(|r| r.contains("-A INPUT") || r.contains("-A FORWARD"))
        );
        for chain in ["INPUT", "FORWARD"] {
            assert!(rules.iter().any(|r| r.starts_with(&format!(
                "ip6tables -t filter -I {chain} 1 -i qvh-0123456789a -j DROP"
            ))));
        }
    }

    #[test]
    fn without_direct_destinations_nothing_is_forwarded_or_masqueraded() {
        let rules = joined(&agent_rules(None, &[]));
        assert!(
            !rules
                .iter()
                .any(|r| r.contains("MASQUERADE") || r.contains("DNAT") || r.contains("--dport"))
        );
        assert!(
            rules
                .iter()
                .any(|r| r == "iptables -t filter -A QONTAIN-FWD-0123456789a -j REJECT")
        );
    }

    #[test]
    fn teardown_reverses_every_item() {
        let item = Item::Chain {
            family: Family::V4,
            table: "filter",
            name: "QONTAIN-IN-x".into(),
        };
        assert_eq!(
            item.remove_args(),
            vec![
                strings(&["-t", "filter", "-F", "QONTAIN-IN-x"]),
                strings(&["-t", "filter", "-X", "QONTAIN-IN-x"])
            ]
        );
        let rule = Item::Rule {
            family: Family::V4,
            table: "filter",
            chain: "INPUT".into(),
            first: true,
            args: strings(&["-i", "v", "-j", "C"]),
        };
        assert_eq!(
            rule.remove_args(),
            vec![strings(&[
                "-t", "filter", "-D", "INPUT", "-i", "v", "-j", "C"
            ])]
        );
    }

    #[test]
    fn direct_destinations_are_ips_or_cidrs_only() {
        assert_eq!(
            Ipv4Cidr::parse("1.2.3.4").unwrap().to_string(),
            "1.2.3.4/32"
        );
        assert_eq!(
            Ipv4Cidr::parse("10.1.2.3/8").unwrap().to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(
            Ipv4Cidr::parse("0.0.0.0/0").unwrap().to_string(),
            "0.0.0.0/0"
        );
        for bad in [
            "api.anthropic.com",
            "1.2.3.4/33",
            "1.2.3/24",
            "::1",
            "2001:db8::/32",
            "",
        ] {
            assert!(Ipv4Cidr::parse(bad).is_err(), "{bad:?}");
        }
        let err = parse_direct_destinations(&["api.openai.com".into()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("broker"), "{err}");
    }

    #[test]
    fn stale_rules_are_the_subnets_and_dead_veths() {
        let listing = "-P INPUT ACCEPT\n\
            -N QONTAIN-IN-dead0000000\n\
            -N QONTAIN-IN-live0000000\n\
            -A INPUT -s 10.200.1.0/24 -j REJECT --reject-with icmp-port-unreachable\n\
            -A INPUT -s 10.200.11.0/24 -j REJECT --reject-with icmp-port-unreachable\n\
            -A INPUT -i qvh-dead0000000 -j QONTAIN-IN-dead0000000\n\
            -A INPUT -i qvh-live0000000 -j QONTAIN-IN-live0000000\n\
            -A PREROUTING -s 10.200.1.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 10.200.0.1:44763\n\
            -A FORWARD -d 10.200.1.0/24 -j ACCEPT\n";
        let live = HashSet::from(["qvh-live0000000".to_string(), "lo".to_string()]);
        let rules = stale_rules(listing, Some("10.200.1.0/24"), &live);
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0][..3], ["INPUT", "-s", "10.200.1.0/24"]);
        assert_eq!(rules[1][..3], ["INPUT", "-i", "qvh-dead0000000"]);
        assert_eq!(rules[2][0], "PREROUTING");
        assert_eq!(rules[3][..3], ["FORWARD", "-d", "10.200.1.0/24"]);
        assert_eq!(stale_chains(listing, &live), ["QONTAIN-IN-dead0000000"]);
        assert_eq!(stale_rules(listing, None, &live).len(), 1);
    }

    #[test]
    fn interface_names_come_from_ip_link() {
        let output = "1: lo: <LOOPBACK,UP> mtu 65536\n\
                      7: qvh-0a1b2c3d4e5@if6: <BROADCAST> mtu 1500\n";
        assert_eq!(
            live_interfaces(output),
            HashSet::from(["lo".to_string(), "qvh-0a1b2c3d4e5".to_string()])
        );
        assert_eq!(
            route_device("1.2.3.4 via 10.0.0.1 dev ens5 src 10.0.0.9 uid 0").as_deref(),
            Some("ens5")
        );
    }

    #[test]
    fn subnet_ids_come_from_assigned_addresses() {
        let output = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n\
                      7: qvh-0a1b2c3d4e5    inet 10.200.1.1/24 scope global qvh-0a1b2c3d4e5\n\
                      9: qvh-ffeeddccbba    inet 10.200.3.1/24 scope global qvh-ffeeddccbba\n\
                      2: ens5    inet 10.42.0.88/26 brd 10.42.0.127 scope global ens5\n";
        let used = used_subnet_ids(&AgentRange::default(), output);
        assert_eq!(used, HashSet::from([1, 3]));
        let other = AgentRange::parse("10.42.0.0/16").unwrap();
        assert_eq!(used_subnet_ids(&other, output), HashSet::from([0]));
        assert_eq!(pick_free_subnet_id(&used), Some(2));
        assert_eq!(pick_free_subnet_id(&HashSet::new()), Some(1));
        assert_eq!(pick_free_subnet_id(&(1..=254).collect()), None);
        let subnet = AgentRange::default().agent(3);
        assert_eq!(
            (
                subnet.host_ip().to_string(),
                subnet.container_ip().to_string()
            ),
            ("10.200.3.1".into(), "10.200.3.2".into())
        );
        assert_eq!(subnet.cidr(), "10.200.3.0/24");
    }

    /// `iptables -S` as the kernel prints `items` back.
    fn listing_of(items: &[Item], family: Family, table: &str) -> String {
        let mut text = String::new();
        for item in items.iter().filter(|i| i.table() == (family, table)) {
            match item {
                Item::Chain { name, .. } => text.push_str(&format!("-N {name}\n")),
                Item::Rule { chain, args, .. } => {
                    let shown = args
                        .join(" ")
                        .replace("-p tcp --dport", "-p tcp -m tcp --dport")
                        .replace("-j REJECT", "-j REJECT --reject-with icmp-port-unreachable")
                        .replace("ESTABLISHED,RELATED", "RELATED,ESTABLISHED");
                    text.push_str(&format!("-A {chain} {shown}\n"));
                }
            }
        }
        text
    }

    fn listings_of(items: &[Item]) -> Listings {
        [
            (Family::V4, "filter"),
            (Family::V4, "nat"),
            (Family::V6, "filter"),
        ]
        .into_iter()
        .map(|(family, table)| {
            let text = format!(
                "-P INPUT ACCEPT\n-A INPUT -i docker0 -j ACCEPT\n{}",
                listing_of(items, family, table)
            );
            ((family, table), Listing::parse(&text))
        })
        .collect()
    }

    fn firewall() -> Vec<Item> {
        let direct = [Ipv4Cidr::parse("1.2.3.0/24").unwrap()];
        RuleSet::for_agent(&AgentFirewall {
            veth: "qvh-0123456789a",
            subnet: AgentRange::default().agent(7),
            broker_port: Some(4000),
            direct: &direct,
        })
        .items
    }

    fn plan_text(plan: &[(Family, Vec<String>)]) -> Vec<String> {
        plan.iter()
            .map(|(family, args)| format!("{} {}", family.tool(), args.join(" ")))
            .collect()
    }

    #[test]
    fn an_intact_firewall_needs_nothing_whatever_iptables_prints() {
        let items = firewall();
        assert!(repair_plan(&items, &listings_of(&items)).is_empty());
        // A table that cannot be listed is not judged.
        assert!(repair_plan(&items, &Listings::new()).is_empty());
    }

    #[test]
    fn a_deleted_jump_is_put_back_at_the_top() {
        let items = firewall();
        let jump = "-A INPUT -i qvh-0123456789a -j QONTAIN-IN-0123456789a";
        let mut listings = listings_of(&items);
        let filter = listing_of(&items, Family::V4, "filter").replace(&format!("{jump}\n"), "");
        listings.insert((Family::V4, "filter"), Listing::parse(&filter));
        assert_eq!(
            plan_text(&repair_plan(&items, &listings)),
            ["iptables -t filter -I INPUT 1 -i qvh-0123456789a -j QONTAIN-IN-0123456789a"]
        );
    }

    #[test]
    fn a_chain_that_lost_a_rule_is_refilled_in_order() {
        let items = firewall();
        let mut listings = listings_of(&items);
        let filter = listing_of(&items, Family::V4, "filter").replace(
            "-A QONTAIN-FWD-0123456789a -d 10.200.0.0/16 -j REJECT --reject-with icmp-port-unreachable\n",
            "",
        );
        listings.insert((Family::V4, "filter"), Listing::parse(&filter));
        let plan = plan_text(&repair_plan(&items, &listings));
        let forward: Vec<String> = items
            .iter()
            .filter_map(|item| match item {
                Item::Rule { chain, .. } if chain == "QONTAIN-FWD-0123456789a" => {
                    Some(format!("iptables {}", item.install_args().join(" ")))
                }
                _ => None,
            })
            .collect();
        assert_eq!(plan[0], "iptables -t filter -F QONTAIN-FWD-0123456789a");
        assert_eq!(plan[1..], forward[..]);
    }

    #[test]
    fn a_flushed_and_deleted_firewall_is_rebuilt_whole() {
        let items = firewall();
        // `iptables -F; iptables -X; iptables -t nat -F`: nothing of ours is left.
        let mut listings = listings_of(&[]);
        let v6 = listings_of(&items).remove(&(Family::V6, "filter")).unwrap();
        listings.insert((Family::V6, "filter"), v6);
        let plan = plan_text(&repair_plan(&items, &listings));
        let v4: Vec<String> = items
            .iter()
            .filter(|item| item.family() == Family::V4)
            .map(|item| format!("iptables {}", item.install_args().join(" ")))
            .collect();
        assert_eq!(plan, v4);
        // `iptables -F` alone keeps the (now empty) chains: they are flushed
        // and refilled, not created.
        let mut emptied = listings_of(&[]);
        let chains = "-N QONTAIN-IN-0123456789a\n-N QONTAIN-FWD-0123456789a\n";
        emptied.insert((Family::V4, "filter"), Listing::parse(chains));
        let plan = plan_text(&repair_plan(&items, &emptied));
        assert_eq!(plan[0], "iptables -t filter -F QONTAIN-IN-0123456789a");
        assert!(
            plan.iter()
                .any(|c| c.contains("-I INPUT 1 -i qvh-0123456789a"))
        );
        assert!(
            plan.iter()
                .any(|c| c.contains("ip6tables -t filter -I INPUT 1"))
        );
    }

    #[test]
    fn rules_match_whatever_order_iptables_prints_the_basic_options_in() {
        let installed = strings(&[
            "-i",
            "qvh-b8222c2403e",
            "-s",
            "10.200.1.0/24",
            "-d",
            "169.254.169.253",
            "-p",
            "tcp",
            "-j",
            "DNAT",
            "--to-destination",
            "10.200.0.1:39635",
        ]);
        let listed = Listing::parse(
            "-A PREROUTING -s 10.200.1.0/24 -d 169.254.169.253/32 -i qvh-b8222c2403e -p tcp -j DNAT --to-destination 10.200.0.1:39635\n",
        );
        assert!(
            listed
                .rules
                .contains(&("PREROUTING".to_string(), normalize(&installed)))
        );
        assert_eq!(
            normalize(&strings(&[
                "!",
                "-d",
                "10.0.0.0/8",
                "-i",
                "x",
                "-j",
                "REJECT"
            ])),
            normalize(&strings(&[
                "-i",
                "x",
                "!",
                "-d",
                "10.0.0.0/8",
                "-j",
                "REJECT",
                "--reject-with",
                "icmp-port-unreachable"
            ])),
        );
        assert_ne!(
            normalize(&strings(&["!", "-d", "10.0.0.0/8", "-j", "DROP"])),
            normalize(&strings(&["-d", "10.0.0.0/8", "-j", "DROP"])),
        );
    }

    #[test]
    fn listed_rules_compare_as_installed() {
        let listed = Listing::parse(
            "-A QONTAIN-IN-x -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
             -A QONTAIN-IN-x -s 10.200.7.2/32 -d 10.200.0.1/32 -p tcp -m tcp --dport 4000 -j ACCEPT\n",
        );
        for args in [
            "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "-s 10.200.7.2/32 -d 10.200.0.1/32 -p tcp --dport 4000 -j ACCEPT",
        ] {
            let args: Vec<String> = args.split(' ').map(String::from).collect();
            assert!(
                listed
                    .rules
                    .contains(&("QONTAIN-IN-x".to_string(), normalize(&args))),
                "{args:?}"
            );
        }
        // A different reject is a different rule.
        let other = Listing::parse("-A C -j REJECT --reject-with tcp-reset\n");
        assert!(
            !other
                .rules
                .contains(&("C".to_string(), normalize(&strings(&["-j", "REJECT"]))))
        );
    }

    #[test]
    fn the_agent_range_is_a_validated_slash_16() {
        let range = AgentRange::parse("172.31.0.0/16").unwrap();
        assert_eq!(range.to_string(), "172.31.0.0/16");
        assert_eq!(range.broker_ip().to_string(), "172.31.0.1");
        assert_eq!(range.agent(9).cidr(), "172.31.9.0/24");
        assert_eq!(AgentRange::default().to_string(), "10.200.0.0/16");
        for bad in [
            "10.200.0.0/24",
            "10.200.0.0",
            "10.200.1.0/16",
            "127.1.0.0/16",
            "169.254.0.0/16",
            "224.1.0.0/16",
            "0.1.0.0/16",
            "fd00::/16",
            "ten",
        ] {
            let err = AgentRange::parse(bad).unwrap_err().to_string();
            assert!(err.contains(SUBNET_ENV), "{bad}: {err}");
        }
    }

    #[test]
    fn a_range_the_host_routes_elsewhere_is_refused() {
        // eth0 10.189.16.0/20, a default route, docker0 172.17.0.0/16, an
        // agent veth and qontain0 in the range.
        let routes = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            eth0\t00000000\t0110BD0A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
            eth0\t0010BD0A\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0\n\
            docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
            qvh-0a1b2c3d4e5\t0001C80A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
            qontain0\t0100C80A\t00000000\t0005\t0\t0\t0\tFFFFFFFF\t0\t0\t0\n";
        AgentRange::default().ensure_unrouted(routes).unwrap();
        let docker = AgentRange::parse("172.17.0.0/16").unwrap();
        let err = docker.ensure_unrouted(routes).unwrap_err().to_string();
        assert!(err.contains("172.17.0.0/16 on docker0"), "{err}");
        assert!(err.contains(SUBNET_ENV), "{err}");
        // A route inside the range, and one containing it.
        let inside = AgentRange::parse("10.189.0.0/16").unwrap();
        assert!(inside.ensure_unrouted(routes).is_err());
        let vpn = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                   tun0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\n";
        let err = AgentRange::default().ensure_unrouted(vpn).unwrap_err();
        assert!(err.to_string().contains("10.0.0.0/8 on tun0"), "{err}");
    }

    #[test]
    fn rules_follow_the_configured_range() {
        let range = AgentRange::parse("172.31.0.0/16").unwrap();
        let rules = joined(
            &RuleSet::for_agent(&AgentFirewall {
                veth: "qvh-0123456789a",
                subnet: range.agent(4),
                broker_port: Some(4000),
                direct: &[],
            })
            .items
            .iter()
            .map(|item| {
                let mut cmd = vec![item.family().tool().to_string()];
                cmd.extend(item.install_args());
                cmd
            })
            .collect::<Vec<_>>(),
        );
        for needle in [
            "-s 172.31.4.2/32 -d 172.31.0.1/32 -p tcp --dport 4000 -j ACCEPT",
            "-A QONTAIN-FWD-0123456789a -d 172.31.0.0/16 -j REJECT",
            "-s 172.31.4.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 172.31.0.1:4000",
        ] {
            assert!(
                rules.iter().any(|r| r.contains(needle)),
                "{needle}: {rules:#?}"
            );
        }
        assert!(!rules.iter().any(|r| r.contains("10.200.")), "{rules:#?}");
    }

    #[test]
    fn names_sharing_a_long_prefix_do_not_collide() {
        let a = veth_host_name("probe-microvm-198d3f7e");
        let b = veth_host_name("probe-microvm-cf0bad67");
        assert_ne!(a, b);
        assert_eq!(a, veth_host_name("probe-microvm-198d3f7e"));
        assert!(a.len() <= 15 && veth_container_name("probe-microvm-198d3f7e").len() <= 15);
        let chain = format!("{FORWARD_CHAIN_PREFIX}{}", veth_suffix("x"));
        assert!(
            chain.len() <= 28,
            "iptables chain names are limited to 28 chars"
        );
    }
}
