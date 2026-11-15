//! The addresses agents get, and what the host's own tables say about them.

use anyhow::{Result, anyhow, bail};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

/// The /16 agents get their addresses from.
pub const SUBNET_ENV: &str = "QONTAIN_SUBNET";
const DEFAULT_SUBNET: [u8; 2] = [10, 200];
pub(super) const SUBNET_PREFIX_LEN: u8 = 24;
const RANGE_PREFIX_LEN: u32 = 16;
const IPV4_BITS: u8 = 32;
const HOST_OCTET: u8 = 1;
const CONTAINER_OCTET: u8 = 2;
/// The slots agents get: 0 holds the broker address, 255 the broadcast.
const SLOTS: std::ops::RangeInclusive<u8> = 1..=254;
/// First octets no agent range may start with: "this network", loopback,
/// and multicast and reserved from 224 up.
const THIS_NETWORK: u8 = 0;
const LOOPBACK: u8 = 127;
const FIRST_MULTICAST: u8 = 224;
const LINK_LOCAL_PREFIX: [u8; 2] = [169, 254];
/// Fields of a /proc/net/route line: interface, destination, ..., mask.
const ROUTE_INTERFACE_FIELD: usize = 0;
const ROUTE_DESTINATION_FIELD: usize = 1;
const ROUTE_MASK_FIELD: usize = 7;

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
        if a == THIS_NETWORK || a == LOOPBACK || a >= FIRST_MULTICAST || [a, b] == LINK_LOCAL_PREFIX
        {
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

    /// The /24 of slot `slot`.
    pub(super) fn agent(&self, slot: u8) -> Subnet {
        Subnet { range: *self, slot }
    }

    /// Refuse a range the host already routes somewhere else: agents would
    /// shadow those destinations. Routes over qontain's own interfaces and
    /// the default route do not count.
    pub(super) fn ensure_unrouted(&self, proc_net_route: &str, own: &OwnInterfaces) -> Result<()> {
        if let Some(route) = overlapping_route(self, proc_net_route, own) {
            bail!(
                "the agent subnet {self} overlaps the host route {route}; set {SUBNET_ENV} to a \
                 /16 this host does not use (e.g. {SUBNET_ENV}=172.31.0.0/16)"
            );
        }
        Ok(())
    }

    /// The first slot no address in `ip -4 -o addr show` output uses.
    pub(super) fn free_slot(&self, ip_addr_output: &str) -> Option<u8> {
        pick_free_subnet_id(&used_subnet_ids(self, ip_addr_output))
    }
}

impl fmt::Display for AgentRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.0.0/{RANGE_PREFIX_LEN}",
            self.prefix[0], self.prefix[1]
        )
    }
}

/// qontain's own interfaces, whose routes are no other network's.
pub(super) struct OwnInterfaces {
    /// What every agent veth's name starts with.
    pub(super) veth_prefix: &'static str,
    /// The broker's interface.
    pub(super) broker: &'static str,
}

impl OwnInterfaces {
    fn contains(&self, interface: &str) -> bool {
        interface.starts_with(self.veth_prefix) || interface == self.broker
    }
}

/// The first route in a `/proc/net/route` listing whose destination
/// overlaps `range`, as `network/prefix on interface`, leaving out routes
/// over qontain's `own` interfaces.
fn overlapping_route(
    range: &AgentRange,
    proc_net_route: &str,
    own: &OwnInterfaces,
) -> Option<String> {
    let ours = range.network();
    let our_mask = u32::MAX << RANGE_PREFIX_LEN;
    proc_net_route.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (iface, dest, mask) = (
            fields.get(ROUTE_INTERFACE_FIELD)?,
            fields.get(ROUTE_DESTINATION_FIELD)?,
            fields.get(ROUTE_MASK_FIELD)?,
        );
        if own.contains(iface) {
            return None;
        }
        let (dest, mask) = (route_word(dest)?, route_word(mask)?);
        if mask == 0 {
            return None;
        }
        let common = mask & our_mask;
        (dest & common == ours & common)
            .then(|| format!("{}/{} on {iface}", Ipv4Addr::from(dest), mask.count_ones()))
    })
}

/// An address or mask of /proc/net/route: hex of the word in memory order.
fn route_word(hex: &str) -> Option<u32> {
    u32::from_str_radix(hex, 16)
        .ok()
        .map(|v| u32::from_be_bytes(v.to_ne_bytes()))
}

/// An IPv4 address or CIDR block an agent may reach directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Cidr {
    /// `a.b.c.d` or `a.b.c.d/n`, host bits cleared; anything else, IPv6
    /// and hostnames included, is an error.
    pub fn parse(text: &str) -> Result<Self> {
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok().filter(|p| *p <= IPV4_BITS)),
            None => (text, Some(IPV4_BITS)),
        };
        let (addr, prefix) = match (addr.parse::<IpAddr>(), prefix) {
            (Ok(IpAddr::V4(addr)), Some(prefix)) => (addr, prefix),
            (Ok(IpAddr::V6(_)), _) => {
                bail!("direct destination {text:?} is IPv6, which the sandbox does not route")
            }
            _ => bail!(
                "direct destination {text:?} is not an IPv4 address or CIDR; hostnames \
                 belong in the egress broker's allowlist, not the firewall"
            ),
        };
        let mask = u32::MAX
            .checked_shl(u32::from(IPV4_BITS - prefix))
            .unwrap_or(0);
        Ok(Self {
            network: Ipv4Addr::from(u32::from(addr) & mask),
            prefix,
        })
    }

    /// The block's first address.
    pub(super) fn network(&self) -> Ipv4Addr {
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
pub(super) struct Subnet {
    pub(super) range: AgentRange,
    pub(super) slot: u8,
}

impl Subnet {
    fn address(&self, host: u8) -> Ipv4Addr {
        let [a, b] = self.range.prefix;
        Ipv4Addr::new(a, b, self.slot, host)
    }

    /// The host end of the agent's veth.
    pub(super) fn host_ip(&self) -> Ipv4Addr {
        self.address(HOST_OCTET)
    }

    /// The agent's own address.
    pub(super) fn container_ip(&self) -> Ipv4Addr {
        self.address(CONTAINER_OCTET)
    }

    /// The /24, as `a.b.slot.0/24`.
    pub(super) fn cidr(&self) -> String {
        format!("{}/{SUBNET_PREFIX_LEN}", self.address(0))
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
    SLOTS.into_iter().find(|id| !used.contains(id))
}

/// The `dev` of an `ip route get` answer.
pub(super) fn route_device(route: &str) -> Option<String> {
    let mut tokens = route.split_whitespace();
    tokens.find(|t| *t == "dev")?;
    tokens.next().map(String::from)
}

#[cfg(test)]
mod tests;
