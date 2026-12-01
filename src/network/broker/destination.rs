//! Which addresses the broker may connect to for an agent: public unicast
//! addresses, plus private ranges the operator lists in
//! `QONTAIN_EGRESS_ALLOW_PRIVATE`. Applies to `/egress` (through the
//! upstream client's resolver, and to IP-literal hosts) and to CONNECT
//! tunnels, so an allowlisted name that resolves to the host's network,
//! instance metadata or another agent is refused.

use super::proxy::is_public;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// The variable listing private CIDRs egress may reach (comma-separated).
pub const ALLOW_PRIVATE_ENV: &str = "QONTAIN_EGRESS_ALLOW_PRIVATE";

/// Private ranges egress may reach anyway, e.g. an internal API a sidecar's
/// agents call. Link-local addresses (instance metadata) are never allowed.
#[derive(Debug, Clone, Default)]
pub struct Destinations {
    allowed: Vec<ipnet::IpNet>,
}

impl Destinations {
    /// From `QONTAIN_EGRESS_ALLOW_PRIVATE` (comma-separated CIDRs).
    pub fn from_env() -> anyhow::Result<Self> {
        match std::env::var(ALLOW_PRIVATE_ENV) {
            Ok(value) => Self::parse(&value),
            Err(_) => Ok(Self::default()),
        }
    }

    /// From a comma-separated list of CIDRs or addresses; link-local
    /// ranges are refused.
    pub fn parse(list: &str) -> anyhow::Result<Self> {
        let mut allowed = Vec::new();
        for entry in list.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let net: ipnet::IpNet = entry
                .parse()
                .or_else(|_| entry.parse::<IpAddr>().map(ipnet::IpNet::from))
                .map_err(|_| anyhow::anyhow!("{ALLOW_PRIVATE_ENV}: {entry:?} is not a CIDR"))?;
            if is_link_local(net.network()) {
                anyhow::bail!(
                    "{ALLOW_PRIVATE_ENV}: {entry} is link-local (instance metadata); it cannot be allowed"
                );
            }
            allowed.push(net);
        }
        Ok(Self { allowed })
    }

    /// Every address but a link-local one: what an MCP server marked
    /// `private` may resolve to.
    pub fn any_but_link_local() -> Self {
        Self {
            allowed: vec![
                ipnet::IpNet::V4(ipnet::Ipv4Net::default()),
                ipnet::IpNet::V6(ipnet::Ipv6Net::default()),
            ],
        }
    }

    /// Whether egress may connect to `ip`: a public address, or one in a
    /// listed range, and never a link-local one.
    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        if is_link_local(ip) {
            return false;
        }
        is_public(ip) || self.allowed.iter().any(|net| net.contains(&ip))
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// The error a lookup ends in when every address it found is refused.
#[derive(Debug)]
pub struct PrivateDestination(pub String);

impl std::fmt::Display for PrivateDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} resolves only to addresses egress may not reach",
            self.0
        )
    }
}

impl std::error::Error for PrivateDestination {}

/// Whether `error` (from the upstream client) is a refused destination.
pub fn is_private_destination(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut source = Some(error);
    while let Some(e) = source {
        if e.is::<PrivateDestination>() {
            return true;
        }
        source = e.source();
    }
    false
}

/// The upstream client's resolver: the system's answers, keeping only the
/// addresses `Destinations` permits.
pub struct GuardedResolver(pub Arc<Destinations>);

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let destinations = self.0.clone();
        Box::pin(async move {
            let host = name.as_str().to_string();
            let found = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let kept: Vec<SocketAddr> = found.filter(|a| destinations.permits(a.ip())).collect();
            if kept.is_empty() {
                return Err(Box::new(PrivateDestination(host)) as Box<_>);
            }
            Ok(Box::new(kept.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests;
