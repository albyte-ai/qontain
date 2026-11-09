//! Which addresses the broker may connect to for an agent: public unicast
//! addresses, plus private ranges the operator lists in
//! `QONTAIN_EGRESS_ALLOW_PRIVATE`. Applies to `/egress` (through the
//! upstream client's resolver, and to IP-literal hosts) and to CONNECT
//! tunnels, so an allowlisted name that resolves to the host's network,
//! instance metadata or another agent is refused.

use super::proxy::is_public;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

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
mod tests {
    use super::*;

    #[test]
    fn only_public_and_listed_private_ranges_are_permitted() {
        let none = Destinations::default();
        for ip in [
            "10.0.0.5",
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:10.0.0.5",
            "fe80::1",
        ] {
            assert!(!none.permits(ip.parse().unwrap()), "{ip}");
        }
        assert!(none.permits("1.1.1.1".parse().unwrap()));

        let some = Destinations::parse("10.1.0.0/16, 192.168.5.7").unwrap();
        assert!(some.permits("10.1.2.3".parse().unwrap()));
        assert!(some.permits("::ffff:10.1.2.3".parse().unwrap()));
        assert!(some.permits("192.168.5.7".parse().unwrap()));
        assert!(!some.permits("10.2.0.1".parse().unwrap()));
        assert!(!some.permits("169.254.169.254".parse().unwrap()));
    }

    #[test]
    fn link_local_ranges_and_junk_are_refused_in_the_list() {
        assert!(Destinations::parse("169.254.0.0/16").is_err());
        assert!(Destinations::parse("fe80::/10").is_err());
        assert!(Destinations::parse("10.0.0.0/33").is_err());
        assert!(Destinations::parse("intranet").is_err());
        assert!(Destinations::parse("").unwrap().allowed.is_empty());
    }

    #[tokio::test]
    async fn the_resolver_refuses_names_that_resolve_only_to_refused_addresses() {
        use reqwest::dns::Resolve;
        let resolver = GuardedResolver(Arc::new(Destinations::default()));
        let err = match resolver.resolve("localhost".parse().unwrap()).await {
            Ok(_) => panic!("localhost resolved"),
            Err(e) => e,
        };
        assert!(is_private_destination(err.as_ref()), "{err}");
    }
}
