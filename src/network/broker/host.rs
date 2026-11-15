//! Egress host names and allowlist matching.
//!
//! An allowlist entry is `host` (the host and its subdomains), `=host` (the
//! host only) or `*.host` (its subdomains only), each with an optional
//! `:port`. A structured entry adds `methods` and whole-segment `paths`
//! prefixes the request must match.

use super::proxy::DEFAULT_TUNNEL_PORT;

/// The longest DNS label (RFC 1035).
const MAX_LABEL_LEN: usize = 63;
/// The longest DNS name, without the trailing dot (RFC 1035).
const MAX_NAME_LEN: usize = 253;

/// The `host[:port]` of an egress request, lowercased and without a trailing
/// dot, or None if it is anything but DNS-name or IPv4 characters. The value
/// arrives percent-decoded from the URL path, so without this an encoded
/// `/`, `#`, `?` or `\` could carry a different host past the allowlist.
pub fn egress_host(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let (name, port) = match lower.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (lower.as_str(), None),
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    let labels_ok = !name.is_empty()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL_LEN
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !labels_ok || name.len() > MAX_NAME_LEN {
        return None;
    }
    match port {
        None => Some(name.to_string()),
        Some(port) => {
            let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
            Some(format!("{name}:{port}"))
        }
    }
}

/// Whether `host` (in `egress_host` form) is an allowlist entry or a
/// subdomain of one. Matching respects label boundaries: "anthropic.com"
/// allows "api.anthropic.com" but not "evil-anthropic.com". Entries are
/// plain `egress_host` names; see [`Allowlist`] for `=host` and `*.host`.
pub fn host_allowed(allowlist: &[String], host: &str) -> bool {
    allowlist.iter().any(|allowed| {
        host == allowed
            || host
                .strip_suffix(allowed.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn split_port(host: &str) -> (&str, Option<u16>) {
    match host.rsplit_once(':') {
        Some((name, port)) => (name, port.parse().ok()),
        None => (host, None),
    }
}

/// Which names an allowlist entry covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostScope {
    /// `host`: the host and every subdomain.
    HostAndSubdomains,
    /// `=host`: the host only.
    Exact,
    /// `*.host`: subdomains only.
    Subdomains,
}

/// The host part of an allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPattern {
    name: String,
    port: Option<u16>,
    scope: HostScope,
}

impl HostPattern {
    /// `host`, `=host` or `*.host`, each with an optional `:port`.
    pub fn parse(entry: &str) -> Option<Self> {
        let entry = entry.trim();
        let (scope, rest) = if let Some(rest) = entry.strip_prefix('=') {
            (HostScope::Exact, rest)
        } else if let Some(rest) = entry.strip_prefix("*.") {
            (HostScope::Subdomains, rest)
        } else {
            (HostScope::HostAndSubdomains, entry)
        };
        let normalized = egress_host(rest)?;
        let (name, port) = split_port(&normalized);
        Some(Self {
            name: name.to_string(),
            port,
            scope,
        })
    }

    /// The host name, without `=`, `*.` or port.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Which names it covers.
    pub fn scope(&self) -> HostScope {
        self.scope
    }

    /// Whether the entry covers host name `name`, whatever the port.
    pub fn covers_name(&self, name: &str) -> bool {
        let subdomain = || {
            name.strip_suffix(self.name.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
        };
        match self.scope {
            HostScope::Exact => name == self.name,
            HostScope::Subdomains => subdomain(),
            HostScope::HostAndSubdomains => name == self.name || subdomain(),
        }
    }

    /// Whether it matches an egress host (`egress_host` form): the name, and
    /// the port exactly as written (none for none).
    fn matches(&self, host: &str) -> bool {
        let (name, port) = split_port(host);
        self.port == port && self.covers_name(name)
    }
}

/// Whether `prefix` (no leading or trailing slash; empty for every path) is
/// a whole-segment prefix of `path` (no leading slash).
pub(super) fn segment_prefix(prefix: &str, path: &str) -> bool {
    prefix.is_empty()
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// A path the upstream cannot resolve differently from how it reads: no
/// empty, `.` or `..` segment (a single trailing slash aside), no
/// backslash, and no percent sign (it arrives decoded once, so one left is
/// a second encoding the upstream might decode).
fn plain_path(path: &str) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    !path.contains(['\\', '%'])
        && (path.is_empty()
            || path
                .split('/')
                .all(|s| !s.is_empty() && s != "." && s != ".."))
}

/// One compiled allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    host: HostPattern,
    /// Uppercase; `None` allows every method.
    methods: Option<Vec<String>>,
    /// Path prefixes without leading or trailing slashes; `None` allows
    /// every path.
    paths: Option<Vec<String>>,
}

impl AllowEntry {
    /// A plain entry: every method and path on the host.
    pub fn host(entry: &str) -> Result<Self, String> {
        Self::rule(entry, None, None)
    }

    /// A structured entry. Methods are HTTP method names, paths start with
    /// `/` and are matched as whole-segment prefixes.
    pub fn rule(
        host: &str,
        methods: Option<&[String]>,
        paths: Option<&[String]>,
    ) -> Result<Self, String> {
        let pattern = HostPattern::parse(host).ok_or_else(|| {
            format!(
                "outbound entry {host:?} is not a host name (host, =host or *.host, with an \
                 optional :port)"
            )
        })?;
        let methods = methods
            .map(|methods| {
                if methods.is_empty() {
                    return Err(format!(
                        "outbound entry {host}: methods is empty; omit it to allow every method"
                    ));
                }
                methods
                    .iter()
                    .map(|m| {
                        let upper = m.trim().to_ascii_uppercase();
                        if upper.is_empty() || !upper.bytes().all(|b| b.is_ascii_uppercase()) {
                            return Err(format!(
                                "outbound entry {host}: {m:?} is not an HTTP method"
                            ));
                        }
                        Ok(upper)
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let paths = paths
            .map(|paths| {
                if paths.is_empty() {
                    return Err(format!(
                        "outbound entry {host}: paths is empty; omit it to allow every path"
                    ));
                }
                paths
                    .iter()
                    .map(|p| {
                        let Some(rest) = p.trim().strip_prefix('/') else {
                            return Err(format!(
                                "outbound entry {host}: path {p:?} must start with /"
                            ));
                        };
                        if rest.contains(['?', '#']) || !plain_path(rest) {
                            return Err(format!(
                                "outbound entry {host}: path {p:?} must be plain segments \
                                 (no empty, . or .. segment, %, \\, ? or #)"
                            ));
                        }
                        Ok(rest.trim_end_matches('/').to_string())
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        Ok(Self {
            host: pattern,
            methods,
            paths,
        })
    }

    /// The host part of the entry.
    pub fn host_pattern(&self) -> &HostPattern {
        &self.host
    }

    /// Whether it restricts methods or paths, which a tunnel cannot show.
    pub fn is_restricted(&self) -> bool {
        self.methods.is_some() || self.paths.is_some()
    }

    fn allows_request(&self, method: &str, path: &str) -> bool {
        let method_ok = self
            .methods
            .as_ref()
            .is_none_or(|methods| methods.iter().any(|m| m.eq_ignore_ascii_case(method)));
        let path_ok = self.paths.as_ref().is_none_or(|prefixes| {
            let path = path.strip_prefix('/').unwrap_or(path);
            plain_path(path) && {
                let path = path.strip_suffix('/').unwrap_or(path);
                prefixes.iter().any(|prefix| segment_prefix(prefix, path))
            }
        });
        method_ok && path_ok
    }
}

/// What an allowlist says about one egress request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// An entry covers the host, method and path.
    Allowed,
    /// No entry names the host.
    HostNotAllowed,
    /// Entries name the host, but none allows this method and path.
    RequestNotAllowed,
}

/// An agent's compiled outbound allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowlist {
    entries: Vec<AllowEntry>,
}

impl Allowlist {
    /// From plain entries and structured rules. Invalid entries (refused
    /// when a spec is parsed) match nothing.
    pub fn new(hosts: &[String], rules: &[crate::spec::outbound::OutboundRule]) -> Self {
        let entries = hosts
            .iter()
            .filter_map(|h| AllowEntry::host(h).ok())
            .chain(rules.iter().filter_map(|r| r.compile().ok()))
            .collect();
        Self { entries }
    }

    /// Whether a request to `host` (`egress_host` form) with `method` and
    /// `path` (leading slash optional) may be sent.
    pub fn check(&self, host: &str, method: &str, path: &str) -> Verdict {
        let mut verdict = Verdict::HostNotAllowed;
        for entry in self.entries.iter().filter(|e| e.host.matches(host)) {
            if entry.allows_request(method, path) {
                return Verdict::Allowed;
            }
            verdict = Verdict::RequestNotAllowed;
        }
        verdict
    }

    /// Whether a tunnel (`CONNECT host:port`) may be opened, knowing only
    /// the host name and port: an entry without method or path rules must
    /// cover the host, on its port, or on 443 when it gives none.
    pub fn allows_connect(&self, host: &str, port: u16) -> bool {
        let Some(name) = egress_host(host).filter(|h| !h.contains(':')) else {
            return false;
        };
        self.entries.iter().any(|e| {
            !e.is_restricted()
                && e.host.port.unwrap_or(DEFAULT_TUNNEL_PORT) == port
                && e.host.covers_name(&name)
        })
    }
}

#[cfg(test)]
mod tests;
