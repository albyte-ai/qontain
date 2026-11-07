//! Egress host names and allowlist matching.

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
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !labels_ok || name.len() > 253 {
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

/// Allowlist entries in `egress_host` form; invalid entries match nothing.
pub(super) fn normalize_allowlist(hosts: &[String]) -> Vec<String> {
    hosts.iter().filter_map(|h| egress_host(h)).collect()
}

/// Whether `host` (in `egress_host` form) is an allowlist entry or a
/// subdomain of one. Matching respects label boundaries: "anthropic.com"
/// allows "api.anthropic.com" but not "evil-anthropic.com".
pub fn host_allowed(allowlist: &[String], host: &str) -> bool {
    allowlist.iter().any(|allowed| {
        host == allowed
            || host
                .strip_suffix(allowed.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdomains_match_only_on_a_label_boundary() {
        let allow = normalize_allowlist(&["Anthropic.com.".into(), "bad host".into()]);
        assert_eq!(allow, ["anthropic.com"]);
        assert!(host_allowed(&allow, "anthropic.com"));
        assert!(host_allowed(&allow, "api.anthropic.com"));
        assert!(host_allowed(&allow, "a.b.anthropic.com"));
        assert!(!host_allowed(&allow, "evil-anthropic.com"));
        assert!(!host_allowed(&allow, "anthropic.com.evil.com"));
        assert!(!host_allowed(&allow, "com"));
        assert!(!host_allowed(&[], "anthropic.com"));
    }

    #[test]
    fn hosts_are_validated_and_normalized() {
        assert_eq!(
            egress_host("API.Example.com.:443").unwrap(),
            "api.example.com:443"
        );
        for bad in ["", "a/b", "a..b", "-a.com", "a.com:0", "a.com:x", "a b"] {
            assert!(egress_host(bad).is_none(), "{bad:?}");
        }
    }
}
