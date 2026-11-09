//! Egress host parsing, allowlist matching, endpoint classification and
//! unmetered entries. Lines of the input are allowlist entries; the last
//! line is the requested `host/path`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qontain::network::broker::{egress_host, host_allowed};
use qontain::network::provider::endpoints::{Endpoint, classify};
use qontain::spec::credentials::split_unmetered;

fn name(host: &str) -> &str {
    host.rsplit_once(':').map_or(host, |(name, _)| name)
}

fuzz_target!(|data: &str| {
    let mut lines: Vec<&str> = data.lines().collect();
    let Some(request) = lines.pop() else {
        return;
    };
    let allowlist: Vec<String> = lines.iter().filter_map(|l| egress_host(l)).collect();
    for entry in &allowlist {
        assert_eq!(egress_host(entry).as_deref(), Some(entry.as_str()));
    }
    let (raw_host, path) = request.split_once('/').unwrap_or((request, ""));
    let Some(host) = egress_host(raw_host) else {
        return;
    };
    assert_eq!(egress_host(&host).as_deref(), Some(host.as_str()));
    assert!(!host.contains(['/', '?', '#', '\\', '@', ' ']));
    if host_allowed(&allowlist, &host) {
        assert!(allowlist.iter().any(|entry| {
            let (h, e) = (name(&host), name(entry));
            h == e || h.strip_suffix(e).is_some_and(|p| p.ends_with('.'))
        }));
    }
    for method in ["GET", "POST"] {
        let endpoint = classify(&host, method, path);
        assert_eq!(endpoint, classify(name(&host), method, path));
        if path
            .trim_start_matches('/')
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        {
            assert!(matches!(
                endpoint,
                Endpoint::NotProvider | Endpoint::Unmetered { .. }
            ));
        }
    }
    for line in &lines {
        if let Some((h, _)) = split_unmetered(line) {
            assert_eq!(egress_host(&h).as_deref(), Some(h.as_str()));
        }
    }
});
