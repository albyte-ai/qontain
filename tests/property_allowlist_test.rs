//! Properties of egress host parsing, allowlist matching and endpoint
//! classification, over generated hosts and paths.
//!
//! PROPTEST_CASES raises the number of cases (the nightly workflow does).

use proptest::prelude::*;
use qontain::network::broker::{egress_host, host_allowed};
use qontain::network::provider::endpoints::{Endpoint, classify};
use qontain::spec::credentials::split_unmetered;

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(512),
        ..ProptestConfig::default()
    }
}

fn label() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z0-9]{1,8}",
        "[a-z0-9][a-z0-9-]{0,6}[a-z0-9]",
        Just("anthropic".to_string()),
        Just("com".to_string()),
        Just("api".to_string()),
        Just("evil-anthropic".to_string()),
    ]
}

fn name() -> impl Strategy<Value = String> {
    prop::collection::vec(label(), 1..5).prop_map(|labels| labels.join("."))
}

fn port() -> impl Strategy<Value = Option<u16>> {
    prop_oneof![Just(None), (1u16..).prop_map(Some), Just(Some(443))]
}

fn host_with_port() -> impl Strategy<Value = String> {
    (name(), port()).prop_map(|(name, port)| match port {
        Some(p) => format!("{name}:{p}"),
        None => name,
    })
}

/// Arbitrary text, biased toward host-like characters and the separators
/// that could smuggle a second host past the parser.
fn raw_host() -> impl Strategy<Value = String> {
    prop_oneof![
        host_with_port(),
        "[A-Za-z0-9.:/?#@%\\\\ _-]{0,24}",
        any::<String>(),
    ]
}

fn without_port(host: &str) -> &str {
    host.rsplit_once(':').map_or(host, |(name, _)| name)
}

/// `host` is `entry` or a subdomain of it on a label boundary.
fn equal_or_subdomain(host: &str, entry: &str) -> bool {
    host == entry
        || host
            .strip_suffix(entry)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn egress_host_is_normalized_and_idempotent(raw in raw_host()) {
        if let Some(host) = egress_host(&raw) {
            prop_assert_eq!(egress_host(&host), Some(host.clone()));
            prop_assert!(!host.ends_with('.'));
            prop_assert!(host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:".contains(&b)));
            prop_assert!(host.matches(':').count() <= 1);
            prop_assert!(!host.split(':').next().unwrap().split('.').any(str::is_empty));
        }
    }

    #[test]
    fn case_and_a_trailing_dot_do_not_change_the_host(name in name(), port in port()) {
        let host = match port {
            Some(p) => format!("{name}:{p}"),
            None => name.clone(),
        };
        let shouted = match port {
            Some(p) => format!("{}.:{p}", name.to_ascii_uppercase()),
            None => format!("{}.", name.to_ascii_uppercase()),
        };
        prop_assert_eq!(egress_host(&shouted), egress_host(&host));
    }

    #[test]
    fn a_host_only_matches_an_entry_it_equals_or_is_a_subdomain_of(
        entries in prop::collection::vec(raw_host(), 0..6),
        host in raw_host(),
    ) {
        let allowlist: Vec<String> = entries.iter().filter_map(|e| egress_host(e)).collect();
        let Some(host) = egress_host(&host) else { return Ok(()); };
        if host_allowed(&allowlist, &host) {
            prop_assert!(
                allowlist.iter().any(|entry| {
                    equal_or_subdomain(&host, entry)
                        || equal_or_subdomain(without_port(&host), without_port(entry))
                }),
                "{host} matched {allowlist:?}"
            );
        }
    }

    #[test]
    fn an_entry_allows_itself_and_its_subdomains_but_not_lookalikes(
        entry in name(),
        sub in label(),
        prefix in "[a-z0-9]{1,6}",
    ) {
        let allowlist = vec![egress_host(&entry).unwrap()];
        let entry = &allowlist[0];
        prop_assert!(host_allowed(&allowlist, entry));
        let subdomain = format!("{sub}.{entry}");
        if let Some(subdomain) = egress_host(&subdomain) {
            prop_assert!(host_allowed(&allowlist, &subdomain));
        }
        for lookalike in [format!("{prefix}{entry}"), format!("{prefix}-{entry}"), format!("{entry}.{prefix}")] {
            if let Some(lookalike) = egress_host(&lookalike).filter(|l| !equal_or_subdomain(l, entry)) {
                prop_assert!(!host_allowed(&allowlist, &lookalike), "{lookalike} matched {entry}");
            }
        }
        prop_assert!(!host_allowed(&[], entry));
    }

    #[test]
    fn classification_ignores_the_port(
        host in prop_oneof![
            Just("api.anthropic.com"),
            Just("api.openai.com"),
            Just("generativelanguage.googleapis.com"),
            Just("bedrock-runtime.us-east-1.amazonaws.com"),
            Just("example.com"),
        ],
        port in 1u16..,
        method in prop_oneof![Just("GET"), Just("POST"), Just("post")],
        path in prop::collection::vec("[a-z0-9:._-]{0,10}", 1..5),
    ) {
        let path = path.join("/");
        prop_assert_eq!(
            classify(&format!("{host}:{port}"), method, &path),
            classify(host, method, &path)
        );
    }

    #[test]
    fn provider_paths_with_dot_segments_are_never_metered_or_free(
        host in prop_oneof![
            Just("api.anthropic.com"),
            Just("api.openai.com"),
            Just("generativelanguage.googleapis.com"),
            Just("bedrock-runtime.us-east-1.amazonaws.com"),
            Just("myres.openai.azure.com"),
        ],
        before in prop::collection::vec("[a-z0-9]{1,8}", 0..3),
        dots in prop_oneof![Just(""), Just("."), Just("..")],
        after in prop::collection::vec("[a-z0-9:]{1,12}", 0..3),
    ) {
        let mut segments = before;
        segments.push(dots.to_string());
        segments.extend(after);
        let path = segments.join("/");
        let endpoint = classify(host, "POST", &path);
        prop_assert!(matches!(endpoint, Endpoint::Unmetered { .. }), "{path}: {endpoint:?}");
    }

    #[test]
    fn unmetered_entries_split_into_a_normalized_host_and_prefix(
        host in host_with_port(),
        scheme in prop_oneof![Just(""), Just("https://"), Just("http://")],
        prefix in prop::collection::vec("[a-z0-9]{1,6}", 0..4),
    ) {
        let entry = if prefix.is_empty() {
            format!("{scheme}{host}")
        } else {
            format!("{scheme}{host}/{}", prefix.join("/"))
        };
        let (h, p) = split_unmetered(&entry).unwrap();
        prop_assert_eq!(Some(h), egress_host(&host));
        prop_assert_eq!(p, prefix.join("/"));
    }
}
