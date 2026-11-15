//! Proptest strategies for egress host names, and the case count the
//! property tests run with.
//!
//! Declared from a test file as `mod common { pub mod generated_hosts; }`.
#![allow(dead_code)]

use proptest::prelude::*;

/// Cases per property unless `PROPTEST_CASES` says otherwise (the nightly
/// workflow raises it).
const DEFAULT_CASES: u32 = 512;

pub fn config() -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_CASES),
        ..ProptestConfig::default()
    }
}

/// One DNS label, biased toward the labels of a real provider and a
/// lookalike of it.
pub fn label() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z0-9]{1,8}",
        "[a-z0-9][a-z0-9-]{0,6}[a-z0-9]",
        Just("anthropic".to_string()),
        Just("com".to_string()),
        Just("api".to_string()),
        Just("evil-anthropic".to_string()),
    ]
}

/// A dotted name of one to four labels.
pub fn name() -> impl Strategy<Value = String> {
    prop::collection::vec(label(), 1..5).prop_map(|labels| labels.join("."))
}

pub fn port() -> impl Strategy<Value = Option<u16>> {
    prop_oneof![Just(None), (1u16..).prop_map(Some), Just(Some(443))]
}

/// `name` or `name:port`.
pub fn host_with_port() -> impl Strategy<Value = String> {
    (name(), port()).prop_map(|(name, port)| match port {
        Some(p) => format!("{name}:{p}"),
        None => name,
    })
}

/// Arbitrary text, biased toward host-like characters and the separators
/// that could smuggle a second host past the parser.
pub fn raw_host() -> impl Strategy<Value = String> {
    prop_oneof![
        host_with_port(),
        "[A-Za-z0-9.:/?#@%\\\\ _-]{0,24}",
        any::<String>(),
    ]
}
