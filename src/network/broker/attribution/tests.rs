use super::*;
use proptest::prelude::*;

fn segment() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => prop::sample::select(vec!["v1", "files", "batches", "messages", "a", "ab"])
            .prop_map(str::to_string),
        1 => prop::sample::select(vec![".", "..", "", "%2e", ".%2E", "%2e%2e", "a\\b"])
            .prop_map(str::to_string),
        1 => "[a-z0-9.]{1,4}",
    ]
}

fn path() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec!["", "/", "//"]),
        prop::collection::vec(segment(), 0..5),
        any::<bool>(),
    )
        .prop_map(|(lead, segments, trailing)| {
            let mut path = format!("{lead}{}", segments.join("/"));
            if trailing {
                path.push('/');
            }
            path
        })
}

fn entry() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![
            "api.anthropic.com",
            "api.anthropic.com:443",
            "api.openai.com",
        ]),
        prop::collection::vec(
            prop::sample::select(vec!["v1", "files", "batches", "a"]).prop_map(str::to_string),
            0..3,
        ),
        any::<bool>(),
    )
        .prop_map(|(host, prefix, trailing)| {
            let mut entry = host.to_string();
            if !prefix.is_empty() {
                entry = format!("{entry}/{}", prefix.join("/"));
            }
            if trailing {
                entry.push('/');
            }
            entry
        })
}

fn name(host: &str) -> &str {
    host.rsplit_once(':').map_or(host, |(name, _)| name)
}

/// Segments a URL parser resolves away or splits: `.` and `..` with any dot
/// written as `%2e`, and anything with a backslash.
fn rewritten(segment: &str) -> bool {
    const DOT_SEGMENTS: [&str; 6] = [".", "..", "%2e", ".%2e", "%2e.", "%2e%2e"];
    DOT_SEGMENTS.iter().any(|d| segment.eq_ignore_ascii_case(d)) || segment.contains('\\')
}

/// The documented rule, stated on segments: an entry for the host (any
/// port) whose prefix is a whole-segment prefix of the path, and never a
/// path with a segment the upstream rewrites.
fn oracle(entries: &[String], host: &str, path: &str) -> bool {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segments.iter().any(|s| rewritten(s)) {
        return false;
    }
    entries.iter().any(|entry| {
        let (entry_host, prefix) = entry.split_once('/').unwrap_or((entry, ""));
        let prefix = prefix.trim_end_matches('/');
        name(entry_host) == name(host)
            && (prefix.is_empty() || {
                let wanted: Vec<&str> = prefix.split('/').collect();
                segments.len() >= wanted.len() && segments[..wanted.len()] == wanted[..]
            })
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(512),
        ..ProptestConfig::default()
    })]

    #[test]
    fn unmetered_prefixes_match_whole_segments_and_refuse_rewritten_segments(
        entries in prop::collection::vec(entry(), 0..4),
        host in prop::sample::select(vec!["api.anthropic.com", "api.anthropic.com:8443", "api.openai.com"]),
        path in path(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let registered = rt.block_on(async {
            let attribution = Attribution::default();
            attribution
                .register(AgentPolicy {
                    agent_name: "a".into(),
                    source_ips: vec!["10.0.0.1".into()],
                    unmetered: entries.clone(),
                    ..Default::default()
                })
                .await
                .unwrap();
            attribution.policy_for("10.0.0.1").await.unwrap()
        });
        prop_assert_eq!(
            registered.allows_unmetered(host, &path),
            oracle(&entries, host, &path),
            "entries {:?}, {} {}", entries, host, path
        );
    }
}
