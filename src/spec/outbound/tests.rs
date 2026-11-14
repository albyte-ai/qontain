use super::*;

fn parse(yaml: &str) -> Result<Vec<OutboundEntry>, String> {
    serde_yaml::from_str(yaml).map_err(|e| e.to_string())
}

#[test]
fn strings_and_maps_parse_and_round_trip() {
    let entries = parse(
        "[api.anthropic.com, \"=api.openai.com\", \"*.example.org\", \
         {host: =api.github.com, methods: [GET], paths: [/repos/]}]",
    )
    .unwrap();
    assert_eq!(entries[0], "api.anthropic.com");
    assert_eq!(entries[1], "=api.openai.com");
    assert_eq!(entries[2].host(), "*.example.org");
    let OutboundEntry::Rule(rule) = &entries[3] else {
        panic!("{entries:?}")
    };
    assert_eq!(rule.methods.as_deref(), Some(&["GET".to_string()][..]));
    let yaml = serde_yaml::to_string(&entries).unwrap();
    assert_eq!(parse(&yaml).unwrap(), entries);
    let json = serde_json::to_string(&entries).unwrap();
    assert_eq!(
        serde_json::from_str::<Vec<OutboundEntry>>(&json).unwrap(),
        entries
    );
    let (hosts, rules) = split(&entries);
    assert_eq!(hosts.len(), 3);
    assert_eq!(rules.len(), 1);
    assert!(covers_host(&entries, "api.github.com"));
    assert!(covers_host(&entries, "a.example.org"));
    assert!(!covers_host(&entries, "example.org"));
    assert!(!covers_host(&entries, "x.api.openai.com"));
}

#[test]
fn a_plain_yaml_scalar_with_equals_is_an_exact_entry() {
    assert_eq!(parse("[=api.openai.com]").unwrap()[0], "=api.openai.com");
}

#[test]
fn bad_entries_are_refused_at_parse_time() {
    for (yaml, needle) in [
        ("[\"bad host\"]", "not a host name"),
        ("[{host: a.com, method: [GET]}]", "unknown field `method`"),
        ("[{host: a.com, paths: [x]}]", "must start with /"),
        ("[{host: a.com, methods: []}]", "methods is empty"),
        ("[{methods: [GET]}]", "missing field `host`"),
        ("[5]", "a host"),
    ] {
        let err = parse(yaml).unwrap_err();
        assert!(err.contains(needle), "{yaml}: {err}");
    }
}
