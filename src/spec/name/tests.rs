use super::*;

#[test]
fn agent_names() {
    for ok in ["a", "agent-1", "my_agent", "0day", &"a".repeat(63)] {
        AgentName::parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for bad in [
        "",
        "-rm",
        "_x",
        "../etc",
        "a/b",
        "a..b",
        "Agent",
        "agent name",
        "agént",
        "a.b",
        "..",
        "/abs",
        "a:b",
        &"a".repeat(64),
    ] {
        assert!(AgentName::parse(bad).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn agent_names_deserialize_validated() {
    assert!(serde_json::from_str::<AgentName>("\"../x\"").is_err());
    let name: AgentName = serde_json::from_str("\"ok\"").unwrap();
    assert_eq!(name.as_str(), "ok");
}

#[test]
fn wire_sources() {
    let (agent, channel) = parse_wire_source("researcher.findings").unwrap();
    assert_eq!(
        (agent.as_str(), channel.as_str()),
        ("researcher", "findings")
    );
    for bad in ["nodot", "a.", ".c", "A.c", "a.C", "a.b.c", "a.b c"] {
        assert!(parse_wire_source(bad).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn versions() {
    for ok in ["1", "0.1.0", "v2_rc-1", "2026.11.07"] {
        validate_version(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for bad in ["", ".1", "-1", "1/2", "1 2", "1:2", "é"] {
        assert!(validate_version(bad).is_err(), "{bad:?} accepted");
    }
}
