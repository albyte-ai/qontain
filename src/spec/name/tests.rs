use super::*;
use rstest::rstest;

#[rstest]
#[case("a")]
#[case("agent-1")]
#[case("my_agent")]
#[case("0day")]
#[case(&"a".repeat(MAX_AGENT_NAME_LEN))]
fn agent_names_of_the_safe_alphabet_are_accepted(#[case] name: &str) {
    assert_eq!(AgentName::parse(name).unwrap().as_str(), name);
}

#[rstest]
#[case::empty("", "agent name is required")]
#[case::too_long(&"a".repeat(MAX_AGENT_NAME_LEN + 1), "63 characters or fewer, got 64")]
#[case::leading_dash("-rm", "must start with a lowercase letter or digit")]
#[case::leading_underscore("_x", "must start with a lowercase letter or digit")]
#[case::parent_dir("../etc", "must start with a lowercase letter or digit")]
#[case::only_dots("..", "must start with a lowercase letter or digit")]
#[case::absolute("/abs", "must start with a lowercase letter or digit")]
#[case::uppercase("Agent", "must start with a lowercase letter or digit")]
#[case::slash("a/b", "only lowercase letters, digits")]
#[case::dots("a..b", "only lowercase letters, digits")]
#[case::dot("a.b", "only lowercase letters, digits")]
#[case::space("agent name", "only lowercase letters, digits")]
#[case::non_ascii("agént", "only lowercase letters, digits")]
#[case::colon("a:b", "only lowercase letters, digits")]
fn agent_names_outside_the_safe_alphabet_are_refused(#[case] name: &str, #[case] message: &str) {
    let err = AgentName::parse(name).unwrap_err().to_string();
    assert!(err.contains(message), "{name:?}: {err}");
}

#[test]
fn agent_names_are_validated_when_deserialized_and_convert_back_to_strings() {
    assert!(serde_json::from_str::<AgentName>("\"../x\"").is_err());
    let name: AgentName = serde_json::from_str("\"ok\"").unwrap();
    assert_eq!(name.to_string(), "ok");
    assert_eq!(AsRef::<str>::as_ref(&name), "ok");
    assert_eq!(String::from(name), "ok");
}

#[test]
fn a_wire_source_splits_into_agent_and_channel() {
    let (agent, channel) = parse_wire_source("researcher.findings").unwrap();
    assert_eq!(
        (agent.as_str(), channel.as_str()),
        ("researcher", "findings")
    );
}

#[rstest]
#[case::letters("findings")]
#[case::digits("2026")]
#[case::dash("draft-notes")]
#[case::underscore("draft_notes")]
#[case::longest(&"c".repeat(MAX_CHANNEL_NAME_LEN))]
fn channel_names_of_the_safe_alphabet_are_accepted(#[case] channel: &str) {
    validate_channel_name(channel).unwrap();
}

#[rstest]
#[case::no_dot("nodot", "must be 'agent.channel'")]
#[case::empty_channel("a.", "channel name is empty")]
#[case::empty_agent(".c", "agent name is required")]
#[case::bad_agent("A.c", "invalid agent name")]
#[case::bad_channel("a.C", "invalid channel name")]
#[case::dotted_channel("a.b.c", "invalid channel name")]
#[case::spaced_channel("a.b c", "invalid channel name")]
#[case::long_channel(&format!("a.{}", "c".repeat(64)), "longer than 63 characters")]
fn malformed_wire_sources_are_refused(#[case] source: &str, #[case] message: &str) {
    let err = parse_wire_source(source).unwrap_err().to_string();
    assert!(err.contains(message), "{source:?}: {err}");
}

#[rstest]
#[case("1")]
#[case("0.1.0")]
#[case("v2_rc-1")]
#[case("2026.11.07")]
#[case(&"1".repeat(128))]
fn versions_usable_as_image_tags_are_accepted(#[case] version: &str) {
    validate_version(version).unwrap();
}

#[rstest]
#[case::empty("", "version is required")]
#[case::too_long(&"1".repeat(129), "128 characters or fewer")]
#[case::leading_dot(".1", "invalid version")]
#[case::leading_dash("-1", "invalid version")]
#[case::slash("1/2", "invalid version")]
#[case::space("1 2", "invalid version")]
#[case::colon("1:2", "invalid version")]
#[case::non_ascii("é", "invalid version")]
fn versions_that_are_not_image_tags_are_refused(#[case] version: &str, #[case] message: &str) {
    let err = validate_version(version).unwrap_err().to_string();
    assert!(err.contains(message), "{version:?}: {err}");
}

#[rstest]
#[case("PATH", true)]
#[case("lower_case", true)]
#[case("", false)]
#[case("A=B", false)]
#[case("A\0B", false)]
fn env_var_names_exclude_what_the_environment_cannot_hold(#[case] name: &str, #[case] ok: bool) {
    assert_eq!(is_env_var_name(name), ok);
}
