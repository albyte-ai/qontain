use super::*;

#[test]
fn kinds_and_outcomes_serialize_as_snake_case() {
    for kind in EventKind::ALL {
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            serde_json::Value::String(kind.as_str().into())
        );
        assert_eq!(format!("{kind:<20}|").len(), 21);
    }
    assert_eq!(
        serde_json::to_value(Outcome::AllowedOverBudget).unwrap(),
        "allowed_over_budget"
    );
    assert!(Outcome::DeniedBudget.is_denial());
    assert!(!Outcome::AllowedOverBudget.is_denial());
}

#[test]
fn the_dashboard_highlights_every_outcome_that_is_not_plain_success() {
    let app = include_str!("../../dashboard/assets/app.js");
    for outcome in Outcome::ALL {
        let name = serde_json::to_value(outcome).unwrap();
        let quoted = format!("\"{}\"", name.as_str().unwrap());
        assert_eq!(
            app.contains(&quoted),
            outcome != Outcome::Ok,
            "dashboard highlight list out of sync for {quoted}"
        );
    }
    assert!(app.contains("\"egress_denied\""));
}

#[test]
fn a_non_object_detail_is_kept_next_to_the_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.jsonl");
    let log = EventLog::create_at("r", path.clone()).unwrap();
    log.append(EventKind::ToolCall, Outcome::Ok, "a", serde_json::json!(5));
    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events[0].outcome(), Some(Outcome::Ok));
    assert_eq!(events[0].detail["value"], 5);
}

#[test]
fn the_byte_cap_comes_from_the_environment_value_or_the_default() {
    assert_eq!(max_bytes_from(None), DEFAULT_MAX_BYTES);
    assert_eq!(max_bytes_from(Some("1024")), 1024);
    assert_eq!(max_bytes_from(Some("0")), DEFAULT_MAX_BYTES);
    assert_eq!(max_bytes_from(Some("big")), DEFAULT_MAX_BYTES);
}
