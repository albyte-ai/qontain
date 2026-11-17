use super::{Report, read_consent};
use rstest::rstest;

#[test]
fn any_failure_or_survivor_is_an_error() {
    assert!(Report::default().into_result().is_ok());
    let err = Report {
        survivors: vec!["agent a (1)".into()],
        ..Default::default()
    }
    .into_result()
    .unwrap_err()
    .to_string();
    assert!(err.contains("still running: agent a (1)"), "{err}");
    assert!(
        Report {
            failures: vec!["agent b".into()],
            ..Default::default()
        }
        .into_result()
        .is_err()
    );
}

#[rstest]
#[case::yes("yes\n", true)]
#[case::yes_with_spaces("  yes \n", true)]
#[case::no("no\n", false)]
#[case::y("y\n", false)]
#[case::nothing_typed("", false)]
fn only_typing_yes_is_consent(#[case] typed: &str, #[case] consents: bool) {
    let outcome = read_consent(&mut typed.as_bytes());
    assert_eq!(outcome.is_ok(), consents, "{outcome:?}");
    if let Err(e) = outcome {
        assert!(e.to_string().contains("nothing was stopped"), "{e}");
    }
}
