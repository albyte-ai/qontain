use super::Report;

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
