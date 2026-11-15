use super::*;

#[test]
fn a_missing_compose_file_is_named_in_the_error() {
    let err = ComposeSpec::from_file("/nonexistent/qontain-compose.yaml").unwrap_err();
    assert!(
        err.to_string()
            .starts_with("cannot read /nonexistent/qontain-compose.yaml: "),
        "{err}"
    );
}
