use super::*;
use rstest::rstest;

/// Set in the copy of this binary that probes skip_privileged_test.
const PROBE_ENV: &str = "QONTAIN_SKIP_PROBE";

#[test]
fn a_required_privileged_test_fails_instead_of_skipping() {
    // The variable is read per call, so a child process sees its own.
    if std::env::var_os(PROBE_ENV).is_some() {
        skip_privileged_test("probe");
        return;
    }
    let run = |required: &str| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--nocapture",
                "tests::a_required_privileged_test_fails_instead_of_skipping",
            ])
            .env(PROBE_ENV, "1")
            .env(REQUIRE_PRIVILEGED_TESTS_ENV, required)
            .output()
            .unwrap()
    };
    let skipped = run("0");
    assert!(skipped.status.success());
    assert!(String::from_utf8_lossy(&skipped.stderr).contains("SKIP: probe"));
    let required = run("1");
    assert!(!required.status.success(), "a required test skipped");
    let message = String::from_utf8_lossy(&required.stderr);
    assert!(message.contains("forbids skipping"), "{message}");
}

#[rstest]
#[case::plain("agent")]
#[case::with_a_dash("probe-1f2e")]
#[case::with_an_underscore("web_1")]
#[case::with_a_dot("a.b")]
#[case::one_character("a")]
#[case::longest(&"x".repeat(MAX_NAME_LEN))]
fn plain_single_components_are_sandbox_names(#[case] name: &str) {
    validate_name(name).unwrap();
}

#[rstest]
#[case::empty("")]
#[case::dot(".")]
#[case::dot_dot("..")]
#[case::hidden(".hidden")]
#[case::a_path("a/b")]
#[case::a_space("a b")]
#[case::a_nul("a\0b")]
#[case::not_ascii("agént")]
#[case::too_long(&"x".repeat(MAX_NAME_LEN + 1))]
fn anything_else_is_refused(#[case] name: &str) {
    let error = validate_name(name).unwrap_err().to_string();
    assert!(error.contains("invalid sandbox name"), "{error}");
}
