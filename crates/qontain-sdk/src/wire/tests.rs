use super::*;

#[test]
fn signature_matches_the_shared_test_vector() {
    assert_eq!(
        sign_delivery(
            "qontain-test-wire-key-0123456789abcdef",
            "POST",
            "/channels/findings",
            "researcher",
            "findings",
            "1700000000",
            "d-1",
            br#"{"topic":"x"}"#,
        ),
        "v1=34860db2b4498bdc98fb9bd4cce18c7208ae6e9c03caf35dc5d4e668980a9882"
    );
}

#[test]
fn the_key_is_never_printed() {
    let verifier = WireVerifier::new(Some("a-secret-wire-key".into()));
    assert!(!format!("{verifier:?}").contains("a-secret"));
}
