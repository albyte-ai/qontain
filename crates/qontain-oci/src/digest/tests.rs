use super::*;
use crate::error::OciError;
use rstest::rstest;

#[rstest]
#[case::repeated_digit(format!("sha256:{}", "a".repeat(64)))]
#[case::every_hex_digit(format!("sha256:{}", "0123456789abcdef".repeat(4)))]
fn canonical_sha256_digests_are_valid(#[case] digest: String) {
    assert!(validate_digest(&digest).is_ok());
}

#[rstest]
#[case::traversal("sha256:../../../../tmp/evil".to_string(), "expected 64 lowercase hex chars")]
#[case::another_traversal("sha256:../../etc/shadow".into(), "expected 64 lowercase hex chars")]
#[case::other_algorithm("md5:abc".into(), "expected 'sha256:' prefix")]
#[case::short(format!("sha256:{}", "a".repeat(63)), "expected 64 lowercase hex chars")]
#[case::long(format!("sha256:{}", "a".repeat(65)), "expected 64 lowercase hex chars")]
#[case::uppercase(format!("sha256:{}", "A".repeat(64)), "expected 64 lowercase hex chars")]
#[case::not_hex("sha256:XYZ".into(), "expected 64 lowercase hex chars")]
#[case::empty_hex("sha256:".into(), "expected 64 lowercase hex chars")]
#[case::empty(String::new(), "expected 'sha256:' prefix")]
fn anything_else_is_an_invalid_digest(#[case] digest: String, #[case] reason: &str) {
    let err = validate_digest(&digest).unwrap_err();
    assert!(
        matches!(OciError::find(&err), Some(OciError::Invalid(_))),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        format!("Invalid digest ({reason}): {digest}")
    );
}

#[test]
fn digests_are_the_sha256_of_the_content_in_lowercase_hex() {
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert_eq!(sha256_digest(b""), format!("sha256:{empty}"));
    assert_eq!(sha256_hex(b""), empty);
    assert_eq!(hex(&[0x00, 0x0f, 0xab]), "000fab");
}
