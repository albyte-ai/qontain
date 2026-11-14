use super::*;

#[test]
fn accepts_canonical_sha256() {
    assert!(validate_digest(&format!("sha256:{}", "a".repeat(64))).is_ok());
    assert!(validate_digest(&format!("sha256:{}", "0123456789abcdef".repeat(4))).is_ok());
}

#[test]
fn rejects_traversal_and_malformed() {
    for bad in [
        "sha256:../../../../tmp/evil".to_string(),
        "sha256:../../etc/shadow".into(),
        "md5:abc".into(),
        format!("sha256:{}", "a".repeat(63)),
        format!("sha256:{}", "a".repeat(65)),
        format!("sha256:{}", "A".repeat(64)),
        "sha256:XYZ".into(),
        "sha256:".into(),
        String::new(),
    ] {
        assert!(validate_digest(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn sha256_digest_format() {
    assert_eq!(
        sha256_digest(b""),
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}
