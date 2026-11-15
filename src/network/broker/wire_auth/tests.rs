use super::*;
use rstest::rstest;

const SHARED_TEST_KEY: &str = "qontain-test-wire-key-0123456789abcdef";

fn base() -> Delivery<'static> {
    Delivery {
        method: "POST",
        path: "/channels/a",
        sender: "s",
        channel: "a",
        timestamp: 1,
        id: "i",
        body: b"x",
    }
}

/// Shared with the SDK tests, so every implementation signs alike.
#[test]
fn the_signature_matches_the_shared_test_vector() {
    let key = WireKey::from_secret(SHARED_TEST_KEY).unwrap();
    let delivery = Delivery {
        method: "POST",
        path: "/channels/findings",
        sender: "researcher",
        channel: "findings",
        timestamp: 1_700_000_000,
        id: "d-1",
        body: br#"{"topic":"x"}"#,
    };
    assert_eq!(
        delivery.sign(&key),
        "v1=34860db2b4498bdc98fb9bd4cce18c7208ae6e9c03caf35dc5d4e668980a9882"
    );
}

#[rstest]
#[case::method(Delivery { method: "PUT", ..base() })]
#[case::path(Delivery { path: "/channels/b", ..base() })]
#[case::sender(Delivery { sender: "t", ..base() })]
#[case::channel(Delivery { channel: "b", ..base() })]
#[case::timestamp(Delivery { timestamp: 2, ..base() })]
#[case::id(Delivery { id: "j", ..base() })]
#[case::body(Delivery { body: b"y", ..base() })]
fn every_signed_field_changes_the_signature(#[case] variant: Delivery<'static>) {
    let key = WireKey::from_secret(SHARED_TEST_KEY).unwrap();
    assert_ne!(variant.sign(&key), base().sign(&key));
}

#[test]
fn another_key_gives_another_signature() {
    let key = WireKey::generate().unwrap();
    assert_ne!(
        base().sign(&WireKey::generate().unwrap()),
        base().sign(&key)
    );
    assert_eq!(base().sign(&key), base().sign(&key));
}

#[test]
fn generated_keys_are_random_hex_and_never_printed() {
    let (a, b) = (WireKey::generate().unwrap(), WireKey::generate().unwrap());
    assert_eq!(a.expose().len(), 64);
    assert!(a.expose().bytes().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(a.expose(), b.expose());
    let shown = format!("{a:?}");
    assert!(!shown.contains(a.expose()), "{shown}");
    assert_eq!(shown, format!("WireKey({REDACTED})"));
}

#[rstest]
#[case::short("short")]
#[case::one_below_the_minimum(&"k".repeat(MIN_KEY_LEN - 1))]
#[case::short_after_trimming(&format!("  {}  ", "k".repeat(MIN_KEY_LEN - 1)))]
fn an_operator_key_shorter_than_the_minimum_is_refused(#[case] secret: &str) {
    let err = WireKey::from_secret(secret).unwrap_err().to_string();
    assert!(err.contains(&MIN_KEY_LEN.to_string()), "{err}");
}

#[test]
fn an_operator_key_of_the_minimum_length_is_kept_trimmed() {
    let secret = "k".repeat(MIN_KEY_LEN);
    let key = WireKey::from_secret(&format!(" {secret}\n")).unwrap();
    assert_eq!(key.expose(), secret);
}

#[test]
fn a_body_hash_is_lowercase_hex_sha256() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}
