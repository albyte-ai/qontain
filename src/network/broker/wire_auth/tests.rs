use super::*;

/// Shared with the SDK tests, so every implementation signs alike.
#[test]
fn signature_matches_the_shared_test_vector() {
    let key = WireKey::from_secret("qontain-test-wire-key-0123456789abcdef").unwrap();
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

#[test]
fn every_signed_field_changes_the_signature() {
    let key = WireKey::generate().unwrap();
    let base = Delivery {
        method: "POST",
        path: "/channels/a",
        sender: "s",
        channel: "a",
        timestamp: 1,
        id: "i",
        body: b"x",
    };
    let signature = base.sign(&key);
    let variants = [
        Delivery {
            sender: "t",
            ..base
        },
        Delivery {
            path: "/channels/b",
            ..base
        },
        Delivery {
            channel: "b",
            ..base
        },
        Delivery {
            timestamp: 2,
            ..base
        },
        Delivery { id: "j", ..base },
        Delivery { body: b"y", ..base },
    ];
    for variant in variants {
        assert_ne!(variant.sign(&key), signature);
    }
    assert_ne!(base.sign(&WireKey::generate().unwrap()), signature);
}

#[test]
fn keys_are_random_and_never_printed() {
    let (a, b) = (WireKey::generate().unwrap(), WireKey::generate().unwrap());
    assert_eq!(a.expose().len(), 64);
    assert_ne!(a.expose(), b.expose());
    assert!(!format!("{a:?}").contains(a.expose()));
    assert!(WireKey::from_secret("short").is_err());
}
