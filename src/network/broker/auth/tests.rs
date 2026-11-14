use super::*;

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.insert(*k, v.parse().unwrap());
    }
    h
}

#[test]
fn tokens_match_only_when_equal() {
    assert!(tokens_match("s3cret", "s3cret"));
    assert!(!tokens_match("s3cre", "s3cret"));
    assert!(!tokens_match("", "s3cret"));
    assert!(!tokens_match("s3cret-and-more", "s3cret"));
}

#[test]
fn bearer_scheme_is_case_insensitive() {
    for value in ["Bearer t", "bearer t", "BEARER  t "] {
        assert_eq!(
            bearer(&headers(&[("authorization", value)])),
            Some("t"),
            "{value}"
        );
    }
    assert_eq!(bearer(&headers(&[("authorization", "Basic t")])), None);
    assert_eq!(bearer(&headers(&[("authorization", "Bearer")])), None);
}

#[test]
fn the_dedicated_header_leaves_authorization_to_the_agent() {
    let ok = check(
        Some("tok"),
        &headers(&[
            (TOKEN_HEADER, "tok"),
            ("authorization", "Bearer sk-upstream"),
        ]),
    )
    .unwrap();
    assert!(!ok.authorization_is_broker_token);

    let ok = check(Some("tok"), &headers(&[("authorization", "bearer tok")])).unwrap();
    assert!(ok.authorization_is_broker_token);

    assert!(check(Some("tok"), &headers(&[(TOKEN_HEADER, "nope")])).is_err());
    assert!(
        check(
            Some("tok"),
            &headers(&[("authorization", "Bearer sk-upstream")])
        )
        .is_err()
    );
    assert_eq!(
        check(None, &HeaderMap::new()).unwrap(),
        Authenticated::default()
    );
}
