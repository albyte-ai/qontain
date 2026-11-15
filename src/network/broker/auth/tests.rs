use super::*;
use rstest::rstest;

const TOKEN: &str = "tok";

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.insert(*k, v.parse().unwrap());
    }
    h
}

#[rstest]
#[case::equal("s3cret", "s3cret", true)]
#[case::prefix("s3cre", "s3cret", false)]
#[case::empty("", "s3cret", false)]
#[case::longer("s3cret-and-more", "s3cret", false)]
#[case::same_length("s3crex", "s3cret", false)]
fn tokens_match_only_when_equal(
    #[case] presented: &str,
    #[case] expected: &str,
    #[case] matches: bool,
) {
    assert_eq!(tokens_match(presented, expected), matches);
}

#[rstest]
#[case("Bearer t", Some("t"))]
#[case("bearer t", Some("t"))]
#[case("BEARER  t ", Some("t"))]
#[case("Basic t", None)]
#[case("Bearer", None)]
fn the_bearer_scheme_is_case_insensitive(#[case] value: &str, #[case] credential: Option<&str>) {
    assert_eq!(bearer(&headers(&[("authorization", value)])), credential);
}

#[test]
fn there_is_no_bearer_credential_without_a_textual_authorization_header() {
    assert_eq!(bearer(&HeaderMap::new()), None);
    let mut h = HeaderMap::new();
    h.insert(
        "authorization",
        axum::http::HeaderValue::from_bytes(b"Bearer \xfftok").unwrap(),
    );
    assert_eq!(bearer(&h), None);
}

#[rstest]
#[case::dedicated_header(&[(TOKEN_HEADER, TOKEN), ("authorization", "Bearer sk-upstream")][..], false)]
#[case::dedicated_header_padded(&[(TOKEN_HEADER, " tok ")][..], false)]
#[case::bearer(&[("authorization", "bearer tok")][..], true)]
#[case::both(&[(TOKEN_HEADER, TOKEN), ("authorization", "Bearer tok")][..], true)]
fn the_broker_token_is_accepted_in_the_dedicated_header_or_as_a_bearer(
    #[case] pairs: &[(&'static str, &str)],
    #[case] authorization_is_broker_token: bool,
) {
    let ok = check(Some(TOKEN), &headers(pairs)).unwrap();
    assert_eq!(
        ok.authorization_is_broker_token,
        authorization_is_broker_token
    );
}

#[rstest]
#[case::wrong_dedicated_header(&[(TOKEN_HEADER, "nope")][..])]
#[case::upstream_key_only(&[("authorization", "Bearer sk-upstream")][..])]
#[case::wrong_dedicated_header_overrides_a_bearer(&[(TOKEN_HEADER, "nope"), ("authorization", "Bearer tok")][..])]
#[case::nothing(&[][..])]
fn a_missing_or_wrong_broker_token_is_refused(#[case] pairs: &[(&'static str, &str)]) {
    let refused = check(Some(TOKEN), &headers(pairs)).unwrap_err();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn a_dedicated_header_that_is_not_text_is_refused() {
    let mut h = headers(&[("authorization", "Bearer tok")]);
    h.insert(
        TOKEN_HEADER,
        axum::http::HeaderValue::from_bytes(b"\xfftok").unwrap(),
    );
    assert!(check(Some(TOKEN), &h).is_err());
}

#[test]
fn a_broker_without_a_token_admits_every_request_and_keeps_authorization() {
    assert_eq!(
        check(None, &headers(&[("authorization", "Bearer tok")])).unwrap(),
        Authenticated::default()
    );
}
