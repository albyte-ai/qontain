use super::*;
use axum::http::HeaderValue;
use rstest::rstest;

const KEY: &str = "qontain-test-wire-key-0123456789abcdef";
const PATH: &str = "/channels/findings";
const BODY: &[u8] = br#"{"topic":"x"}"#;
const NOW: u64 = 1_700_000_000;

/// The headers the broker sends for delivery `id`, signed at `timestamp`.
fn signed(timestamp: &str, id: &str) -> HeaderMap {
    let signature = sign_delivery(
        KEY,
        "POST",
        PATH,
        "researcher",
        "findings",
        timestamp,
        id,
        BODY,
    );
    let mut headers = HeaderMap::new();
    for (name, value) in [
        (SOURCE_HEADER, "researcher"),
        (CHANNEL_HEADER, "findings"),
        (TIMESTAMP_HEADER, timestamp),
        (DELIVERY_HEADER, id),
        (SIGNATURE_HEADER, signature.as_str()),
    ] {
        headers.insert(name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn verifier() -> WireVerifier {
    WireVerifier::new(Some(KEY.into()))
}

fn check(verifier: &WireVerifier, headers: &HeaderMap, now: u64) -> Result<String, &'static str> {
    verifier.check("POST", PATH, headers, BODY, now)
}

#[test]
fn signature_matches_the_shared_test_vector() {
    assert_eq!(
        sign_delivery(
            KEY,
            "POST",
            PATH,
            "researcher",
            "findings",
            "1700000000",
            "d-1",
            BODY,
        ),
        "v1=34860db2b4498bdc98fb9bd4cce18c7208ae6e9c03caf35dc5d4e668980a9882"
    );
}

#[test]
fn an_authentic_delivery_names_its_sender() {
    let headers = signed(&NOW.to_string(), "d-1");
    assert_eq!(check(&verifier(), &headers, NOW), Ok("researcher".into()));
}

#[rstest]
#[case::no_key(None)]
#[case::empty_key(Some(String::new()))]
fn without_a_key_every_delivery_is_refused(#[case] key: Option<String>) {
    let headers = signed(&NOW.to_string(), "d-1");
    let refused = WireVerifier::new(key)
        .check("POST", PATH, &headers, BODY, NOW)
        .unwrap_err();
    assert!(refused.contains("QONTAIN_WIRE_KEY is not set"), "{refused}");
}

#[rstest]
#[case::missing_source(SOURCE_HEADER)]
#[case::missing_channel(CHANNEL_HEADER)]
#[case::missing_timestamp(TIMESTAMP_HEADER)]
#[case::missing_delivery(DELIVERY_HEADER)]
#[case::missing_signature(SIGNATURE_HEADER)]
fn a_delivery_missing_a_signed_header_is_unsigned(#[case] header: &str) {
    let mut headers = signed(&NOW.to_string(), "d-1");
    headers.remove(header);
    assert_eq!(
        check(&verifier(), &headers, NOW),
        Err("unsigned wire delivery")
    );
}

#[rstest]
#[case::empty("")]
#[case::not_text("caf\u{e9}")]
fn a_signed_header_that_is_empty_or_not_text_is_unsigned(#[case] value: &str) {
    let mut headers = signed(&NOW.to_string(), "d-1");
    let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
    headers.insert(SOURCE_HEADER, value);
    assert_eq!(
        check(&verifier(), &headers, NOW),
        Err("unsigned wire delivery")
    );
}

#[test]
fn a_repeated_signed_header_is_unsigned() {
    let mut headers = signed(&NOW.to_string(), "d-1");
    headers.append(SOURCE_HEADER, HeaderValue::from_static("boss"));
    assert_eq!(
        check(&verifier(), &headers, NOW),
        Err("unsigned wire delivery")
    );
}

#[rstest]
#[case::sign("+1700000000")]
#[case::letters("soon")]
#[case::past_u64("99999999999999999999")]
fn a_timestamp_that_is_not_plain_seconds_is_invalid(#[case] timestamp: &str) {
    let headers = signed(timestamp, "d-1");
    assert_eq!(
        check(&verifier(), &headers, NOW),
        Err("invalid wire delivery timestamp")
    );
}

#[rstest]
#[case::oldest_accepted(NOW - MAX_SKEW_SECS, true)]
#[case::too_old(NOW - MAX_SKEW_SECS - 1, false)]
#[case::furthest_ahead_accepted(NOW + MAX_SKEW_SECS, true)]
#[case::too_far_ahead(NOW + MAX_SKEW_SECS + 1, false)]
fn deliveries_are_accepted_only_within_the_skew_window(
    #[case] signed_at: u64,
    #[case] accepted: bool,
) {
    let headers = signed(&signed_at.to_string(), "d-1");
    let result = check(&verifier(), &headers, NOW);
    if accepted {
        assert_eq!(result, Ok("researcher".into()));
    } else {
        assert_eq!(result, Err("stale wire delivery"));
    }
}

/// `{hex}` stands for the correct signature's hex digits.
#[rstest]
#[case::uppercase_hex("v1={HEX}")]
#[case::without_prefix("{hex}")]
#[case::other_version("v2={hex}")]
#[case::odd_length("v1={hex}0")]
#[case::truncated("v1={hex32}")]
#[case::plus_signs("v1=+{hex1}")]
#[case::not_hex("v1=zz{hex62}")]
fn a_signature_with_any_other_spelling_is_invalid(#[case] spelling: &str) {
    let mut headers = signed(&NOW.to_string(), "d-1");
    let good = headers[SIGNATURE_HEADER].to_str().unwrap().to_string();
    let hex = good.strip_prefix(SIGNATURE_PREFIX).unwrap();
    let spelling = spelling
        .replace("{HEX}", &hex.to_uppercase())
        .replace("{hex32}", &hex[..32])
        .replace("{hex62}", &hex[2..])
        .replace("{hex1}", &hex[1..])
        .replace("{hex}", hex);
    headers.insert(SIGNATURE_HEADER, HeaderValue::from_str(&spelling).unwrap());
    assert_eq!(
        check(&verifier(), &headers, NOW),
        Err("invalid wire delivery signature")
    );
}

#[rstest]
#[case::other_key("another-key", "POST", PATH, BODY)]
#[case::other_method(KEY, "PUT", PATH, BODY)]
#[case::other_path(KEY, "POST", "/channels/other", BODY)]
#[case::other_body(KEY, "POST", PATH, b"{}")]
fn a_signature_over_anything_else_is_invalid(
    #[case] key: &str,
    #[case] method: &str,
    #[case] path: &str,
    #[case] body: &[u8],
) {
    let headers = signed(&NOW.to_string(), "d-1");
    let refused = WireVerifier::new(Some(key.into())).check(method, path, &headers, body, NOW);
    assert_eq!(refused, Err("invalid wire delivery signature"));
}

#[test]
fn a_delivery_id_is_accepted_once() {
    let verifier = verifier();
    let headers = signed(&NOW.to_string(), "d-1");
    assert!(check(&verifier, &headers, NOW).is_ok());
    assert_eq!(
        check(&verifier, &headers, NOW + 1),
        Err("replayed wire delivery")
    );
    assert!(check(&verifier, &signed(&NOW.to_string(), "d-2"), NOW).is_ok());
}

#[rstest]
#[case::at_the_retention_limit(SEEN_RETENTION_SECS, Err("replayed wire delivery"))]
#[case::after_the_retention_limit(SEEN_RETENTION_SECS + 1, Ok("researcher".into()))]
fn delivery_ids_are_remembered_until_a_replay_would_be_stale(
    #[case] elapsed: u64,
    #[case] expected: Result<String, &'static str>,
) {
    let verifier = verifier();
    assert!(check(&verifier, &signed(&NOW.to_string(), "d-1"), NOW).is_ok());
    let later = NOW + elapsed;
    let resigned = signed(&later.to_string(), "d-1");
    assert_eq!(check(&verifier, &resigned, later), expected);
}

/// A delivery signed as far ahead as the window allows is still fresh as
/// late as the window allows past its timestamp, twice the skew after it
/// first arrived; it must still be recognised then.
#[test]
fn a_replay_is_refused_for_as_long_as_its_timestamp_is_fresh() {
    let verifier = verifier();
    let headers = signed(&(NOW + MAX_SKEW_SECS).to_string(), "d-1");
    assert!(check(&verifier, &headers, NOW).is_ok());
    assert_eq!(
        check(&verifier, &headers, NOW + 2 * MAX_SKEW_SECS),
        Err("replayed wire delivery")
    );
}

#[test]
fn a_refused_delivery_is_not_remembered() {
    let verifier = verifier();
    let mut forged = signed(&NOW.to_string(), "d-1");
    forged.insert(SIGNATURE_HEADER, HeaderValue::from_static("v1=00"));
    assert!(check(&verifier, &forged, NOW).is_err());
    assert!(check(&verifier, &signed(&NOW.to_string(), "d-1"), NOW).is_ok());
}

#[test]
fn the_key_is_never_printed() {
    let verifier = WireVerifier::new(Some("a-secret-wire-key".into()));
    assert_eq!(format!("{verifier:?}"), "WireVerifier(<redacted>)");
}

#[test]
fn the_clock_reads_seconds_since_the_epoch() {
    assert!(now_secs() > NOW);
}
