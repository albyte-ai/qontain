use super::*;
use rstest::rstest;

const ACCESS_KEY_ID: &str = "AKIDEXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const SESSION_TOKEN: &str = "SESSIONTOKEN";
/// 2015-08-30T12:36:00Z, the AWS SigV4 test suite's time.
const TIME: u64 = 1_440_938_160;

fn keys(token: Option<&str>) -> AwsKeys {
    AwsKeys {
        access_key_id: ACCESS_KEY_ID.into(),
        secret_access_key: SECRET.into(),
        session_token: token.map(String::from),
    }
}

fn signed_into(
    headers: &mut HeaderMap,
    keys: &AwsKeys,
    region: &str,
    service: &str,
    method: &str,
    url: &str,
    body: &[u8],
) {
    let scope = Scope {
        region,
        service,
        time: TIME,
    };
    sign(
        keys,
        &scope,
        method,
        &reqwest::Url::parse(url).unwrap(),
        headers,
        body,
    );
}

fn signed(
    keys: &AwsKeys,
    region: &str,
    service: &str,
    method: &str,
    url: &str,
    body: &[u8],
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    signed_into(&mut headers, keys, region, service, method, url, body);
    headers
}

fn signature(headers: &HeaderMap) -> &str {
    let auth = headers["authorization"].to_str().unwrap();
    auth.rsplit_once("Signature=").unwrap().1
}

#[test]
fn the_aws_test_suite_get_vanilla_vector_is_reproduced() {
    let h = signed(
        &keys(None),
        "us-east-1",
        "service",
        "GET",
        "https://example.amazonaws.com/",
        b"",
    );
    assert_eq!(
        h["authorization"],
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, \
         Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
    assert_eq!(h["x-amz-date"], "20150830T123600Z");
    assert!(h["authorization"].is_sensitive());
    assert!(!h["x-amz-date"].is_sensitive());
    assert!(!h.contains_key("x-amz-security-token"));
    assert!(
        !h.contains_key("host"),
        "the HTTP client sets host from the URL"
    );
}

/// Signatures computed by botocore's SigV4Auth for the same requests at
/// the same time.
#[rstest]
#[case::sorted_query(
    None,
    "us-east-1",
    "service",
    "GET",
    "https://example.amazonaws.com/?Param2=value2&Param1=value1",
    &b""[..],
    "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
)]
#[case::session_token_and_body(
    Some(SESSION_TOKEN),
    "us-east-1",
    "bedrock",
    "POST",
    "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-haiku-20240307-v1:0/converse",
    &br#"{"messages":[]}"#[..],
    "05bed3a48249c0dfc939c292afd2ef12ff273b791626a71c7af8db76498ab313"
)]
#[case::port_encoded_path_and_lowercase_method(
    None,
    "eu-west-1",
    "bedrock",
    "post",
    "http://127.0.0.1:8080/model/a%3Ab/invoke?b=2&a=1%202",
    &b"x"[..],
    "0df64991c5fd6f7e741863312c3b3889e37d9f4e7b151670163369c50be8fdb0"
)]
fn signatures_match_an_independent_implementation(
    #[case] token: Option<&str>,
    #[case] region: &str,
    #[case] service: &str,
    #[case] method: &str,
    #[case] url: &str,
    #[case] body: &[u8],
    #[case] expected: &str,
) {
    let h = signed(&keys(token), region, service, method, url, body);
    assert_eq!(signature(&h), expected);
}

#[test]
fn temporary_credentials_sign_and_send_the_session_token() {
    let h = signed(
        &keys(Some(SESSION_TOKEN)),
        "us-east-1",
        "bedrock",
        "POST",
        "https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse",
        b"{}",
    );
    assert!(
        h["authorization"]
            .to_str()
            .unwrap()
            .contains("SignedHeaders=host;x-amz-date;x-amz-security-token,")
    );
    assert_eq!(h["x-amz-security-token"], SESSION_TOKEN);
    assert!(h["x-amz-security-token"].is_sensitive());
}

#[test]
fn signing_replaces_an_existing_signature() {
    let mut h = HeaderMap::new();
    h.insert("authorization", HeaderValue::from_static("agent signature"));
    h.insert("x-amz-date", HeaderValue::from_static("19700101T000000Z"));
    signed_into(
        &mut h,
        &keys(None),
        "us-east-1",
        "service",
        "GET",
        "https://example.amazonaws.com/",
        b"",
    );
    assert_eq!(h.get_all("authorization").iter().count(), 1);
    assert_eq!(
        signature(&h),
        "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
    assert_eq!(h["x-amz-date"], "20150830T123600Z");
}

#[test]
fn a_session_token_that_is_not_a_header_value_is_never_sent() {
    let h = signed(
        &keys(Some("bad\ntoken")),
        "us-east-1",
        "service",
        "GET",
        "https://example.amazonaws.com/",
        b"",
    );
    assert!(!h.contains_key("x-amz-security-token"));
    assert!(h.contains_key("authorization"));
    assert_eq!(h["x-amz-date"], "20150830T123600Z");
}

#[test]
fn an_access_key_id_that_is_not_a_header_value_leaves_the_request_unsigned() {
    let mut bad = keys(None);
    bad.access_key_id = "AKID\nEXAMPLE".into();
    let h = signed(
        &bad,
        "us-east-1",
        "service",
        "GET",
        "https://example.amazonaws.com/",
        b"",
    );
    assert!(!h.contains_key("authorization"));
}

#[rstest]
#[case::escapes("a%3Ab%2f", "a:b/")]
#[case::space("a%20b", "a b")]
#[case::truncated_escape_at_the_end("a%4", "a%4")]
#[case::lone_percent("100%", "100%")]
#[case::not_hex("%zz%4g", "%zz%4g")]
#[case::multibyte("%C3%A9", "\u{e9}")]
#[case::invalid_utf8("%FF", "\u{fffd}")]
#[case::plain("abc", "abc")]
fn percent_decoding_decodes_valid_escapes_and_keeps_malformed_ones(
    #[case] encoded: &str,
    #[case] decoded: &str,
) {
    assert_eq!(percent_decode(encoded), decoded);
}

#[rstest]
#[case::unreserved("aZ09-_.~", false, "aZ09-_.~")]
#[case::slash_kept_in_paths("/a/b", true, "/a/b")]
#[case::slash_encoded_in_queries("/a/b", false, "%2Fa%2Fb")]
#[case::reserved(":+ =", true, "%3A%2B%20%3D")]
fn uri_encoding_keeps_only_unreserved_characters(
    #[case] raw: &str,
    #[case] keep_slash: bool,
    #[case] encoded: &str,
) {
    assert_eq!(uri_encode(raw, keep_slash), encoded);
}

#[rstest]
#[case::none(None, "")]
#[case::sorted_and_reencoded(Some("b=2&a=1%202&c"), "a=1%202&b=2&c=")]
#[case::empty_pairs_dropped(Some("&a=1&&"), "a=1")]
fn the_canonical_query_is_decoded_encoded_strictly_and_sorted(
    #[case] query: Option<&str>,
    #[case] canonical: &str,
) {
    assert_eq!(canonical_query(query), canonical);
}

#[test]
fn keys_never_show_in_debug() {
    let shown = format!("{:?}", keys(Some(SESSION_TOKEN)));
    assert!(!shown.contains(ACCESS_KEY_ID) && !shown.contains(SECRET));
    assert!(!shown.contains(SESSION_TOKEN));
    assert!(shown.contains(REDACTED), "{shown}");
}
