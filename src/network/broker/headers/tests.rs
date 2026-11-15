use super::*;
use crate::spec::credentials::{ResolvedCredential, ResolvedSigV4};
use rstest::rstest;

const OPERATOR_KEY: &str = "sk-operator";
const ATTACKER_KEY: &str = "sk-attacker";

fn map(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(*k, v.parse().unwrap());
    }
    h
}

fn names(headers: &HeaderMap) -> Vec<&str> {
    headers.keys().map(|k| k.as_str()).collect()
}

fn header_credential(header: &str) -> Credential {
    Credential::new("h", header, OPERATOR_KEY).unwrap()
}

fn sigv4_credential() -> Credential {
    Credential::from_resolved(&ResolvedCredential {
        host: "bedrock-runtime.us-east-1.amazonaws.com".into(),
        header: String::new(),
        value: String::new(),
        reload: None,
        sigv4: Some(ResolvedSigV4 {
            region: "us-east-1".into(),
            service: "bedrock".into(),
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "secret".into(),
            session_token: None,
        }),
    })
    .unwrap()
}

#[rstest]
#[case::keep_alive("keep-alive", "timeout=5")]
#[case::te("te", "trailers")]
#[case::trailer("trailer", "x-t")]
#[case::upgrade("upgrade", "websocket")]
#[case::proxy_authorization("proxy-authorization", "Basic abc")]
#[case::proxy_connection("proxy-connection", "keep-alive")]
#[case::transfer_encoding("transfer-encoding", "chunked")]
#[case::host("host", "broker.local")]
#[case::content_length("content-length", "5")]
#[case::forwarded("forwarded", "for=1.2.3.4")]
#[case::x_forwarded_for("x-forwarded-for", "1.2.3.4")]
#[case::x_forwarded_host("x-forwarded-host", "evil.com")]
#[case::x_forwarded_proto("x-forwarded-proto", "http")]
#[case::x_forwarded_port("x-forwarded-port", "80")]
#[case::x_real_ip("x-real-ip", "1.2.3.4")]
#[case::broker_token("x-qontain-token", "tok")]
fn a_connection_spoofing_or_broker_header_never_reaches_the_upstream(
    #[case] name: &'static str,
    #[case] value: &'static str,
) {
    let out = upstream_request(
        &map(&[(name, value), ("content-type", "application/json")]),
        false,
        None,
    );
    assert!(!out.contains_key(name), "{out:?}");
    assert_eq!(out["content-type"], "application/json");
}

#[test]
fn headers_the_connection_header_lists_never_cross_in_either_direction() {
    let inbound = map(&[
        ("connection", "keep-alive, X-Secret-Hop"),
        ("x-secret-hop", "1"),
        ("x-kept", "1"),
    ]);
    assert_eq!(
        names(&upstream_request(&inbound, false, None)),
        ["x-kept", "accept-encoding"]
    );
    assert_eq!(names(&agent_response(&inbound)), ["x-kept"]);
}

#[test]
fn the_upstream_is_asked_for_an_unencoded_response() {
    let out = upstream_request(&map(&[("accept-encoding", "gzip, br")]), false, None);
    assert_eq!(out.get_all("accept-encoding").iter().count(), 1);
    assert_eq!(out["accept-encoding"], "identity");
}

#[test]
fn without_a_held_credential_the_agents_own_credentials_and_repeated_headers_are_forwarded() {
    let inbound = map(&[
        ("x-api-key", "k"),
        ("authorization", "Bearer sk"),
        ("x-amz-date", "20150830T123600Z"),
        ("accept", "text/plain"),
        ("accept", "application/json"),
    ]);
    let out = upstream_request(&inbound, false, None);
    assert_eq!(out["x-api-key"], "k");
    assert_eq!(out["authorization"], "Bearer sk");
    assert_eq!(out["x-amz-date"], "20150830T123600Z");
    let accepts: Vec<_> = out.get_all("accept").iter().collect();
    assert_eq!(accepts, ["text/plain", "application/json"]);
}

#[test]
fn authorization_carrying_the_broker_token_is_dropped_and_other_credentials_kept() {
    let inbound = map(&[("authorization", "Bearer tok"), ("x-api-key", "k")]);
    let out = upstream_request(&inbound, true, None);
    assert!(!out.contains_key("authorization"));
    assert_eq!(out["x-api-key"], "k");
}

#[test]
fn a_response_keeps_its_own_headers_and_loses_hop_by_hop_and_framing_ones() {
    let response = agent_response(&map(&[
        ("proxy-authenticate", "Basic"),
        ("transfer-encoding", "chunked"),
        ("content-length", "5"),
        ("content-type", "application/json"),
        ("x-api-key", "reflected"),
        ("x-qontain-token", "reflected"),
    ]));
    assert_eq!(
        names(&response),
        ["content-type", "x-api-key", "x-qontain-token"]
    );
    assert!(!response.contains_key("accept-encoding"));
}

#[rstest]
#[case::custom_header("x-custom-key")]
#[case::bearer("authorization")]
#[case::x_api_key("x-api-key")]
fn a_held_credential_replaces_every_agent_credential(#[case] header: &'static str) {
    let inbound = map(&[
        (header, ATTACKER_KEY),
        ("authorization", "Bearer sk-attacker"),
        ("x-api-key", ATTACKER_KEY),
        ("api-key", ATTACKER_KEY),
        ("x-goog-api-key", ATTACKER_KEY),
        ("proxy-authorization", ATTACKER_KEY),
        ("x-amz-security-token", "agent-token"),
        ("content-type", "application/json"),
    ]);
    let out = upstream_request(&inbound, false, Some(&header_credential(header)));
    let values: Vec<_> = out.values().map(|v| v.to_str().unwrap()).collect();
    assert!(!values.iter().any(|v| v.contains(ATTACKER_KEY)), "{out:?}");
    assert_eq!(out.get_all(header).iter().count(), 1);
    assert_eq!(out[header], OPERATOR_KEY);
    assert!(out[header].is_sensitive());
    assert_eq!(out["content-type"], "application/json");
    assert_eq!(
        out["x-amz-security-token"], "agent-token",
        "AWS headers are the agent's own for a header credential"
    );
}

#[test]
fn a_sigv4_credential_drops_the_agents_signature_and_sets_no_header_itself() {
    let inbound = map(&[
        ("authorization", "AWS4-HMAC-SHA256 Credential=AKIDAGENT"),
        ("x-amz-date", "20150830T123600Z"),
        ("x-amz-security-token", "agent-token"),
        ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
        ("x-api-key", ATTACKER_KEY),
        ("content-type", "application/json"),
    ]);
    let out = upstream_request(&inbound, false, Some(&sigv4_credential()));
    assert_eq!(names(&out), ["content-type", "accept-encoding"]);
}

#[rstest]
#[case::key_in_any_case(Some("alt=sse&key=attacker&KEY=x"), Some("alt=sse"))]
#[case::api_key_names(Some("api_key=a&api-key=b&alt=sse"), Some("alt=sse"))]
#[case::percent_encoded_names(
    Some("alt=sse&k%65y=sk-attacker&api%5Fkey=sk-attacker&%4B%45%59=sk-attacker"),
    Some("alt=sse")
)]
#[case::only_a_key(Some("key=attacker"), None)]
#[case::a_name_without_value(Some("key&alt"), Some("alt"))]
#[case::aws_parameters_are_kept(Some("x-amz-date=1&a=1"), Some("x-amz-date=1&a=1"))]
#[case::no_query(None, None)]
fn api_key_parameters_are_dropped_for_a_held_header_credential(
    #[case] query: Option<&str>,
    #[case] expected: Option<&str>,
) {
    let credential = header_credential("x-goog-api-key");
    assert_eq!(
        upstream_query(query, Some(&credential)).as_deref(),
        expected
    );
}

#[rstest]
#[case::aws_parameters(Some("X-Amz-Date=1&x-amz-security-token=t&a=1"), Some("a=1"))]
#[case::percent_encoded_aws_parameter(Some("x%2Damz-security-token=t&a=1"), Some("a=1"))]
#[case::api_keys_too(Some("key=k&a=1"), Some("a=1"))]
fn aws_and_api_key_parameters_are_dropped_for_a_sigv4_credential(
    #[case] query: Option<&str>,
    #[case] expected: Option<&str>,
) {
    assert_eq!(
        upstream_query(query, Some(&sigv4_credential())).as_deref(),
        expected
    );
}

#[rstest]
#[case(Some("alt=sse&key=mine"), Some("alt=sse&key=mine"))]
#[case(None, None)]
fn without_a_held_credential_the_query_is_sent_unchanged(
    #[case] query: Option<&str>,
    #[case] expected: Option<&str>,
) {
    assert_eq!(upstream_query(query, None).as_deref(), expected);
}

#[rstest]
#[case::plain_key(Some("key=sk-agent&alt=sse"), Some("alt=sse"))]
#[case::percent_encoded_key(Some("k%65y=sk-agent&alt=sse"), Some("alt=sse"))]
#[case::aws_parameters_are_kept(Some("x-amz-date=1"), Some("x-amz-date=1"))]
#[case::only_keys(Some("key=a&api_key=b"), None)]
#[case::no_query(None, None)]
fn the_flight_recorder_never_keeps_an_api_key_parameter(
    #[case] query: Option<&str>,
    #[case] expected: Option<&str>,
) {
    assert_eq!(recorded_query(query).as_deref(), expected);
}
