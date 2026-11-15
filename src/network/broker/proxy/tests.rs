use super::*;
use crate::state::usage::UsageStore;
use base64::Engine;
use rstest::rstest;

#[rstest]
#[case::a_name_normalized("PyPI.org.:443", "pypi.org", 443)]
#[case::an_address("10.1.2.3:8443", "10.1.2.3", 8443)]
#[case::the_highest_port("pypi.org:65535", "pypi.org", 65535)]
fn a_connect_target_is_a_normalized_host_and_its_port(
    #[case] authority: &str,
    #[case] host: &str,
    #[case] port: u16,
) {
    assert_eq!(parse_target(authority), Some((host.to_string(), port)));
}

#[rstest]
#[case::no_port("pypi.org")]
#[case::an_empty_port("pypi.org:")]
#[case::port_zero("pypi.org:0")]
#[case::a_port_out_of_range("pypi.org:65536")]
#[case::a_port_that_is_not_a_number("pypi.org:x")]
#[case::no_host(":443")]
#[case::an_ipv6_literal("[::1]:443")]
#[case::a_path("a/b:443")]
#[case::user_info("user@pypi.org:443")]
fn a_connect_target_without_a_valid_host_and_port_is_refused(#[case] authority: &str) {
    assert_eq!(parse_target(authority), None);
}

#[rstest]
#[case::v4("1.1.1.1")]
#[case::v4_cdn("151.101.0.223")]
#[case::v6("2606:4700::1111")]
#[case::v4_mapped("::ffff:8.8.8.8")]
#[case::six_to_four_of_a_public_v4("2002:101:101::1")]
fn public_addresses_are_tunnelled(#[case] ip: &str) {
    assert!(is_public(ip.parse().unwrap()));
}

#[rstest]
#[case::loopback("127.0.0.1")]
#[case::private_10("10.200.0.1")]
#[case::private_172("172.16.0.1")]
#[case::private_192("192.168.1.1")]
#[case::instance_metadata("169.254.169.254")]
#[case::link_local("169.254.169.253")]
#[case::carrier_grade_nat("100.64.0.1")]
#[case::this_network("0.0.0.0")]
#[case::broadcast("255.255.255.255")]
#[case::multicast("224.0.0.1")]
#[case::ietf_protocol_assignments("192.0.0.8")]
#[case::benchmarking("198.18.0.1")]
#[case::reserved("240.0.0.1")]
#[case::documentation_1("192.0.2.1")]
#[case::documentation_2("198.51.100.7")]
#[case::documentation_3("203.0.113.9")]
#[case::v6_unspecified("::")]
#[case::v6_loopback("::1")]
#[case::v4_mapped_loopback("::ffff:127.0.0.1")]
#[case::v4_mapped_metadata("::ffff:169.254.169.254")]
#[case::v4_compatible("::10.0.0.1")]
#[case::unique_local("fd00:ec2::254")]
#[case::v6_link_local("fe80::1")]
#[case::site_local("fec0::1")]
#[case::v6_multicast("ff02::1")]
#[case::nat64("64:ff9b::a00:1")]
#[case::six_to_four_of_a_private_v4("2002:a00:1::1")]
#[case::v6_documentation("2001:db8::1")]
fn addresses_that_are_not_globally_routable_are_never_tunnelled(#[case] ip: &str) {
    assert!(!is_public(ip.parse().unwrap()));
}

fn basic(user_and_password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(user_and_password)
    )
}

const TOKEN: &str = "tok";

#[rstest]
#[case::basic_password(Some(("proxy-authorization", basic("qontain:tok"))), true)]
#[case::basic_lone_user_name(Some(("proxy-authorization", basic("tok:"))), true)]
#[case::bearer_any_case_with_spaces(Some(("proxy-authorization", " bearer  tok ".to_string())), true)]
#[case::token_header(Some((auth::TOKEN_HEADER, " tok ".to_string())), true)]
#[case::basic_wrong_password(Some(("proxy-authorization", basic("tok:wrong"))), false)]
#[case::basic_without_a_colon(Some(("proxy-authorization", basic("tok"))), false)]
#[case::basic_not_utf8(Some(("proxy-authorization", "Basic /w==".to_string())), false)]
#[case::basic_not_base64(Some(("proxy-authorization", "Basic !!!".to_string())), false)]
#[case::no_scheme(Some(("proxy-authorization", "tok".to_string())), false)]
#[case::another_scheme(Some(("proxy-authorization", "Digest tok".to_string())), false)]
#[case::wrong_token_header(Some((auth::TOKEN_HEADER, "other".to_string())), false)]
#[case::only_the_origin_authorization(Some(("authorization", "Bearer tok".to_string())), false)]
#[case::nothing(None, false)]
fn the_proxy_token_comes_from_the_proxy_url_or_the_token_header(
    #[case] header: Option<(&'static str, String)>,
    #[case] authorized: bool,
) {
    let mut headers = HeaderMap::new();
    if let Some((name, value)) = header {
        headers.insert(name, value.parse().unwrap());
    }
    assert_eq!(proxy_authorized(Some(TOKEN), &headers), authorized);
}

#[test]
fn without_a_broker_token_every_proxy_request_is_authorized() {
    assert!(proxy_authorized(None, &HeaderMap::new()));
}

fn state() -> Arc<BrokerState> {
    let dir = tempfile::tempdir().unwrap();
    let usage = UsageStore::with_path(dir.path().join("usage.json")).unwrap();
    super::super::EgressBroker::new_insecure_for_tests(usage).state
}

#[rstest]
#[case::localhost("http://localhost:9000/healthz", true)]
#[case::localhost_in_capitals("http://LOCALHOST/healthz", true)]
#[case::loopback("http://127.0.0.1:9000/healthz", true)]
#[case::v6_loopback("http://[::1]:9000/healthz", true)]
#[case::the_agent_subnet("http://10.200.0.1:9000/healthz", true)]
#[case::a_public_address("http://1.1.1.1/x", false)]
#[case::a_name("http://example.com/x", false)]
#[case::https_to_loopback("https://127.0.0.1/x", false)]
fn a_proxy_form_request_for_an_address_egress_may_not_reach_is_for_the_broker(
    #[case] uri: &str,
    #[case] for_the_broker: bool,
) {
    assert_eq!(
        addressed_to_broker(&state(), &uri.parse().unwrap()),
        for_the_broker
    );
}

#[rstest]
#[case::a_path_and_query("http://10.0.0.1:9000/a/b?c=d", "/a/b?c=d")]
#[case::no_path("http://10.0.0.1:9000", "/")]
#[case::a_query_without_a_path("http://10.0.0.1:9000?x=1", "/?x=1")]
fn a_request_for_the_broker_keeps_only_its_path_and_query(#[case] uri: &str, #[case] origin: &str) {
    let req = Request::builder().uri(uri).body(Body::empty()).unwrap();

    let req = as_origin_form(req);

    assert_eq!(req.uri().to_string(), origin);
    assert!(req.uri().scheme().is_none() && req.uri().authority().is_none());
}
