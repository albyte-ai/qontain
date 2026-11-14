use super::*;
use rstest::rstest;

#[rstest]
#[case::dotted("127.0.0.1", "127.0.0.1")]
#[case::with_a_port("10.1.2.3:8443", "10.1.2.3")]
#[case::short_form("127.1", "127.0.0.1")]
#[case::hexadecimal("0x7f.0.0.1", "127.0.0.1")]
#[case::one_number("2130706433", "127.0.0.1")]
#[case::octal("0251.0376.0251.0376", "169.254.169.254")]
fn every_form_the_upstream_url_reads_as_an_address_is_an_address(
    #[case] host: &str,
    #[case] ip: &str,
) {
    assert_eq!(literal_ip(host), Some(ip.parse().unwrap()));
}

#[rstest]
#[case::name("api.example.com")]
#[case::name_with_a_port("api.example.com:443")]
#[case::not_an_address("1.2.3.4.5")]
fn names_are_not_addresses(#[case] host: &str) {
    assert_eq!(literal_ip(host), None);
}
