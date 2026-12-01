use super::*;
use reqwest::dns::Resolve;
use rstest::rstest;

/// An error that names another as its cause, as the upstream client's do.
#[derive(Debug)]
struct Wrapped(Box<dyn std::error::Error + Send + Sync>);

impl std::fmt::Display for Wrapped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request failed")
    }
}

impl std::error::Error for Wrapped {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[rstest]
#[case::private("10.0.0.5", false)]
#[case::loopback("127.0.0.1", false)]
#[case::metadata("169.254.169.254", false)]
#[case::ipv6_loopback("::1", false)]
#[case::mapped_private("::ffff:10.0.0.5", false)]
#[case::ipv6_link_local("fe80::1", false)]
#[case::ipv6_link_local_upper_end("febf::1", false)]
#[case::public("1.1.1.1", true)]
#[case::public_ipv6("2606:4700:4700::1111", true)]
fn without_a_list_only_public_addresses_are_permitted(#[case] addr: &str, #[case] permitted: bool) {
    assert_eq!(Destinations::default().permits(ip(addr)), permitted);
}

#[rstest]
#[case::in_a_listed_range("10.1.2.3", true)]
#[case::mapped_into_a_listed_range("::ffff:10.1.2.3", true)]
#[case::listed_address("192.168.5.7", true)]
#[case::outside_the_ranges("10.2.0.1", false)]
#[case::neighbour_of_a_listed_address("192.168.5.8", false)]
#[case::metadata_never("169.254.169.254", false)]
#[case::public_still("1.1.1.1", true)]
fn listed_private_ranges_are_permitted_too(#[case] addr: &str, #[case] permitted: bool) {
    let listed = Destinations::parse("10.1.0.0/16, 192.168.5.7,,").unwrap();
    assert_eq!(listed.allowed.len(), 2);
    assert_eq!(listed.permits(ip(addr)), permitted);
}

#[rstest]
#[case::ipv4_link_local("169.254.0.0/16", "link-local")]
#[case::ipv4_link_local_address("169.254.169.254", "link-local")]
#[case::ipv6_link_local("fe80::/10", "link-local")]
#[case::mapped_link_local("::ffff:169.254.169.254", "link-local")]
#[case::bad_prefix("10.0.0.0/33", "is not a CIDR")]
#[case::name("intranet", "is not a CIDR")]
fn link_local_ranges_and_junk_are_refused_in_the_list(#[case] list: &str, #[case] reason: &str) {
    let err = Destinations::parse(list).unwrap_err().to_string();
    assert!(err.contains(reason), "{err}");
    assert!(err.starts_with(ALLOW_PRIVATE_ENV), "{err}");
}

#[rstest]
#[case("")]
#[case(" , ")]
fn an_empty_list_permits_no_private_range(#[case] list: &str) {
    let none = Destinations::parse(list).unwrap();
    assert!(none.allowed.is_empty());
    assert!(!none.permits(ip("10.0.0.5")));
}

#[tokio::test]
async fn the_resolver_refuses_a_name_that_resolves_only_to_refused_addresses() {
    let resolver = GuardedResolver(Arc::new(Destinations::default()));
    let err = match resolver.resolve("localhost".parse().unwrap()).await {
        Ok(_) => panic!("localhost resolved"),
        Err(e) => e,
    };
    assert!(is_private_destination(err.as_ref()), "{err}");
    assert_eq!(
        err.to_string(),
        "localhost resolves only to addresses egress may not reach"
    );
}

#[tokio::test]
async fn the_resolver_keeps_only_the_permitted_addresses() {
    let resolver = GuardedResolver(Arc::new(Destinations::parse("127.0.0.0/8").unwrap()));
    let addrs: Vec<SocketAddr> = match resolver.resolve("localhost".parse().unwrap()).await {
        Ok(addrs) => addrs.collect(),
        Err(e) => panic!("localhost refused: {e}"),
    };
    assert!(!addrs.is_empty());
    assert!(
        addrs.iter().all(|a| a.ip().is_loopback() && a.is_ipv4()),
        "{addrs:?}"
    );
}

#[test]
fn a_refused_destination_is_recognized_anywhere_in_an_error_chain() {
    let refused = PrivateDestination("h".into());
    assert!(is_private_destination(&refused));
    let wrapped = Wrapped(Box::new(Wrapped(Box::new(PrivateDestination("h".into())))));
    assert!(is_private_destination(&wrapped));
}

#[test]
fn another_error_is_not_a_refused_destination() {
    let other = Wrapped(Box::new(std::io::Error::other("connection reset")));
    assert!(!is_private_destination(&other));
}

#[rstest]
#[case::loopback("127.0.0.1", true)]
#[case::private("10.1.2.3", true)]
#[case::ipv6_loopback("::1", true)]
#[case::public("1.1.1.1", true)]
#[case::link_local("169.254.169.254", false)]
#[case::ipv6_link_local("fe80::1", false)]
#[case::mapped_link_local("::ffff:169.254.169.254", false)]
fn a_private_mcp_server_may_resolve_to_anything_but_link_local(
    #[case] addr: &str,
    #[case] permitted: bool,
) {
    assert_eq!(
        Destinations::any_but_link_local().permits(ip(addr)),
        permitted
    );
}
