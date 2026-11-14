use super::*;

#[test]
fn only_public_and_listed_private_ranges_are_permitted() {
    let none = Destinations::default();
    for ip in [
        "10.0.0.5",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "::ffff:10.0.0.5",
        "fe80::1",
    ] {
        assert!(!none.permits(ip.parse().unwrap()), "{ip}");
    }
    assert!(none.permits("1.1.1.1".parse().unwrap()));

    let some = Destinations::parse("10.1.0.0/16, 192.168.5.7").unwrap();
    assert!(some.permits("10.1.2.3".parse().unwrap()));
    assert!(some.permits("::ffff:10.1.2.3".parse().unwrap()));
    assert!(some.permits("192.168.5.7".parse().unwrap()));
    assert!(!some.permits("10.2.0.1".parse().unwrap()));
    assert!(!some.permits("169.254.169.254".parse().unwrap()));
}

#[test]
fn link_local_ranges_and_junk_are_refused_in_the_list() {
    assert!(Destinations::parse("169.254.0.0/16").is_err());
    assert!(Destinations::parse("fe80::/10").is_err());
    assert!(Destinations::parse("10.0.0.0/33").is_err());
    assert!(Destinations::parse("intranet").is_err());
    assert!(Destinations::parse("").unwrap().allowed.is_empty());
}

#[tokio::test]
async fn the_resolver_refuses_names_that_resolve_only_to_refused_addresses() {
    use reqwest::dns::Resolve;
    let resolver = GuardedResolver(Arc::new(Destinations::default()));
    let err = match resolver.resolve("localhost".parse().unwrap()).await {
        Ok(_) => panic!("localhost resolved"),
        Err(e) => e,
    };
    assert!(is_private_destination(err.as_ref()), "{err}");
}
