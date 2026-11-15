use super::*;
use rstest::rstest;

const OWN: OwnInterfaces = OwnInterfaces {
    veth_prefix: "qvh-",
    broker: "qontain0",
};

/// /proc/net/route with eth0 10.189.16.0/20 and a default route, docker0
/// 172.17.0.0/16, an agent veth and qontain0 in the agent range.
const ROUTES: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
    eth0\t00000000\t0110BD0A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
    eth0\t0010BD0A\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0\n\
    docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
    qvh-0a1b2c3d4e5\t0001C80A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
    qontain0\t0100C80A\t00000000\t0005\t0\t0\t0\tFFFFFFFF\t0\t0\t0\n\
    short\tline\n\
    bad\tzz\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";

#[rstest]
#[case::default_range("10.200.0.0/16", "10.200.0.0/16", "10.200.0.1")]
#[case::another_private_range("172.31.0.0/16", "172.31.0.0/16", "172.31.0.1")]
#[case::surrounding_space(" 10.42.0.0/16\n", "10.42.0.0/16", "10.42.0.1")]
#[case::a_public_range("100.64.0.0/16", "100.64.0.0/16", "100.64.0.1")]
fn a_slash_16_outside_the_special_ranges_is_an_agent_range(
    #[case] text: &str,
    #[case] shown: &str,
    #[case] broker: &str,
) {
    let range = AgentRange::parse(text).unwrap();
    assert_eq!(range.to_string(), shown);
    assert_eq!(range.broker_ip().to_string(), broker);
}

#[rstest]
#[case::a_slash_24("10.200.0.0/24", "must be a /16")]
#[case::no_prefix("10.200.0.0", "must be a /16")]
#[case::host_bits_in_the_third_octet("10.200.1.0/16", "host bits set; use 10.200.0.0/16")]
#[case::host_bits_in_the_fourth_octet("10.200.0.1/16", "host bits set")]
#[case::loopback("127.1.0.0/16", "not usable")]
#[case::link_local("169.254.0.0/16", "not usable")]
#[case::multicast("224.1.0.0/16", "not usable")]
#[case::reserved("240.1.0.0/16", "not usable")]
#[case::this_network("0.1.0.0/16", "not usable")]
#[case::ipv6("fd00::/16", "not an IPv4 network")]
#[case::not_an_address("ten/16", "not an IPv4 network")]
fn anything_else_is_refused_naming_the_variable(#[case] text: &str, #[case] why: &str) {
    let error = AgentRange::parse(text).unwrap_err().to_string();
    assert!(
        error.contains(SUBNET_ENV) && error.contains(why),
        "{text}: {error}"
    );
}

#[test]
fn next_to_link_local_is_not_link_local() {
    AgentRange::parse("169.253.0.0/16").unwrap();
    AgentRange::parse("168.254.0.0/16").unwrap();
}

#[test]
fn the_default_range_is_the_documented_one() {
    assert_eq!(AgentRange::default().to_string(), "10.200.0.0/16");
    let from_env = AgentRange::from_env().unwrap();
    match std::env::var(SUBNET_ENV) {
        Ok(text) => assert_eq!(from_env, AgentRange::parse(&text).unwrap()),
        Err(_) => assert_eq!(from_env, AgentRange::default()),
    }
}

#[rstest]
#[case::the_default_range_is_free("10.200.0.0/16", None)]
#[case::docker_uses_it("172.17.0.0/16", Some("172.17.0.0/16 on docker0"))]
#[case::a_smaller_route_inside_it("10.189.0.0/16", Some("10.189.16.0/20 on eth0"))]
fn a_range_the_host_routes_elsewhere_is_refused(
    #[case] range: &str,
    #[case] overlap: Option<&str>,
) {
    let result = AgentRange::parse(range)
        .unwrap()
        .ensure_unrouted(ROUTES, &OWN);
    match overlap {
        None => result.unwrap(),
        Some(route) => {
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains(route) && error.contains(SUBNET_ENV),
                "{error}"
            );
        }
    }
}

#[test]
fn a_larger_route_containing_the_range_is_refused() {
    let vpn = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
               tun0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\n";
    let error = AgentRange::default()
        .ensure_unrouted(vpn, &OWN)
        .unwrap_err();
    assert!(error.to_string().contains("10.0.0.0/8 on tun0"), "{error}");
}

#[test]
fn routes_over_qontains_own_interfaces_do_not_count() {
    let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                  qvh-x\t0003C80A\t00000000\t0001\t0\t0\t0\t00FFFFFF\n\
                  qontain0\t0100C80A\t00000000\t0005\t0\t0\t0\tFFFFFFFF\n\
                  qontain1\t0100C80A\t00000000\t0005\t0\t0\t0\tFFFFFFFF\n";
    let error = AgentRange::default()
        .ensure_unrouted(routes, &OWN)
        .unwrap_err();
    assert!(error.to_string().contains("on qontain1"), "{error}");
}

#[test]
fn route_words_are_read_in_memory_order() {
    assert_eq!(
        route_word("0100C80A").map(Ipv4Addr::from),
        Some(Ipv4Addr::new(10, 200, 0, 1))
    );
    assert_eq!(route_word("00F0FFFF"), Some(0xFFFF_F000));
    assert_eq!(route_word("xyz"), None);
}

#[rstest]
#[case::an_address("1.2.3.4", "1.2.3.4/32", Ipv4Addr::new(1, 2, 3, 4))]
#[case::host_bits_cleared("10.1.2.3/8", "10.0.0.0/8", Ipv4Addr::new(10, 0, 0, 0))]
#[case::everything("0.0.0.0/0", "0.0.0.0/0", Ipv4Addr::new(0, 0, 0, 0))]
#[case::a_prefix_of_31("192.168.1.3/31", "192.168.1.2/31", Ipv4Addr::new(192, 168, 1, 2))]
#[case::an_explicit_host("192.168.1.3/32", "192.168.1.3/32", Ipv4Addr::new(192, 168, 1, 3))]
fn direct_destinations_are_ipv4_blocks(
    #[case] text: &str,
    #[case] shown: &str,
    #[case] network: Ipv4Addr,
) {
    let cidr = Ipv4Cidr::parse(text).unwrap();
    assert_eq!(cidr.to_string(), shown);
    assert_eq!(cidr.network(), network);
}

#[rstest]
#[case::a_hostname("api.anthropic.com", "hostnames belong in the egress broker")]
#[case::a_prefix_too_long("1.2.3.4/33", "not an IPv4 address or CIDR")]
#[case::no_prefix("1.2.3.4/", "not an IPv4 address or CIDR")]
#[case::three_octets("1.2.3/24", "not an IPv4 address or CIDR")]
#[case::ipv6_loopback("::1", "is IPv6")]
#[case::an_ipv6_block("2001:db8::/32", "is IPv6")]
#[case::empty("", "not an IPv4 address or CIDR")]
fn anything_but_an_ipv4_block_is_refused(#[case] text: &str, #[case] why: &str) {
    let error = Ipv4Cidr::parse(text).unwrap_err().to_string();
    assert!(error.contains(why), "{text}: {error}");
}

#[test]
fn a_specs_direct_entries_are_trimmed_and_all_checked() {
    let parsed = parse_direct_destinations(&[" 1.2.3.4 ".into(), "10.0.0.0/8".into()]).unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(parse_direct_destinations(&["1.2.3.4".into(), "api.openai.com".into()]).is_err());
}

#[test]
fn an_agents_subnet_holds_the_host_end_and_the_agent() {
    let subnet = AgentRange::default().agent(3);
    assert_eq!(subnet.host_ip(), Ipv4Addr::new(10, 200, 3, 1));
    assert_eq!(subnet.container_ip(), Ipv4Addr::new(10, 200, 3, 2));
    assert_eq!(subnet.cidr(), "10.200.3.0/24");
    assert_eq!(
        AgentRange::parse("172.31.0.0/16").unwrap().agent(9).cidr(),
        "172.31.9.0/24"
    );
}

const ADDRESSES: &str = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n\
    7: qvh-0a1b2c3d4e5    inet 10.200.1.1/24 scope global qvh-0a1b2c3d4e5\n\
    9: qvh-ffeeddccbba    inet 10.200.3.1/24 brd 10.200.3.255 scope global qvh-ffeeddccbba\n\
    3: qontain0    inet 10.200.0.1/32 scope global qontain0\n\
    2: ens5    inet 10.42.0.88/26 brd 10.42.0.127 scope global ens5\n";

#[test]
fn slots_in_use_are_read_from_the_hosts_addresses() {
    assert_eq!(
        used_subnet_ids(&AgentRange::default(), ADDRESSES),
        HashSet::from([0, 1, 3])
    );
    let other = AgentRange::parse("10.42.0.0/16").unwrap();
    assert_eq!(used_subnet_ids(&other, ADDRESSES), HashSet::from([0]));
    let near = AgentRange::parse("10.20.0.0/16").unwrap();
    assert!(
        used_subnet_ids(&near, ADDRESSES).is_empty(),
        "10.200. read as 10.20."
    );
}

#[rstest]
#[case::the_first_gap(&[0, 1, 3], Some(2))]
#[case::nothing_used(&[], Some(1))]
#[case::slot_0_is_never_an_agents(&[2], Some(1))]
#[case::the_last_slot(&(1..=253).collect::<Vec<u8>>(), Some(254))]
#[case::slot_255_is_never_an_agents(&(1..=254).collect::<Vec<u8>>(), None)]
fn a_free_slot_is_the_lowest_unused_one(#[case] used: &[u8], #[case] free: Option<u8>) {
    assert_eq!(pick_free_subnet_id(&used.iter().copied().collect()), free);
}

#[test]
fn the_free_slot_of_a_range_skips_its_addresses() {
    assert_eq!(AgentRange::default().free_slot(ADDRESSES), Some(2));
}

#[rstest]
#[case::via_a_gateway("1.2.3.4 via 10.0.0.1 dev ens5 src 10.0.0.9 uid 0", Some("ens5"))]
#[case::directly_attached("10.0.0.7 dev eth0 src 10.0.0.9", Some("eth0"))]
#[case::no_device("unreachable 1.2.3.4", None)]
#[case::a_device_without_a_name("1.2.3.4 dev", None)]
fn the_device_of_a_route_is_named_after_dev(#[case] route: &str, #[case] device: Option<&str>) {
    assert_eq!(route_device(route).as_deref(), device);
}

/// Set in the copy of this binary that reads the range from its environment.
const RANGE_PROBE_ENV: &str = "QONTAIN_RANGE_PROBE";

#[rstest]
#[case::a_valid_range("172.31.0.0/16", "172.31.0.0/16")]
#[case::an_invalid_one("172.31.0.0/24", "error")]
fn the_range_is_read_from_the_environment(#[case] value: &str, #[case] shown: &str) {
    if let Some(expected) = std::env::var_os(RANGE_PROBE_ENV) {
        let read = AgentRange::from_env().map_or("error".to_string(), |r| r.to_string());
        assert_eq!(read, expected.to_string_lossy());
        return;
    }
    let case = if shown == "error" {
        "case_2_an_invalid_one"
    } else {
        "case_1_a_valid_range"
    };
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("network::range::tests::the_range_is_read_from_the_environment::{case}"),
        ])
        .env(RANGE_PROBE_ENV, shown)
        .env(SUBNET_ENV, value)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}"
    );
}
