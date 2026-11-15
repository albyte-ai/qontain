use super::*;
use crate::network::range::AgentRange;
use qontain_firewall::{Listing, Listings, repair_plan};
use rstest::rstest;

const VETH: &str = "qvh-0123456789a";

fn firewall_items(broker: Option<u16>, direct: &[&str], range: AgentRange) -> Vec<Item> {
    let direct: Vec<Ipv4Cidr> = direct.iter().map(|d| Ipv4Cidr::parse(d).unwrap()).collect();
    AgentFirewall {
        veth: VETH,
        subnet: range.agent(7),
        broker_port: broker,
        direct: &direct,
    }
    .items()
}

/// Each item as the command that installs it.
fn commands(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .map(|item| format!("{} {}", item.family().tool(), item.install_args().join(" ")))
        .collect()
}

fn full_firewall() -> Vec<Item> {
    firewall_items(Some(4000), &["1.2.3.0/24"], AgentRange::default())
}

#[test]
fn a_full_firewall_is_these_commands_in_this_order() {
    assert_eq!(
        commands(&full_firewall()),
        [
            "iptables -t filter -N QONTAIN-IN-0123456789a",
            "iptables -t filter -N QONTAIN-FWD-0123456789a",
            "iptables -t filter -A QONTAIN-IN-0123456789a -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "iptables -t filter -A QONTAIN-IN-0123456789a -s 10.200.7.2/32 -d 10.200.0.1/32 -p tcp --dport 4000 -j ACCEPT",
            "iptables -t filter -A QONTAIN-IN-0123456789a -j REJECT",
            "iptables -t filter -A QONTAIN-FWD-0123456789a -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "iptables -t filter -A QONTAIN-FWD-0123456789a -d 10.200.0.0/16 -j REJECT",
            "iptables -t filter -A QONTAIN-FWD-0123456789a -d 169.254.0.0/16 -j REJECT",
            "iptables -t filter -A QONTAIN-FWD-0123456789a -i qvh-0123456789a -s 10.200.7.2/32 -d 1.2.3.0/24 -j ACCEPT",
            "iptables -t filter -A QONTAIN-FWD-0123456789a -j REJECT",
            "iptables -t nat -I PREROUTING 1 -i qvh-0123456789a -s 10.200.7.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 10.200.0.1:4000",
            "iptables -t nat -A POSTROUTING -s 10.200.7.0/24 ! -o qvh-0123456789a -j MASQUERADE",
            "iptables -t filter -I INPUT 1 -i qvh-0123456789a -j QONTAIN-IN-0123456789a",
            "iptables -t filter -I FORWARD 1 -i qvh-0123456789a -j QONTAIN-FWD-0123456789a",
            "iptables -t filter -I FORWARD 1 -o qvh-0123456789a -j QONTAIN-FWD-0123456789a",
            "ip6tables -t filter -I INPUT 1 -i qvh-0123456789a -j DROP",
            "ip6tables -t filter -I FORWARD 1 -i qvh-0123456789a -j DROP",
            "ip6tables -t filter -I FORWARD 1 -o qvh-0123456789a -j DROP",
        ]
    );
}

#[test]
fn without_a_broker_or_direct_destinations_nothing_is_let_through_or_rewritten() {
    let rules = commands(&firewall_items(None, &[], AgentRange::default()));
    assert!(
        !rules
            .iter()
            .any(|r| r.contains("ACCEPT") && !r.contains("ESTABLISHED")),
        "{rules:#?}"
    );
    assert!(!rules.iter().any(|r| r.contains("-t nat")), "{rules:#?}");
    for chain in ["QONTAIN-IN-0123456789a", "QONTAIN-FWD-0123456789a"] {
        assert_eq!(
            rules
                .iter()
                .rev()
                .find(|r| r.contains(&format!("-A {chain}"))),
            Some(&format!("iptables -t filter -A {chain} -j REJECT"))
        );
    }
}

#[test]
fn nothing_is_appended_to_a_shared_chain_where_another_rule_could_sit_in_front() {
    for rule in commands(&full_firewall()) {
        assert!(
            !rule.contains("-A INPUT") && !rule.contains("-A FORWARD"),
            "{rule}"
        );
    }
}

#[test]
fn the_agent_range_and_link_local_are_rejected_before_any_direct_destination() {
    let rules = commands(&firewall_items(None, &["0.0.0.0/0"], AgentRange::default()));
    let position = |needle: &str| rules.iter().position(|r| r.contains(needle)).unwrap();
    let allow = position("-d 0.0.0.0/0 -j ACCEPT");
    assert!(position("-d 10.200.0.0/16 -j REJECT") < allow);
    assert!(position("-d 169.254.0.0/16 -j REJECT") < allow);
}

#[test]
fn every_direct_destination_gets_its_own_accept_from_the_agent_only() {
    let rules = commands(&firewall_items(
        None,
        &["1.2.3.4", "5.6.0.0/16"],
        AgentRange::default(),
    ));
    for dest in ["1.2.3.4/32", "5.6.0.0/16"] {
        assert!(rules.contains(&format!(
            "iptables -t filter -A QONTAIN-FWD-0123456789a -i {VETH} -s 10.200.7.2/32 -d {dest} -j ACCEPT"
        )));
    }
    assert_eq!(rules.iter().filter(|r| r.contains("MASQUERADE")).count(), 1);
}

#[test]
fn rules_follow_the_configured_range() {
    let range = AgentRange::parse("172.31.0.0/16").unwrap();
    let rules = commands(&firewall_items(Some(4000), &[], range));
    for needle in [
        "-s 172.31.7.2/32 -d 172.31.0.1/32 -p tcp --dport 4000 -j ACCEPT",
        "-A QONTAIN-FWD-0123456789a -d 172.31.0.0/16 -j REJECT",
        "-s 172.31.7.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 172.31.0.1:4000",
    ] {
        assert!(
            rules.iter().any(|r| r.contains(needle)),
            "{needle}: {rules:#?}"
        );
    }
    assert!(!rules.iter().any(|r| r.contains("10.200.")), "{rules:#?}");
}

#[test]
fn names_sharing_a_long_prefix_do_not_collide_and_fit_the_kernels_limits() {
    let a = veth_host_name("probe-microvm-198d3f7e");
    let b = veth_host_name("probe-microvm-cf0bad67");
    assert_ne!(a, b);
    assert_eq!(a, veth_host_name("probe-microvm-198d3f7e"));
    assert_eq!(
        a,
        "qvh-".to_string() + &veth_suffix("probe-microvm-198d3f7e")
    );
    assert!(veth_container_name("probe-microvm-198d3f7e").starts_with("qvc-"));
    const IFNAMSIZ: usize = 15;
    const CHAIN_NAME_MAX: usize = 28;
    assert!(a.len() <= IFNAMSIZ && veth_container_name("x").len() <= IFNAMSIZ);
    assert!(format!("{FORWARD_CHAIN_PREFIX}{}", veth_suffix("x")).len() <= CHAIN_NAME_MAX);
}

/// FNV-1a("") is cbf29ce484222325 and FNV-1a("a") af63dc4c8601ec8c; the
/// low 44 bits are kept.
#[rstest]
#[case::empty("", "ce484222325")]
#[case::one_byte("a", "c4c8601ec8c")]
fn veth_suffixes_are_the_low_bits_of_fnv_1a(#[case] name: &str, #[case] suffix: &str) {
    assert_eq!(veth_suffix(name), suffix);
}

#[test]
fn interface_names_come_from_ip_link() {
    let output = "1: lo: <LOOPBACK,UP> mtu 65536\n\
                  7: qvh-0a1b2c3d4e5@if6: <BROADCAST> mtu 1500\n\
                  garbage\n";
    assert_eq!(
        live_interfaces(output),
        HashSet::from(["lo".to_string(), "qvh-0a1b2c3d4e5".to_string()])
    );
}

const LISTING: &str = "-P INPUT ACCEPT\n\
    -N QONTAIN-IN-dead0000000\n\
    -N QONTAIN-FWD-dead0000000\n\
    -N QONTAIN-IN-live0000000\n\
    -N OTHER-CHAIN\n\
    -A INPUT -s 10.200.1.0/24 -j REJECT --reject-with icmp-port-unreachable\n\
    -A INPUT -s 10.200.11.0/24 -j REJECT --reject-with icmp-port-unreachable\n\
    -A INPUT -i qvh-dead0000000 -j QONTAIN-IN-dead0000000\n\
    -A INPUT -i qvh-live0000000 -j QONTAIN-IN-live0000000\n\
    -A INPUT -i eth9 -j ACCEPT\n\
    -A PREROUTING -s 10.200.1.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 10.200.0.1:44763\n\
    -A FORWARD -d 10.200.1.0/24 -j ACCEPT\n\
    -A FORWARD -o qvh-dead0000000 -j QONTAIN-FWD-dead0000000\n";

fn live() -> HashSet<String> {
    HashSet::from(["qvh-live0000000".to_string(), "lo".to_string()])
}

#[test]
fn a_purge_removes_the_subnets_rules_and_dead_veths_then_their_chains() {
    let commands: Vec<String> = purge_commands("filter", LISTING, Some("10.200.1.0/24"), &live())
        .iter()
        .map(|c| c.join(" "))
        .collect();
    assert_eq!(
        commands,
        [
            "-t filter -D INPUT -s 10.200.1.0/24 -j REJECT --reject-with icmp-port-unreachable",
            "-t filter -D INPUT -i qvh-dead0000000 -j QONTAIN-IN-dead0000000",
            "-t filter -D PREROUTING -s 10.200.1.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 10.200.0.1:44763",
            "-t filter -D FORWARD -d 10.200.1.0/24 -j ACCEPT",
            "-t filter -D FORWARD -o qvh-dead0000000 -j QONTAIN-FWD-dead0000000",
            "-t filter -F QONTAIN-IN-dead0000000",
            "-t filter -X QONTAIN-IN-dead0000000",
            "-t filter -F QONTAIN-FWD-dead0000000",
            "-t filter -X QONTAIN-FWD-dead0000000",
        ]
    );
}

#[test]
fn without_a_subnet_only_dead_veths_are_purged() {
    let commands = purge_commands("nat", LISTING, None, &live());
    assert!(
        commands
            .iter()
            .all(|c| !c.join(" ").contains("10.200.1.0/24 -j"))
    );
    assert_eq!(commands.len(), 2 + 4);
}

/// `iptables -S` as the kernel prints `items` back: its own order of basic
/// matches, `-m tcp`, the default reject, conntrack states reordered.
fn listing_of(items: &[Item], family: Family, table: &str) -> String {
    let mut text = String::new();
    for item in items.iter().filter(|i| i.table() == (family, table)) {
        match item {
            Item::Chain { name, .. } => text.push_str(&format!("-N {name}\n")),
            Item::Rule { chain, args, .. } => {
                let shown = qontain_firewall::normalize(args)
                    .join(" ")
                    .replace("-p tcp --dport", "-p tcp -m tcp --dport")
                    .replace("-j REJECT", "-j REJECT --reject-with icmp-port-unreachable")
                    .replace("ESTABLISHED,RELATED", "RELATED,ESTABLISHED");
                text.push_str(&format!("-A {chain} {shown}\n"));
            }
        }
    }
    text
}

fn listings_of(items: &[Item]) -> Listings {
    AGENT_TABLES
        .into_iter()
        .map(|(family, table)| {
            let text = format!(
                "-P INPUT ACCEPT\n-A INPUT -i docker0 -j ACCEPT\n{}",
                listing_of(items, family, table)
            );
            ((family, table), Listing::parse(&text))
        })
        .collect()
}

fn plan_text(plan: &[(Family, Vec<String>)]) -> Vec<String> {
    plan.iter()
        .map(|(family, args)| format!("{} {}", family.tool(), args.join(" ")))
        .collect()
}

#[test]
fn an_intact_firewall_needs_nothing_whatever_iptables_prints() {
    let items = full_firewall();
    assert!(repair_plan(&items, &listings_of(&items)).is_empty());
}

#[test]
fn a_deleted_jump_is_put_back_at_the_top() {
    let items = full_firewall();
    let jump = format!("-A INPUT -i {VETH} -j QONTAIN-IN-0123456789a\n");
    let mut listings = listings_of(&items);
    let filter = listing_of(&items, Family::V4, "filter").replace(&jump, "");
    listings.insert((Family::V4, "filter"), Listing::parse(&filter));
    assert_eq!(
        plan_text(&repair_plan(&items, &listings)),
        [format!(
            "iptables -t filter -I INPUT 1 -i {VETH} -j QONTAIN-IN-0123456789a"
        )]
    );
}

#[test]
fn a_chain_that_lost_a_rule_is_refilled_in_order() {
    let items = full_firewall();
    let mut listings = listings_of(&items);
    let filter = listing_of(&items, Family::V4, "filter").replace(
        "-A QONTAIN-FWD-0123456789a -d 10.200.0.0/16 -j REJECT --reject-with icmp-port-unreachable\n",
        "",
    );
    listings.insert((Family::V4, "filter"), Listing::parse(&filter));
    let forward: Vec<String> = commands(
        &items
            .iter()
            .filter(|item| matches!(item, Item::Rule { chain, .. } if chain == "QONTAIN-FWD-0123456789a"))
            .cloned()
            .collect::<Vec<_>>(),
    );
    let plan = plan_text(&repair_plan(&items, &listings));
    assert_eq!(plan[0], "iptables -t filter -F QONTAIN-FWD-0123456789a");
    assert_eq!(plan[1..], forward[..]);
}

#[test]
fn a_flushed_and_deleted_firewall_is_rebuilt_whole() {
    let items = full_firewall();
    // `iptables -F; iptables -X; iptables -t nat -F`: nothing of ours is left.
    let mut listings = listings_of(&[]);
    let v6 = listings_of(&items).remove(&(Family::V6, "filter")).unwrap();
    listings.insert((Family::V6, "filter"), v6);
    let v4: Vec<Item> = items
        .iter()
        .filter(|i| i.family() == Family::V4)
        .cloned()
        .collect();
    assert_eq!(plan_text(&repair_plan(&items, &listings)), commands(&v4));
}
