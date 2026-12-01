use super::*;
use rstest::rstest;

fn args(text: &str) -> Vec<String> {
    text.split_whitespace().map(String::from).collect()
}

/// How a rule installed with these arguments is listed by `iptables -S`.
#[rstest]
#[case::basic_matches_in_iptables_order(
    "-i qvh-b8222c2403e -s 10.200.1.0/24 -d 169.254.169.253 -p tcp -j DNAT --to-destination 10.200.0.1:39635",
    "-s 10.200.1.0/24 -d 169.254.169.253/32 -i qvh-b8222c2403e -p tcp -j DNAT --to-destination 10.200.0.1:39635"
)]
#[case::negated_match_moves_with_its_flag(
    "! -d 10.0.0.0/8 -i x -j REJECT",
    "-i x ! -d 10.0.0.0/8 -j REJECT --reject-with icmp-port-unreachable"
)]
#[case::default_ipv6_reject("-j REJECT", "-j REJECT --reject-with icmp6-port-unreachable")]
#[case::implied_tcp_match(
    "-s 10.200.7.2/32 -d 10.200.0.1/32 -p tcp --dport 4000 -j ACCEPT",
    "-s 10.200.7.2/32 -d 10.200.0.1/32 -p tcp -m tcp --dport 4000 -j ACCEPT"
)]
#[case::implied_udp_match(
    "-d 10.200.0.1/32 -p udp --dport 53 -j ACCEPT",
    "-d 10.200.0.1/32 -p udp -m udp --dport 53 -j ACCEPT"
)]
#[case::conntrack_states_in_any_order(
    "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
)]
#[case::quoted_comment(
    "-m comment --comment qontain:abc -j ACCEPT",
    "-m comment --comment \"qontain:abc\" -j ACCEPT"
)]
#[case::ipv6_host_address("-s ::1 -j DROP", "-s ::1/128 -j DROP")]
fn an_installed_rule_equals_its_listing(#[case] installed: &str, #[case] listed: &str) {
    assert_eq!(normalize(&args(installed)), normalize(&args(listed)));
}

#[rstest]
#[case::negation("! -d 10.0.0.0/8 -j DROP", "-d 10.0.0.0/8 -j DROP")]
#[case::another_reject("-j REJECT", "-j REJECT --reject-with tcp-reset")]
#[case::another_comment(
    "-m comment --comment qontain:abc -j ACCEPT",
    "-m comment --comment qontain:abd -j ACCEPT"
)]
#[case::another_address("-s 10.0.0.1 -j DROP", "-s 10.0.0.1/24 -j DROP")]
#[case::another_match_module("-m udp --dport 53 -j ACCEPT", "--dport 53 -j ACCEPT")]
#[case::a_module_of_another_protocol(
    "-p tcp -m udp --dport 53 -j ACCEPT",
    "-p tcp --dport 53 -j ACCEPT"
)]
#[case::another_state(
    "-m conntrack --ctstate ESTABLISHED -j ACCEPT",
    "-m conntrack --ctstate NEW -j ACCEPT"
)]
#[case::another_order_of_other_options(
    "-j DNAT --to-destination 1.2.3.4",
    "--to-destination 1.2.3.4 -j DNAT"
)]
fn a_different_rule_never_compares_equal(#[case] a: &str, #[case] b: &str) {
    assert_ne!(normalize(&args(a)), normalize(&args(b)));
}

#[rstest]
#[case::sorted_basic_matches_first(
    "-j ACCEPT -p tcp ! -s 1.2.3.4 -i eth0 -m tcp --dport 22",
    "-i eth0 -p tcp ! -s 1.2.3.4/32 -j ACCEPT --dport 22"
)]
#[case::a_flag_without_its_value("-j DROP -s", "-j DROP -s")]
#[case::negation_of_another_match("! --syn -j DROP", "! --syn -j DROP")]
#[case::a_trailing_negation("-j DROP !", "-j DROP !")]
#[case::options_without_their_values("--ctstate", "--ctstate")]
#[case::a_bare_comment_flag("--comment", "--comment")]
#[case::an_address_with_a_prefix("-d 10.0.0.0/8", "-d 10.0.0.0/8")]
#[case::an_interface_is_no_address("-o eth0", "-o eth0")]
fn rules_normalise_to_this_form(#[case] installed: &str, #[case] normalised: &str) {
    assert_eq!(normalize(&args(installed)), args(normalised));
}

#[test]
fn a_listing_holds_its_chains_and_normalised_rules_and_nothing_else() {
    let listing = Listing::parse(
        "-P INPUT ACCEPT\n\
         -N QONTAIN-IN-x\n\
         -A QONTAIN-IN-x -s 10.200.7.2/32 -p tcp -m tcp --dport 4000 -j ACCEPT\n\
         -A INPUT -i qvh-x -j QONTAIN-IN-x\n\
         \n\
         -X ignored\n",
    );
    assert_eq!(listing.chains, HashSet::from(["QONTAIN-IN-x".to_string()]));
    assert_eq!(
        listing.rules,
        HashSet::from([
            (
                "QONTAIN-IN-x".to_string(),
                normalize(&args("-s 10.200.7.2 -p tcp --dport 4000 -j ACCEPT"))
            ),
            ("INPUT".to_string(), args("-i qvh-x -j QONTAIN-IN-x")),
        ])
    );
}
