use super::*;
use crate::listing::Listing;
use rstest::rstest;

fn rule(family: Family, chain: &str, at: Place, args: &str) -> Item {
    Item::Rule {
        family,
        table: "filter",
        chain: chain.into(),
        at,
        args: args.split_whitespace().map(String::from).collect(),
    }
}

fn chain(family: Family, name: &str) -> Item {
    Item::Chain {
        family,
        table: "filter",
        name: name.into(),
    }
}

fn listings(v4: &str) -> Listings {
    Listings::from([((Family::V4, "filter"), Listing::parse(v4))])
}

fn plan(items: &[Item], listings: &Listings) -> Vec<String> {
    repair_plan(items, listings)
        .iter()
        .map(|(family, args)| format!("{} {}", family.tool(), args.join(" ")))
        .collect()
}

/// A docker agent's INPUT rules, inserted at the top in this order, so the
/// catch-all reject ends up last.
fn stack() -> Vec<Item> {
    ["-j REJECT", "-p tcp --dport 9 -j ACCEPT", "-j ACCEPT"]
        .iter()
        .map(|args| rule(Family::V4, "INPUT", Place::Stack, args))
        .collect()
}

const STACK_TOP: &str = "-A INPUT -j ACCEPT\n";
const STACK_PORT: &str = "-A INPUT -p tcp -m tcp --dport 9 -j ACCEPT\n";
const STACK_REJECT: &str = "-A INPUT -j REJECT --reject-with icmp-port-unreachable\n";

#[rstest]
#[case::intact(&[STACK_TOP, STACK_PORT, STACK_REJECT], &[])]
#[case::top_missing(&[STACK_PORT, STACK_REJECT], &["iptables -t filter -I INPUT 1 -j ACCEPT"])]
#[case::middle_missing(
    &[STACK_TOP, STACK_REJECT],
    &[
        "iptables -t filter -I INPUT 1 -p tcp --dport 9 -j ACCEPT",
        "iptables -t filter -D INPUT -j ACCEPT",
        "iptables -t filter -I INPUT 1 -j ACCEPT",
    ]
)]
#[case::reject_missing(
    &[STACK_TOP, STACK_PORT],
    &[
        "iptables -t filter -I INPUT 1 -j REJECT",
        "iptables -t filter -D INPUT -p tcp --dport 9 -j ACCEPT",
        "iptables -t filter -I INPUT 1 -p tcp --dport 9 -j ACCEPT",
        "iptables -t filter -D INPUT -j ACCEPT",
        "iptables -t filter -I INPUT 1 -j ACCEPT",
    ]
)]
#[case::all_missing(
    &[],
    &[
        "iptables -t filter -I INPUT 1 -j REJECT",
        "iptables -t filter -I INPUT 1 -p tcp --dport 9 -j ACCEPT",
        "iptables -t filter -I INPUT 1 -j ACCEPT",
    ]
)]
fn a_stack_is_rebuilt_from_its_first_missing_rule_up(
    #[case] listed: &[&str],
    #[case] expected: &[&str],
) {
    assert_eq!(plan(&stack(), &listings(&listed.concat())), expected);
}

/// An agent chain with a final reject, and the jump into it.
fn own_chain() -> Vec<Item> {
    vec![
        chain(Family::V4, "QONTAIN-IN-x"),
        rule(
            Family::V4,
            "QONTAIN-IN-x",
            Place::End,
            "-s 10.0.0.2 -j ACCEPT",
        ),
        rule(Family::V4, "QONTAIN-IN-x", Place::End, "-j REJECT"),
        rule(Family::V4, "INPUT", Place::Top, "-i qvh-x -j QONTAIN-IN-x"),
        rule(Family::V4, "FORWARD", Place::End, "-i qvh-x -j DROP"),
    ]
}

const OWN_CHAIN: &str = "-N QONTAIN-IN-x\n";
const OWN_ACCEPT: &str = "-A QONTAIN-IN-x -s 10.0.0.2/32 -j ACCEPT\n";
const OWN_REJECT: &str = "-A QONTAIN-IN-x -j REJECT --reject-with icmp-port-unreachable\n";
const JUMP: &str = "-A INPUT -i qvh-x -j QONTAIN-IN-x\n";
const APPENDED: &str = "-A FORWARD -i qvh-x -j DROP\n";

#[rstest]
#[case::intact(&[OWN_CHAIN, OWN_ACCEPT, OWN_REJECT, JUMP, APPENDED], &[])]
#[case::lost_a_rule(
    &[OWN_CHAIN, OWN_REJECT, JUMP, APPENDED],
    &[
        "iptables -t filter -F QONTAIN-IN-x",
        "iptables -t filter -A QONTAIN-IN-x -s 10.0.0.2 -j ACCEPT",
        "iptables -t filter -A QONTAIN-IN-x -j REJECT",
    ]
)]
#[case::deleted(
    &[APPENDED],
    &[
        "iptables -t filter -N QONTAIN-IN-x",
        "iptables -t filter -A QONTAIN-IN-x -s 10.0.0.2 -j ACCEPT",
        "iptables -t filter -A QONTAIN-IN-x -j REJECT",
        "iptables -t filter -I INPUT 1 -i qvh-x -j QONTAIN-IN-x",
    ]
)]
#[case::jump_missing(
    &[OWN_CHAIN, OWN_ACCEPT, OWN_REJECT, APPENDED],
    &["iptables -t filter -I INPUT 1 -i qvh-x -j QONTAIN-IN-x"]
)]
#[case::appended_rule_missing(
    &[OWN_CHAIN, OWN_ACCEPT, OWN_REJECT, JUMP],
    &["iptables -t filter -A FORWARD -i qvh-x -j DROP"]
)]
fn an_own_chain_is_refilled_whole_and_shared_rules_go_back_in_place(
    #[case] listed: &[&str],
    #[case] expected: &[&str],
) {
    assert_eq!(plan(&own_chain(), &listings(&listed.concat())), expected);
}

#[test]
fn a_table_that_cannot_be_listed_is_not_repaired() {
    assert!(plan(&own_chain(), &Listings::new()).is_empty());
    assert!(plan(&stack(), &Listings::new()).is_empty());
}

#[test]
fn a_chain_is_told_apart_from_one_of_the_same_name_elsewhere() {
    let items = vec![
        chain(Family::V4, "QONTAIN-X"),
        rule(Family::V4, "QONTAIN-X", Place::End, "-j ACCEPT"),
        rule(Family::V6, "QONTAIN-X", Place::End, "-j DROP"),
    ];
    let listings = Listings::from([
        (
            (Family::V4, "filter"),
            Listing::parse("-N QONTAIN-X\n-A QONTAIN-X -j ACCEPT\n"),
        ),
        ((Family::V6, "filter"), Listing::parse("-N QONTAIN-X\n")),
    ]);
    // The ip6tables chain is not ours: its rule goes back on its own, and
    // our intact iptables chain is not flushed.
    assert_eq!(
        plan(&items, &listings),
        ["ip6tables -t filter -A QONTAIN-X -j DROP"]
    );
}
