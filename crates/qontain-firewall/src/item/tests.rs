use super::*;
use crate::listing::Listing;
use rstest::rstest;

fn rule(family: Family, at: Place) -> Item {
    Item::Rule {
        family,
        table: "nat",
        chain: "PREROUTING".into(),
        at,
        args: strings(&["-s", "10.0.0.1", "-j", "ACCEPT"]),
    }
}

fn chain(family: Family) -> Item {
    Item::Chain {
        family,
        table: "filter",
        name: "QONTAIN-IN-x".into(),
    }
}

#[rstest]
#[case(Family::V4, "iptables")]
#[case(Family::V6, "ip6tables")]
fn each_family_has_its_own_tool(#[case] family: Family, #[case] tool: &str) {
    assert_eq!(family.tool(), tool);
    assert_eq!(rule(family, Place::Top).family(), family);
    assert_eq!(chain(family).family(), family);
}

#[test]
fn items_name_their_table() {
    assert_eq!(rule(Family::V6, Place::End).table(), (Family::V6, "nat"));
    assert_eq!(chain(Family::V4).table(), (Family::V4, "filter"));
}

#[rstest]
#[case::top(Place::Top, "-t nat -I PREROUTING 1 -s 10.0.0.1 -j ACCEPT")]
#[case::stack(Place::Stack, "-t nat -I PREROUTING 1 -s 10.0.0.1 -j ACCEPT")]
#[case::end(Place::End, "-t nat -A PREROUTING -s 10.0.0.1 -j ACCEPT")]
fn a_rule_is_installed_where_it_was_placed(#[case] at: Place, #[case] command: &str) {
    assert_eq!(rule(Family::V4, at).install_args().join(" "), command);
}

#[test]
fn a_chain_is_created_then_taken_away_flushed_and_deleted() {
    let chain = chain(Family::V4);
    assert_eq!(chain.install_args().join(" "), "-t filter -N QONTAIN-IN-x");
    let removal: Vec<String> = chain.remove_args().iter().map(|a| a.join(" ")).collect();
    assert_eq!(
        removal,
        ["-t filter -F QONTAIN-IN-x", "-t filter -X QONTAIN-IN-x"]
    );
}

#[test]
fn a_rule_is_taken_away_by_its_own_arguments() {
    let removal: Vec<String> = rule(Family::V4, Place::Top)
        .remove_args()
        .iter()
        .map(|a| a.join(" "))
        .collect();
    assert_eq!(removal, ["-t nat -D PREROUTING -s 10.0.0.1 -j ACCEPT"]);
}

#[test]
fn only_a_listing_without_the_item_proves_it_gone() {
    let listed = |text: &str| -> Listings {
        Listings::from([
            ((Family::V4, "nat"), Listing::parse(text)),
            ((Family::V4, "filter"), Listing::parse(text)),
        ])
    };
    let installed = listed("-N QONTAIN-IN-x\n-A PREROUTING -s 10.0.0.1/32 -j ACCEPT\n");
    assert!(rule(Family::V4, Place::Top).present(&installed));
    assert!(chain(Family::V4).present(&installed));

    let emptied = listed(
        "-N OTHER\n-A PREROUTING -s 10.0.0.2/32 -j ACCEPT\n-A OTHER -s 10.0.0.1/32 -j ACCEPT\n",
    );
    assert!(!rule(Family::V4, Place::Top).present(&emptied));
    assert!(!chain(Family::V4).present(&emptied));

    // A table that could not be listed (here: ip6tables) is not judged.
    assert!(rule(Family::V6, Place::Top).present(&emptied));
    assert!(chain(Family::V6).present(&emptied));
}
