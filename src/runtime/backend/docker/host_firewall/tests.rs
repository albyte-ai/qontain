use super::*;

#[test]
fn only_the_broker_port_is_let_through() {
    let rules = rules("br-0123456789ab", "240.11.4.1", 41000, "abc");
    assert_eq!(rules.len(), 3);
    for rule in &rules {
        assert_eq!(
            rule[..7],
            [
                "INPUT",
                "-i",
                "br-0123456789ab",
                "-m",
                "comment",
                "--comment",
                "qontain:abc"
            ]
        );
    }
    assert_eq!(
        rules[1][7..],
        [
            "-d",
            "240.11.4.1",
            "-p",
            "tcp",
            "--dport",
            "41000",
            "-j",
            "ACCEPT"
        ]
    );
    assert_eq!(rules[2][7..], ["-j", "REJECT"]);
}

const LISTING: &str = "-P INPUT ACCEPT\n\
    -A INPUT -i br-aaa -m comment --comment qontain:live -j REJECT --reject-with icmp-port-unreachable\n\
    -A INPUT -i br-aaa -m comment --comment \"qontain:dead\" -j REJECT --reject-with icmp-port-unreachable\n\
    -A INPUT -i br-gone -m comment --comment qontain:live2 -j REJECT --reject-with icmp-port-unreachable\n\
    -A INPUT -i br-aaa -j REJECT --reject-with icmp-port-unreachable\n\
    -A INPUT -s 10.200.1.0/24 -m comment --comment other -j REJECT\n";

#[test]
fn only_qontain_tagged_rules_are_considered() {
    let tags: Vec<String> = tagged_rules(LISTING).into_iter().map(|r| r.tag).collect();
    assert_eq!(tags, ["live", "dead", "live2"]);
}

#[test]
fn a_live_agents_rules_on_a_reused_bridge_are_kept() {
    let stale = stale_rules(
        LISTING,
        |tag| tag.starts_with("live"),
        |bridge| bridge == "br-aaa",
    );
    let tags: Vec<&str> = stale.iter().map(|r| r.tag.as_str()).collect();
    assert_eq!(tags, ["dead", "live2"]);
    assert_eq!(stale[0].args[..3], ["INPUT", "-i", "br-aaa"]);
}

/// The agent's rules as installed: reject inserted first, so last.
fn installed() -> Vec<Item> {
    items(
        &rules("br-0123456789ab", "240.11.4.1", 41000, "abc")
            .into_iter()
            .rev()
            .collect::<Vec<_>>(),
    )
}

/// `iptables -S INPUT` with the agent's rules as iptables prints them:
/// basic matches first in its own order, `-m tcp` after `-p tcp`, the
/// default reject type, and (on older iptables) the comment quoted.
fn printed(quote: bool) -> Vec<String> {
    let tag = if quote {
        "\"qontain:abc\""
    } else {
        "qontain:abc"
    };
    vec![
        format!(
            "-A INPUT -i br-0123456789ab -m comment --comment {tag} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
        ),
        format!(
            "-A INPUT -d 240.11.4.1/32 -i br-0123456789ab -p tcp -m comment --comment {tag} -m tcp --dport 41000 -j ACCEPT"
        ),
        format!(
            "-A INPUT -i br-0123456789ab -m comment --comment {tag} -j REJECT --reject-with icmp-port-unreachable"
        ),
    ]
}

fn listing(lines: &[String]) -> qontain_firewall::Listings {
    let text = format!(
        "-P INPUT ACCEPT\n-A INPUT -i docker0 -j ACCEPT\n{}\n-A INPUT -j ACCEPT\n",
        lines.join("\n")
    );
    qontain_firewall::Listings::from([(
        (Family::V4, "filter"),
        qontain_firewall::Listing::parse(&text),
    )])
}

/// The INPUT chain after running `plan` on `chain`, each rule as
/// normalized arguments.
fn apply(chain: &[String], plan: &[(Family, Vec<String>)]) -> Vec<Vec<String>> {
    let mut chain: Vec<Vec<String>> = chain
        .iter()
        .map(|l| {
            let args: Vec<String> = l.split_whitespace().skip(2).map(String::from).collect();
            qontain_firewall::normalize(&args)
        })
        .collect();
    for (_, cmd) in plan {
        if cmd[..5] == ["-t", "filter", "-I", "INPUT", "1"] {
            chain.insert(0, qontain_firewall::normalize(&cmd[5..]));
        } else {
            assert_eq!(cmd[..4], ["-t", "filter", "-D", "INPUT"], "{cmd:?}");
            let rule = qontain_firewall::normalize(&cmd[4..]);
            let at = chain
                .iter()
                .position(|r| *r == rule)
                .expect("rule to delete");
            chain.remove(at);
        }
    }
    chain
}

#[test]
fn an_intact_firewall_matches_as_iptables_prints_it() {
    for quote in [false, true] {
        let plan = qontain_firewall::repair_plan(&installed(), &listing(&printed(quote)));
        assert!(plan.is_empty(), "{plan:?}");
    }
}

#[test]
fn a_deleted_rule_goes_back_in_its_place() {
    let intact = apply(&printed(false), &[]);
    for deleted in 0..3 {
        let mut lines = printed(deleted == 1);
        lines.remove(deleted);
        let plan = qontain_firewall::repair_plan(&installed(), &listing(&lines));
        assert!(!plan.is_empty(), "rule {deleted} not missed");
        assert_eq!(apply(&lines, &plan), intact, "rule {deleted}");
        // The reject is never taken out to restore the others.
        let reject = &installed()[0];
        assert!(!plan.iter().any(|(_, cmd)| *cmd == reject.remove_args()[0]));
    }
    let plan = qontain_firewall::repair_plan(&installed(), &listing(&[]));
    assert_eq!(apply(&[], &plan), intact);
    assert_eq!(
        plan[0].1,
        [
            "-t",
            "filter",
            "-I",
            "INPUT",
            "1",
            "-i",
            "br-0123456789ab",
            "-m",
            "comment",
            "--comment",
            "qontain:abc",
            "-j",
            "REJECT"
        ]
    );
}

/// Without root iptables refuses every change; as root these would edit
/// the host's firewall, which the privileged suite does instead.
fn unprivileged() -> bool {
    crate::runtime::testing::trace_everything();
    !nix::unistd::geteuid().is_root()
}

#[test]
fn a_firewall_that_cannot_be_installed_is_an_error_naming_the_rule() {
    if !unprivileged() {
        return;
    }
    let err = HostFirewall::lock("br-unpriv", "240.11.4.1", 41000, "unpriv")
        .err()
        .unwrap()
        .to_string();
    assert!(err.starts_with("iptables -I INPUT -i br-unpriv"), "{err}");
    assert!(err.contains("qontain:unpriv"), "{err}");
}

#[test]
fn sweeping_without_root_removes_nothing() {
    if !unprivileged() {
        return;
    }
    remove_stale(|_| false);
}

#[test]
fn a_firewalls_watch_guards_its_rules_in_the_order_they_were_installed() {
    let rules = rules("br-0123456789ab", "240.11.4.1", 41000, "abc");
    let firewall = HostFirewall {
        bridge: "br-0123456789ab".into(),
        rules: rules.iter().rev().cloned().collect(),
    };
    let watch = firewall.watch();
    assert_eq!(watch.bridge, "br-0123456789ab");
    assert_eq!(watch.items, installed());
    // Dropping it deletes nothing that is not there; without root it fails
    // quietly.
    std::mem::forget(firewall);
}
