use qontain::network::firewall::{AgentFirewall, Direction};
use qontain::spec::agent::{NetworkPermissions, Permissions};

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .try_init();
}

fn make_permissions(outbound: Vec<&str>, deny_all: bool) -> Permissions {
    Permissions {
        network: NetworkPermissions {
            outbound: outbound.into_iter().map(String::from).collect(),
            direct: Vec::new(),
            deny_all_except_ports: deny_all,
        },
        ..Default::default()
    }
}

#[test]
fn deny_all_blocks_unknown_destination() {
    let perms = make_permissions(vec!["api.anthropic.com"], true);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    let allowed = fw.check(&Direction::Outbound, Some("evil.com"), None);
    assert!(!allowed, "Should deny traffic to unlisted destination");
}

#[test]
fn deny_all_allows_listed_destination() {
    let perms = make_permissions(vec!["api.anthropic.com"], true);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    let allowed = fw.check(&Direction::Outbound, Some("api.anthropic.com"), None);
    assert!(
        allowed,
        "Should allow traffic to explicitly listed destination"
    );
}

#[test]
fn deny_all_blocks_when_no_destination_provided() {
    let perms = make_permissions(vec!["api.anthropic.com"], true);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    let allowed = fw.check(&Direction::Outbound, None, None);
    assert!(!allowed, "Should deny when destination is not specified");
}

#[test]
fn multiple_allowed_destinations() {
    let perms = make_permissions(
        vec![
            "api.anthropic.com",
            "api.openai.com",
            "storage.googleapis.com",
        ],
        true,
    );
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    assert!(fw.check(&Direction::Outbound, Some("api.anthropic.com"), None));
    assert!(fw.check(&Direction::Outbound, Some("api.openai.com"), None));
    assert!(fw.check(&Direction::Outbound, Some("storage.googleapis.com"), None));
    assert!(!fw.check(&Direction::Outbound, Some("malware.com"), None));
}

#[test]
fn no_deny_all_still_denies_by_default() {
    // Even without deny_all_except_ports, default behavior is deny (no rules match)
    let perms = make_permissions(vec![], false);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    let allowed = fw.check(&Direction::Outbound, Some("anything.com"), None);
    assert!(!allowed, "Default should deny when no rules match");
}

#[test]
fn inbound_not_affected_by_outbound_rules() {
    let perms = make_permissions(vec!["api.anthropic.com"], true);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    // Outbound rules should not match inbound traffic
    let allowed = fw.check(&Direction::Inbound, Some("api.anthropic.com"), None);
    assert!(!allowed, "Outbound allow rules should not apply to inbound");
}

#[test]
fn subdomain_matching_works() {
    let perms = make_permissions(vec!["anthropic.com"], true);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    // "api.anthropic.com" is a subdomain of "anthropic.com" (dot boundary)
    assert!(fw.check(&Direction::Outbound, Some("api.anthropic.com"), None));
    // Exact match also works
    assert!(fw.check(&Direction::Outbound, Some("anthropic.com"), None));
    // But "evil-anthropic.com" is NOT a subdomain — no dot boundary
    assert!(!fw.check(&Direction::Outbound, Some("evil-anthropic.com"), None));
}

#[test]
fn suffix_matching_requires_dot_boundary() {
    let perms = make_permissions(vec!["pic.com"], true);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    // "api.anthropic.com" ends with "pic.com" but NOT at a dot boundary
    // This must be DENIED to prevent domain spoofing (e.g., evil-anthropic.com matching anthropic.com)
    let allowed = fw.check(&Direction::Outbound, Some("api.anthropic.com"), None);
    assert!(
        !allowed,
        "Partial suffix without dot boundary must be denied"
    );

    // But "sub.pic.com" should match because it ends with ".pic.com"
    let allowed = fw.check(&Direction::Outbound, Some("sub.pic.com"), None);
    assert!(allowed, "Proper subdomain should match");
}

#[test]
fn empty_outbound_with_deny_all_blocks_everything() {
    let perms = make_permissions(vec![], true);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    assert!(!fw.check(&Direction::Outbound, Some("google.com"), None));
    assert!(!fw.check(&Direction::Outbound, Some("localhost"), None));
    assert!(!fw.check(&Direction::Outbound, None, None));
}

#[test]
fn rule_count_matches_expectations() {
    let perms = make_permissions(vec!["a.com", "b.com", "c.com"], true);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    // 3 allow rules + 1 deny-all = 4 rules
    assert_eq!(fw.rules().len(), 4);
}

#[test]
fn rule_count_without_deny_all() {
    let perms = make_permissions(vec!["a.com", "b.com"], false);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);

    // 2 allow rules, no deny-all
    assert_eq!(fw.rules().len(), 2);
}

#[test]
fn port_specific_rule_allows_matching_port() {
    use qontain::network::firewall::{Action, FirewallRule};

    let fw = AgentFirewall::with_rules(
        "agent-1",
        vec![
            FirewallRule {
                direction: Direction::Outbound,
                action: Action::Allow,
                port: Some(443),
                destination: None,
                protocol: "tcp".into(),
            },
            FirewallRule {
                direction: Direction::Outbound,
                action: Action::Deny,
                port: None,
                destination: None,
                protocol: "all".into(),
            },
        ],
    );

    // Port 443 is explicitly allowed
    assert!(fw.check(&Direction::Outbound, Some("anything.com"), Some(443)));
    // Port 80 hits the deny-all (port rule doesn't match)
    assert!(!fw.check(&Direction::Outbound, Some("anything.com"), Some(80)));
    // No port specified — port rule requires port so doesn't match, deny-all catches it
    assert!(!fw.check(&Direction::Outbound, Some("anything.com"), None));
}

#[test]
fn port_rule_rejects_when_no_port_in_request() {
    use qontain::network::firewall::{Action, FirewallRule};

    let fw = AgentFirewall::with_rules(
        "agent-1",
        vec![FirewallRule {
            direction: Direction::Outbound,
            action: Action::Allow,
            port: Some(8080),
            destination: None,
            protocol: "tcp".into(),
        }],
    );

    // Rule has port=Some(8080), request has port=None — should not match
    assert!(!fw.check(&Direction::Outbound, Some("x.com"), None));
    // Correct port matches
    assert!(fw.check(&Direction::Outbound, Some("x.com"), Some(8080)));
    // Wrong port doesn't match, no fallback rule, default deny
    assert!(!fw.check(&Direction::Outbound, Some("x.com"), Some(9090)));
}

#[test]
fn apply_succeeds() {
    init_tracing();
    let perms = make_permissions(vec!["api.example.com"], true);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);
    assert!(fw.apply().is_ok());
}

#[test]
fn apply_with_no_rules() {
    let perms = make_permissions(vec![], false);
    let fw = AgentFirewall::from_permissions("agent-1", &perms);
    assert!(fw.apply().is_ok());
}
