use super::*;
use crate::spec::outbound::OutboundRule;

#[test]
fn subdomains_match_only_on_a_label_boundary() {
    let allow: Vec<String> = ["Anthropic.com.", "bad host"]
        .iter()
        .filter_map(|h| egress_host(h))
        .collect();
    assert_eq!(allow, ["anthropic.com"]);
    assert!(host_allowed(&allow, "anthropic.com"));
    assert!(host_allowed(&allow, "api.anthropic.com"));
    assert!(host_allowed(&allow, "a.b.anthropic.com"));
    assert!(!host_allowed(&allow, "evil-anthropic.com"));
    assert!(!host_allowed(&allow, "anthropic.com.evil.com"));
    assert!(!host_allowed(&allow, "com"));
    assert!(!host_allowed(&[], "anthropic.com"));
}

#[test]
fn hosts_are_validated_and_normalized() {
    assert_eq!(
        egress_host("API.Example.com.:443").unwrap(),
        "api.example.com:443"
    );
    for bad in ["", "a/b", "a..b", "-a.com", "a.com:0", "a.com:x", "a b"] {
        assert!(egress_host(bad).is_none(), "{bad:?}");
    }
}

fn list(hosts: &[&str]) -> Allowlist {
    let hosts: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
    Allowlist::new(&hosts, &[])
}

#[test]
fn plain_exact_and_wildcard_entries() {
    let allow = list(&[
        "Anthropic.com.",
        "=api.openai.com",
        "*.example.org",
        "bad host",
    ]);
    let ok = |h: &str| allow.check(h, "GET", "/") == Verdict::Allowed;
    assert!(ok("anthropic.com"));
    assert!(ok("api.anthropic.com"));
    assert!(!ok("evil-anthropic.com"));
    assert!(!ok("anthropic.com.evil.com"));
    assert!(ok("api.openai.com"));
    assert!(!ok("x.api.openai.com"));
    assert!(!ok("openai.com"));
    assert!(ok("a.example.org"));
    assert!(ok("a.b.example.org"));
    assert!(!ok("example.org"));
    assert!(!ok("anthropic.com:8443"), "a port must be listed");
    assert_eq!(
        list(&["=127.0.0.1:9"]).check("127.0.0.1:9", "GET", ""),
        Verdict::Allowed
    );
    for bad in ["=", "*.", "=*.a.com", "**.a.com", "*a.com", "a.com/x"] {
        assert!(AllowEntry::host(bad).is_err(), "{bad:?}");
    }
}

fn rule(yaml: &str) -> OutboundRule {
    serde_yaml::from_str(yaml).unwrap()
}

#[test]
fn rules_restrict_methods_and_whole_segment_paths() {
    let allow = Allowlist::new(
        &[],
        &[
            rule("{host: =api.github.com, methods: [get, HEAD], paths: [/repos/, /user]}"),
            rule("{host: =api.github.com, methods: [POST], paths: [/repos/o/r/issues]}"),
        ],
    );
    let check = |m: &str, p: &str| allow.check("api.github.com", m, p);
    assert_eq!(check("GET", "repos/o/r"), Verdict::Allowed);
    assert_eq!(check("GET", "/repos"), Verdict::Allowed);
    assert_eq!(check("head", "/user"), Verdict::Allowed);
    assert_eq!(check("GET", "/user/"), Verdict::Allowed);
    assert_eq!(check("GET", "/users"), Verdict::RequestNotAllowed);
    assert_eq!(check("GET", "/reposx"), Verdict::RequestNotAllowed);
    assert_eq!(check("DELETE", "/repos/o/r"), Verdict::RequestNotAllowed);
    assert_eq!(check("POST", "/repos/o/r/issues/1"), Verdict::Allowed);
    assert_eq!(check("POST", "/repos/o/r"), Verdict::RequestNotAllowed);
    for sneaky in [
        "/repos/../admin",
        "/repos/./x",
        "/repos//x",
        "/repos/%2e%2e/admin",
        "/repos\\..\\admin",
        "/repos/x%2F..",
    ] {
        assert_eq!(check("GET", sneaky), Verdict::RequestNotAllowed, "{sneaky}");
    }
    assert_eq!(
        allow.check("github.com", "GET", "/repos"),
        Verdict::HostNotAllowed
    );
    let root = Allowlist::new(&[], &[rule("{host: a.com, paths: [/]}")]);
    assert_eq!(root.check("a.com", "PUT", ""), Verdict::Allowed);
    assert_eq!(root.check("a.com", "PUT", "/x/y"), Verdict::Allowed);
}

#[test]
fn rules_are_validated() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    for (host, methods, paths, needle) in [
        ("a b", None, None, "not a host name"),
        ("a.com", Some(s(&[])), None, "methods is empty"),
        ("a.com", Some(s(&["G T"])), None, "not an HTTP method"),
        ("a.com", None, Some(s(&[])), "paths is empty"),
        ("a.com", None, Some(s(&["repos"])), "must start with /"),
        ("a.com", None, Some(s(&["/a/../b"])), "plain segments"),
        ("a.com", None, Some(s(&["/a//b"])), "plain segments"),
        ("a.com", None, Some(s(&["/a?x=1"])), "plain segments"),
        ("a.com", None, Some(s(&["/a%2f"])), "plain segments"),
    ] {
        let err = AllowEntry::rule(host, methods.as_deref(), paths.as_deref()).unwrap_err();
        assert!(err.contains(needle), "{err}");
    }
}

#[test]
fn tunnels_need_an_unrestricted_entry_on_the_port() {
    let allow = Allowlist::new(
        &["anthropic.com".into(), "=proxy.example:8443".into()],
        &[rule("{host: api.github.com, methods: [GET]}")],
    );
    assert!(allow.allows_connect("api.anthropic.com", 443));
    assert!(allow.allows_connect("API.Anthropic.com.", 443));
    assert!(!allow.allows_connect("api.anthropic.com", 80));
    assert!(allow.allows_connect("proxy.example", 8443));
    assert!(!allow.allows_connect("proxy.example", 443));
    assert!(!allow.allows_connect("x.proxy.example", 8443));
    assert!(
        !allow.allows_connect("api.github.com", 443),
        "a tunnel would hide the method"
    );
    assert!(!allow.allows_connect("api.anthropic.com:443", 443));
    assert!(!allow.allows_connect("evil.com", 443));
}
