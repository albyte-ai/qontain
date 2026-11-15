use super::*;
use crate::spec::outbound::OutboundRule;
use rstest::rstest;

fn label(len: usize) -> String {
    "a".repeat(len)
}

/// A name of `labels` labels of `len` characters each.
fn name_of(labels: usize, len: usize) -> String {
    vec![label(len); labels].join(".")
}

fn list(hosts: &[&str]) -> Allowlist {
    let hosts: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
    Allowlist::new(&hosts, &[])
}

fn rule(yaml: &str) -> OutboundRule {
    serde_yaml::from_str(yaml).unwrap()
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

#[rstest]
#[case("API.Example.com.:443", "api.example.com:443")]
#[case("Anthropic.com.", "anthropic.com")]
#[case("127.0.0.1:9", "127.0.0.1:9")]
#[case("a-b.example:1", "a-b.example:1")]
#[case("a.com:65535", "a.com:65535")]
fn an_egress_host_is_lowercased_without_its_trailing_dot(
    #[case] raw: &str,
    #[case] expected: &str,
) {
    assert_eq!(egress_host(raw).as_deref(), Some(expected));
}

#[test]
fn an_egress_host_may_use_the_longest_dns_label_and_name() {
    let longest_label = label(MAX_LABEL_LEN);
    assert_eq!(egress_host(&longest_label), Some(longest_label.clone()));
    // Three 63-character labels and one of 61, with the dots: 253.
    let longest_name = format!("{}.{}", name_of(3, MAX_LABEL_LEN), label(61));
    assert_eq!(longest_name.len(), MAX_NAME_LEN);
    assert_eq!(egress_host(&longest_name), Some(longest_name.clone()));
}

#[rstest]
#[case::empty("")]
#[case::only_a_dot(".")]
#[case::slash("a/b")]
#[case::hash("a#b.com")]
#[case::percent("a%2fb.com")]
#[case::backslash("a\\b.com")]
#[case::empty_label("a..b")]
#[case::leading_hyphen("-a.com")]
#[case::trailing_hyphen("a-.com")]
#[case::space("a b")]
#[case::port_zero("a.com:0")]
#[case::port_not_a_number("a.com:x")]
#[case::port_empty("a.com:")]
#[case::port_too_large("a.com:65536")]
#[case::label_too_long(&label(MAX_LABEL_LEN + 1))]
#[case::name_too_long(&format!("{}.{}", name_of(3, MAX_LABEL_LEN), label(62)))]
fn an_egress_host_that_is_not_a_dns_name_or_ipv4_is_refused(#[case] raw: &str) {
    assert_eq!(egress_host(raw), None);
}

#[rstest]
#[case("anthropic.com", true)]
#[case("api.anthropic.com", true)]
#[case("a.b.anthropic.com", true)]
#[case("evil-anthropic.com", false)]
#[case("anthropic.com.evil.com", false)]
#[case("com", false)]
fn a_plain_host_list_matches_subdomains_only_on_a_label_boundary(
    #[case] host: &str,
    #[case] allowed: bool,
) {
    let allow = strings(&["anthropic.com"]);
    assert_eq!(host_allowed(&allow, host), allowed);
}

#[test]
fn an_empty_host_list_allows_nothing() {
    assert!(!host_allowed(&[], "anthropic.com"));
}

#[rstest]
#[case::host_itself("anthropic.com", Verdict::Allowed)]
#[case::subdomain("api.anthropic.com", Verdict::Allowed)]
#[case::not_on_a_label_boundary("evil-anthropic.com", Verdict::HostNotAllowed)]
#[case::suffix_of_another_name("anthropic.com.evil.com", Verdict::HostNotAllowed)]
#[case::unlisted_port("anthropic.com:8443", Verdict::HostNotAllowed)]
#[case::exact_host("api.openai.com", Verdict::Allowed)]
#[case::subdomain_of_an_exact_host("x.api.openai.com", Verdict::HostNotAllowed)]
#[case::parent_of_an_exact_host("openai.com", Verdict::HostNotAllowed)]
#[case::wildcard_subdomain("a.example.org", Verdict::Allowed)]
#[case::wildcard_deep_subdomain("a.b.example.org", Verdict::Allowed)]
#[case::wildcard_base("example.org", Verdict::HostNotAllowed)]
#[case::listed_port("proxy.example:8443", Verdict::Allowed)]
#[case::default_port_of_a_ported_entry("proxy.example", Verdict::HostNotAllowed)]
fn plain_exact_and_wildcard_entries_cover_their_hosts(
    #[case] host: &str,
    #[case] verdict: Verdict,
) {
    let allow = list(&[
        "Anthropic.com.",
        "=api.openai.com",
        "*.example.org",
        "proxy.example:8443",
        "bad host",
    ]);
    assert_eq!(allow.check(host, "GET", "/"), verdict);
}

#[test]
fn an_exact_ip_entry_allows_a_request_without_a_path() {
    assert_eq!(
        list(&["=127.0.0.1:9"]).check("127.0.0.1:9", "GET", ""),
        Verdict::Allowed
    );
}

#[rstest]
#[case("=")]
#[case("*.")]
#[case("=*.a.com")]
#[case("**.a.com")]
#[case("*a.com")]
#[case("a.com/x")]
#[case("bad host")]
fn an_entry_that_is_not_a_host_pattern_is_refused(#[case] entry: &str) {
    let err = AllowEntry::host(entry).unwrap_err();
    assert!(err.contains("not a host name"), "{err}");
    assert!(err.contains(&format!("{entry:?}")), "{err}");
}

#[test]
fn an_invalid_entry_in_an_allowlist_matches_nothing() {
    let allow = Allowlist::new(
        &strings(&["bad host"]),
        &[rule("{host: a.com, methods: []}")],
    );
    assert_eq!(allow, Allowlist::default());
    assert_eq!(allow.check("a.com", "GET", "/"), Verdict::HostNotAllowed);
}

#[rstest]
#[case(" =API.a.com ", "api.a.com", HostScope::Exact)]
#[case("*.a.com:8443", "a.com", HostScope::Subdomains)]
#[case("a.com", "a.com", HostScope::HostAndSubdomains)]
fn a_host_pattern_keeps_its_name_without_scope_marker_or_port(
    #[case] entry: &str,
    #[case] name: &str,
    #[case] scope: HostScope,
) {
    let entry = AllowEntry::host(entry).unwrap();
    let pattern = entry.host_pattern();
    assert_eq!(pattern.name(), name);
    assert_eq!(pattern.scope(), scope);
}

#[rstest]
#[case::plain_host("{host: a.com}", false)]
#[case::methods("{host: a.com, methods: [GET]}", true)]
#[case::paths("{host: a.com, paths: [/x]}", true)]
#[case::both("{host: a.com, methods: [GET], paths: [/x]}", true)]
fn an_entry_is_restricted_when_it_names_methods_or_paths(
    #[case] yaml: &str,
    #[case] restricted: bool,
) {
    assert_eq!(rule(yaml).compile().unwrap().is_restricted(), restricted);
}

#[rstest]
#[case::listed_method_and_segment("GET", "repos/o/r", Verdict::Allowed)]
#[case::prefix_itself("GET", "/repos", Verdict::Allowed)]
#[case::method_in_any_case("head", "/user", Verdict::Allowed)]
#[case::trailing_slash("GET", "/user/", Verdict::Allowed)]
#[case::longer_segment("GET", "/users", Verdict::RequestNotAllowed)]
#[case::partial_segment("GET", "/reposx", Verdict::RequestNotAllowed)]
#[case::unlisted_method("DELETE", "/repos/o/r", Verdict::RequestNotAllowed)]
#[case::second_rule("POST", "/repos/o/r/issues/1", Verdict::Allowed)]
#[case::second_rule_other_path("POST", "/repos/o/r", Verdict::RequestNotAllowed)]
#[case::dot_dot("GET", "/repos/../admin", Verdict::RequestNotAllowed)]
#[case::dot("GET", "/repos/./x", Verdict::RequestNotAllowed)]
#[case::empty_segment("GET", "/repos//x", Verdict::RequestNotAllowed)]
#[case::encoded_dot_dot("GET", "/repos/%2e%2e/admin", Verdict::RequestNotAllowed)]
#[case::backslash("GET", "/repos\\..\\admin", Verdict::RequestNotAllowed)]
#[case::encoded_slash("GET", "/repos/x%2F..", Verdict::RequestNotAllowed)]
fn rules_restrict_methods_and_whole_segment_paths(
    #[case] method: &str,
    #[case] path: &str,
    #[case] verdict: Verdict,
) {
    let allow = Allowlist::new(
        &[],
        &[
            rule("{host: =api.github.com, methods: [get, HEAD], paths: [/repos/, /user]}"),
            rule("{host: =api.github.com, methods: [POST], paths: [/repos/o/r/issues]}"),
        ],
    );
    assert_eq!(allow.check("api.github.com", method, path), verdict);
}

#[test]
fn a_rule_for_another_host_says_the_host_is_not_allowed() {
    let allow = Allowlist::new(&[], &[rule("{host: =api.github.com, methods: [GET]}")]);
    assert_eq!(
        allow.check("github.com", "GET", "/repos"),
        Verdict::HostNotAllowed
    );
}

#[rstest]
#[case("PUT", "")]
#[case("PUT", "/x/y")]
fn a_root_path_rule_allows_every_path(#[case] method: &str, #[case] path: &str) {
    let root = Allowlist::new(&[], &[rule("{host: a.com, paths: [/]}")]);
    assert_eq!(root.check("a.com", method, path), Verdict::Allowed);
}

#[rstest]
#[case::bad_host("a b", None, None, "not a host name")]
#[case::no_methods("a.com", Some(&[][..]), None, "methods is empty")]
#[case::blank_method("a.com", Some(&["  "][..]), None, "not an HTTP method")]
#[case::method_with_space("a.com", Some(&["G T"][..]), None, "not an HTTP method")]
#[case::no_paths("a.com", None, Some(&[][..]), "paths is empty")]
#[case::relative_path("a.com", None, Some(&["repos"][..]), "must start with /")]
#[case::dot_dot("a.com", None, Some(&["/a/../b"][..]), "plain segments")]
#[case::empty_segment("a.com", None, Some(&["/a//b"][..]), "plain segments")]
#[case::query("a.com", None, Some(&["/a?x=1"][..]), "plain segments")]
#[case::fragment("a.com", None, Some(&["/a#x"][..]), "plain segments")]
#[case::percent("a.com", None, Some(&["/a%2f"][..]), "plain segments")]
fn an_invalid_rule_is_refused_with_the_reason(
    #[case] host: &str,
    #[case] methods: Option<&[&str]>,
    #[case] paths: Option<&[&str]>,
    #[case] reason: &str,
) {
    let methods = methods.map(strings);
    let paths = paths.map(strings);
    let err = AllowEntry::rule(host, methods.as_deref(), paths.as_deref()).unwrap_err();
    assert!(err.contains(reason), "{err}");
    assert!(err.contains(host), "the error names the entry: {err}");
}

#[test]
fn a_host_with_a_refusing_and_an_allowing_rule_is_allowed() {
    let allow = Allowlist::new(
        &[],
        &[
            rule("{host: a.com, methods: [POST]}"),
            rule("{host: a.com, methods: [GET]}"),
        ],
    );
    assert_eq!(allow.check("a.com", "GET", "/"), Verdict::Allowed);
    assert_eq!(allow.check("a.com", "PUT", "/"), Verdict::RequestNotAllowed);
}

#[rstest]
#[case::subdomain_on_the_default_port("api.anthropic.com", 443, true)]
#[case::host_is_normalized("API.Anthropic.com.", 443, true)]
#[case::other_port("api.anthropic.com", 80, false)]
#[case::listed_port("proxy.example", 8443, true)]
#[case::default_port_of_a_ported_entry("proxy.example", 443, false)]
#[case::subdomain_of_an_exact_entry("x.proxy.example", 8443, false)]
#[case::restricted_entry_hides_the_method("api.github.com", 443, false)]
#[case::host_with_a_port("api.anthropic.com:443", 443, false)]
#[case::not_a_host_name("bad host", 443, false)]
#[case::unlisted("evil.com", 443, false)]
fn a_tunnel_needs_an_unrestricted_entry_on_its_port(
    #[case] host: &str,
    #[case] port: u16,
    #[case] allowed: bool,
) {
    let allow = Allowlist::new(
        &strings(&["anthropic.com", "=proxy.example:8443"]),
        &[rule("{host: api.github.com, methods: [GET]}")],
    );
    assert_eq!(allow.allows_connect(host, port), allowed);
}
