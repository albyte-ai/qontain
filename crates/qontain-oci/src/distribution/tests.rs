use super::*;
use rstest::rstest;

fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |name| {
        vars.iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.to_string())
    }
}

fn user_pass(credentials: Option<Credentials>) -> Option<(String, String)> {
    credentials.map(|c| (c.username, c.password))
}

#[rstest]
#[case::quoted(
    r#"realm="https://auth.example.com/token",service="registry.example.com",scope="repository:a/b:pull""#,
    &[("realm", "https://auth.example.com/token"), ("service", "registry.example.com"), ("scope", "repository:a/b:pull")][..]
)]
#[case::unquoted("realm=https://a/t,service=s", &[("realm", "https://a/t"), ("service", "s")][..])]
#[case::spaces_after_commas(r#"realm="r", service="s""#, &[("realm", "r"), ("service", "s")][..])]
#[case::unterminated_quote(r#"realm="r"#, &[("realm", "r")][..])]
#[case::empty("", &[][..])]
fn challenge_parameters_are_parsed(#[case] params: &str, #[case] expected: &[(&str, &str)]) {
    let parsed = parse_challenge(params);
    let parsed: Vec<(&str, &str)> = parsed
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(parsed, expected);
}

const DOCKER_CONFIG_AUTHS: &str = r#"{"auths": {
    "https://index.docker.io/v1/": {"auth": "dXNlcjpwYXNz"},
    "ghcr.io": {"auth": "Z2g6dG9rZW4="},
    "http://local:5000/v2/": {"auth": "bG9jYWw6cA=="},
    "no-auth.example": {"email": "x"},
    "not-base64.example": {"auth": "!!"},
    "no-colon.example": {"auth": "bm9jb2xvbg=="},
    "auth-not-a-string.example": {"auth": 1}
}}"#;

#[rstest]
#[case::hub_by_index_url("registry-1.docker.io", Some(("user", "pass")))]
#[case::hub_alias("docker.io", Some(("user", "pass")))]
#[case::plain_host("ghcr.io", Some(("gh", "token")))]
#[case::http_url_key("local:5000", Some(("local", "p")))]
#[case::absent("quay.io", None)]
#[case::entry_without_auth("no-auth.example", None)]
#[case::auth_not_base64("not-base64.example", None)]
#[case::auth_without_colon("no-colon.example", None)]
#[case::auth_not_a_string("auth-not-a-string.example", None)]
fn docker_config_auths_are_found_by_registry(
    #[case] registry: &str,
    #[case] expected: Option<(&str, &str)>,
) {
    let found = user_pass(Credentials::from_docker_config(
        DOCKER_CONFIG_AUTHS,
        registry,
    ));
    assert_eq!(found, expected.map(|(u, p)| (u.into(), p.into())));
}

#[rstest]
#[case::not_json("{")]
#[case::no_auths("{}")]
#[case::auths_not_an_object(r#"{"auths": []}"#)]
fn docker_configs_without_auths_have_no_credentials(#[case] config: &str) {
    assert!(Credentials::from_docker_config(config, "ghcr.io").is_none());
}

#[rstest]
#[case::matching_host("ghcr.io", &[(USER_ENV, "u"), (PASSWORD_ENV, "p"), (HOST_ENV, "ghcr.io")][..], Some("u"), None)]
#[case::hub_alias("registry-1.docker.io", &[(USER_ENV, "u"), (PASSWORD_ENV, "p"), (HOST_ENV, "docker.io")][..], Some("u"), None)]
#[case::other_host("registry.evil.example", &[(USER_ENV, "u"), (PASSWORD_ENV, "p"), (HOST_ENV, "ghcr.io")][..], None, None)]
#[case::no_host("ghcr.io", &[(USER_ENV, "u"), (PASSWORD_ENV, "p")][..], None, Some(HOST_ENV))]
#[case::no_password("ghcr.io", &[(USER_ENV, "u"), (HOST_ENV, "ghcr.io")][..], None, None)]
fn environment_credentials_only_go_to_the_named_host(
    #[case] registry: &str,
    #[case] vars: &[(&str, &str)],
    #[case] user: Option<&str>,
    #[case] note_mentions: Option<&str>,
) {
    let lookup = Credentials::lookup_from(registry, env(vars), None);
    assert_eq!(lookup.credentials.map(|c| c.username).as_deref(), user);
    match note_mentions {
        Some(text) => assert!(lookup.note.unwrap().contains(text)),
        None => assert_eq!(lookup.note, None),
    }
}

#[test]
fn the_docker_config_is_used_when_the_environment_names_another_host() {
    let vars = [(USER_ENV, "u"), (PASSWORD_ENV, "p"), (HOST_ENV, "quay.io")];
    let lookup = Credentials::lookup_from("ghcr.io", env(&vars), Some(DOCKER_CONFIG_AUTHS));
    assert_eq!(
        user_pass(lookup.credentials),
        Some(("gh".into(), "token".into()))
    );
    assert_eq!(lookup.note, None);
}

#[rstest]
#[case::per_registry_helper("123.dkr.ecr.us-east-1.amazonaws.com", "docker-credential-ecr-login")]
#[case::default_store("ghcr.io", "docker-credential-desktop")]
fn credential_helpers_that_are_not_run_are_reported(#[case] registry: &str, #[case] helper: &str) {
    let config = r#"{"auths": {}, "credsStore": "desktop",
                     "credHelpers": {"123.dkr.ecr.us-east-1.amazonaws.com": "ecr-login"}}"#;
    let lookup = Credentials::lookup_from(registry, env(&[]), Some(config));
    assert!(lookup.credentials.is_none());
    assert!(lookup.note.unwrap().contains(helper));
}

#[test]
fn a_docker_config_without_helpers_adds_no_note() {
    let lookup = Credentials::lookup_from("ghcr.io", env(&[]), Some(r#"{"auths": {}}"#));
    assert!(lookup.credentials.is_none() && lookup.note.is_none());
    assert!(docker_helper_note("{", "ghcr.io").is_none());
}

#[test]
fn the_missing_host_note_wins_over_a_helper_note() {
    let vars = [(USER_ENV, "u"), (PASSWORD_ENV, "p")];
    let lookup =
        Credentials::lookup_from("ghcr.io", env(&vars), Some(r#"{"credsStore": "desktop"}"#));
    assert!(lookup.note.unwrap().contains(HOST_ENV));
}

#[test]
fn credentials_never_print_their_password() {
    let credentials = Credentials {
        username: "user".into(),
        password: "hunter2".into(),
    };
    assert_eq!(
        format!("{credentials:?}"),
        r#"Credentials { username: "user", .. }"#
    );
    assert_eq!(basic(&credentials), "Basic dXNlcjpodW50ZXIy");
}

#[rstest]
#[case::https_anywhere("https://auth.example.com/token", false, true)]
#[case::http_both_local("http://127.0.0.1:5000/token", true, true)]
#[case::http_localhost("http://localhost/token", true, true)]
#[case::http_remote_realm_for_a_local_registry("http://auth.example.com/token", true, false)]
#[case::http_local_realm_for_a_remote_registry("http://127.0.0.1/token", false, false)]
#[case::other_scheme("ftp://auth.example.com/token", true, false)]
fn credentials_go_to_a_plain_http_realm_only_on_this_machine(
    #[case] realm: &str,
    #[case] registry_is_loopback: bool,
    #[case] allowed: bool,
) {
    let result = check_realm(&Url::parse(realm).unwrap(), registry_is_loopback);
    match allowed {
        true => assert!(result.is_ok()),
        false => assert!(matches!(
            OciError::find(&result.unwrap_err()),
            Some(OciError::Auth(_))
        )),
    }
}

#[rstest]
#[case::unauthorized(401, OciError::Auth(String::new()))]
#[case::forbidden(403, OciError::Auth(String::new()))]
#[case::not_found(404, OciError::NotFound(String::new()))]
#[case::request_timeout(408, OciError::Transport(String::new()))]
#[case::rate_limited(429, OciError::Transport(String::new()))]
#[case::server_error(500, OciError::Transport(String::new()))]
#[case::unavailable(503, OciError::Transport(String::new()))]
#[case::bad_request(400, OciError::Invalid(String::new()))]
#[case::redirect(302, OciError::Invalid(String::new()))]
fn statuses_map_to_error_kinds(#[case] code: u16, #[case] expected: OciError) {
    let err = status_error(StatusCode::from_u16(code).unwrap(), "fetching x");
    let kind = OciError::find(&err).unwrap();
    assert_eq!(
        std::mem::discriminant(kind),
        std::mem::discriminant(&expected)
    );
    assert!(
        err.to_string()
            .starts_with(&format!("fetching x failed (HTTP {code}")),
        "{err}"
    );
}

#[rstest]
#[case::same("https://r.io/v2/x", "https://r.io/v2/y", true)]
#[case::default_port("https://r.io:443/v2", "https://r.io/v2", true)]
#[case::other_host("https://cdn.r.io/blob", "https://r.io/v2", false)]
#[case::other_port("https://r.io:444/v2", "https://r.io/v2", false)]
#[case::other_scheme("http://r.io/v2", "https://r.io/v2", false)]
fn only_the_registrys_own_origin_gets_its_authorization(
    #[case] url: &str,
    #[case] origin: &str,
    #[case] same: bool,
) {
    assert_eq!(
        same_origin(&Url::parse(url).unwrap(), &Url::parse(origin).unwrap()),
        same
    );
}

#[rstest]
#[case::https_url("https://ghcr.io/v2/", "ghcr.io")]
#[case::http_url_with_port("http://local:5000/x", "local:5000")]
#[case::index_url("https://index.docker.io/v1/", "registry-1.docker.io")]
#[case::bare("quay.io", "quay.io")]
fn docker_config_keys_name_a_registry(#[case] key: &str, #[case] host: &str) {
    assert_eq!(config_key_host(key), host);
}

#[test]
fn a_client_asks_for_pull_or_pull_and_push_on_its_repository() {
    let reference = ImageReference::parse("ghcr.io/team/agent:1").unwrap();
    let pull = RegistryClient::new(reference.clone(), None, false);
    let push = RegistryClient::new(reference, None, true);
    assert_eq!(pull.scope, "repository:team/agent:pull");
    assert_eq!(push.scope, "repository:team/agent:pull,push");
    assert_eq!(pull.reference().canonical(), "ghcr.io/team/agent:1");
}
