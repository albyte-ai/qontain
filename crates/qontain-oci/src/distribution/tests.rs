use super::*;

#[test]
fn parses_bearer_challenge_parameters() {
    let params = parse_challenge(
        r#"realm="https://auth.example.com/token",service="registry.example.com",scope="repository:a/b:pull""#,
    );
    assert_eq!(
        params,
        vec![
            ("realm".into(), "https://auth.example.com/token".into()),
            ("service".into(), "registry.example.com".into()),
            ("scope".into(), "repository:a/b:pull".into()),
        ]
    );
}

#[test]
fn reads_docker_config_auths() {
    let config = r#"{"auths": {"https://index.docker.io/v1/": {"auth": "dXNlcjpwYXNz"},
                      "ghcr.io": {"auth": "Z2g6dG9rZW4="}}}"#;
    let hub = Credentials::from_docker_config(config, "registry-1.docker.io").unwrap();
    assert_eq!(
        (hub.username.as_str(), hub.password.as_str()),
        ("user", "pass")
    );
    let ghcr = Credentials::from_docker_config(config, "ghcr.io").unwrap();
    assert_eq!(
        (ghcr.username.as_str(), ghcr.password.as_str()),
        ("gh", "token")
    );
    assert!(Credentials::from_docker_config(config, "quay.io").is_none());
    assert_eq!(basic(&hub), "Basic dXNlcjpwYXNz");
}

fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |name| {
        vars.iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.to_string())
    }
}

#[test]
fn env_credentials_only_go_to_their_host() {
    let vars = [(USER_ENV, "u"), (PASSWORD_ENV, "p"), (HOST_ENV, "ghcr.io")];
    let found = Credentials::lookup_from("ghcr.io", env(&vars), None);
    assert_eq!(found.credentials.unwrap().username, "u");
    let other = Credentials::lookup_from("registry.evil.example", env(&vars), None);
    assert!(other.credentials.is_none() && other.note.is_none());

    let hub = [
        (USER_ENV, "u"),
        (PASSWORD_ENV, "p"),
        (HOST_ENV, "docker.io"),
    ];
    assert!(
        Credentials::lookup_from("registry-1.docker.io", env(&hub), None)
            .credentials
            .is_some()
    );

    let unscoped = [(USER_ENV, "u"), (PASSWORD_ENV, "p")];
    let lookup = Credentials::lookup_from("ghcr.io", env(&unscoped), None);
    assert!(lookup.credentials.is_none());
    assert!(lookup.note.unwrap().contains(HOST_ENV));
}

#[test]
fn credential_helpers_are_reported() {
    let config = r#"{"auths": {}, "credsStore": "desktop",
                     "credHelpers": {"123.dkr.ecr.us-east-1.amazonaws.com": "ecr-login"}}"#;
    let ecr = Credentials::lookup_from(
        "123.dkr.ecr.us-east-1.amazonaws.com",
        env(&[]),
        Some(config),
    );
    assert!(ecr.credentials.is_none());
    assert!(ecr.note.unwrap().contains("docker-credential-ecr-login"));
    let other = Credentials::lookup_from("ghcr.io", env(&[]), Some(config));
    assert!(other.note.unwrap().contains("docker-credential-desktop"));
}

#[test]
fn token_realms_must_be_https_unless_the_registry_is_local() {
    let http = Url::parse("http://auth.example.com/token").unwrap();
    let https = Url::parse("https://auth.example.com/token").unwrap();
    assert!(check_realm(&https, false).is_ok());
    assert!(check_realm(&http, true).is_ok());
    let err = check_realm(&http, false).unwrap_err();
    assert!(matches!(OciError::find(&err), Some(OciError::Auth(_))));
}

#[test]
fn statuses_map_to_error_kinds() {
    let kind = |code| {
        OciError::find(&status_error(StatusCode::from_u16(code).unwrap(), "x"))
            .unwrap()
            .clone()
    };
    assert!(matches!(kind(404), OciError::NotFound(_)));
    assert!(matches!(kind(401), OciError::Auth(_)));
    assert!(matches!(kind(429), OciError::Transport(_)));
    assert!(matches!(kind(503), OciError::Transport(_)));
    assert!(matches!(kind(400), OciError::Invalid(_)));
}
