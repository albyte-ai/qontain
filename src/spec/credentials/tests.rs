use super::*;

fn credential(yaml: &str) -> CredentialSpec {
    serde_yaml::from_str(yaml).unwrap()
}

fn map(yaml: &str) -> CredentialMap {
    serde_yaml::from_str(yaml).unwrap()
}

#[test]
fn sigv4_credentials_are_validated_and_resolved_from_the_environment() {
    let host = "bedrock-runtime.us-east-1.amazonaws.com";
    credential("{sigv4: {service: bedrock}}")
        .validate(host)
        .unwrap();
    for (yaml, on, needle) in [
        (
            "{sigv4: {service: bedrock}}",
            "proxy.example",
            "needs a region",
        ),
        ("{sigv4: {service: Bedrock}}", host, "signing name"),
        (
            "{sigv4: {service: bedrock, region: \"us east\"}}",
            host,
            "not a region",
        ),
        (
            "{header: x, sigv4: {service: bedrock}}",
            host,
            "takes no header",
        ),
        (
            "{sigv4: {service: bedrock, from_env: {access_key_id: \"\"}}}",
            host,
            "not a variable name",
        ),
        ("{from_env: K}", host, "set header"),
    ] {
        let err = credential(yaml).validate(on).unwrap_err().to_string();
        assert!(err.contains(needle), "{yaml}: {err}");
    }
    let typo = serde_yaml::from_str::<CredentialSpec>("{sigv4: {service: s, regin: x}}");
    assert!(typo.unwrap_err().to_string().contains("regin"));

    let (id, secret, token) = (
        "QONTAIN_TEST_SIGV4_ID",
        "QONTAIN_TEST_SIGV4_SECRET",
        "QONTAIN_TEST_SIGV4_TOKEN",
    );
    // SAFETY: the variable names are unique to this test.
    unsafe {
        std::env::set_var(id, "AKIDTEST");
        std::env::set_var(secret, "secret-value-1");
    }
    let spec = format!(
        "{host}: {{sigv4: {{service: bedrock, from_env: {{access_key_id: {id}, secret_access_key: {secret}, session_token: {token}}}}}}}"
    );
    let err = resolve_credentials(&map(&spec)).unwrap_err().to_string();
    assert!(err.contains(token) && err.contains("not set"), "{err}");
    // SAFETY: as above.
    unsafe { std::env::set_var(token, "token-value-1") };
    let resolved = resolve_credentials(&map(&spec)).unwrap();
    let aws = resolved[0].sigv4.as_ref().unwrap();
    assert_eq!(
        (aws.region.as_str(), aws.service.as_str()),
        ("us-east-1", "bedrock")
    );
    assert_eq!(aws.session_token.as_deref(), Some("token-value-1"));
    let shown = format!("{resolved:?}{aws:?}");
    assert!(!shown.contains("secret-value-1") && !shown.contains("token-value-1"));
    assert_eq!(
        credential_env_conflicts(&map(&spec), [secret, "MODE"]),
        [secret]
    );
    assert_eq!(
        credential_env_conflicts(
            &map(&format!("{host}: {{sigv4: {{service: bedrock}}}}")),
            ["AWS_SECRET_ACCESS_KEY"]
        ),
        ["AWS_SECRET_ACCESS_KEY"]
    );
}

#[test]
fn credentials_must_name_one_source_and_a_usable_header() {
    let ok = credential("{header: x-api-key, from_env: K}");
    ok.validate("h").unwrap();
    for (yaml, needle) in [
        ("{header: x-api-key}", "set from_env or from_file"),
        (
            "{header: x-api-key, from_env: K, from_file: /f}",
            "not both",
        ),
        (
            "{header: \"bad header\", from_env: K}",
            "not a valid header name",
        ),
        ("{header: Host, from_env: K}", "cannot carry"),
        ("{header: x-qontain-token, from_env: K}", "cannot carry"),
        (
            "{header: authorization, scheme: \"Bear er\", from_env: K}",
            "single word",
        ),
        ("{header: x, from_env: \"\"}", "not a variable name"),
        ("{header: x, from_file: \" \"}", "from_file is empty"),
    ] {
        let err = credential(yaml).validate("h").unwrap_err().to_string();
        assert!(err.contains(needle), "{yaml}: {err}");
    }
    let unknown = serde_yaml::from_str::<CredentialSpec>("{header: x, from_env: K, value: s}");
    assert!(unknown.unwrap_err().to_string().contains("value"));
}

#[test]
fn credential_hosts_must_be_allowlisted_once_without_a_port() {
    let outbound: Vec<OutboundEntry> = vec!["anthropic.com".into()];
    validate_credentials(
        &map("api.anthropic.com: {header: x-api-key, from_env: K}"),
        &outbound,
    )
    .unwrap();
    for (yaml, needle) in [
        (
            "api.openai.com: {header: x, from_env: K}",
            "not in the outbound allowlist",
        ),
        (
            "\"api.anthropic.com:443\": {header: x, from_env: K}",
            "must not have a port",
        ),
        ("\"a b\": {header: x, from_env: K}", "not a valid host name"),
        (
            "API.anthropic.com: {header: x, from_env: K}\napi.anthropic.com: {header: x, from_env: K}",
            "declared twice",
        ),
    ] {
        let err = validate_credentials(&map(yaml), &outbound)
            .unwrap_err()
            .to_string();
        assert!(err.contains(needle), "{yaml}: {err}");
    }
}

#[test]
fn secrets_resolve_from_the_environment_or_a_file_and_never_appear_in_errors() {
    let var = "QONTAIN_TEST_CREDENTIAL_RESOLVE";
    // SAFETY: the variable name is unique to this test.
    unsafe { std::env::set_var(var, "  sk-from-env\n") };
    let c = credential(&format!(
        "{{header: authorization, scheme: Bearer, from_env: {var}}}"
    ));
    assert_eq!(c.resolve("h").unwrap(), "Bearer sk-from-env");

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    std::fs::write(&file, "sk-from-file\n").unwrap();
    let c = credential(&format!(
        "{{header: x-api-key, from_file: {}}}",
        file.display()
    ));
    assert_eq!(c.resolve("h").unwrap(), "sk-from-file");

    let missing = credential("{header: x, from_env: QONTAIN_TEST_CREDENTIAL_UNSET}");
    let err = missing.resolve("api.example.com").unwrap_err().to_string();
    assert!(
        err.contains("QONTAIN_TEST_CREDENTIAL_UNSET is not set"),
        "{err}"
    );
    assert!(err.contains("api.example.com"), "{err}");

    let bad = "QONTAIN_TEST_CREDENTIAL_BAD";
    // SAFETY: as above.
    unsafe { std::env::set_var(bad, "sk-secret-line\nnext") };
    let err = credential(&format!("{{header: x, from_env: {bad}}}"))
        .resolve("h")
        .unwrap_err()
        .to_string();
    assert!(err.contains("cannot carry"), "{err}");
    assert!(!err.contains("sk-secret-line"), "{err}");

    let empty = dir.path().join("empty");
    std::fs::write(&empty, "\n").unwrap();
    let err = credential(&format!("{{header: x, from_file: {}}}", empty.display()))
        .resolve("h")
        .unwrap_err()
        .to_string();
    assert!(err.contains("is empty"), "{err}");
    let err = credential("{header: x, from_file: /nonexistent/qontain-key}")
        .resolve("h")
        .unwrap_err()
        .to_string();
    assert!(err.contains("cannot read from_file"), "{err}");

    let resolved = resolve_credentials(&map(&format!(
        "API.Example.com: {{header: X-Key, from_env: {var}}}"
    )))
    .unwrap();
    assert_eq!(resolved[0].host, "api.example.com");
    assert_eq!(resolved[0].header, "x-key");
    assert!(!format!("{resolved:?}").contains("sk-from-env"));
}

#[test]
fn env_conflicts_name_variables_that_are_credential_sources() {
    let credentials =
        map("h: {header: x, from_env: ANTHROPIC_API_KEY}\ng: {header: y, from_file: /f}");
    assert_eq!(
        credential_env_conflicts(
            &credentials,
            ["MODE", "ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY"]
        ),
        ["ANTHROPIC_API_KEY"]
    );
    assert!(credential_env_conflicts(&credentials, ["MODE"]).is_empty());
}

#[test]
fn unmetered_entries_are_host_and_prefix() {
    assert_eq!(
        split_unmetered("API.anthropic.com/v1/messages/batches").unwrap(),
        ("api.anthropic.com".into(), "v1/messages/batches".into())
    );
    assert_eq!(
        split_unmetered("https://api.openai.com//v1/batches").unwrap(),
        ("api.openai.com".into(), "v1/batches".into())
    );
    assert_eq!(split_unmetered("api.openai.com").unwrap().1, "");
    assert!(split_unmetered("bad host/x").is_none());
    let outbound: Vec<OutboundEntry> = vec!["api.openai.com".into()];
    validate_unmetered(&["api.openai.com/v1/batches".into()], Some(&outbound)).unwrap();
    assert!(validate_unmetered(&["api.anthropic.com/v1".into()], Some(&outbound)).is_err());
    assert!(validate_unmetered(&["/v1".into()], None).is_err());
}
