use super::*;

#[test]
fn credentials_hide_their_value_and_match_any_port() {
    let c = Credential::new("API.Anthropic.com.", "X-Api-Key", "sk-hidden-1").unwrap();
    assert_eq!(c.host(), "api.anthropic.com");
    assert_eq!(c.header().as_str(), "x-api-key");
    assert!(c.value().is_sensitive());
    assert!(!format!("{c:?}").contains("sk-hidden-1"));
    assert!(c.applies_to("api.anthropic.com"));
    assert!(c.applies_to("api.anthropic.com:443"));
    assert!(!c.applies_to("x.api.anthropic.com"));

    let err = Credential::new("h", "x", "bad\nsk-hidden-2")
        .unwrap_err()
        .to_string();
    assert!(!err.contains("sk-hidden-2"), "{err}");
    assert!(Credential::new("h:443", "x", "v").is_err());

    let bearer = Credential::new("h", "authorization", "Bearer sk-hidden-3").unwrap();
    assert_eq!(
        bearer.redact("got Bearer sk-hidden-3 and sk-hidden-3"),
        "got <redacted> and <redacted>"
    );
    assert!(matches!(
        bearer.redact("nothing here"),
        std::borrow::Cow::Borrowed(_)
    ));
    assert!(Credential::new("h", "bad header", "v").is_err());
}

fn file_credential(path: &std::path::Path) -> crate::spec::credentials::ResolvedCredential {
    let spec: crate::spec::credentials::CredentialSpec = serde_yaml::from_str(&format!(
        "{{header: authorization, scheme: Bearer, from_file: {}}}",
        path.display()
    ))
    .unwrap();
    crate::spec::credentials::ResolvedCredential {
        host: "api.example.com".into(),
        header: "authorization".into(),
        value: spec.resolve("api.example.com").unwrap(),
        reload: Some((spec, "api.example.com".into())),
        sigv4: None,
    }
}

fn replace(path: &std::path::Path, contents: &str) {
    let tmp = path.with_extension("new");
    std::fs::write(&tmp, contents).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

#[test]
fn a_file_credential_follows_its_file_and_keeps_its_value_when_the_file_breaks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, "sk-first\n").unwrap();
    let c = Credential::from_resolved_every(&file_credential(&path), Duration::ZERO).unwrap();
    let shared = c.clone();
    assert_eq!(c.value(), "Bearer sk-first");

    replace(&path, "sk-second");
    assert_eq!(c.value(), "Bearer sk-second");
    assert!(c.value().is_sensitive());
    // Clones share the value, and redaction uses the current one.
    assert_eq!(shared.value(), "Bearer sk-second");
    assert_eq!(
        c.redact("echo sk-second sk-first"),
        "echo <redacted> sk-first"
    );

    replace(&path, "  \n");
    assert_eq!(c.value(), "Bearer sk-second");
    replace(&path, "bad\u{7}key");
    assert_eq!(c.value(), "Bearer sk-second");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(c.value(), "Bearer sk-second");
    std::fs::write(&path, "sk-third").unwrap();
    assert_eq!(c.value(), "Bearer sk-third");
}

#[test]
fn a_file_credential_is_checked_at_most_once_per_interval() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, "sk-first").unwrap();
    let c = Credential::from_resolved_every(&file_credential(&path), Duration::from_secs(3600))
        .unwrap();
    replace(&path, "sk-second");
    assert_eq!(c.value(), "Bearer sk-first");
}

#[test]
fn credentials_from_the_environment_never_reload() {
    let c = Credential::new("h", "x-api-key", "sk-env").unwrap();
    assert!(c.reload.is_none());
    assert_eq!(c.value(), "sk-env");
}

#[test]
fn an_empty_credential_value_leaves_recorded_text_unchanged() {
    let empty = Credential::new("h", "x-api-key", "").unwrap();
    assert!(matches!(
        empty.redact("a response body"),
        std::borrow::Cow::Borrowed("a response body")
    ));
}
