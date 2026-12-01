use super::*;
use crate::runtime::testing::logs_of;
use crate::spec::credentials::{CredentialSpec, ResolvedCredential, ResolvedSigV4};
use rstest::rstest;
use std::borrow::Cow;

const HOST: &str = "api.example.com";
const ACCESS_KEY_ID: &str = "AKIDEXAMPLE";
const SECRET_ACCESS_KEY: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const SESSION_TOKEN: &str = "session-token-1";
/// Long enough that a reload never comes due during a test.
const NEVER: Duration = Duration::from_secs(3600);

fn file_spec(path: &std::path::Path) -> CredentialSpec {
    serde_yaml::from_str(&format!(
        "{{header: authorization, scheme: Bearer, from_file: {}}}",
        path.display()
    ))
    .unwrap()
}

fn file_credential(path: &std::path::Path) -> ResolvedCredential {
    let spec = file_spec(path);
    ResolvedCredential {
        host: HOST.into(),
        header: "authorization".into(),
        value: spec.resolve(HOST).unwrap(),
        reload: Some((spec, HOST.into())),
        sigv4: None,
    }
}

fn following(path: &std::path::Path, interval: Duration) -> Credential {
    Credential::from_resolved_every(&file_credential(path), interval).unwrap()
}

fn sigv4(session_token: Option<&str>) -> Credential {
    Credential::from_resolved(&ResolvedCredential {
        host: "bedrock-runtime.us-east-1.amazonaws.com".into(),
        header: String::new(),
        value: String::new(),
        reload: None,
        sigv4: Some(ResolvedSigV4 {
            region: "us-east-1".into(),
            service: "bedrock".into(),
            access_key_id: ACCESS_KEY_ID.into(),
            secret_access_key: SECRET_ACCESS_KEY.into(),
            session_token: session_token.map(String::from),
        }),
    })
    .unwrap()
}

fn replace(path: &std::path::Path, contents: &str) {
    let tmp = path.with_extension("new");
    std::fs::write(&tmp, contents).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

#[test]
fn a_credential_normalizes_its_host_and_header_name() {
    let c = Credential::new("API.Example.com.", " X-Api-Key ", "sk-hidden-1").unwrap();
    assert_eq!(c.host(), HOST);
    assert_eq!(c.header().as_str(), "x-api-key");
    assert_eq!(c.header_value().unwrap().0, "x-api-key");
}

#[rstest]
#[case::bare("2001:DB8:0::1")]
#[case::bracketed("[2001:db8::1]")]
fn an_ipv6_credential_holds_its_address_in_canonical_form(#[case] host: &str) {
    let c = Credential::new(host, "authorization", "sk-hidden-1").unwrap();
    assert_eq!(c.host(), "2001:db8::1");
}

#[rstest]
#[case::same_host(HOST, HOST, true)]
#[case::any_port(HOST, "api.example.com:443", true)]
#[case::subdomain(HOST, "x.api.example.com", false)]
#[case::parent(HOST, "example.com", false)]
#[case::ipv6_bare("2001:db8::1", "2001:db8::1", true)]
#[case::ipv6_written_otherwise("2001:db8::1", "2001:DB8:0:0::1", true)]
#[case::ipv6_with_a_port("2001:db8::1", "[2001:db8::1]:8443", true)]
#[case::another_ipv6("2001:db8::1", "[2001:db8::2]:8443", false)]
#[case::a_name_for_an_ipv6_credential("2001:db8::1", HOST, false)]
#[case::an_ipv6_host_for_a_named_credential(HOST, "[2001:db8::1]:443", false)]
fn a_credential_applies_to_its_host_on_any_port(
    #[case] credential_host: &str,
    #[case] host: &str,
    #[case] applies: bool,
) {
    let c = Credential::new(credential_host, "x-api-key", "sk-hidden-1").unwrap();
    assert_eq!(c.applies_to(host), applies);
}

#[test]
fn a_credential_value_is_sensitive_and_never_shown_in_debug() {
    let c = Credential::new(HOST, "x-api-key", "sk-hidden-1").unwrap();
    let (_, value) = c.header_value().unwrap();
    assert_eq!(value, "sk-hidden-1");
    assert!(value.is_sensitive());
    let shown = format!("{c:?}");
    assert!(!shown.contains("sk-hidden-1"), "{shown}");
    assert!(shown.contains(HOST) && shown.contains(REDACTED), "{shown}");
}

#[rstest]
#[case::host_with_a_port("h:443", "x", "sk-hidden-2", "is not a host name")]
#[case::ipv6_with_a_port("[::1]:443", "x", "sk-hidden-2", "is not a host name")]
#[case::host_not_a_name("bad host", "x", "sk-hidden-2", "is not a host name")]
#[case::header_not_a_name("h", "bad header", "sk-hidden-2", "invalid header name")]
#[case::value_not_a_header_value("h", "x", "bad\nsk-hidden-2", "not a valid header value")]
fn an_invalid_credential_is_refused_without_showing_its_value(
    #[case] host: &str,
    #[case] header: &str,
    #[case] value: &str,
    #[case] reason: &str,
) {
    let err = Credential::new(host, header, value)
        .unwrap_err()
        .to_string();
    assert!(err.contains(reason), "{err}");
    assert!(!err.contains("sk-hidden-2"), "{err}");
}

#[rstest]
#[case::whole_value_and_long_secret(
    "Bearer sk-hidden-3",
    "got Bearer sk-hidden-3 and sk-hidden-3",
    "got <redacted> and <redacted>"
)]
#[case::secret_of_the_minimum_length("Bearer 12345678", "12345678", "<redacted>")]
#[case::secret_below_the_minimum_length(
    "Bearer 1234567",
    "Bearer 1234567 and 1234567",
    "<redacted> and 1234567"
)]
#[case::value_without_a_scheme("sk-plain-key", "a sk-plain-key b", "a <redacted> b")]
fn redaction_replaces_the_value_and_a_long_enough_secret_after_its_scheme(
    #[case] value: &str,
    #[case] text: &str,
    #[case] redacted: &str,
) {
    let c = Credential::new("h", "authorization", value).unwrap();
    assert_eq!(c.redact(text), redacted);
}

#[rstest]
#[case::nothing_to_redact("Bearer sk-hidden-3", "nothing here")]
#[case::empty_value("", "a response body")]
fn redaction_leaves_text_without_the_secret_untouched(#[case] value: &str, #[case] text: &str) {
    let c = Credential::new("h", "x-api-key", value).unwrap();
    assert!(matches!(c.redact(text), Cow::Borrowed(t) if t == text));
}

#[test]
fn a_header_credential_neither_signs_nor_is_sigv4() {
    let c = Credential::new("h", "x-api-key", "sk-hidden-1").unwrap();
    assert!(!c.is_sigv4());
    let mut headers = axum::http::HeaderMap::new();
    c.sign(
        "POST",
        &reqwest::Url::parse("https://h/x").unwrap(),
        &mut headers,
        b"{}",
    );
    assert!(headers.is_empty());
}

#[test]
fn a_sigv4_credential_signs_instead_of_setting_a_header() {
    let c = sigv4(Some(SESSION_TOKEN));
    assert!(c.is_sigv4());
    assert_eq!(c.header(), &axum::http::header::AUTHORIZATION);
    assert!(c.header_value().is_none());
    let mut headers = axum::http::HeaderMap::new();
    c.sign(
        "POST",
        &reqwest::Url::parse("https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse")
            .unwrap(),
        &mut headers,
        b"{}",
    );
    let authorization = headers["authorization"].to_str().unwrap();
    assert!(
        authorization.starts_with(&format!("AWS4-HMAC-SHA256 Credential={ACCESS_KEY_ID}/")),
        "{authorization}"
    );
    assert!(
        authorization.contains("/us-east-1/bedrock/aws4_request"),
        "{authorization}"
    );
    assert_eq!(headers["x-amz-security-token"], SESSION_TOKEN);
    let shown = format!("{c:?}");
    assert!(shown.contains("sigv4: true"), "{shown}");
    assert!(!shown.contains(SECRET_ACCESS_KEY) && !shown.contains(SESSION_TOKEN));
}

#[test]
fn a_sigv4_credential_redacts_every_key() {
    let c = sigv4(Some(SESSION_TOKEN));
    assert_eq!(
        c.redact(&format!(
            "{ACCESS_KEY_ID} {SECRET_ACCESS_KEY} {SESSION_TOKEN} unused"
        )),
        "<redacted> <redacted> <redacted> unused",
        "the placeholder value is never treated as a secret"
    );
    assert!(matches!(c.redact("nothing"), Cow::Borrowed("nothing")));
}

#[test]
fn a_sigv4_credential_with_an_empty_session_token_redacts_the_other_keys() {
    let c = sigv4(Some(""));
    assert_eq!(
        c.redact(&format!("{ACCESS_KEY_ID}:{SECRET_ACCESS_KEY}")),
        "<redacted>:<redacted>"
    );
}

#[test]
fn a_file_credential_follows_its_file_and_shares_the_new_value_with_its_clones() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, "sk-first\n").unwrap();
    let c = following(&path, Duration::ZERO);
    let shared = c.clone();
    assert_eq!(c.value(), "Bearer sk-first");

    replace(&path, "sk-second");
    let logs = logs_of(|| assert_eq!(c.value(), "Bearer sk-second"));
    assert!(c.value().is_sensitive());
    assert_eq!(shared.value(), "Bearer sk-second");
    assert_eq!(
        c.redact("echo sk-second sk-first"),
        "echo <redacted> sk-first",
        "redaction uses the current value"
    );
    assert!(logs.contains("Reloaded a broker-held credential"), "{logs}");
    assert!(logs.contains(HOST), "{logs}");
    assert!(!logs.contains("sk-second"), "{logs}");
}

#[rstest]
#[case::blank_file(Some("  \n"))]
#[case::not_a_header_value(Some("bad\u{7}sk-broken"))]
#[case::removed(None)]
fn a_file_credential_keeps_its_value_when_the_file_breaks(#[case] contents: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, "sk-first").unwrap();
    let c = following(&path, Duration::ZERO);
    match contents {
        Some(contents) => replace(&path, contents),
        None => std::fs::remove_file(&path).unwrap(),
    }
    let logs = logs_of(|| assert_eq!(c.value(), "Bearer sk-first"));
    assert!(
        logs.contains("Keeping the previous broker-held credential"),
        "{logs}"
    );
    assert!(logs.contains(HOST), "{logs}");
    assert!(
        !logs.contains("sk-broken") && !logs.contains("sk-first"),
        "{logs}"
    );

    std::fs::write(&path, "sk-third").unwrap();
    assert_eq!(c.value(), "Bearer sk-third", "a repaired file is picked up");
}

#[test]
fn a_file_credential_is_checked_at_most_once_per_interval() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, "sk-first").unwrap();
    let c = following(&path, NEVER);
    replace(&path, "sk-second");
    assert_eq!(c.value(), "Bearer sk-first");
}

#[test]
fn an_unchanged_file_is_not_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, "sk-first").unwrap();
    let c = following(&path, Duration::ZERO);
    let logs = logs_of(|| assert_eq!(c.value(), "Bearer sk-first"));
    assert!(logs.is_empty(), "{logs}");
}

#[test]
fn a_request_does_not_wait_for_a_check_already_in_progress() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, "sk-first").unwrap();
    let c = following(&path, Duration::ZERO);
    replace(&path, "sk-second");
    let checking = c.reload.as_ref().unwrap().state.lock().unwrap();
    assert_eq!(c.value(), "Bearer sk-first");
    drop(checking);
    assert_eq!(c.value(), "Bearer sk-second");
}

#[test]
fn a_non_ascii_credential_value_is_redacted_too() {
    let c = Credential::new("h", "x-api-key", "sk-s\u{e9}cret-123").unwrap();
    assert_eq!(c.redact("echo sk-s\u{e9}cret-123"), "echo <redacted>");
}

#[test]
fn a_credential_from_the_environment_never_reloads() {
    let c = Credential::new("h", "x-api-key", "sk-env").unwrap();
    assert!(c.reload.is_none());
    assert_eq!(c.value(), "sk-env");
}

#[rstest]
#[case::no_reload(None)]
#[case::spec_without_a_file(Some(
    serde_yaml::from_str("{header: x-api-key, from_env: QONTAIN_TEST_UNUSED_KEY}").unwrap()
))]
fn a_resolved_credential_without_a_file_never_reloads(#[case] spec: Option<CredentialSpec>) {
    let c = Credential::from_resolved(&ResolvedCredential {
        host: HOST.into(),
        header: "x-api-key".into(),
        value: "sk-env".into(),
        reload: spec.map(|spec| (spec, HOST.into())),
        sigv4: None,
    })
    .unwrap();
    assert!(!c.is_sigv4());
    assert!(c.reload.is_none());
    assert_eq!(c.value(), "sk-env");
}
