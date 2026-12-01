use super::*;
use crate::spec::credentials::CredentialSpec;
use rstest::rstest;

#[test]
fn a_server_keeps_its_url_host_and_tools() {
    let server =
        McpServer::new("issues", "https://mcp.example.com/mcp", false, &["search"]).unwrap();
    assert_eq!(server.name(), "issues");
    assert_eq!(server.url().as_str(), "https://mcp.example.com/mcp");
    assert_eq!(server.host(), "mcp.example.com");
    assert!(!server.is_private());
    assert_eq!(server.tools(), ["search"]);
    assert!(server.credential().is_none());
}

#[test]
fn an_ipv6_servers_host_has_no_brackets() {
    let server = McpServer::new("local", "http://[::1]:8080/mcp", true, &[]).unwrap();
    assert_eq!(server.host(), "::1");
    assert!(server.is_private());
}

#[rstest]
#[case::bad_name("Issues", "https://mcp.example.com/mcp", false, "server name")]
#[case::plain_http("issues", "http://mcp.example.com/mcp", false, "private: true")]
#[case::not_a_url("issues", "mcp.example.com", false, "not a URL")]
fn a_server_the_spec_would_refuse_cannot_be_built(
    #[case] name: &str,
    #[case] url: &str,
    #[case] private: bool,
    #[case] says: &str,
) {
    let err = McpServer::new(name, url, private, &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains(says), "{err}");
    assert!(err.starts_with("MCP "), "{err}");
}

fn spec(credential: CredentialSpec) -> McpServerSpec {
    McpServerSpec {
        url: "https://mcp.example.com/mcp".into(),
        credential: Some(credential),
        tools: vec!["search".into()],
        ..Default::default()
    }
}

fn from_file(path: &std::path::Path) -> CredentialSpec {
    CredentialSpec {
        header: "authorization".into(),
        scheme: Some("Bearer".into()),
        from_env: None,
        from_file: Some(path.to_string_lossy().into_owned()),
        sigv4: None,
    }
}

#[test]
fn a_spec_servers_credential_is_read_when_it_is_built() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("token");
    std::fs::write(&secret, "s3cret-token\n").unwrap();

    let server = McpServer::from_spec("issues", &spec(from_file(&secret))).unwrap();

    let credential = server.credential().expect("a credential");
    assert_eq!(credential.host(), "mcp.example.com");
    let (header, value) = credential.header_value().unwrap();
    assert_eq!(header, "authorization");
    assert_eq!(value, "Bearer s3cret-token");
    assert_eq!(server.tools(), ["search"]);
}

#[test]
fn a_spec_server_without_a_credential_holds_none() {
    let server = McpServer::from_spec(
        "issues",
        &McpServerSpec {
            url: "https://mcp.example.com/mcp".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(server.credential().is_none());
}

#[test]
fn an_unreadable_credential_fails_naming_the_server_and_never_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");

    let err = McpServer::from_spec("issues", &spec(from_file(&missing)))
        .unwrap_err()
        .to_string();

    assert!(err.contains("MCP server issues"), "{err}");
    assert!(err.contains("missing"), "{err}");
}

#[test]
fn a_credential_can_be_set_on_a_built_server() {
    let credential = Credential::new("mcp.example.com", "x-api-key", "k").unwrap();
    let server = McpServer::new("issues", "https://mcp.example.com/mcp", false, &[])
        .unwrap()
        .with_credential(credential);
    assert_eq!(server.credential().unwrap().header(), "x-api-key");
}

#[test]
fn a_spec_server_the_spec_would_refuse_is_refused_before_its_credential_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut refused = spec(from_file(&dir.path().join("never-read")));
    refused.url = "http://mcp.example.com/mcp".into();
    let err = McpServer::from_spec("issues", &refused)
        .unwrap_err()
        .to_string();
    assert!(err.contains("private: true"), "{err}");
}
