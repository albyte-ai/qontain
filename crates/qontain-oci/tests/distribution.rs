mod common;

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use qontain_oci::distribution::{
    Credentials, HOST_ENV, MAX_MANIFEST_BYTES, OCI_MANIFEST, PASSWORD_ENV, RegistryClient, USER_ENV,
};
use qontain_oci::{ImageReference, OciError, sha256_digest};
use rstest::rstest;
use std::sync::{Arc, Mutex};

/// One request the scripted registry received.
#[derive(Debug, Clone)]
struct Seen {
    method: Method,
    uri: String,
    authorization: Option<String>,
}

type Log = Arc<Mutex<Vec<Seen>>>;
type Script = Arc<dyn Fn(&Method, &Uri, &HeaderMap, &str) -> Response + Send + Sync>;

/// A registry answering each request with `script(method, uri, headers,
/// own host)`, recording what it received.
async fn registry(
    script: impl Fn(&Method, &Uri, &HeaderMap, &str) -> Response + Send + Sync + 'static,
) -> (String, Log) {
    let log: Log = Arc::default();
    let script: Script = Arc::new(script);
    let host = Arc::new(Mutex::new(String::new()));
    let (seen, own) = (log.clone(), host.clone());
    let app = axum::Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, _: Bytes| {
            let (seen, script, own) = (seen.clone(), script.clone(), own.clone());
            async move {
                seen.lock().unwrap().push(Seen {
                    method: method.clone(),
                    uri: uri.to_string(),
                    authorization: headers
                        .get("authorization")
                        .map(|v| v.to_str().unwrap().to_string()),
                });
                let own = own.lock().unwrap().clone();
                script(&method, &uri, &headers, &own)
            }
        },
    );
    let served = common::serve(app).await;
    *host.lock().unwrap() = served.clone();
    (served, log)
}

fn client(host: &str, credentials: Option<Credentials>) -> RegistryClient {
    let reference = ImageReference::parse(&format!("{host}/team/agent:1")).unwrap();
    RegistryClient::new(reference, credentials, false)
}

fn creds() -> Option<Credentials> {
    Some(Credentials {
        username: "user".into(),
        password: "pass".into(),
    })
}

fn kind(err: &anyhow::Error) -> OciError {
    OciError::find(err)
        .unwrap_or_else(|| panic!("no kind: {err:#}"))
        .clone()
}

fn status(code: u16) -> Response {
    StatusCode::from_u16(code).unwrap().into_response()
}

fn challenge(value: String) -> Response {
    (StatusCode::UNAUTHORIZED, [("www-authenticate", value)]).into_response()
}

fn digest() -> String {
    sha256_digest(b"blob")
}

#[rstest]
#[case::present(200, Ok(true))]
#[case::absent(404, Ok(false))]
#[tokio::test]
async fn blob_existence_is_a_head_request(#[case] code: u16, #[case] expected: Result<bool, ()>) {
    let (host, log) = registry(move |_, _, _, _| status(code)).await;
    let exists = client(&host, None)
        .blob_exists(&digest())
        .await
        .map_err(|_| ());
    assert_eq!(exists, expected);
    let seen = log.lock().unwrap();
    assert_eq!(
        (&seen[0].method, seen[0].uri.as_str()),
        (
            &Method::HEAD,
            format!("/v2/team/agent/blobs/{}", digest()).as_str()
        )
    );
}

#[tokio::test]
async fn a_failing_blob_check_says_which_blob() {
    let (host, _) = registry(|_, _, _, _| status(500)).await;
    let err = client(&host, None)
        .blob_exists(&digest())
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Transport(_)));
    assert_eq!(
        err.to_string(),
        format!(
            "checking blob {} failed (HTTP 500 Internal Server Error)",
            digest()
        )
    );
}

#[tokio::test]
async fn a_hostile_digest_never_reaches_the_registry() {
    let (host, log) = registry(|_, _, _, _| status(200)).await;
    let client = client(&host, None);
    assert!(client.blob_exists("sha256:../../x").await.is_err());
    let file = tempfile::NamedTempFile::new().unwrap();
    assert!(
        client
            .upload_blob("sha256:../../x", file.path())
            .await
            .is_err()
    );
    assert!(log.lock().unwrap().is_empty());
}

/// Uploads: `start` answers the POST, `put` the PUT.
async fn upload(start: Response, put: u16) -> (anyhow::Result<()>, Log) {
    let start = Mutex::new(Some(start));
    let (host, log) = registry(move |method, _, _, _| match *method {
        Method::POST => start.lock().unwrap().take().unwrap(),
        _ => status(put),
    })
    .await;
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"blob").unwrap();
    let result = client(&host, None)
        .upload_blob(&digest(), file.path())
        .await;
    (result, log)
}

#[tokio::test]
async fn an_upload_puts_the_bytes_at_the_location_with_the_digest() {
    let accepted = (StatusCode::ACCEPTED, [("location", "/upload/7?session=s")]).into_response();
    let (result, log) = upload(accepted, 201).await;
    result.unwrap();
    let seen = log.lock().unwrap();
    assert_eq!(seen[1].method, Method::PUT);
    assert_eq!(
        seen[1].uri,
        format!(
            "/upload/7?session=s&digest={}",
            digest().replace(':', "%3A")
        )
    );
}

#[rstest]
#[case::refused_start(status(500), 201, "starting blob upload failed (HTTP 500")]
#[case::no_location(status(202), 201, "registry did not return an upload location")]
#[case::bad_location(
    (StatusCode::ACCEPTED, [("location", "http://[::1")]).into_response(),
    201,
    "bad upload location"
)]
#[case::refused_put(
    (StatusCode::ACCEPTED, [("location", "/upload/1")]).into_response(),
    400,
    "uploading blob sha256:"
)]
#[tokio::test]
async fn a_failed_upload_says_which_step(
    #[case] start: Response,
    #[case] put: u16,
    #[case] reason: &str,
) {
    let (result, _) = upload(start, put).await;
    let err = result.unwrap_err();
    assert!(err.to_string().starts_with(reason), "{err}");
}

#[rstest]
#[case::created(201, true)]
#[case::refused(400, false)]
#[tokio::test]
async fn manifests_are_put_as_oci_manifests(#[case] code: u16, #[case] stored: bool) {
    let (host, _) = registry(move |_, uri, headers, _| {
        assert_eq!(uri.path(), "/v2/team/agent/manifests/1");
        assert_eq!(headers["content-type"], OCI_MANIFEST);
        status(code)
    })
    .await;
    let result = client(&host, None).put_manifest(b"{}").await;
    assert_eq!(result.is_ok(), stored, "{result:?}");
    if let Err(err) = result {
        assert_eq!(
            err.to_string(),
            "pushing manifest failed (HTTP 400 Bad Request)"
        );
    }
}

#[tokio::test]
async fn a_manifest_is_fetched_by_tag_accepting_oci_manifests() {
    let (host, _) = registry(|_, uri, headers, _| {
        assert_eq!(uri.path(), "/v2/team/agent/manifests/1");
        assert_eq!(headers["accept"], OCI_MANIFEST);
        "manifest".into_response()
    })
    .await;
    assert_eq!(
        client(&host, None).get_manifest().await.unwrap(),
        b"manifest"
    );
}

#[rstest]
#[case::missing(
    status(404),
    "fetching manifest 127.0.0.1",
    "failed (HTTP 404 Not Found)"
)]
#[case::declared_too_big(
    ([("content-length", (MAX_MANIFEST_BYTES + 1).to_string())], vec![0u8; MAX_MANIFEST_BYTES as usize + 1]).into_response(),
    "manifest 127.0.0.1",
    "is 4194305 bytes, more than 4194304"
)]
#[case::streamed_too_big(
    streamed(MAX_MANIFEST_BYTES as usize + 1),
    "manifest 127.0.0.1",
    "is larger than 4194304 bytes"
)]
#[tokio::test]
async fn manifests_that_are_missing_or_too_big_are_refused(
    #[case] reply: Response,
    #[case] start: &str,
    #[case] end: &str,
) {
    let reply = Mutex::new(Some(reply));
    let (host, _) = registry(move |_, _, _, _| reply.lock().unwrap().take().unwrap()).await;
    let err = client(&host, None).get_manifest().await.unwrap_err();
    let message = err.to_string();
    assert!(
        message.starts_with(start) && message.ends_with(end),
        "{message}"
    );
}

/// A body of `len` bytes in chunks of 1.5 MiB, with no content length, so
/// the running total never lands on a round size.
fn streamed(len: usize) -> Response {
    let data = vec![0u8; len];
    let chunks: Vec<Result<Bytes, std::io::Error>> = data
        .chunks(3 << 19)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    axum::body::Body::from_stream(tokio_stream::iter(chunks)).into_response()
}

#[rstest]
#[case::declared(vec![0u8; MAX_MANIFEST_BYTES as usize].into_response())]
#[case::streamed(streamed(MAX_MANIFEST_BYTES as usize))]
#[tokio::test]
async fn a_manifest_of_exactly_the_limit_is_accepted(#[case] reply: Response) {
    let reply = Mutex::new(Some(reply));
    let (host, _) = registry(move |_, _, _, _| reply.lock().unwrap().take().unwrap()).await;
    let manifest = client(&host, None).get_manifest().await.unwrap();
    assert_eq!(manifest.len() as u64, MAX_MANIFEST_BYTES);
}

#[tokio::test]
async fn a_manifest_fetched_by_digest_must_hash_to_it() {
    let (host, _) = registry(|_, _, _, _| "not the manifest".into_response()).await;
    let reference = ImageReference::parse(&format!("{host}/team/agent@{}", digest())).unwrap();
    let err = RegistryClient::new(reference, None, false)
        .get_manifest()
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)));
    assert_eq!(
        err.to_string(),
        format!(
            "manifest {host}/team/agent@{} does not match its digest",
            digest()
        )
    );
}

#[tokio::test]
async fn an_unreachable_registry_is_a_transport_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let host = listener.local_addr().unwrap().to_string();
    drop(listener);
    let err = client(&host, None).get_manifest().await.unwrap_err();
    assert!(matches!(kind(&err), OciError::Transport(_)));
    assert!(
        err.to_string().starts_with("request to 127.0.0.1 failed"),
        "{err}"
    );
}

#[tokio::test]
async fn a_basic_challenge_is_answered_with_the_credentials_and_remembered() {
    let (host, log) = registry(|_, _, headers, _| match headers.get("authorization") {
        Some(value) if value == "Basic dXNlcjpwYXNz" => "ok".into_response(),
        _ => challenge(r#"Basic realm="registry""#.into()),
    })
    .await;
    let client = client(&host, creds());
    client.get_manifest().await.unwrap();
    client.get_manifest().await.unwrap();
    let seen: Vec<Option<String>> = log
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.authorization.clone())
        .collect();
    let basic = Some("Basic dXNlcjpwYXNz".to_string());
    assert_eq!(
        seen,
        [None, basic.clone(), basic],
        "the answer is reused, not re-challenged"
    );
}

/// A registry whose bearer token endpoint answers with `token`.
async fn bearer_registry(token: impl Fn() -> Response + Send + Sync + 'static) -> (String, Log) {
    registry(move |_, uri, headers, own| {
        if uri.path() == "/token" {
            return token();
        }
        match headers.get("authorization") {
            Some(value) if value == "Bearer t0k" => "ok".into_response(),
            _ => challenge(format!(
                r#"Bearer realm="http://{own}/token",service="fake""#
            )),
        }
    })
    .await
}

#[rstest]
#[case::token_field(r#"{"token": "t0k"}"#)]
#[case::access_token_field(r#"{"access_token": "t0k"}"#)]
#[tokio::test]
async fn a_bearer_challenge_gets_a_token_for_the_repository_scope(#[case] reply: &'static str) {
    let (host, log) = bearer_registry(move || reply.into_response()).await;
    assert_eq!(client(&host, creds()).get_manifest().await.unwrap(), b"ok");
    let seen = log.lock().unwrap();
    let token_request = seen.iter().find(|s| s.uri.starts_with("/token")).unwrap();
    assert_eq!(
        token_request.uri,
        "/token?service=fake&scope=repository%3Ateam%2Fagent%3Apull"
    );
    assert_eq!(
        token_request.authorization.as_deref(),
        Some("Basic dXNlcjpwYXNz")
    );
}

#[tokio::test]
async fn an_anonymous_client_asks_for_a_token_without_credentials() {
    let (host, log) = bearer_registry(|| r#"{"token": "t0k"}"#.into_response()).await;
    client(&host, None).get_manifest().await.unwrap();
    let seen = log.lock().unwrap();
    let token_request = seen.iter().find(|s| s.uri.starts_with("/token")).unwrap();
    assert_eq!(token_request.authorization, None);
}

#[rstest]
#[case::refused_credentials(401, true, "rejected the credentials (token request HTTP 401")]
#[case::forbidden_credentials(403, true, "rejected the credentials (token request HTTP 403")]
#[case::needs_credentials(401, false, "requires credentials (token request HTTP 401")]
#[tokio::test]
async fn a_refused_token_request_is_an_auth_error(
    #[case] code: u16,
    #[case] with_credentials: bool,
    #[case] reason: &str,
) {
    let (host, _) = bearer_registry(move || status(code)).await;
    let credentials = with_credentials.then(|| creds().unwrap());
    let err = client(&host, credentials).get_manifest().await.unwrap_err();
    assert!(matches!(kind(&err), OciError::Auth(_)));
    assert!(err.to_string().contains(reason), "{err}");
}

#[rstest]
#[case::server_error(status(500), "registry token request failed (HTTP 500")]
#[case::not_json("nope".into_response(), "registry token response is not JSON")]
#[case::no_token(r#"{"expires_in": 60}"#.into_response(), "registry token response has no token")]
#[case::token_not_a_string(r#"{"token": 1}"#.into_response(), "registry token response has no token")]
#[tokio::test]
async fn a_token_reply_without_a_token_is_an_error(#[case] reply: Response, #[case] reason: &str) {
    let reply = Mutex::new(Some(reply));
    let (host, _) = bearer_registry(move || reply.lock().unwrap().take().unwrap()).await;
    let err = client(&host, None).get_manifest().await.unwrap_err();
    assert!(err.to_string().starts_with(reason), "{err}");
}

#[tokio::test]
async fn credentials_the_registry_still_refuses_are_an_auth_error() {
    let (host, _) = registry(|_, _, _, _| challenge(r#"Basic realm="r""#.into())).await;
    let err = client(&host, creds()).get_manifest().await.unwrap_err();
    assert!(matches!(kind(&err), OciError::Auth(_)));
    assert_eq!(
        err.to_string(),
        format!("registry {host} rejected the credentials (HTTP 401)")
    );
}

#[rstest]
#[case::basic_without_credentials(r#"Basic realm="r""#, "requires credentials")]
#[case::unknown_scheme(r#"Negotiate x"#, "unsupported registry auth challenge")]
#[case::no_challenge("", "unsupported registry auth challenge")]
#[case::bearer_without_realm(r#"Bearer service="s""#, "bearer challenge without a realm")]
#[case::bearer_bad_realm(r#"Bearer realm="::not a url""#, "bad token realm")]
#[case::bearer_remote_http_realm(
    r#"Bearer realm="http://auth.example.com/token""#,
    "refusing token realm"
)]
#[tokio::test]
async fn challenges_that_cannot_be_answered_are_auth_errors(
    #[case] header: &'static str,
    #[case] reason: &str,
) {
    let (host, log) = registry(move |_, _, _, _| challenge(header.into())).await;
    let err = client(&host, None).get_manifest().await.unwrap_err();
    assert!(matches!(kind(&err), OciError::Auth(_)));
    assert!(err.to_string().contains(reason), "{err}");
    assert_eq!(log.lock().unwrap().len(), 1, "nothing was sent to a realm");
}

#[tokio::test]
async fn credentials_are_not_sent_to_another_origin_and_its_401_is_returned() {
    let (other, other_log) = registry(|_, _, _, _| challenge(r#"Basic realm="r""#.into())).await;
    let (host, _) =
        registry(
            move |method, _, headers, _| match (method, headers.get("authorization")) {
                (_, None) => challenge(r#"Basic realm="r""#.into()),
                (&Method::POST, Some(_)) => (
                    StatusCode::ACCEPTED,
                    [("location", format!("http://{other}/upload/1"))],
                )
                    .into_response(),
                _ => status(201),
            },
        )
        .await;
    let file = tempfile::NamedTempFile::new().unwrap();
    let err = client(&host, creds())
        .upload_blob(&digest(), file.path())
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Auth(_)), "{err}");
    let seen = other_log.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].authorization, None);
}

/// The only test in this binary that touches the environment.
#[test]
fn credentials_are_looked_up_in_the_environment_then_the_docker_config() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join(".docker")).unwrap();
    std::fs::write(
        home.path().join(".docker/config.json"),
        r#"{"auths": {"ghcr.io": {"auth": "Z2g6dG9rZW4="}}, "credsStore": "desktop"}"#,
    )
    .unwrap();
    // SAFETY: no other test in this binary reads or writes the environment.
    unsafe {
        std::env::set_var("HOME", home.path());
        std::env::remove_var(USER_ENV);
        std::env::remove_var(PASSWORD_ENV);
        std::env::remove_var(HOST_ENV);
    }
    assert_eq!(Credentials::for_registry("ghcr.io").unwrap().username, "gh");
    let quay = Credentials::lookup("quay.io");
    assert!(quay.credentials.is_none());
    assert!(quay.note.unwrap().contains("docker-credential-desktop"));
    let reference = ImageReference::parse("quay.io/a/b").unwrap();
    assert_eq!(
        RegistryClient::for_reference(reference, false)
            .reference()
            .registry,
        "quay.io"
    );
    // SAFETY: as above.
    unsafe {
        std::env::set_var(USER_ENV, "u");
        std::env::set_var(PASSWORD_ENV, "p");
        std::env::set_var(HOST_ENV, "quay.io");
    }
    assert_eq!(Credentials::for_registry("quay.io").unwrap().username, "u");
    // SAFETY: as above.
    unsafe {
        std::env::remove_var(USER_ENV);
        std::env::remove_var(PASSWORD_ENV);
        std::env::remove_var(HOST_ENV);
    }
}
