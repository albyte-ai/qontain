use super::*;
use rstest::rstest;
use std::ffi::OsStr;
use std::sync::Mutex;

/// Set in the child process a test re-runs itself in.
const CHILD_ENV: &str = "QONTAIN_BROKER_TEST_CHILD";
/// What these tests' child processes are run as.
const THIS_MODULE: &str = "network::broker::tests";

#[rstest]
#[case::unset(None, DEFAULT_MAX_BODY_BYTES)]
#[case::a_number_of_bytes(Some("1048576"), 1_048_576)]
#[case::with_spaces(Some(" 2048 "), 2048)]
#[case::one_byte(Some("1"), 1)]
#[case::zero(Some("0"), DEFAULT_MAX_BODY_BYTES)]
#[case::negative(Some("-5"), DEFAULT_MAX_BODY_BYTES)]
#[case::not_a_number(Some("lots"), DEFAULT_MAX_BODY_BYTES)]
#[case::empty(Some(""), DEFAULT_MAX_BODY_BYTES)]
fn the_body_ceiling_is_a_positive_number_of_bytes_or_the_default(
    #[case] value: Option<&str>,
    #[case] ceiling: usize,
) {
    assert_eq!(max_body_bytes_from(value), ceiling);
}

#[rstest]
#[case::unset(None, false)]
#[case::enabled(Some("1"), true)]
#[case::disabled(Some("0"), false)]
#[case::empty(Some(""), false)]
#[case::anything_else(Some("yes"), false)]
fn only_enabling_the_recorder_requirement_requires_a_recorder(
    #[case] value: Option<&str>,
    #[case] required: bool,
) {
    assert_eq!(recorder_required_from(value), required);
}

#[tokio::test]
async fn a_denial_is_a_json_error_of_the_broker_whatever_its_message() {
    const MESSAGE: &str = "quote \" and \\ backslash";

    let response = deny(StatusCode::FORBIDDEN, MESSAGE);

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()[axum::http::header::CONTENT_TYPE],
        "application/json"
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["message"], MESSAGE);
    assert_eq!(v["error"]["type"], DENIAL_TYPE);
}

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls")
        .join(name)
}

/// A TLS server for `localhost` with a certificate from the test CA,
/// answering one request per connection.
async fn tls_server() -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(fixture("test-server.pem"))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(fixture("test-server.key")).unwrap();
    let config = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    addr
}

/// Whether `client` completes a request to the [`tls_server`] at `addr`.
async fn reaches(client: &reqwest::Client, addr: SocketAddr) -> bool {
    let url = format!("https://localhost:{}/", addr.port());
    match client.get(&url).send().await {
        Ok(response) => response.status() == 200 && response.text().await.unwrap() == "ok",
        Err(_) => false,
    }
}

fn localhost(addr: SocketAddr) -> [(String, SocketAddr); 1] {
    [("localhost".to_string(), addr)]
}

#[tokio::test]
async fn an_extra_ca_bundle_is_trusted_upstream() {
    let addr = tls_server().await;

    let without = upstream_client(&localhost(addr), &[], None);
    let roots = load_ca_bundle(&fixture("test-ca.pem")).unwrap();
    let with = upstream_client(&localhost(addr), &roots, None);

    assert!(
        !reaches(&without, addr).await,
        "the test CA is not a public or system root"
    );
    assert!(reaches(&with, addr).await);
}

/// What a CA bundle file holds.
#[derive(Debug, Clone, Copy)]
enum Bundle {
    Missing,
    NoCertificate,
    AMalformedCertificate,
    TwoCertificates,
}

#[rstest]
#[case::missing(Bundle::Missing, Err("No such file"))]
#[case::without_a_certificate(Bundle::NoCertificate, Err("no PEM certificates"))]
#[case::with_a_malformed_certificate(Bundle::AMalformedCertificate, Err(""))]
#[case::with_two_certificates(Bundle::TwoCertificates, Ok(2))]
fn a_ca_bundle_yields_its_certificates_or_an_error_naming_the_file(
    #[case] bundle: Bundle,
    #[case] expected: std::result::Result<usize, &str>,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bundle.pem");
    let ca = std::fs::read_to_string(fixture("test-ca.pem")).unwrap();
    match bundle {
        Bundle::Missing => {}
        Bundle::NoCertificate => std::fs::write(&path, "not a certificate\n").unwrap(),
        Bundle::AMalformedCertificate => std::fs::write(
            &path,
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap(),
        Bundle::TwoCertificates => std::fs::write(&path, format!("{ca}{ca}")).unwrap(),
    }

    let loaded = load_ca_bundle(&path);

    match (loaded, expected) {
        (Ok(certs), Ok(count)) => assert_eq!(certs.len(), count),
        (Err(e), Err(says)) => {
            let e = e.to_string();
            assert!(e.starts_with(EXTRA_CA_ENV), "{e}");
            assert!(e.contains(&path.display().to_string()), "{e}");
            assert!(e.contains(says), "{e}");
        }
        (loaded, expected) => panic!("{:?} instead of {expected:?}", loaded.map(|c| c.len())),
    }
}

#[test]
fn request_ids_are_unique_and_say_they_are_requests() {
    const IDS: usize = 1000;
    let ids: std::collections::HashSet<_> = (0..IDS).map(|_| next_req_id()).collect();
    assert_eq!(ids.len(), IDS);
    assert!(ids.iter().all(|id| id.starts_with("req-")), "{ids:?}");
}

#[test]
fn relay_errors_say_what_went_wrong() {
    assert_eq!(
        RelayError::TooLarge.to_string(),
        "response exceeded the size limit"
    );
}

#[tokio::test]
async fn a_relay_that_could_not_be_read_says_so_with_the_cause() {
    // Bound but not listening: connections are refused, and no other test
    // can listen on the port meanwhile.
    let refusing = tokio::net::TcpSocket::new_v4().unwrap();
    refusing.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = refusing.local_addr().unwrap();
    let cause = reqwest::get(format!("http://{addr}/")).await.unwrap_err();
    let cause_text = cause.to_string();

    let error = RelayError::Read(cause).to_string();

    assert_eq!(error, format!("response could not be read: {cause_text}"));
}

#[tokio::test]
async fn a_unix_listener_attributes_every_connection_to_its_address() {
    use axum::serve::Listener;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let attributed: SocketAddr = "0.77.1.2:0".parse().unwrap();
    let mut listener = AttributedUnixListener {
        inner: tokio::net::UnixListener::bind(&path).unwrap(),
        addr: attributed,
    };
    let _client = tokio::net::UnixStream::connect(&path).await.unwrap();

    let (_, peer) = listener.accept().await;

    assert_eq!(peer, attributed);
    assert_eq!(listener.local_addr().unwrap(), attributed);
}

/// Everything the child's global subscriber logged.
#[derive(Clone, Default)]
struct ChildLogs(Arc<Mutex<Vec<u8>>>);

impl ChildLogs {
    /// Log every level to these logs; the child runs only one test.
    fn install() -> Self {
        let logs = Self::default();
        let writer = logs.clone();
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        )
        .unwrap();
        logs
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for ChildLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Whether this is the child process. Otherwise run `test` (a test of this
/// module) in a child process with `env` set, check that it passed, and
/// return false: the broker reads these variables once per process, so a
/// test that sets them runs alone.
fn in_child(test: &str, env: &[(&str, &OsStr)]) -> bool {
    if std::env::var_os(CHILD_ENV).is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("{THIS_MODULE}::{test}"), "--nocapture"])
        .env(CHILD_ENV, ENABLED)
        .envs(env.iter().copied())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test} failed in its child process:\n{stdout}\n{stderr}"
    );
    false
}

#[tokio::test]
async fn the_extra_ca_file_named_by_the_environment_is_trusted_upstream() {
    let bundle = fixture("test-ca.pem");
    if !in_child(
        "the_extra_ca_file_named_by_the_environment_is_trusted_upstream",
        &[(EXTRA_CA_ENV, bundle.as_os_str())],
    ) {
        return;
    }
    let addr = tls_server().await;

    assert_eq!(extra_roots().unwrap().len(), 1);
    assert!(
        reaches(
            &upstream_client(&localhost(addr), env_extra_roots(), None),
            addr
        )
        .await
    );
}

#[test]
fn an_empty_extra_ca_variable_names_no_file() {
    if !in_child(
        "an_empty_extra_ca_variable_names_no_file",
        &[(EXTRA_CA_ENV, OsStr::new(""))],
    ) {
        return;
    }

    assert!(extra_roots().unwrap().is_empty());
}

#[test]
fn a_bad_extra_ca_file_fails_the_start_and_a_broker_built_anyway_trusts_no_extra_ca() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bad.pem");
    std::fs::write(&bundle, "not a certificate\n").unwrap();
    if !in_child(
        "a_bad_extra_ca_file_fails_the_start_and_a_broker_built_anyway_trusts_no_extra_ca",
        &[(EXTRA_CA_ENV, bundle.as_os_str())],
    ) {
        return;
    }
    let logs = ChildLogs::install();
    let named = std::env::var(EXTRA_CA_ENV).unwrap();

    let error = extra_roots().unwrap_err().to_string();

    assert!(
        error.contains(EXTRA_CA_ENV) && error.contains(&named),
        "{error}"
    );
    assert_eq!(extra_roots().unwrap_err().to_string(), error);
    assert!(env_extra_roots().is_empty());
    let logged = logs.text();
    assert!(logged.contains("Trusting no extra CA upstream"), "{logged}");
    assert!(logged.contains(&named), "{logged}");
}

#[tokio::test]
async fn an_invalid_private_egress_allowance_is_ignored_so_private_egress_stays_refused() {
    const PRIVATE_HOST: &str = "10.1.2.3";
    if !in_child(
        "an_invalid_private_egress_allowance_is_ignored_so_private_egress_stays_refused",
        &[(
            destination::ALLOW_PRIVATE_ENV,
            OsStr::new("10.0.0.0/8,not-a-cidr"),
        )],
    ) {
        return;
    }
    let logs = ChildLogs::install();
    let dir = tempfile::tempdir().unwrap();
    let broker = EgressBroker::new(UsageStore::with_path(dir.path().join("usage.json")).unwrap());
    broker
        .try_register(AgentPolicy {
            agent_name: "agent".into(),
            source_ips: vec!["127.0.0.1".into()],
            allowed_hosts: vec![PRIVATE_HOST.into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let (addr, bound) = broker.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    tokio::spawn(bound.serve());

    let response = reqwest::Client::new()
        .post(format!("http://{addr}/egress/{PRIVATE_HOST}/v1"))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.text().await.unwrap().contains("private"));
    let logged = logs.text();
    assert!(
        logged.contains("Ignoring the private egress allowance") && logged.contains("not-a-cidr"),
        "{logged}"
    );
}
