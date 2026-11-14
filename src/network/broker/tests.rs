use super::*;

#[test]
fn body_ceiling_comes_from_the_environment_value_or_the_default() {
    assert_eq!(max_body_bytes_from(None), DEFAULT_MAX_BODY_BYTES);
    assert_eq!(max_body_bytes_from(Some("1048576")), 1_048_576);
    assert_eq!(max_body_bytes_from(Some("0")), DEFAULT_MAX_BODY_BYTES);
    assert_eq!(max_body_bytes_from(Some("lots")), DEFAULT_MAX_BODY_BYTES);
}

#[tokio::test]
async fn denials_are_valid_json_whatever_the_message() {
    let response = deny(StatusCode::FORBIDDEN, "quote \" and \\ backslash");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["message"], "quote \" and \\ backslash");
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

#[tokio::test]
async fn an_extra_ca_bundle_is_trusted_upstream() {
    let addr = tls_server().await;
    let url = format!("https://localhost:{}/", addr.port());
    let resolve = [("localhost".to_string(), addr)];

    let without = upstream_client(&resolve, &[], None);
    assert!(
        without.get(&url).send().await.is_err(),
        "the test CA is not a public or system root"
    );
    let roots = load_ca_bundle(&fixture("test-ca.pem")).unwrap();
    assert_eq!(roots.len(), 1);
    let with = upstream_client(&resolve, &roots, None);
    let response = with.get(&url).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ok");
}

#[test]
fn ca_bundles_must_hold_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "not a certificate\n").unwrap();
    let err = load_ca_bundle(&empty).unwrap_err().to_string();
    assert!(err.contains(EXTRA_CA_ENV), "{err}");
    assert!(load_ca_bundle(&dir.path().join("missing.pem")).is_err());
    let two = dir.path().join("two.pem");
    let ca = std::fs::read_to_string(fixture("test-ca.pem")).unwrap();
    std::fs::write(&two, format!("{ca}{ca}")).unwrap();
    assert_eq!(load_ca_bundle(&two).unwrap().len(), 2);
}

#[test]
fn request_ids_are_unique() {
    let ids: std::collections::HashSet<_> = (0..1000).map(|_| next_req_id()).collect();
    assert_eq!(ids.len(), 1000);
}
