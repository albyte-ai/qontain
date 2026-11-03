use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use qontain_oci::AgentImageStore;
use qontain_oci::distribution::{Credentials, sha256_digest};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

const TOKEN: &str = "test-token";

#[derive(Default)]
struct Registry {
    blobs: HashMap<String, Vec<u8>>,
    manifests: HashMap<String, Vec<u8>>,
    uploads: usize,
    tamper: bool,
}

type Shared = Arc<Mutex<Registry>>;

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// A registry that demands a bearer token issued only for user:pass, then
/// keeps blobs and manifests for repository team/agent in memory.
async fn registry(
    State(state): State<Shared>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    if path == "/token" {
        assert!(
            query["scope"].starts_with("repository:team/agent:"),
            "{query:?}"
        );
        // dXNlcjpwYXNz is base64("user:pass")
        return if header(&headers, "authorization") == Some("Basic dXNlcjpwYXNz") {
            axum::Json(serde_json::json!({ "token": TOKEN })).into_response()
        } else {
            StatusCode::UNAUTHORIZED.into_response()
        };
    }
    if header(&headers, "authorization") != Some(&format!("Bearer {TOKEN}")) {
        let host = header(&headers, "host").unwrap();
        let challenge = format!(r#"Bearer realm="http://{host}/token",service="fake""#);
        return (StatusCode::UNAUTHORIZED, [("www-authenticate", challenge)]).into_response();
    }

    let mut reg = state.lock().unwrap();
    if method == Method::PUT && path.starts_with("/upload/") {
        let digest = query["digest"].clone();
        assert_eq!(
            sha256_digest(&body),
            digest,
            "uploaded bytes match the digest"
        );
        reg.blobs.insert(digest, body.to_vec());
        return StatusCode::CREATED.into_response();
    }
    let Some(rest) = path.strip_prefix("/v2/team/agent/") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if method == Method::POST && rest == "blobs/uploads/" {
        reg.uploads += 1;
        let location = format!("/upload/{}", reg.uploads);
        return (StatusCode::ACCEPTED, [("location", location)]).into_response();
    }
    if let Some(digest) = rest.strip_prefix("blobs/") {
        return match reg.blobs.get(digest).cloned() {
            None => StatusCode::NOT_FOUND.into_response(),
            Some(_) if method == Method::HEAD => StatusCode::OK.into_response(),
            Some(mut blob) => {
                if reg.tamper {
                    blob.push(0);
                }
                blob.into_response()
            }
        };
    }
    if let Some(tag) = rest.strip_prefix("manifests/") {
        if method == Method::PUT {
            assert_eq!(
                header(&headers, "content-type"),
                Some("application/vnd.oci.image.manifest.v1+json")
            );
            reg.manifests.insert(tag.to_string(), body.to_vec());
            return StatusCode::CREATED.into_response();
        }
        return match reg.manifests.get(tag) {
            Some(m) => m.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn start_registry() -> (String, Shared) {
    let state: Shared = Arc::default();
    let app = axum::Router::new()
        .fallback(registry)
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("127.0.0.1:{port}"), state)
}

fn creds() -> Option<Credentials> {
    Some(Credentials {
        username: "user".into(),
        password: "pass".into(),
    })
}

fn context() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("Qontainfile.yaml"), "name: agent\n").unwrap();
    std::fs::create_dir_all(root.join("lib")).unwrap();
    std::fs::write(root.join("lib/tool.py"), "print('hi')\n").unwrap();
    std::fs::write(root.join("agent.py"), "#!/usr/bin/env python3\n").unwrap();
    std::fs::set_permissions(
        root.join("agent.py"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/HEAD"), "ref").unwrap();
    dir
}

#[tokio::test]
async fn build_push_pull_round_trip() {
    let (registry_host, state) = start_registry().await;
    let ctx = context();
    let local = tempfile::tempdir().unwrap();
    let store = AgentImageStore::new(local.path()).unwrap();
    let config = br#"{"name":"agent","entrypoint":"agent.py"}"#;

    let digest = store.build("agent:1.0", config, ctx.path()).unwrap();
    assert_eq!(
        store.build("agent:1.0", config, ctx.path()).unwrap(),
        digest,
        "builds are reproducible"
    );

    let remote = format!("{registry_host}/team/agent:1.0");
    assert_eq!(
        store.push("agent:1.0", &remote, creds()).await.unwrap(),
        digest
    );
    assert_eq!(
        state.lock().unwrap().uploads,
        2,
        "config and layer uploaded"
    );
    store.push("agent:1.0", &remote, creds()).await.unwrap();
    assert_eq!(
        state.lock().unwrap().uploads,
        2,
        "existing blobs are not re-uploaded"
    );

    let other = tempfile::tempdir().unwrap();
    let fresh = AgentImageStore::new(other.path()).unwrap();
    assert_eq!(fresh.pull(&remote, creds()).await.unwrap(), digest);
    let image = fresh.resolve(&remote).unwrap().unwrap();
    assert_eq!(fresh.config(&image).unwrap(), config);

    let app = fresh.app_dir(&image).unwrap();
    assert_eq!(
        std::fs::read_to_string(app.join("lib/tool.py")).unwrap(),
        "print('hi')\n"
    );
    let mode = std::fs::metadata(app.join("agent.py"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o111, 0o111, "exec bit kept");
    assert!(!app.join(".git").exists(), ".git is not packed");
    assert_eq!(fresh.app_dir(&image).unwrap(), app, "extracted once");

    assert_eq!(fresh.list().unwrap(), vec![(remote.clone(), digest)]);
    assert!(fresh.resolve("agent:9").unwrap().is_none());
}

#[tokio::test]
async fn push_rejects_wrong_credentials_and_pull_rejects_tampered_blobs() {
    let (registry_host, state) = start_registry().await;
    let ctx = context();
    let local = tempfile::tempdir().unwrap();
    let store = AgentImageStore::new(local.path()).unwrap();
    store.build("agent:1", b"{}", ctx.path()).unwrap();
    let remote = format!("{registry_host}/team/agent:1");

    let wrong = Some(Credentials {
        username: "user".into(),
        password: "nope".into(),
    });
    assert!(store.push("agent:1", &remote, wrong).await.is_err());
    store.push("agent:1", &remote, creds()).await.unwrap();

    state.lock().unwrap().tamper = true;
    let other = tempfile::tempdir().unwrap();
    let err = AgentImageStore::new(other.path())
        .unwrap()
        .pull(&remote, creds())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("does not match its digest"),
        "{err:#}"
    );
}

#[tokio::test]
async fn pull_rejects_manifests_that_are_not_qontain_images() {
    let (registry_host, state) = start_registry().await;
    let zero = format!("sha256:{}", "0".repeat(64));
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.example.other",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": zero, "size": 0},
        "layers": []
    });
    state
        .lock()
        .unwrap()
        .manifests
        .insert("other".into(), serde_json::to_vec(&manifest).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let err = AgentImageStore::new(dir.path())
        .unwrap()
        .pull(&format!("{registry_host}/team/agent:other"), creds())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("not a qontain agent image"),
        "{err:#}"
    );
}
