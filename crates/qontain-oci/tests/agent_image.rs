mod common;

use common::{GZIP_LAYER, OCI_MANIFEST, Server};
use qontain_oci::distribution::Credentials;
use qontain_oci::{AgentImageStore, OciError};
use std::os::unix::fs::PermissionsExt;

fn creds() -> Option<Credentials> {
    Some(Credentials {
        username: "user".into(),
        password: "pass".into(),
    })
}

async fn authed() -> Server {
    let server = Server::start().await;
    server.reg().auth = true;
    server
}

fn context() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("Qontainfile.yaml"), "name: agent\n").unwrap();
    std::fs::create_dir_all(root.join("lib/target")).unwrap();
    std::fs::write(root.join("lib/tool.py"), "print('hi')\n").unwrap();
    std::fs::write(root.join("lib/target/keep"), "nested target ships").unwrap();
    std::fs::write(root.join("agent.py"), "#!/usr/bin/env python3\n").unwrap();
    std::fs::set_permissions(
        root.join("agent.py"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/HEAD"), "ref").unwrap();
    std::fs::write(root.join(".env"), "API_KEY=secret").unwrap();
    std::fs::write(root.join("debug.log"), "noise").unwrap();
    std::fs::write(root.join(".qontainignore"), "*.log\n").unwrap();
    dir
}

#[tokio::test]
async fn build_push_pull_round_trip() {
    let server = authed().await;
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

    let remote = format!("{}/team/agent:1.0", server.host);
    assert_eq!(
        store.push("agent:1.0", &remote, creds()).await.unwrap(),
        digest
    );
    assert_eq!(server.reg().uploads, 2, "config and layer uploaded");
    store.push("agent:1.0", &remote, creds()).await.unwrap();
    assert_eq!(
        server.reg().uploads,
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
    assert!(!app.join(".env").exists(), ".env is not packed");
    assert!(!app.join("debug.log").exists(), ".qontainignore applies");
    assert!(
        app.join("lib/target/keep").exists(),
        "default excludes are anchored at the root"
    );
    assert_eq!(fresh.app_dir(&image).unwrap(), app, "extracted once");

    assert_eq!(
        fresh.list().unwrap(),
        vec![(remote.clone(), digest.clone())]
    );
    assert!(fresh.resolve("agent:9").unwrap().is_none());

    let by_digest = format!("{}/team/agent@{digest}", server.host);
    let third = tempfile::tempdir().unwrap();
    let store3 = AgentImageStore::new(third.path()).unwrap();
    assert_eq!(store3.pull(&by_digest, creds()).await.unwrap(), digest);
}

#[tokio::test]
async fn push_rejects_wrong_credentials_and_pull_rejects_tampered_blobs() {
    let server = authed().await;
    let ctx = context();
    let local = tempfile::tempdir().unwrap();
    let store = AgentImageStore::new(local.path()).unwrap();
    store.build("agent:1", b"{}", ctx.path()).unwrap();
    let remote = format!("{}/team/agent:1", server.host);

    let wrong = Some(Credentials {
        username: "user".into(),
        password: "nope".into(),
    });
    let err = store.push("agent:1", &remote, wrong).await.unwrap_err();
    assert!(
        matches!(OciError::find(&err), Some(OciError::Auth(_))),
        "{err:#}"
    );
    store.push("agent:1", &remote, creds()).await.unwrap();

    server.reg().tamper = true;
    let other = tempfile::tempdir().unwrap();
    let err = AgentImageStore::new(other.path())
        .unwrap()
        .pull(&remote, creds())
        .await
        .unwrap_err();
    assert!(
        matches!(OciError::find(&err), Some(OciError::Integrity(_))),
        "{err:#}"
    );
    assert!(
        common::files_in(&other.path().join("blobs/sha256")).is_empty(),
        "nothing persisted"
    );
}

#[tokio::test]
async fn pull_rejects_manifests_that_are_not_qontain_images() {
    let server = authed().await;
    let zero = format!("sha256:{}", "0".repeat(64));
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": "application/vnd.example.other",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": zero, "size": 0},
        "layers": []
    });
    server
        .reg()
        .manifest("other", &serde_json::to_vec(&manifest).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let err = AgentImageStore::new(dir.path())
        .unwrap()
        .pull(&format!("{}/team/agent:other", server.host), creds())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("not a qontain agent image"),
        "{err:#}"
    );
}

#[tokio::test]
async fn pull_by_digest_rejects_a_manifest_that_does_not_match() {
    let server = authed().await;
    let claimed = format!("sha256:{}", "1".repeat(64));
    server
        .reg()
        .manifests
        .insert(claimed.clone(), b"{\"schemaVersion\":2}".to_vec());
    let dir = tempfile::tempdir().unwrap();
    let err = AgentImageStore::new(dir.path())
        .unwrap()
        .pull(&format!("{}/team/agent@{claimed}", server.host), creds())
        .await
        .unwrap_err();
    assert!(
        matches!(OciError::find(&err), Some(OciError::Integrity(_))),
        "{err:#}"
    );
}

#[tokio::test]
async fn credentials_are_not_sent_to_an_upload_location_on_another_host() {
    let server = authed().await;
    let port = server.host.rsplit(':').next().unwrap().to_string();
    server.reg().location_host = Some(format!("localhost:{port}"));
    let ctx = context();
    let local = tempfile::tempdir().unwrap();
    let store = AgentImageStore::new(local.path()).unwrap();
    store.build("agent:1", b"{}", ctx.path()).unwrap();
    store
        .push("agent:1", &format!("{}/team/agent:1", server.host), creds())
        .await
        .unwrap();
    let reg = server.reg();
    let uploads: Vec<_> = reg
        .seen
        .iter()
        .filter(|(_, path, _)| path.starts_with("/upload/"))
        .collect();
    assert_eq!(uploads.len(), 2);
    assert!(
        uploads.iter().all(|(_, _, auth)| auth.is_none()),
        "{uploads:?}"
    );
    assert!(
        reg.seen
            .iter()
            .any(|(_, path, auth)| path.starts_with("/v2/") && auth.is_some()),
        "the registry itself still gets the token"
    );
}

async fn serve_app_layer(server: &Server, tag: &str, layer: Vec<u8>) {
    let mut reg = server.reg();
    let (config, config_size) = reg.blob(b"{}");
    let (layer, layer_size) = reg.blob(&layer);
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": qontain_oci::agent_image::ARTIFACT_TYPE,
        "config": {"mediaType": qontain_oci::agent_image::CONFIG_MEDIA_TYPE,
                   "digest": config, "size": config_size},
        "layers": [{"mediaType": GZIP_LAYER, "digest": layer, "size": layer_size}],
    });
    reg.manifest(tag, &serde_json::to_vec(&manifest).unwrap());
}

#[tokio::test]
async fn app_layers_with_traversal_symlink_or_whiteout_tricks_are_rejected() {
    let server = authed().await;
    let sentinel = tempfile::tempdir().unwrap();
    std::fs::write(sentinel.path().join("keep"), "x").unwrap();
    let outside = sentinel.path().to_str().unwrap().to_string();
    let tricks: Vec<(&str, Vec<u8>)> = vec![
        ("dotdot", common::raw_layer(&[("../x", b'0', "")])),
        (
            "parent-symlink",
            common::raw_layer(&[("h", b'2', &outside), ("h/x", b'0', "")]),
        ),
        ("whiteout", common::raw_layer(&[(".wh.keep", b'0', "")])),
        (
            "abs-symlink",
            common::raw_layer(&[("link", b'2', "/etc/shadow")]),
        ),
        (
            "up-symlink",
            common::raw_layer(&[("a/link", b'2', "../../x")]),
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let store = AgentImageStore::new(dir.path()).unwrap();
    for (tag, layer) in tricks {
        serve_app_layer(&server, tag, layer).await;
        let reference = format!("{}/team/agent:{tag}", server.host);
        store.pull(&reference, creds()).await.unwrap();
        let image = store.resolve(&reference).unwrap().unwrap();
        let err = store.app_dir(&image).unwrap_err();
        assert!(
            matches!(OciError::find(&err), Some(OciError::Invalid(_))),
            "{tag}: {err:#}"
        );
    }
    assert!(
        common::files_in(&dir.path().join("apps"))
            .iter()
            .all(|name| name.ends_with(".lock")),
        "nothing installed"
    );
    assert_eq!(common::files_in(sentinel.path()), ["keep"]);
}

#[test]
fn build_refuses_symlinks_out_of_the_context() {
    let ctx = context();
    std::os::unix::fs::symlink("/etc/passwd", ctx.path().join("passwd")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let err = AgentImageStore::new(dir.path())
        .unwrap()
        .build("agent:1", b"{}", ctx.path())
        .unwrap_err();
    assert!(
        err.to_string().contains("outside the build context"),
        "{err:#}"
    );
}
