mod common;

use common::{OCI_INDEX, OCI_MANIFEST, Server, files_in, host_config, layer};
use qontain_oci::{ExtractOptions, ImageStore, OciError, PullOutcome};
use std::path::Path;

fn kind(err: &anyhow::Error) -> OciError {
    OciError::find(err)
        .unwrap_or_else(|| panic!("untyped error: {err:#}"))
        .clone()
}

fn rootfs_dirs(base: &Path) -> Vec<String> {
    files_in(&base.join("rootfs"))
        .into_iter()
        .filter(|n| !n.ends_with(".lock"))
        .collect()
}

async fn served(env: &[&str]) -> Server {
    let server = Server::start().await;
    server.reg().image(
        "1.0",
        host_config(env),
        &[
            layer(&[("etc/os-release", b"ID=test"), ("bin/sh", b"sh")]),
            layer(&[("app/main.py", b"print()")]),
        ],
    );
    server
}

#[tokio::test]
async fn pulls_extracts_and_reuses_the_cache() {
    let server = served(&["PATH=/usr/bin", "LANG=C"]).await;
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    let image = format!("{}/team/base:1.0", server.host);

    let pulled = store.pull_image(&image).await.unwrap();
    assert_eq!(pulled.outcome, PullOutcome::Fresh);
    assert_eq!(pulled.env, ["PATH=/usr/bin", "LANG=C"]);
    assert_eq!(
        std::fs::read(pulled.rootfs.join("app/main.py")).unwrap(),
        b"print()"
    );
    let layer_gets: usize = server.reg().blob_gets.values().sum();

    let again = store.pull_image(&image).await.unwrap();
    assert_eq!(again.rootfs, pulled.rootfs);
    assert_eq!(
        server.reg().blob_gets.values().sum::<usize>(),
        layer_gets,
        "nothing downloaded twice"
    );
}

#[tokio::test]
async fn a_digest_mismatch_leaves_nothing_behind() {
    let server = served(&[]).await;
    server.reg().tamper = true;
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    let err = store
        .pull_image(&format!("{}/team/base:1.0", server.host))
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)), "{err:#}");
    assert!(files_in(&dir.path().join("blobs/sha256")).is_empty());
    assert!(rootfs_dirs(dir.path()).is_empty());
}

#[tokio::test]
async fn an_oversized_blob_is_refused_while_streaming() {
    let server = Server::start().await;
    {
        let mut reg = server.reg();
        let big = layer(&[("big", &vec![7u8; 1 << 20])]);
        let mut raw: serde_json::Value =
            serde_json::from_slice(&reg.image_manifest(host_config(&[]), &[big])).unwrap();
        raw["layers"][0]["size"] = 1000.into();
        reg.manifest("1.0", &serde_json::to_vec(&raw).unwrap());
        reg.chunked = true;
    }
    let dir = tempfile::tempdir().unwrap();
    let err = ImageStore::new(dir.path())
        .unwrap()
        .pull_image(&format!("{}/team/base:1.0", server.host))
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)), "{err:#}");
    assert!(format!("{err:#}").contains("larger than"), "{err:#}");
    let blobs = files_in(&dir.path().join("blobs/sha256"));
    assert_eq!(blobs.len(), 1, "only the config was kept: {blobs:?}");
}

#[tokio::test]
async fn a_blob_declaring_more_than_its_descriptor_is_refused_before_streaming() {
    let server = Server::start().await;
    {
        let mut reg = server.reg();
        let big = layer(&[("big", &vec![7u8; 4096])]);
        let mut raw: serde_json::Value =
            serde_json::from_slice(&reg.image_manifest(host_config(&[]), &[big])).unwrap();
        raw["layers"][0]["size"] = 10.into();
        reg.manifest("1.0", &serde_json::to_vec(&raw).unwrap());
    }
    let dir = tempfile::tempdir().unwrap();
    let err = ImageStore::new(dir.path())
        .unwrap()
        .pull_image(&format!("{}/team/base:1.0", server.host))
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)), "{err:#}");
    assert!(
        format!("{err:#}").ends_with("bytes, its descriptor says 10"),
        "{err:#}"
    );
}

#[tokio::test]
async fn a_failed_extraction_leaves_no_rootfs_and_the_next_pull_retries() {
    let server = served(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let image = format!("{}/team/base:1.0", server.host);
    let tiny = ExtractOptions {
        max_bytes: 4,
        ..ExtractOptions::image()
    };
    let err = ImageStore::new(dir.path())
        .unwrap()
        .with_extract_options(tiny)
        .pull_image(&image)
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Invalid(_)), "{err:#}");
    assert!(
        rootfs_dirs(dir.path()).is_empty(),
        "{:?}",
        rootfs_dirs(dir.path())
    );

    let store = ImageStore::new(dir.path()).unwrap();
    let pulled = store.pull_image(&image).await.unwrap();
    assert!(pulled.rootfs.join("bin/sh").exists());
}

#[tokio::test]
async fn falls_back_to_the_cache_only_when_the_registry_is_unavailable() {
    let server = served(&["A=1"]).await;
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    let image = format!("{}/team/base:1.0", server.host);
    let pulled = store.pull_image(&image).await.unwrap();

    for status in [503, 500, 429] {
        server.reg().fail = Some(status);
        let fallback = store.pull_image(&image).await.unwrap();
        assert!(
            matches!(&fallback.outcome, PullOutcome::CachedFallback { reason } if reason.contains(&status.to_string())),
            "{status}: {:?}",
            fallback.outcome
        );
        assert_eq!(
            (fallback.rootfs.clone(), fallback.env.clone()),
            (pulled.rootfs.clone(), pulled.env.clone())
        );
    }
    for (status, expect_kind) in [(404, "NotFound"), (401, "Auth"), (400, "Invalid")] {
        server.reg().fail = Some(status);
        let err = store.pull_image(&image).await.unwrap_err();
        assert!(
            format!("{:?}", kind(&err)).starts_with(expect_kind),
            "{status}: {err:#}"
        );
    }

    server.reg().fail = None;
    server
        .reg()
        .manifests
        .insert("1.0".into(), b"not json".to_vec());
    let err = store.pull_image(&image).await.unwrap_err();
    assert!(matches!(kind(&err), OciError::Invalid(_)), "{err:#}");

    server.reg().fail = Some(503);
    let never = format!("{}/team/other:1", server.host);
    assert!(
        store.pull_image(&never).await.is_err(),
        "no cache, no fallback"
    );

    server.stop().await;
    let offline = store.pull_image(&image).await.unwrap();
    assert!(matches!(
        offline.outcome,
        PullOutcome::CachedFallback { .. }
    ));
}

#[tokio::test]
async fn images_sharing_layers_keep_their_own_env() {
    let server = Server::start().await;
    let base = layer(&[("bin/sh", b"sh")]);
    server
        .reg()
        .image("a", host_config(&["MODE=a"]), std::slice::from_ref(&base));
    server.reg().image("b", host_config(&["MODE=b"]), &[base]);
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    let a = store
        .pull_image(&format!("{}/team/x:a", server.host))
        .await
        .unwrap();
    let b = store
        .pull_image(&format!("{}/team/x:b", server.host))
        .await
        .unwrap();
    assert_eq!(a.rootfs, b.rootfs, "one rootfs for the shared layers");
    assert_eq!(
        (a.env, b.env.clone()),
        (vec!["MODE=a".to_string()], vec!["MODE=b".to_string()])
    );

    server.reg().fail = Some(503);
    let cached_a = store
        .pull_image(&format!("{}/team/x:a", server.host))
        .await
        .unwrap();
    assert_eq!(cached_a.env, ["MODE=a"]);
}

#[tokio::test]
async fn references_that_sanitize_alike_do_not_collide() {
    let server = Server::start().await;
    server
        .reg()
        .image("c", host_config(&["WHO=a/b:c"]), &[layer(&[("one", b"1")])]);
    server.reg().image(
        "latest",
        host_config(&["WHO=a/b_c"]),
        &[layer(&[("two", b"2")])],
    );
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    store
        .pull_image(&format!("{}/a/b:c", server.host))
        .await
        .unwrap();
    store
        .pull_image(&format!("{}/a/b_c", server.host))
        .await
        .unwrap();
    let env = |image: String| store.cached(&image).unwrap().unwrap().env;
    assert_eq!(env(format!("{}/a/b:c", server.host)), ["WHO=a/b:c"]);
    assert_eq!(env(format!("{}/a/b_c", server.host)), ["WHO=a/b_c"]);
    assert_eq!(
        env(format!("{}/a/b_c:latest", server.host)),
        ["WHO=a/b_c"],
        "an implicit :latest is the same entry"
    );
}

#[tokio::test]
async fn a_corrupt_cached_layer_is_downloaded_again() {
    let server = served(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    let image = format!("{}/team/base:1.0", server.host);
    let pulled = store.pull_image(&image).await.unwrap();

    std::fs::remove_dir_all(&pulled.rootfs).unwrap();
    let blobs = dir.path().join("blobs/sha256");
    for name in files_in(&blobs) {
        std::fs::write(blobs.join(name), b"bit rot").unwrap();
    }
    let gets_before: usize = server.reg().blob_gets.values().sum();
    let again = store.pull_image(&image).await.unwrap();
    assert!(again.rootfs.join("bin/sh").exists());
    assert_eq!(
        server.reg().blob_gets.values().sum::<usize>(),
        gets_before + 3,
        "config and both layers fetched again"
    );
}

#[tokio::test]
async fn pull_by_digest_verifies_the_manifest() {
    let server = served(&[]).await;
    let good = server.reg().manifests["1.0"].clone();
    let digest = qontain_oci::sha256_digest(&good);
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    store
        .pull_image(&format!("{}/team/base@{digest}", server.host))
        .await
        .unwrap();

    let mut forged = good.clone();
    forged.push(b' ');
    server.reg().manifests.insert(digest.clone(), forged);
    let err = store
        .pull_image(&format!("{}/team/base@{digest}", server.host))
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)), "{err:#}");
}

#[tokio::test]
async fn an_index_entry_must_match_its_digest_and_the_host() {
    let server = Server::start().await;
    let host = host_config(&[]);
    let (os, arch) = (host["os"].clone(), host["architecture"].clone());
    let (manifest_digest, size) = {
        let mut reg = server.reg();
        let raw = reg.image_manifest(host.clone(), &[layer(&[("ok", b"1")])]);
        let size = raw.len();
        (reg.manifest("by-digest-only", &raw), size)
    };
    let index = |digest: &str| {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": [
                {"mediaType": OCI_MANIFEST, "digest": format!("sha256:{}", "e".repeat(64)), "size": 1},
                {"mediaType": OCI_MANIFEST, "digest": format!("sha256:{}", "f".repeat(64)), "size": 1,
                 "platform": {"os": "linux", "architecture": "wrongarch"}},
                {"mediaType": OCI_MANIFEST, "digest": digest, "size": size,
                 "platform": {"os": os, "architecture": arch}},
            ],
        }))
        .unwrap()
    };
    server.reg().manifest("multi", &index(&manifest_digest));
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    let pulled = store
        .pull_image(&format!("{}/team/base:multi", server.host))
        .await
        .unwrap();
    assert!(pulled.rootfs.join("ok").exists());

    let wrong = format!("sha256:{}", "d".repeat(64));
    server.reg().manifests.insert(wrong.clone(), b"{}".to_vec());
    server.reg().manifest("forged", &index(&wrong));
    let err = store
        .pull_image(&format!("{}/team/base:forged", server.host))
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)), "{err:#}");

    let bad = index("sha256:arm");
    server.reg().manifest("bad", &bad);
    let err = store
        .pull_image(&format!("{}/team/base:bad", server.host))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("Invalid digest"), "{err:#}");
}

#[tokio::test]
async fn a_single_platform_image_for_another_architecture_is_refused() {
    let server = Server::start().await;
    server.reg().image(
        "1",
        serde_json::json!({"os": "linux", "architecture": "wrongarch"}),
        &[layer(&[("x", b"x")])],
    );
    let dir = tempfile::tempdir().unwrap();
    let err = ImageStore::new(dir.path())
        .unwrap()
        .pull_image(&format!("{}/team/base:1", server.host))
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Invalid(_)), "{err:#}");
    assert!(format!("{err:#}").contains("linux/wrongarch"), "{err:#}");
    assert!(rootfs_dirs(dir.path()).is_empty());
}

#[tokio::test]
async fn oversized_manifests_are_refused() {
    let server = Server::start().await;
    let huge = format!("{{\"pad\":\"{}\"}}", "x".repeat(5 << 20));
    server.reg().manifest("1", huge.as_bytes());
    let dir = tempfile::tempdir().unwrap();
    let err = ImageStore::new(dir.path())
        .unwrap()
        .pull_image(&format!("{}/team/base:1", server.host))
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").ends_with("bytes, more than 4194304"),
        "{err:#}"
    );
}

/// An index whose only entry for this host is `entry`.
fn index_with(entry: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [entry],
    }))
    .unwrap()
}

fn host_entry(digest: &str, size: u64) -> serde_json::Value {
    let host = host_config(&[]);
    serde_json::json!({"mediaType": OCI_MANIFEST, "digest": digest, "size": size,
                       "platform": {"os": host["os"], "architecture": host["architecture"]}})
}

async fn pull_error(server: &Server, tag: &str) -> anyhow::Error {
    let dir = tempfile::tempdir().unwrap();
    ImageStore::new(dir.path())
        .unwrap()
        .pull_image(&format!("{}/team/base:{tag}", server.host))
        .await
        .unwrap_err()
}

#[tokio::test]
async fn an_index_without_an_image_for_this_host_is_invalid() {
    let server = Server::start().await;
    let other = serde_json::json!({"mediaType": OCI_MANIFEST, "digest": format!("sha256:{}", "f".repeat(64)),
                                   "size": 1, "platform": {"os": "linux", "architecture": "wrongarch"}});
    server.reg().manifest("1", &index_with(other));
    let err = pull_error(&server, "1").await;
    assert!(matches!(kind(&err), OciError::Invalid(_)), "{err:#}");
    assert!(format!("{err:#}").contains("has no linux/"), "{err:#}");
}

#[tokio::test]
async fn an_index_entry_declaring_an_oversized_manifest_is_not_fetched() {
    let server = Server::start().await;
    let digest = format!("sha256:{}", "e".repeat(64));
    server
        .reg()
        .manifest("1", &index_with(host_entry(&digest, (4 << 20) + 1)));
    let err = pull_error(&server, "1").await;
    assert_eq!(
        format!("{err:#}"),
        format!("manifest {digest} is {} bytes", (4 << 20) + 1)
    );
    assert!(
        !server
            .reg()
            .seen
            .iter()
            .any(|(_, path, _)| path.ends_with(&digest))
    );
}

#[tokio::test]
async fn an_index_inside_an_index_is_invalid() {
    let server = Server::start().await;
    let inner = index_with(host_entry(&format!("sha256:{}", "e".repeat(64)), 1));
    let inner_digest = server.reg().manifest("inner", &inner);
    server.reg().manifest(
        "1",
        &index_with(host_entry(&inner_digest, inner.len() as u64)),
    );
    let err = pull_error(&server, "1").await;
    assert_eq!(
        format!("{err:#}"),
        format!("{inner_digest} is an index inside an index")
    );
}

#[tokio::test]
async fn an_image_config_that_is_not_json_is_invalid() {
    let server = Server::start().await;
    {
        let mut reg = server.reg();
        let raw = reg.image_manifest(host_config(&[]), &[layer(&[("x", b"x")])]);
        let mut manifest: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let (digest, size) = reg.blob(b"not json");
        manifest["config"]["digest"] = digest.into();
        manifest["config"]["size"] = size.into();
        reg.manifest("1", &serde_json::to_vec(&manifest).unwrap());
    }
    let err = pull_error(&server, "1").await;
    assert!(matches!(kind(&err), OciError::Invalid(_)), "{err:#}");
    assert!(
        format!("{err:#}").starts_with("image config is not JSON"),
        "{err:#}"
    );
}

#[tokio::test]
async fn a_layer_missing_from_the_registry_is_not_found() {
    let server = served(&[]).await;
    let layer_digest = {
        let reg = server.reg();
        let manifest: serde_json::Value = serde_json::from_slice(&reg.manifests["1.0"]).unwrap();
        manifest["layers"][1]["digest"]
            .as_str()
            .unwrap()
            .to_string()
    };
    server.reg().blobs.remove(&layer_digest);
    let err = pull_error(&server, "1.0").await;
    assert!(matches!(kind(&err), OciError::NotFound(_)), "{err:#}");
    assert!(
        format!("{err:#}").starts_with(&format!("fetching blob {layer_digest} failed (HTTP 404")),
        "{err:#}"
    );
}

#[tokio::test]
async fn a_blob_cut_off_mid_download_is_a_transport_error_and_leaves_nothing() {
    let server = served(&[]).await;
    server.reg().broken = true;
    let dir = tempfile::tempdir().unwrap();
    let err = ImageStore::new(dir.path())
        .unwrap()
        .pull_image(&format!("{}/team/base:1.0", server.host))
        .await
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Transport(_)), "{err:#}");
    assert!(files_in(&dir.path().join("blobs/sha256")).is_empty());
}
