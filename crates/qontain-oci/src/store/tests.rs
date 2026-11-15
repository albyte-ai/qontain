use super::*;
use rstest::rstest;

fn config_digest() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn store() -> (tempfile::TempDir, ImageStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    (dir, store)
}

/// Record that `image` resolved to `rootfs`, with an env for its config.
fn remember(store: &ImageStore, image: &str, rootfs: &str) {
    store
        .refs
        .set(
            &ImageReference::parse(image).unwrap(),
            RefEntry {
                config: config_digest(),
                rootfs: rootfs.into(),
            },
        )
        .unwrap();
    write_atomic(
        &store.config_path(&config_digest()).unwrap(),
        &serde_json::to_vec(&ConfigEntry {
            env: vec!["A=1".into()],
        })
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn a_new_store_is_private_and_laid_out() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("parent/images");
    let store = ImageStore::new(&base).unwrap();
    assert_eq!(store.base_dir(), base);
    let mode = fs::metadata(&base).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, STORE_MODE);
    for sub in [ROOTFS_DIR, CONFIGS_DIR, BLOBS_DIR, INDEX_DIR] {
        assert!(base.join(sub).is_dir(), "{sub}");
    }
}

#[test]
fn an_existing_store_is_made_private() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    ImageStore::new(dir.path()).unwrap();
    let mode = fs::metadata(dir.path()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, STORE_MODE);
}

#[test]
fn a_store_that_cannot_be_created_is_an_error() {
    assert!(ImageStore::new(Path::new("")).is_err());
}

#[test]
fn a_cached_image_is_found_with_its_env() {
    let (_dir, store) = store();
    let id = "ab12";
    fs::create_dir(store.base_dir.join(ROOTFS_DIR).join(id)).unwrap();
    remember(&store, "alpine", id);
    let cached = store
        .cached("docker.io/library/alpine:latest")
        .unwrap()
        .unwrap();
    assert_eq!(cached.rootfs, store.base_dir.join(ROOTFS_DIR).join(id));
    assert_eq!(cached.env, ["A=1"]);
    assert_eq!(cached.config_digest, config_digest());
    assert_eq!(cached.outcome, PullOutcome::Fresh);
}

#[rstest]
#[case::traversal("../../etc")]
#[case::empty("")]
#[case::removed_rootfs("ab12")]
fn cached_entries_that_do_not_name_a_rootfs_here_are_ignored(#[case] rootfs: &str) {
    let (_dir, store) = store();
    remember(&store, "evil", rootfs);
    assert!(store.cached("evil").unwrap().is_none());
}

#[test]
fn an_image_never_pulled_is_not_cached() {
    let (_dir, store) = store();
    assert!(store.cached("alpine").unwrap().is_none());
    assert!(store.cached("Not A Reference").is_err());
}

#[test]
fn a_cached_entry_without_its_config_is_ignored() {
    let (_dir, store) = store();
    fs::create_dir(store.base_dir.join(ROOTFS_DIR).join("ab12")).unwrap();
    remember(&store, "alpine", "ab12");
    fs::remove_file(store.config_path(&config_digest()).unwrap()).unwrap();
    assert!(store.cached("alpine").unwrap().is_none());
}

#[test]
fn the_rootfs_id_depends_on_every_layer_in_order() {
    let layer = |c: char| Descriptor {
        media_type: String::new(),
        digest: format!("sha256:{}", c.to_string().repeat(64)),
        size: 1,
        platform: None,
    };
    let ab = rootfs_id(&[layer('a'), layer('b')]);
    assert_eq!(ab.len(), 64);
    assert_ne!(ab, rootfs_id(&[layer('b'), layer('a')]));
    assert_ne!(ab, rootfs_id(&[layer('a')]));
}
