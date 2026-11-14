use super::*;

#[test]
fn store_root_is_private() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("images");
    ImageStore::new(&base).unwrap();
    let mode = fs::metadata(&base).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn cached_entries_with_hostile_ids_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::new(dir.path()).unwrap();
    let reference = ImageReference::parse("evil").unwrap();
    store
        .refs
        .set(
            &reference,
            RefEntry {
                config: format!("sha256:{}", "a".repeat(64)),
                rootfs: "../../etc".into(),
            },
        )
        .unwrap();
    assert!(store.cached("evil").unwrap().is_none());
}
