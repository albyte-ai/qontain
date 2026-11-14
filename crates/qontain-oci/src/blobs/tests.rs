use super::*;
use crate::digest::sha256_digest;
use crate::error::OciError;

fn temp_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir.join("sha256"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect()
}

#[test]
fn wrong_content_is_never_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::new(dir.path()).unwrap();
    let digest = sha256_digest(b"good");

    let mut writer = store.writer(4).unwrap();
    writer.push(b"evil").unwrap();
    let err = writer.finish_expecting(&digest, 4).unwrap_err();
    assert!(matches!(OciError::find(&err), Some(OciError::Integrity(_))));

    let mut writer = store.writer(4).unwrap();
    assert!(writer.push(b"good!").is_err(), "cap enforced while writing");
    drop(writer);
    assert!(temp_files(dir.path()).is_empty(), "temp files cleaned up");

    let mut writer = store.writer(4).unwrap();
    writer.push(b"good").unwrap();
    let path = writer.finish_expecting(&digest, 4).unwrap();
    assert_eq!(std::fs::read(path).unwrap(), b"good");
}

#[test]
fn corrupt_blobs_are_removed_on_read() {
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::new(dir.path()).unwrap();
    let (digest, _) = store.put(b"layer").unwrap();
    assert!(store.verified(&digest).unwrap().is_some());
    std::fs::write(store.path(&digest).unwrap(), b"rot").unwrap();
    assert!(store.verified(&digest).unwrap().is_none());
    assert!(!store.path(&digest).unwrap().exists());

    let (digest, _) = store.put(b"config").unwrap();
    std::fs::write(store.path(&digest).unwrap(), b"rot").unwrap();
    assert!(store.read(&digest, 100).is_err());
    assert!(!store.path(&digest).unwrap().exists());
}

#[test]
fn hostile_digests_never_become_paths() {
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::new(dir.path()).unwrap();
    for hostile in [
        "sha256:../../etc/shadow",
        "sha256:/etc/passwd",
        "sha256:a/b",
    ] {
        assert!(store.path(hostile).is_err(), "{hostile}");
    }
}
