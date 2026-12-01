use super::*;
use crate::error::OciError;
use rstest::rstest;

fn store() -> (tempfile::TempDir, BlobStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::new(dir.path()).unwrap();
    (dir, store)
}

fn files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir.join(SHA256_DIR))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect()
}

fn kind(err: &anyhow::Error) -> OciError {
    OciError::find(err)
        .unwrap_or_else(|| panic!("no kind: {err:#}"))
        .clone()
}

#[test]
fn a_blob_is_stored_under_its_digest() {
    let (dir, store) = store();
    let (digest, len) = store.put(b"layer").unwrap();
    assert_eq!(
        (digest.as_str(), len),
        (sha256_digest(b"layer").as_str(), 5)
    );
    assert_eq!(files(dir.path()), [store.path(&digest).unwrap()]);
    assert_eq!(store.read(&digest, 5).unwrap(), b"layer");
    assert_eq!(
        store.verified(&digest).unwrap(),
        Some(store.path(&digest).unwrap())
    );
}

#[rstest]
#[case::wrong_content(b"evil", 4, "does not match its digest")]
#[case::short(b"goo", 4, "is 3 bytes, its descriptor says 4")]
fn content_that_is_not_the_expected_blob_is_never_persisted(
    #[case] content: &[u8],
    #[case] size: u64,
    #[case] reason: &str,
) {
    let (dir, store) = store();
    let mut writer = store.writer(4).unwrap();
    writer.push(content).unwrap();
    let err = writer
        .finish_expecting(&sha256_digest(b"good"), size)
        .unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)));
    assert!(err.to_string().contains(reason), "{err}");
    assert!(files(dir.path()).is_empty(), "temp file left behind");
}

#[test]
fn the_expected_blob_is_persisted() {
    let (_dir, store) = store();
    let digest = sha256_digest(b"good");
    let mut writer = store.writer(4).unwrap();
    writer.push(b"go").unwrap();
    writer.push(b"od").unwrap();
    let path = writer.finish_expecting(&digest, 4).unwrap();
    assert_eq!(path, store.path(&digest).unwrap());
    assert_eq!(std::fs::read(path).unwrap(), b"good");
}

#[test]
fn the_cap_is_enforced_while_writing() {
    let (dir, store) = store();
    let mut writer = store.writer(4).unwrap();
    writer.push(b"go").unwrap();
    let err = writer.push(b"od!").unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)));
    let io = Write::write(&mut writer, b"x")
        .map(|_| ())
        .and(Write::write(&mut writer, b"xxx").map(|_| ()));
    assert!(io.is_err(), "the cap applies through io::Write too");
    drop(writer);
    assert!(files(dir.path()).is_empty(), "temp file left behind");
}

#[test]
fn bytes_written_through_io_write_become_the_blob() {
    let (_dir, store) = store();
    let mut writer = store.writer(10).unwrap();
    writer.write_all(b"abc").unwrap();
    writer.flush().unwrap();
    let (digest, len, path) = writer.finish().unwrap();
    assert_eq!((digest, len), (sha256_digest(b"abc"), 3));
    assert_eq!(std::fs::read(path).unwrap(), b"abc");
}

#[test]
fn a_missing_blob_is_not_verified_and_cannot_be_read() {
    let (_dir, store) = store();
    let digest = sha256_digest(b"absent");
    assert_eq!(store.verified(&digest).unwrap(), None);
    let err = store.read(&digest, 10).unwrap_err();
    assert_eq!(err.to_string(), format!("missing blob {digest}"));
}

#[test]
fn a_corrupt_blob_is_removed_when_verified() {
    let (_dir, store) = store();
    let (digest, _) = store.put(b"layer").unwrap();
    std::fs::write(store.path(&digest).unwrap(), b"rot").unwrap();
    assert_eq!(store.verified(&digest).unwrap(), None);
    assert!(!store.path(&digest).unwrap().exists());
}

#[test]
fn a_corrupt_blob_is_removed_when_read() {
    let (_dir, store) = store();
    let (digest, _) = store.put(b"config").unwrap();
    std::fs::write(store.path(&digest).unwrap(), b"rot").unwrap();
    let err = store.read(&digest, 100).unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)));
    assert!(!store.path(&digest).unwrap().exists());
}

#[test]
fn a_blob_over_the_read_cap_is_refused_and_kept() {
    let (_dir, store) = store();
    let (digest, _) = store.put(b"0123456789").unwrap();
    let err = store.read(&digest, 9).unwrap_err();
    assert!(matches!(kind(&err), OciError::Integrity(_)));
    assert_eq!(
        err.to_string(),
        format!("blob {digest} is larger than 9 bytes")
    );
    assert!(
        store.path(&digest).unwrap().exists(),
        "the blob itself is intact"
    );
}

#[rstest]
#[case::traversal("sha256:../../etc/shadow")]
#[case::absolute("sha256:/etc/passwd")]
#[case::subdirectory("sha256:a/b")]
fn hostile_digests_never_become_paths(#[case] digest: &str) {
    let (_dir, store) = store();
    assert!(matches!(
        kind(&store.path(digest).unwrap_err()),
        OciError::Invalid(_)
    ));
}

#[test]
fn a_store_whose_directory_cannot_be_made_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let err = BlobStore::new(&file).err().unwrap();
    assert_eq!(
        err.to_string(),
        format!("cannot create {}", file.join(SHA256_DIR).display())
    );
}

#[test]
fn a_blob_that_cannot_be_read_is_an_error_not_a_miss() {
    let (_dir, store) = store();
    let digest = sha256_digest(b"x");
    std::fs::create_dir(store.path(&digest).unwrap()).unwrap();
    for err in [
        store.verified(&digest).unwrap_err(),
        store.read(&digest, 10).unwrap_err(),
    ] {
        assert_eq!(err.to_string(), format!("cannot read blob {digest}"));
    }
}

#[test]
fn a_blob_whose_place_is_taken_is_not_stored() {
    let (_dir, store) = store();
    let digest = sha256_digest(b"x");
    std::fs::create_dir(store.path(&digest).unwrap()).unwrap();
    std::fs::write(store.path(&digest).unwrap().join("keep"), b"").unwrap();
    let err = store.put(b"x").unwrap_err();
    assert_eq!(err.to_string(), format!("cannot store blob {digest}"));
}

#[test]
fn a_writer_needs_the_store_directory() {
    let (dir, store) = store();
    std::fs::remove_dir_all(dir.path().join(SHA256_DIR)).unwrap();
    let err = store.writer(1).err().unwrap();
    assert!(
        err.to_string().starts_with("cannot create a blob in "),
        "{err}"
    );
}

/// Yields `data` a few bytes per read, each read interrupted once first.
struct InterruptedReader<'a> {
    data: &'a [u8],
    interrupted: bool,
}

impl Read for InterruptedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(self.data.len()).min(SMALL_READ_BYTES);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

const SMALL_READ_BYTES: usize = 5;

#[rstest]
#[case::empty(b"")]
#[case::one_chunk(b"layer bytes")]
#[case::past_one_chunk(&[7u8; HASH_CHUNK_BYTES + 1])]
fn hashing_a_blob_covers_every_byte_and_retries_interrupted_reads(#[case] data: &[u8]) {
    let mut reader = InterruptedReader {
        data,
        interrupted: false,
    };
    let hasher = hash_reader(&mut reader).unwrap();
    assert_eq!(digest_of(hasher), sha256_digest(data));
}

#[test]
fn a_read_error_while_hashing_a_blob_is_returned() {
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    let err = hash_reader(&mut Failing).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}
