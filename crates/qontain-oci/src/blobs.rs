//! Content-addressed blob store: `<root>/sha256/<hex>`. Writes are verified
//! against their digest before they become visible; corrupt entries found
//! on read are deleted so the next pull fetches them again.

use crate::digest::{hex, validate_digest};
use crate::error::integrity;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

pub(crate) struct BlobStore {
    dir: PathBuf,
}

impl BlobStore {
    pub fn new(root: &Path) -> Result<Self> {
        let dir = root.join("sha256");
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    pub fn path(&self, digest: &str) -> Result<PathBuf> {
        validate_digest(digest)?;
        Ok(self.dir.join(&digest["sha256:".len()..]))
    }

    /// The blob's path if it is present and intact; a corrupt copy is
    /// removed.
    pub fn verified(&self, digest: &str) -> Result<Option<PathBuf>> {
        let path = self.path(digest)?;
        let Ok(mut file) = File::open(&path) else {
            return Ok(None);
        };
        let mut hasher = Sha256::new();
        io::copy(&mut file, &mut HashWriter(&mut hasher))?;
        if format!("sha256:{}", hex(&hasher.finalize())) == digest {
            return Ok(Some(path));
        }
        tracing::warn!(%digest, "cached blob is corrupt; removing it");
        std::fs::remove_file(&path)?;
        Ok(None)
    }

    /// A writer whose bytes become a blob on `finish`; at most `cap` bytes.
    pub fn writer(&self, cap: u64) -> Result<BlobWriter> {
        Ok(BlobWriter {
            file: NamedTempFile::new_in(&self.dir)?,
            hasher: Sha256::new(),
            len: 0,
            cap,
            dir: self.dir.clone(),
        })
    }

    pub fn put(&self, data: &[u8]) -> Result<(String, u64)> {
        let mut writer = self.writer(u64::MAX)?;
        writer.push(data)?;
        let (digest, len, _) = writer.finish()?;
        Ok((digest, len))
    }

    /// Read a whole blob of at most `cap` bytes, checking its digest.
    pub fn read(&self, digest: &str, cap: u64) -> Result<Vec<u8>> {
        let path = self.path(digest)?;
        let file = File::open(&path).with_context(|| format!("missing blob {digest}"))?;
        let mut data = Vec::new();
        file.take(cap + 1).read_to_end(&mut data)?;
        if data.len() as u64 > cap {
            return Err(integrity(format!(
                "blob {digest} is larger than {cap} bytes"
            )));
        }
        if crate::digest::sha256_digest(&data) != digest {
            std::fs::remove_file(&path)?;
            return Err(integrity(format!(
                "local blob {digest} was corrupt and has been removed"
            )));
        }
        Ok(data)
    }
}

pub(crate) struct BlobWriter {
    file: NamedTempFile,
    hasher: Sha256,
    len: u64,
    cap: u64,
    dir: PathBuf,
}

impl BlobWriter {
    pub fn push(&mut self, data: &[u8]) -> Result<()> {
        if self.len + data.len() as u64 > self.cap {
            return Err(integrity(format!(
                "blob is larger than its declared {} bytes",
                self.cap
            )));
        }
        self.file.write_all(data)?;
        self.hasher.update(data);
        self.len += data.len() as u64;
        Ok(())
    }

    /// Persist under the digest of what was written.
    pub fn finish(mut self) -> Result<(String, u64, PathBuf)> {
        self.file.flush()?;
        let digest = format!("sha256:{}", hex(&self.hasher.finalize()));
        let path = self.dir.join(&digest["sha256:".len()..]);
        self.file.persist(&path).map_err(|e| e.error)?;
        Ok((digest, self.len, path))
    }

    /// Persist only if the content is `expected` and `size` bytes long;
    /// otherwise the temp file is discarded.
    pub fn finish_expecting(self, expected: &str, size: u64) -> Result<PathBuf> {
        if self.len != size {
            return Err(integrity(format!(
                "blob {expected} is {} bytes, its descriptor says {size}",
                self.len
            )));
        }
        let actual = format!("sha256:{}", hex(&self.hasher.clone().finalize()));
        if actual != expected {
            return Err(integrity(format!(
                "blob {expected} does not match its digest (got {actual})"
            )));
        }
        Ok(self.finish()?.2)
    }
}

impl Write for BlobWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.push(buf).map_err(io::Error::other)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

struct HashWriter<'a>(&'a mut Sha256);

impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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
}
