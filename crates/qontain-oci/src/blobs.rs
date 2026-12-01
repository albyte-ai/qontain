//! Content-addressed blob store: `<root>/sha256/<hex>`. Writes are verified
//! against their digest before they become visible; corrupt entries found
//! on read are deleted so the next pull fetches them again.

use crate::digest::{digest_of, hex_of, sha256_digest};
use crate::error::integrity;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

/// Where a store keeps its blobs, under its root.
pub(crate) const BLOBS_DIR: &str = "blobs";

/// Bytes read at a time while a stored blob is hashed.
const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// SHA-256 of everything `reader` yields.
fn hash_reader(reader: &mut impl Read) -> io::Result<Sha256> {
    let mut hasher = Sha256::new();
    let mut chunk = vec![0; HASH_CHUNK_BYTES];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(hasher),
            Ok(n) => hasher.update(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}
/// The directory under the blob root holding sha256 blobs.
const SHA256_DIR: &str = "sha256";

pub(crate) struct BlobStore {
    dir: PathBuf,
}

impl BlobStore {
    pub fn new(root: &Path) -> Result<Self> {
        let dir = root.join(SHA256_DIR);
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;
        Ok(Self { dir })
    }

    pub fn path(&self, digest: &str) -> Result<PathBuf> {
        Ok(self.dir.join(hex_of(digest)?))
    }

    /// The blob's path if it is present and intact; a corrupt copy is
    /// removed.
    pub fn verified(&self, digest: &str) -> Result<Option<PathBuf>> {
        let path = self.path(digest)?;
        let Ok(mut file) = File::open(&path) else {
            return Ok(None);
        };
        let hasher =
            hash_reader(&mut file).with_context(|| format!("cannot read blob {digest}"))?;
        if digest_of(hasher) == digest {
            return Ok(Some(path));
        }
        tracing::warn!(%digest, "cached blob is corrupt; removing it");
        std::fs::remove_file(&path)
            .with_context(|| format!("cannot remove corrupt blob {digest}"))?;
        Ok(None)
    }

    /// A writer whose bytes become a blob on `finish`; at most `cap` bytes.
    pub fn writer(&self, cap: u64) -> Result<BlobWriter> {
        Ok(BlobWriter {
            file: NamedTempFile::new_in(&self.dir)
                .with_context(|| format!("cannot create a blob in {}", self.dir.display()))?,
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
        file.take(cap.saturating_add(1))
            .read_to_end(&mut data)
            .with_context(|| format!("cannot read blob {digest}"))?;
        if data.len() as u64 > cap {
            return Err(integrity(format!(
                "blob {digest} is larger than {cap} bytes"
            )));
        }
        if sha256_digest(&data) != digest {
            std::fs::remove_file(&path)
                .with_context(|| format!("cannot remove corrupt blob {digest}"))?;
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
        if self.len.saturating_add(data.len() as u64) > self.cap {
            return Err(integrity(format!(
                "blob is larger than its declared {} bytes",
                self.cap
            )));
        }
        self.file.write_all(data).context("cannot write blob")?;
        self.hasher.update(data);
        self.len += data.len() as u64;
        Ok(())
    }

    /// Persist under the digest of what was written.
    pub fn finish(mut self) -> Result<(String, u64, PathBuf)> {
        self.file.flush().context("cannot write blob")?;
        let digest = digest_of(self.hasher);
        let path = self.dir.join(hex_of(&digest)?);
        self.file
            .persist(&path)
            .map_err(|e| e.error)
            .with_context(|| format!("cannot store blob {digest}"))?;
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
        let actual = digest_of(self.hasher.clone());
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

#[cfg(test)]
mod tests;
