use crate::registry::{self, ImageReference, Manifest};
use crate::rootfs;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub struct ImageStore {
    base_dir: PathBuf,
}

impl ImageStore {
    pub fn new(base_dir: &Path) -> Result<Self> {
        fs::create_dir_all(base_dir)?;
        fs::create_dir_all(base_dir.join("layers"))?;
        fs::create_dir_all(base_dir.join("rootfs"))?;
        Ok(Self {
            base_dir: base_dir.to_path_buf(),
        })
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub async fn pull(&self, image_str: &str) -> Result<PathBuf> {
        let image = ImageReference::parse(image_str)?;

        tracing::info!(
            image = %image_str,
            registry = %image.registry,
            "Pulling image"
        );

        let token = registry::get_auth_token(&image).await?;
        let manifest = registry::get_manifest(&image, &token).await?;

        let rootfs_id = self.rootfs_id(&manifest);
        let rootfs_path = self.base_dir.join("rootfs").join(&rootfs_id);

        if rootfs_path.exists() {
            tracing::info!(id = %rootfs_id, "Image already cached");
            return Ok(rootfs_path);
        }

        fs::create_dir_all(&rootfs_path)?;

        for (i, layer) in manifest.layers.iter().enumerate() {
            tracing::info!(
                layer = i + 1,
                total = manifest.layers.len(),
                digest = %layer.digest,
                size = layer.size,
                "Downloading layer"
            );

            let layer_data = self
                .get_or_download_layer(&image, &token, &layer.digest)
                .await?;
            rootfs::extract_rootfs(&layer_data, &rootfs_path)?;
        }

        tracing::info!(
            image = %image_str,
            rootfs = %rootfs_path.display(),
            "Image pulled successfully"
        );

        Ok(rootfs_path)
    }

    pub fn get_rootfs(&self, image_str: &str) -> Option<PathBuf> {
        let image = ImageReference::parse(image_str).ok()?;
        let pattern = format!("{}-{}", image.repository.replace('/', "-"), image.tag);
        let rootfs_dir = self.base_dir.join("rootfs");

        if let Ok(entries) = fs::read_dir(&rootfs_dir) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(&pattern) {
                    return Some(entry.path());
                }
            }
        }
        None
    }

    async fn get_or_download_layer(
        &self,
        image: &ImageReference,
        token: &str,
        digest: &str,
    ) -> Result<Vec<u8>> {
        let layer_path = self.layer_cache_path(digest);

        if layer_path.exists() {
            tracing::info!(digest = %digest, "Layer cache hit");
            let data = fs::read(&layer_path)?;
            self.verify_digest(&data, digest)?;
            return Ok(data);
        }

        // Stream download to a temp file, then verify and rename
        let tmp_path = layer_path.with_extension("tmp");
        registry::download_blob_to_file(image, token, digest, &tmp_path).await?;

        let data = fs::read(&tmp_path)?;
        self.verify_digest(&data, digest)?;

        fs::rename(&tmp_path, &layer_path)?;
        tracing::info!(digest = %digest, "Layer cached");

        Ok(data)
    }

    fn verify_digest(&self, data: &[u8], expected_digest: &str) -> Result<()> {
        let expected = expected_digest
            .strip_prefix("sha256:")
            .unwrap_or(expected_digest);

        let mut hasher = Sha256::new();
        hasher.update(data);
        let actual = format!("{:x}", hasher.finalize());

        if actual != expected {
            anyhow::bail!("Digest mismatch: expected {}, got {}", expected, actual);
        }
        Ok(())
    }

    fn layer_cache_path(&self, digest: &str) -> PathBuf {
        // Defense-in-depth: digests are validated at the manifest boundary
        // (registry::validate_digest), but sanitize path separators here too
        // so a bad digest can never escape the layers dir. Keep only the
        // filename component and neutralize any traversal characters.
        let safe_name: String = digest
            .replace(':', "-")
            .replace(['/', '\\'], "_")
            .replace("..", "__");
        self.base_dir.join("layers").join(safe_name)
    }

    fn rootfs_id(&self, manifest: &Manifest) -> String {
        let mut hasher = Sha256::new();
        for layer in &manifest.layers {
            hasher.update(layer.digest.as_bytes());
        }
        let hash = format!("{:x}", hasher.finalize());
        hash[..16].to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_creates_directories() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path()).unwrap();

        assert!(store.base_dir().join("layers").is_dir());
        assert!(store.base_dir().join("rootfs").is_dir());
    }

    #[test]
    fn layer_cache_path_is_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path()).unwrap();

        let path1 = store.layer_cache_path("sha256:abc123");
        let path2 = store.layer_cache_path("sha256:abc123");
        assert_eq!(path1, path2);

        let path3 = store.layer_cache_path("sha256:def456");
        assert_ne!(path1, path3);
    }

    #[test]
    fn layer_cache_path_never_escapes_base_dir() {
        // Defense-in-depth: even a hostile digest that slipped past manifest
        // validation must not produce a path outside <base>/layers.
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path()).unwrap();
        let layers = store.base_dir().join("layers");

        for hostile in [
            "sha256:../../../../tmp/evil",
            "sha256:../../etc/shadow",
            "sha256:/etc/passwd",
            "sha256:a/b/c",
        ] {
            let p = store.layer_cache_path(hostile);
            assert_eq!(
                p.parent().unwrap(),
                layers,
                "digest {hostile:?} escaped to {p:?}"
            );
        }
    }

    #[test]
    fn verify_digest_correct() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path()).unwrap();

        let data = b"hello world";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest = format!("sha256:{:x}", hasher.finalize());

        assert!(store.verify_digest(data, &digest).is_ok());
    }

    #[test]
    fn verify_digest_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path()).unwrap();

        let data = b"hello world";
        let result = store.verify_digest(
            data,
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Digest mismatch"));
    }

    #[test]
    fn get_rootfs_returns_none_when_not_pulled() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path()).unwrap();

        assert!(store.get_rootfs("python:3.12").is_none());
    }
}
