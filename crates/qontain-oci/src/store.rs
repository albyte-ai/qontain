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

        let resolved = async {
            let token = registry::get_auth_token(&image).await?;
            let manifest = registry::get_manifest(&image, &token).await?;
            anyhow::Ok((token, manifest))
        }
        .await;
        let (token, manifest) = match resolved {
            Ok(found) => found,
            Err(e) => {
                // Rate limits and lost connectivity should not stop an agent
                // whose image is already here.
                if let Some(cached) = self.cached_rootfs(image_str) {
                    tracing::warn!(image = %image_str, error = %e, "Registry unavailable; using the cached image");
                    eprintln!("warning: {e:#}; using the cached {image_str}");
                    return Ok(cached);
                }
                return Err(e);
            }
        };

        let rootfs_id = self.rootfs_id(&manifest);
        let rootfs_path = self.base_dir.join("rootfs").join(&rootfs_id);

        let env_path = env_file(&rootfs_path);
        if !env_path.exists() {
            let config = self
                .get_or_download_layer(&image, &token, &manifest.config.digest)
                .await?;
            fs::create_dir_all(self.base_dir.join("rootfs"))?;
            fs::write(&env_path, serde_json::to_vec(&config_env(&config))?)?;
        }

        if rootfs_path.exists() {
            tracing::info!(id = %rootfs_id, "Image already cached");
            self.remember(image_str, &rootfs_id)?;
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

        self.remember(image_str, &rootfs_id)?;
        Ok(rootfs_path)
    }

    fn ref_file(&self, image_str: &str) -> PathBuf {
        let name: String = image_str
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.base_dir.join("refs").join(name)
    }

    /// Record which rootfs an image reference last resolved to.
    fn remember(&self, image_str: &str, rootfs_id: &str) -> Result<()> {
        let path = self.ref_file(image_str);
        fs::create_dir_all(path.parent().expect("refs dir"))?;
        fs::write(path, rootfs_id)?;
        Ok(())
    }

    /// The rootfs an image reference last resolved to, if it is still here.
    pub fn cached_rootfs(&self, image_str: &str) -> Option<PathBuf> {
        let id = fs::read_to_string(self.ref_file(image_str)).ok()?;
        let id = id.trim();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let path = self.base_dir.join("rootfs").join(id);
        path.is_dir().then_some(path)
    }

    /// The image's configured environment (`PATH` and the like) for a
    /// rootfs returned by `pull`.
    pub fn image_env(rootfs: &Path) -> Vec<String> {
        fs::read(env_file(rootfs))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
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

fn env_file(rootfs: &Path) -> PathBuf {
    rootfs.with_extension("env.json")
}

/// `config.Env` of an OCI image config blob.
fn config_env(config: &[u8]) -> Vec<String> {
    serde_json::from_slice::<serde_json::Value>(config)
        .ok()
        .and_then(|v| v.get("config")?.get("Env")?.as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|e| e.as_str().map(String::from))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_remembered_reference_resolves_to_its_cached_rootfs() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path()).unwrap();
        assert!(store.cached_rootfs("alpine:3.22").is_none());
        store.remember("alpine:3.22", "0123abcd").unwrap();
        assert!(
            store.cached_rootfs("alpine:3.22").is_none(),
            "rootfs not extracted yet"
        );
        std::fs::create_dir_all(dir.path().join("rootfs/0123abcd")).unwrap();
        assert_eq!(
            store.cached_rootfs("alpine:3.22").unwrap(),
            dir.path().join("rootfs/0123abcd")
        );
        assert!(store.cached_rootfs("alpine:3.21").is_none());
        store.remember("evil", "../../etc").unwrap();
        assert!(store.cached_rootfs("evil").is_none());
    }

    #[test]
    fn image_env_comes_from_the_config_blob() {
        let config = br#"{"config":{"Env":["PATH=/usr/local/bin:/usr/bin","LANG=C.UTF-8"]}}"#;
        assert_eq!(
            config_env(config),
            ["PATH=/usr/local/bin:/usr/bin", "LANG=C.UTF-8"]
        );
        assert!(config_env(b"{}").is_empty());
        assert!(config_env(b"not json").is_empty());

        let dir = tempfile::tempdir().unwrap();
        let rootfs = dir.path().join("abc123");
        assert!(ImageStore::image_env(&rootfs).is_empty());
        std::fs::write(
            env_file(&rootfs),
            serde_json::to_vec(&config_env(config)).unwrap(),
        )
        .unwrap();
        assert_eq!(ImageStore::image_env(&rootfs).len(), 2);
    }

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
