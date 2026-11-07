//! Container image store under `<base>`:
//!
//! - `blobs/sha256/<hex>`: verified layers and configs
//! - `rootfs/<id>/`: extracted rootfs, `<id>` hashing the layer digests
//! - `images/<config hex>.json`: per-config data such as `Env`
//! - `index/`: what each image reference last resolved to

use crate::ImageReference;
use crate::blobs::BlobStore;
use crate::digest::{sha256_hex, validate_digest};
use crate::distribution::{MAX_MANIFEST_BYTES, RegistryClient};
use crate::error::{OciError, invalid};
use crate::install::install_dir;
use crate::manifest::{
    self, DOCKER_MANIFEST, DOCKER_MANIFEST_LIST, Descriptor, Fetched, ImageManifest,
    MAX_CONFIG_BYTES, OCI_INDEX, OCI_MANIFEST, Platform,
};
use crate::refs::{RefIndex, write_atomic};
use crate::rootfs::{Compression, ExtractOptions, Extractor};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::BufReader;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullOutcome {
    Fresh,
    /// The registry was unreachable or failing (transport error, timeout,
    /// 429, 5xx), so the copy this reference last resolved to is used.
    CachedFallback {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct PulledImage {
    pub rootfs: PathBuf,
    /// The image config's `Env`.
    pub env: Vec<String>,
    pub config_digest: String,
    pub outcome: PullOutcome,
}

#[derive(Serialize, Deserialize)]
struct RefEntry {
    config: String,
    rootfs: String,
}

#[derive(Serialize, Deserialize)]
struct ConfigEntry {
    env: Vec<String>,
}

pub struct ImageStore {
    base_dir: PathBuf,
    blobs: BlobStore,
    refs: RefIndex,
    extract: ExtractOptions,
}

impl ImageStore {
    pub fn new(base_dir: &Path) -> Result<Self> {
        if let Some(parent) = base_dir.parent() {
            fs::create_dir_all(parent)?;
        }
        match fs::DirBuilder::new().mode(0o700).create(base_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Stores made by older versions were 0755; a store owned by
                // another user (root, via sudo) cannot be changed and is
                // still usable if readable.
                let _ = fs::set_permissions(base_dir, fs::Permissions::from_mode(0o700));
            }
            Err(e) => return Err(e.into()),
        }
        fs::create_dir_all(base_dir.join("rootfs"))?;
        fs::create_dir_all(base_dir.join("images"))?;
        Ok(Self {
            base_dir: base_dir.to_path_buf(),
            blobs: BlobStore::new(&base_dir.join("blobs"))?,
            refs: RefIndex::new(&base_dir.join("index"))?,
            extract: ExtractOptions::image(),
        })
    }

    pub fn with_extract_options(mut self, options: ExtractOptions) -> Self {
        self.extract = options;
        self
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Pull `image` for this host, or fall back to the cached copy when the
    /// registry is unreachable; the outcome says which.
    pub async fn pull_image(&self, image: &str) -> Result<PulledImage> {
        let reference = ImageReference::parse(image)?;
        tracing::info!(image = %reference.canonical(), "Pulling image");
        let client = RegistryClient::for_reference(reference.clone(), false);
        match self.fetch(&client).await {
            Ok(pulled) => Ok(pulled),
            Err(e) if OciError::is_transport(&e) => match self.cached_for(&reference) {
                Some(cached) => Ok(PulledImage {
                    outcome: PullOutcome::CachedFallback {
                        reason: format!("{e:#}"),
                    },
                    ..cached
                }),
                None => Err(e),
            },
            Err(e) => Err(e),
        }
    }

    /// The rootfs of [`pull_image`](Self::pull_image), recording its env
    /// for [`image_env`](Self::image_env). That record is per rootfs, so
    /// images sharing layers share it; prefer `pull_image`.
    pub async fn pull(&self, image: &str) -> Result<PathBuf> {
        let pulled = self.pull_image(image).await?;
        if let PullOutcome::CachedFallback { reason } = &pulled.outcome {
            tracing::warn!(%image, %reason, "Registry unavailable; using the cached image");
        }
        write_atomic(
            &legacy_env_file(&pulled.rootfs),
            &serde_json::to_vec(&pulled.env)?,
        )?;
        Ok(pulled.rootfs)
    }

    /// The env recorded by [`pull`](Self::pull) for `rootfs`.
    pub fn image_env(rootfs: &Path) -> Vec<String> {
        fs::read(legacy_env_file(rootfs))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }

    /// What `image` last resolved to, if its rootfs is still here.
    pub fn cached(&self, image: &str) -> Result<Option<PulledImage>> {
        Ok(self.cached_for(&ImageReference::parse(image)?))
    }

    fn cached_for(&self, reference: &ImageReference) -> Option<PulledImage> {
        let entry: RefEntry = self.refs.get(reference)?;
        if entry.rootfs.is_empty() || !entry.rootfs.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let rootfs = self.base_dir.join("rootfs").join(&entry.rootfs);
        if !rootfs.is_dir() {
            return None;
        }
        let env = self.config_entry(&entry.config).ok()?.env;
        Some(PulledImage {
            rootfs,
            env,
            config_digest: entry.config,
            outcome: PullOutcome::Fresh,
        })
    }

    async fn fetch(&self, client: &RegistryClient) -> Result<PulledImage> {
        let host = Platform::host();
        let manifest = resolve_manifest(client, &host).await?;

        self.ensure_blob(client, &manifest.config).await?;
        let config = self.blobs.read(&manifest.config.digest, MAX_CONFIG_BYTES)?;
        let config: serde_json::Value = serde_json::from_slice(&config)
            .map_err(|e| invalid(format!("image config is not JSON: {e}")))?;
        manifest::check_config_platform(&config, &host)?;
        let env = manifest::config_env(&config);

        let rootfs_id = rootfs_id(&manifest.layers);
        let rootfs = self.base_dir.join("rootfs").join(&rootfs_id);
        if !rootfs.is_dir() {
            let mut layers = Vec::new();
            for (i, layer) in manifest.layers.iter().enumerate() {
                tracing::info!(
                    layer = i + 1,
                    total = manifest.layers.len(),
                    digest = %layer.digest,
                    size = layer.size,
                    "Fetching layer"
                );
                let path = self.ensure_blob(client, layer).await?;
                layers.push((path, Compression::from_media_type(&layer.media_type)?));
            }
            let target = rootfs.clone();
            let options = self.extract.clone();
            tokio::task::spawn_blocking(move || {
                install_dir(&target, |staging| {
                    let mut extractor = Extractor::new(staging, options)?;
                    for (path, compression) in &layers {
                        extractor
                            .apply_layer(BufReader::new(fs::File::open(path)?), *compression)?;
                    }
                    Ok(())
                })
            })
            .await??;
        }

        let config_digest = manifest.config.digest.clone();
        write_atomic(
            &self.config_path(&config_digest)?,
            &serde_json::to_vec(&ConfigEntry { env: env.clone() })?,
        )?;
        self.refs.set(
            client.reference(),
            RefEntry {
                config: config_digest.clone(),
                rootfs: rootfs_id,
            },
        )?;
        tracing::info!(image = %client.reference().canonical(), rootfs = %rootfs.display(), "Image ready");
        Ok(PulledImage {
            rootfs,
            env,
            config_digest,
            outcome: PullOutcome::Fresh,
        })
    }

    async fn ensure_blob(&self, client: &RegistryClient, blob: &Descriptor) -> Result<PathBuf> {
        match self.blobs.verified(&blob.digest)? {
            Some(path) => Ok(path),
            None => {
                client
                    .download_blob(&self.blobs, &blob.digest, blob.size)
                    .await
            }
        }
    }

    fn config_path(&self, digest: &str) -> Result<PathBuf> {
        validate_digest(digest)?;
        Ok(self
            .base_dir
            .join("images")
            .join(format!("{}.json", &digest["sha256:".len()..])))
    }

    fn config_entry(&self, digest: &str) -> Result<ConfigEntry> {
        Ok(serde_json::from_slice(&fs::read(
            self.config_path(digest)?,
        )?)?)
    }
}

async fn resolve_manifest(client: &RegistryClient, host: &Platform) -> Result<ImageManifest> {
    let accept = [
        OCI_MANIFEST,
        DOCKER_MANIFEST,
        OCI_INDEX,
        DOCKER_MANIFEST_LIST,
    ]
    .join(", ");
    let reference = client.reference();
    let raw = client
        .fetch_manifest(reference.reference(), &accept)
        .await?;
    let index = match manifest::parse(&raw)? {
        Fetched::Manifest(manifest) => return Ok(manifest),
        Fetched::Index(index) => index,
    };
    let entry = manifest::select_platform(&index, host)
        .ok_or_else(|| invalid(format!("{} has no {host} image", reference.canonical())))?;
    validate_digest(&entry.digest)?;
    if entry.size > MAX_MANIFEST_BYTES {
        return Err(invalid(format!(
            "manifest {} is {} bytes",
            entry.digest, entry.size
        )));
    }
    match manifest::parse(&client.fetch_manifest(&entry.digest, &accept).await?)? {
        Fetched::Manifest(manifest) => Ok(manifest),
        Fetched::Index(_) => Err(invalid(format!(
            "{} is an index inside an index",
            entry.digest
        ))),
    }
}

fn rootfs_id(layers: &[Descriptor]) -> String {
    let joined: Vec<&str> = layers.iter().map(|l| l.digest.as_str()).collect();
    sha256_hex(joined.join("\n").as_bytes())
}

fn legacy_env_file(rootfs: &Path) -> PathBuf {
    rootfs.with_extension("env.json")
}

#[cfg(test)]
mod tests {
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
}
