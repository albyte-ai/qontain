//! qontain agent images: an OCI artifact whose config is the agent spec and
//! whose single layer is the agent's build context. The base image named in
//! the spec is pulled separately at run time.

use crate::ImageReference;
use crate::distribution::{Credentials, OCI_MANIFEST, RegistryClient, sha256_digest};
use crate::registry::validate_digest;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const ARTIFACT_TYPE: &str = "application/vnd.qontain.agent.v1";
pub const CONFIG_MEDIA_TYPE: &str = "application/vnd.qontain.agent.config.v1+json";
pub const LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

/// Build-context entries never worth shipping in an agent image.
const EXCLUDED: &[&str] = &[".git", "target", "node_modules", "__pycache__", ".venv"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentManifest {
    pub schema_version: u32,
    pub media_type: String,
    pub artifact_type: String,
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
}

impl AgentManifest {
    fn validate(&self) -> Result<()> {
        if self.artifact_type != ARTIFACT_TYPE || self.config.media_type != CONFIG_MEDIA_TYPE {
            bail!(
                "not a qontain agent image (artifactType {:?}, config {:?})",
                self.artifact_type,
                self.config.media_type
            );
        }
        if self.layers.len() != 1 || self.layers[0].media_type != LAYER_MEDIA_TYPE {
            bail!("a qontain agent image has exactly one {LAYER_MEDIA_TYPE} layer");
        }
        validate_digest(&self.config.digest)?;
        validate_digest(&self.layers[0].digest)
    }
}

#[derive(Debug, Clone)]
pub struct LocalImage {
    pub reference: String,
    pub digest: String,
    pub manifest: AgentManifest,
}

/// Local store under `<root>`: `blobs/sha256/<hex>` and
/// `refs/<registry>/<repository>/<tag>` holding the manifest digest.
pub struct AgentImageStore {
    root: PathBuf,
}

impl AgentImageStore {
    pub fn new(root: &Path) -> Result<Self> {
        std::fs::create_dir_all(root.join("blobs/sha256"))?;
        std::fs::create_dir_all(root.join("refs"))?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// Package `context_dir` with `config` (the agent spec as JSON) and tag
    /// it as `reference`. Returns the manifest digest.
    pub fn build(&self, reference: &str, config: &[u8], context_dir: &Path) -> Result<String> {
        let reference = ImageReference::parse(reference)?;
        let layer = pack_context(context_dir)?;
        let config = self.put_blob(config)?;
        let layer = self.put_blob(&layer)?;
        let manifest = AgentManifest {
            schema_version: 2,
            media_type: OCI_MANIFEST.into(),
            artifact_type: ARTIFACT_TYPE.into(),
            config: Descriptor {
                media_type: CONFIG_MEDIA_TYPE.into(),
                digest: config.0,
                size: config.1,
            },
            layers: vec![Descriptor {
                media_type: LAYER_MEDIA_TYPE.into(),
                digest: layer.0,
                size: layer.1,
            }],
        };
        let (digest, _) = self.put_blob(&serde_json::to_vec(&manifest)?)?;
        self.tag(&reference, &digest)?;
        Ok(digest)
    }

    pub fn resolve(&self, reference: &str) -> Result<Option<LocalImage>> {
        let reference = ImageReference::parse(reference)?;
        let Ok(digest) = std::fs::read_to_string(self.ref_path(&reference)) else {
            return Ok(None);
        };
        let digest = digest.trim().to_string();
        let manifest: AgentManifest = serde_json::from_slice(&self.read_blob(&digest)?)?;
        manifest.validate()?;
        Ok(Some(LocalImage {
            reference: reference.canonical(),
            digest,
            manifest,
        }))
    }

    pub fn config(&self, image: &LocalImage) -> Result<Vec<u8>> {
        self.read_blob(&image.manifest.config.digest)
    }

    /// The image's build context, extracted once per layer digest.
    pub fn app_dir(&self, image: &LocalImage) -> Result<PathBuf> {
        let digest = &image.manifest.layers[0].digest;
        let dir = self
            .root
            .join("apps")
            .join(digest.trim_start_matches("sha256:"));
        if dir.exists() {
            return Ok(dir);
        }
        let staging = self
            .root
            .join("apps")
            .join(format!(".extract-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&staging);
        std::fs::create_dir_all(&staging)?;
        crate::extract_rootfs(&self.read_blob(digest)?, &staging)?;
        if std::fs::rename(&staging, &dir).is_err() && !dir.exists() {
            bail!("could not install extracted app into {}", dir.display());
        }
        let _ = std::fs::remove_dir_all(&staging);
        Ok(dir)
    }

    /// Every tagged image, as (reference, manifest digest).
    pub fn list(&self) -> Result<Vec<(String, String)>> {
        let mut images = Vec::new();
        let refs = self.root.join("refs");
        let mut stack = vec![refs.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let path = entry?.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let relative = path.strip_prefix(&refs)?.to_string_lossy().into_owned();
                if let Some((repo, tag)) = relative.rsplit_once('/') {
                    let digest = std::fs::read_to_string(&path)?.trim().to_string();
                    images.push((format!("{repo}:{tag}"), digest));
                }
            }
        }
        images.sort();
        Ok(images)
    }

    /// Push a local image to `destination`, skipping blobs the registry has.
    pub async fn push(
        &self,
        source: &str,
        destination: &str,
        credentials: Option<Credentials>,
    ) -> Result<String> {
        let image = self
            .resolve(source)?
            .with_context(|| format!("no local image {source}; run `qontain build` first"))?;
        let destination = ImageReference::parse(destination)?;
        let client = RegistryClient::new(destination.clone(), credentials, true);
        for descriptor in [&image.manifest.config, &image.manifest.layers[0]] {
            if !client.blob_exists(&descriptor.digest).await? {
                client
                    .upload_blob(&descriptor.digest, self.read_blob(&descriptor.digest)?)
                    .await?;
            }
        }
        client.put_manifest(self.read_blob(&image.digest)?).await?;
        self.tag(&destination, &image.digest)?;
        Ok(image.digest)
    }

    /// Pull `reference`, verify every blob against its digest, and tag it locally.
    pub async fn pull(&self, reference: &str, credentials: Option<Credentials>) -> Result<String> {
        let reference = ImageReference::parse(reference)?;
        let client = RegistryClient::new(reference.clone(), credentials, false);
        let raw = client.get_manifest().await?;
        let manifest: AgentManifest = serde_json::from_slice(&raw)
            .with_context(|| format!("{} is not a qontain agent image", reference.canonical()))?;
        manifest.validate()?;
        for descriptor in [&manifest.config, &manifest.layers[0]] {
            if !self.blob_path(&descriptor.digest).exists() {
                self.put_blob(&client.get_blob(&descriptor.digest).await?)?;
            }
        }
        let (digest, _) = self.put_blob(&raw)?;
        self.tag(&reference, &digest)?;
        Ok(digest)
    }

    fn put_blob(&self, data: &[u8]) -> Result<(String, u64)> {
        let digest = sha256_digest(data);
        let path = self.blob_path(&digest);
        if !path.exists() {
            let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
            std::fs::write(&tmp, data)?;
            std::fs::rename(&tmp, &path)?;
        }
        Ok((digest, data.len() as u64))
    }

    fn read_blob(&self, digest: &str) -> Result<Vec<u8>> {
        validate_digest(digest)?;
        let data = std::fs::read(self.blob_path(digest))
            .with_context(|| format!("missing blob {digest}"))?;
        if sha256_digest(&data) != digest {
            bail!("local blob {digest} is corrupt");
        }
        Ok(data)
    }

    fn blob_path(&self, digest: &str) -> PathBuf {
        self.root
            .join("blobs/sha256")
            .join(digest.trim_start_matches("sha256:"))
    }

    fn ref_path(&self, reference: &ImageReference) -> PathBuf {
        self.root
            .join("refs")
            .join(&reference.registry)
            .join(&reference.repository)
            .join(&reference.tag)
    }

    fn tag(&self, reference: &ImageReference, digest: &str) -> Result<()> {
        let path = self.ref_path(reference);
        std::fs::create_dir_all(path.parent().context("ref path has no parent")?)?;
        std::fs::write(path, digest)?;
        Ok(())
    }
}

/// gzip'd tar of `dir`, with sorted entries and zeroed owners and mtimes so
/// the same context always yields the same digest.
pub fn pack_context(dir: &Path) -> Result<Vec<u8>> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut archive = tar::Builder::new(encoder);
    archive.follow_symlinks(false);
    let mut stack = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(dir.join(&relative))
            .with_context(|| format!("cannot read build context {}", dir.display()))?
            .collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries.into_iter().rev() {
            let name = entry.file_name();
            if EXCLUDED.iter().any(|x| name == *x) {
                continue;
            }
            let path = relative.join(&name);
            let file_type = entry.file_type()?;
            let metadata = std::fs::symlink_metadata(entry.path())?;
            let mut header = tar::Header::new_gnu();
            header.set_metadata_in_mode(&metadata, tar::HeaderMode::Deterministic);
            header.set_mtime(0);
            if file_type.is_dir() {
                archive.append_data(&mut header, &path, std::io::empty())?;
                stack.push(path);
            } else if file_type.is_symlink() {
                archive.append_link(&mut header, &path, std::fs::read_link(entry.path())?)?;
            } else if file_type.is_file() {
                archive.append_data(&mut header, &path, std::fs::File::open(entry.path())?)?;
            }
        }
    }
    Ok(archive.into_inner()?.finish()?)
}
