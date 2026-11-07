//! qontain agent images: an OCI artifact whose config is the agent spec and
//! whose single layer is the agent's build context. The base image named in
//! the spec is pulled separately at run time.

use crate::ImageReference;
use crate::blobs::BlobStore;
use crate::digest::validate_digest;
use crate::distribution::{Credentials, MAX_MANIFEST_BYTES, OCI_MANIFEST, RegistryClient};
use crate::error::invalid;
use crate::install::install_dir;
use crate::refs::RefIndex;
use crate::rootfs::{Compression, ExtractOptions, Extractor, symlink_escapes};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};

pub use crate::manifest::Descriptor;

pub const ARTIFACT_TYPE: &str = "application/vnd.qontain.agent.v1";
pub const CONFIG_MEDIA_TYPE: &str = "application/vnd.qontain.agent.config.v1+json";
pub const LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const MAX_CONFIG_BYTES: u64 = 4 << 20;

/// Patterns in the build context's root, one per line, of files not to
/// ship. See [`pack_context`].
pub const IGNORE_FILE: &str = ".qontainignore";

/// Never shipped unless `.qontainignore` re-includes them with `!`. `.env`
/// usually holds secrets.
const DEFAULT_IGNORES: &[&str] = &[
    "/.git",
    "/target",
    "/node_modules",
    "/__pycache__",
    "/.venv",
    "/.env",
];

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
            return Err(invalid(format!(
                "not a qontain agent image (artifactType {:?}, config {:?})",
                self.artifact_type, self.config.media_type
            )));
        }
        if self.layers.len() != 1 || self.layers[0].media_type != LAYER_MEDIA_TYPE {
            return Err(invalid(format!(
                "a qontain agent image has exactly one {LAYER_MEDIA_TYPE} layer"
            )));
        }
        if self.config.size > MAX_CONFIG_BYTES {
            return Err(invalid(format!(
                "agent config is {} bytes",
                self.config.size
            )));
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

#[derive(Serialize, Deserialize)]
struct Tag {
    digest: String,
}

/// Local store under `<root>`: `blobs/sha256/<hex>`, `index/` mapping
/// references to manifest digests, and `apps/<layer hex>/` extracted
/// contexts.
pub struct AgentImageStore {
    root: PathBuf,
    blobs: BlobStore,
    refs: RefIndex,
}

impl AgentImageStore {
    pub fn new(root: &Path) -> Result<Self> {
        std::fs::create_dir_all(root.join("apps"))?;
        Ok(Self {
            root: root.to_path_buf(),
            blobs: BlobStore::new(&root.join("blobs"))?,
            refs: RefIndex::new(&root.join("index"))?,
        })
    }

    /// Package `context_dir` with `config` (the agent spec as JSON) and tag
    /// it as `reference`. Returns the manifest digest.
    pub fn build(&self, reference: &str, config: &[u8], context_dir: &Path) -> Result<String> {
        let reference = ImageReference::parse(reference)?;
        let mut layer = self.blobs.writer(u64::MAX)?;
        pack_context(context_dir, &mut layer)?;
        let (layer_digest, layer_size, _) = layer.finish()?;
        let (config_digest, config_size) = self.blobs.put(config)?;
        let manifest = AgentManifest {
            schema_version: 2,
            media_type: OCI_MANIFEST.into(),
            artifact_type: ARTIFACT_TYPE.into(),
            config: descriptor(CONFIG_MEDIA_TYPE, config_digest, config_size),
            layers: vec![descriptor(LAYER_MEDIA_TYPE, layer_digest, layer_size)],
        };
        let (digest, _) = self.blobs.put(&serde_json::to_vec(&manifest)?)?;
        self.tag(&reference, &digest)?;
        Ok(digest)
    }

    pub fn resolve(&self, reference: &str) -> Result<Option<LocalImage>> {
        let reference = ImageReference::parse(reference)?;
        let Some(tag) = self.refs.get::<Tag>(&reference) else {
            return Ok(None);
        };
        let manifest: AgentManifest =
            serde_json::from_slice(&self.blobs.read(&tag.digest, MAX_MANIFEST_BYTES)?)?;
        manifest.validate()?;
        Ok(Some(LocalImage {
            reference: reference.canonical(),
            digest: tag.digest,
            manifest,
        }))
    }

    pub fn config(&self, image: &LocalImage) -> Result<Vec<u8>> {
        self.blobs
            .read(&image.manifest.config.digest, MAX_CONFIG_BYTES)
    }

    /// The image's build context, extracted once per layer digest.
    pub fn app_dir(&self, image: &LocalImage) -> Result<PathBuf> {
        let digest = &image.manifest.layers[0].digest;
        validate_digest(digest)?;
        let dir = self.root.join("apps").join(&digest["sha256:".len()..]);
        if dir.is_dir() {
            return Ok(dir);
        }
        let layer = self
            .blobs
            .verified(digest)?
            .with_context(|| format!("missing blob {digest}"))?;
        install_dir(&dir, |staging| {
            Extractor::new(staging, ExtractOptions::app())?.apply_layer(
                BufReader::new(std::fs::File::open(&layer)?),
                Compression::Gzip,
            )
        })?;
        Ok(dir)
    }

    /// Every tagged image, as (reference, manifest digest).
    pub fn list(&self) -> Result<Vec<(String, String)>> {
        Ok(self
            .refs
            .list::<Tag>()?
            .into_iter()
            .map(|(reference, tag)| (reference, tag.digest))
            .collect())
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
        for blob in [&image.manifest.config, &image.manifest.layers[0]] {
            if !client.blob_exists(&blob.digest).await? {
                let path = self
                    .blobs
                    .verified(&blob.digest)?
                    .with_context(|| format!("missing blob {}", blob.digest))?;
                client.upload_blob(&blob.digest, &path).await?;
            }
        }
        client
            .put_manifest(&self.blobs.read(&image.digest, MAX_MANIFEST_BYTES)?)
            .await?;
        self.tag(&destination, &image.digest)?;
        Ok(image.digest)
    }

    /// Pull `reference`, verify every blob against its digest and size, and
    /// tag it locally.
    pub async fn pull(&self, reference: &str, credentials: Option<Credentials>) -> Result<String> {
        let reference = ImageReference::parse(reference)?;
        let client = RegistryClient::new(reference.clone(), credentials, false);
        let raw = client.get_manifest().await?;
        let manifest: AgentManifest = serde_json::from_slice(&raw).map_err(|e| {
            invalid(format!(
                "{} is not a qontain agent image: {e}",
                reference.canonical()
            ))
        })?;
        manifest.validate()?;
        for blob in [&manifest.config, &manifest.layers[0]] {
            if self.blobs.verified(&blob.digest)?.is_none() {
                client
                    .download_blob(&self.blobs, &blob.digest, blob.size)
                    .await?;
            }
        }
        let (digest, _) = self.blobs.put(&raw)?;
        self.tag(&reference, &digest)?;
        Ok(digest)
    }

    fn tag(&self, reference: &ImageReference, digest: &str) -> Result<()> {
        self.refs.set(
            reference,
            Tag {
                digest: digest.to_string(),
            },
        )
    }
}

fn descriptor(media_type: &str, digest: String, size: u64) -> Descriptor {
    Descriptor {
        media_type: media_type.into(),
        digest,
        size,
        platform: None,
    }
}

/// Write a gzip'd tar of `dir` to `out`, with sorted entries and zeroed
/// owners and mtimes so the same context always yields the same digest.
///
/// Skipped: the [`DEFAULT_IGNORES`] (`.git`, `target`, `node_modules`,
/// `__pycache__`, `.venv` and `.env`, each only at the root), then whatever
/// `.qontainignore` in `dir` names. Its lines are gitignore-like: `#`
/// comments, `!` re-includes, a trailing `/` matches only directories, a
/// pattern with a `/` other than a trailing one is anchored at the root
/// (otherwise it matches a name at any depth), and `*`, `?` and `**` glob.
/// The last matching line wins. Symlinks pointing out of the context are
/// refused.
pub fn pack_context(dir: &Path, out: impl Write) -> Result<()> {
    let ignore = Ignore::load(dir)?;
    let encoder = flate2::write::GzEncoder::new(out, flate2::Compression::default());
    let mut archive = tar::Builder::new(encoder);
    archive.follow_symlinks(false);
    let mut stack = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(dir.join(&relative))
            .with_context(|| format!("cannot read build context {}", dir.display()))?
            .collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries.into_iter().rev() {
            let path = relative.join(entry.file_name());
            let file_type = entry.file_type()?;
            if ignore.ignored(&path, file_type.is_dir()) {
                continue;
            }
            let metadata = std::fs::symlink_metadata(entry.path())?;
            let mut header = tar::Header::new_gnu();
            header.set_metadata_in_mode(&metadata, tar::HeaderMode::Deterministic);
            header.set_mtime(0);
            if file_type.is_dir() {
                archive.append_data(&mut header, &path, std::io::empty())?;
                stack.push(path);
            } else if file_type.is_symlink() {
                let target = std::fs::read_link(entry.path())?;
                if symlink_escapes(&path, &target) {
                    return Err(invalid(format!(
                        "{} links to {}, outside the build context",
                        path.display(),
                        target.display()
                    )));
                }
                archive.append_link(&mut header, &path, target)?;
            } else if file_type.is_file() {
                archive.append_data(&mut header, &path, std::fs::File::open(entry.path())?)?;
            }
        }
    }
    archive.into_inner()?.finish()?;
    Ok(())
}

struct Rule {
    pattern: String,
    negate: bool,
    dir_only: bool,
    anchored: bool,
}

struct Ignore {
    rules: Vec<Rule>,
}

impl Ignore {
    fn load(dir: &Path) -> Result<Self> {
        let file = match std::fs::read_to_string(dir.join(IGNORE_FILE)) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e).context(IGNORE_FILE),
        };
        Ok(Self::parse(
            DEFAULT_IGNORES.iter().copied().chain(file.lines()),
        ))
    }

    fn parse<'a>(lines: impl Iterator<Item = &'a str>) -> Self {
        let rules = lines
            .filter_map(|line| {
                let line = line.trim_end();
                if line.is_empty() || line.starts_with('#') {
                    return None;
                }
                let (negate, line) = match line.strip_prefix('!') {
                    Some(rest) => (true, rest),
                    None => (false, line),
                };
                let (dir_only, line) = match line.strip_suffix('/') {
                    Some(rest) => (true, rest),
                    None => (false, line),
                };
                let anchored = line.contains('/');
                let pattern = line.trim_start_matches('/').to_string();
                (!pattern.is_empty()).then_some(Rule {
                    pattern,
                    negate,
                    dir_only,
                    anchored,
                })
            })
            .collect();
        Self { rules }
    }

    fn ignored(&self, path: &Path, is_dir: bool) -> bool {
        let full = path.to_string_lossy();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default();
        let mut ignored = false;
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let subject = if rule.anchored { &full } else { &name };
            if glob(rule.pattern.as_bytes(), subject.as_bytes()) {
                ignored = !rule.negate;
            }
        }
        ignored
    }
}

/// `*` and `?` stop at `/`; `**` crosses it.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    match pattern {
        [] => text.is_empty(),
        [b'*', b'*', rest @ ..] => {
            let rest = rest.strip_prefix(b"/").unwrap_or(rest);
            (0..=text.len()).any(|i| glob(rest, &text[i..]))
        }
        [b'*', rest @ ..] => (0..=text.len())
            .take_while(|&i| i == 0 || text[i - 1] != b'/')
            .any(|i| glob(rest, &text[i..])),
        [b'?', rest @ ..] => text.first().is_some_and(|&c| c != b'/') && glob(rest, &text[1..]),
        [c, rest @ ..] => text.first() == Some(c) && glob(rest, &text[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob(b"*.pyc", b"a.pyc"));
        assert!(!glob(b"*.pyc", b"d/a.pyc"));
        assert!(glob(b"**/*.pyc", b"d/e/a.pyc"));
        assert!(glob(b"**/*.pyc", b"a.pyc"));
        assert!(glob(b"data/**", b"data/x/y"));
        assert!(glob(b"te?t", b"test"));
        assert!(!glob(b"te?t", b"te/t"));
    }

    #[test]
    fn ignore_rules() {
        let ignore = Ignore::parse(DEFAULT_IGNORES.iter().copied().chain([
            "# comment",
            "*.log",
            "build/",
            "/docs/*.md",
            "!keep.log",
        ]));
        let check = |path: &str, dir: bool| ignore.ignored(Path::new(path), dir);
        assert!(check(".git", true));
        assert!(check(".env", false));
        assert!(!check("lib/.env", false), "defaults are anchored");
        assert!(!check("lib/target", true), "defaults are anchored");
        assert!(check("x/y.log", false));
        assert!(!check("keep.log", false));
        assert!(check("build", true));
        assert!(
            !check("build", false),
            "trailing slash matches directories only"
        );
        assert!(check("docs/a.md", false));
        assert!(!check("x/docs/a.md", false));

        let reinclude = Ignore::parse(DEFAULT_IGNORES.iter().copied().chain(["!/.env"]));
        assert!(!reinclude.ignored(Path::new(".env"), false));
    }
}
