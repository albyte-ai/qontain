use crate::digest::validate_digest;
use crate::error::invalid;
use crate::rootfs::Compression;
use anyhow::Result;
use serde::{Deserialize, Serialize};

pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
pub const DOCKER_MANIFEST_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";

/// Configs larger than this are not image configs.
pub(crate) const MAX_CONFIG_BYTES: u64 = 16 << 20;
const MAX_LAYERS: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl Platform {
    pub fn host() -> Self {
        let architecture = oci_architecture(std::env::consts::ARCH, cfg!(target_endian = "little"));
        Self {
            os: "linux".into(),
            architecture: architecture.into(),
            variant: host_variant(architecture).map(str::to_string),
        }
    }

    /// Same os and architecture, and no conflicting variant.
    pub fn runs_on(&self, host: &Platform) -> bool {
        self.os == host.os
            && self.architecture == host.architecture
            && match (&self.variant, &host.variant) {
                (Some(wanted), Some(have)) => wanted == have,
                (Some(_), None) => false,
                (None, _) => true,
            }
    }
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(variant) = &self.variant {
            write!(f, "/{variant}")?;
        }
        Ok(())
    }
}

/// Rust's `std::env::consts::ARCH` name -> the OCI/Go `GOARCH` name.
fn oci_architecture(rust_arch: &'static str, little_endian: bool) -> &'static str {
    match rust_arch {
        "x86_64" => "amd64",
        "x86" => "386",
        "aarch64" => "arm64",
        "powerpc64" if little_endian => "ppc64le",
        "powerpc64" => "ppc64",
        "loongarch64" => "loong64",
        "mips64" if little_endian => "mips64le",
        other => other,
    }
}

fn host_variant(architecture: &str) -> Option<&'static str> {
    match architecture {
        "arm64" => Some("v8"),
        "arm" if cfg!(target_feature = "v7") => Some("v7"),
        "arm" => Some("v6"),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ImageManifest {
    pub schema_version: u32,
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ImageIndex {
    pub manifests: Vec<Descriptor>,
}

pub(crate) enum Fetched {
    Index(ImageIndex),
    Manifest(ImageManifest),
}

pub(crate) fn parse(raw: &[u8]) -> Result<Fetched> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| invalid(format!("manifest is not JSON: {e}")))?;
    if value.get("manifests").is_some() {
        let index = serde_json::from_value(value)
            .map_err(|e| invalid(format!("malformed image index: {e}")))?;
        return Ok(Fetched::Index(index));
    }
    let manifest: ImageManifest = serde_json::from_value(value)
        .map_err(|e| invalid(format!("malformed image manifest: {e}")))?;
    manifest.validate()?;
    Ok(Fetched::Manifest(manifest))
}

impl ImageManifest {
    fn validate(&self) -> Result<()> {
        if self.schema_version != 2 {
            return Err(invalid(format!(
                "Unsupported manifest schema version: {}",
                self.schema_version
            )));
        }
        if self.layers.is_empty() || self.layers.len() > MAX_LAYERS {
            return Err(invalid(format!(
                "manifest has {} layers",
                self.layers.len()
            )));
        }
        const CONFIG_MEDIA_TYPES: [&str; 2] = [
            "application/vnd.docker.container.image.v1+json",
            "application/vnd.oci.image.config.v1+json",
        ];
        if !CONFIG_MEDIA_TYPES.contains(&self.config.media_type.as_str()) {
            return Err(invalid(format!(
                "Unexpected config media type: {}",
                self.config.media_type
            )));
        }
        if self.config.size > MAX_CONFIG_BYTES {
            return Err(invalid(format!(
                "image config is {} bytes",
                self.config.size
            )));
        }
        validate_digest(&self.config.digest)?;
        for layer in &self.layers {
            validate_digest(&layer.digest)?;
            Compression::from_media_type(&layer.media_type)?;
        }
        Ok(())
    }
}

/// The index entry for `host`: an exact variant match first, then one
/// without a variant. Entries without a platform are skipped.
pub(crate) fn select_platform<'a>(
    index: &'a ImageIndex,
    host: &Platform,
) -> Option<&'a Descriptor> {
    let candidates = || {
        index
            .manifests
            .iter()
            .filter(|m| m.platform.as_ref().is_some_and(|p| p.runs_on(host)))
    };
    candidates()
        .find(|m| m.platform.as_ref().and_then(|p| p.variant.as_ref()) == host.variant.as_ref())
        .or_else(|| candidates().next())
}

/// Refuse a config whose declared platform cannot run on `host`.
pub(crate) fn check_config_platform(config: &serde_json::Value, host: &Platform) -> Result<()> {
    let field = |name| {
        config
            .get(name)
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    let (Some(os), Some(architecture)) = (field("os"), field("architecture")) else {
        return Ok(());
    };
    let image = Platform {
        os,
        architecture,
        variant: field("variant"),
    };
    if !image.runs_on(host) {
        return Err(invalid(format!(
            "image is for {image}, this host is {host}"
        )));
    }
    Ok(())
}

/// `config.Env` of an OCI image config.
pub(crate) fn config_env(config: &serde_json::Value) -> Vec<String> {
    config
        .get("config")
        .and_then(|c| c.get("Env"))
        .and_then(|e| e.as_array())
        .into_iter()
        .flatten()
        .filter_map(|e| e.as_str().map(String::from))
        .collect()
}

#[cfg(test)]
mod tests;
