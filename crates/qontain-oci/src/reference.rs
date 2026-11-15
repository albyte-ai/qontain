use crate::digest::{is_digest, validate_digest};
use crate::error::invalid;
use anyhow::Result;

pub const DOCKER_HUB: &str = "registry-1.docker.io";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    /// `latest` when neither a tag nor a digest is given.
    pub tag: Option<String>,
    pub digest: Option<String>,
}

impl ImageReference {
    /// `[registry/]repository[:tag][@sha256:...]`. Docker Hub names
    /// (`docker.io`, `index.docker.io`, or none) all mean
    /// `registry-1.docker.io`, with `library/` for single-name repositories.
    pub fn parse(image: &str) -> Result<Self> {
        let (name, mut digest) = match image.rsplit_once('@') {
            Some((name, digest)) => {
                validate_digest(digest)?;
                (name, Some(digest.to_string()))
            }
            None => (image, None),
        };

        let first = name.split('/').next().unwrap_or_default();
        let names_registry = first.contains('.') || first.contains(':') || first == "localhost";
        let (registry, rest) = match name.split_once('/') {
            Some((registry, rest)) if names_registry => (normalize_registry(registry), rest),
            _ => (DOCKER_HUB.to_string(), name),
        };
        let rest = if registry == DOCKER_HUB && !rest.contains('/') {
            format!("library/{rest}")
        } else {
            rest.to_string()
        };

        let (repository, mut tag) = match rest.split_once(':') {
            Some((repository, tag)) => (repository.to_string(), Some(tag.to_string())),
            None => (rest, None),
        };
        if let Some(legacy) = tag.as_deref().filter(|t| is_digest(t)) {
            if digest.is_some() {
                return Err(invalid(format!("Invalid image reference: {image:?}")));
            }
            validate_digest(legacy)?;
            digest = Some(legacy.to_string());
            tag = None;
        }
        if tag.is_none() && digest.is_none() {
            tag = Some("latest".to_string());
        }

        validate_registry(&registry)?;
        validate_repository(&repository)?;
        if let Some(tag) = &tag {
            validate_tag(tag)?;
        }

        Ok(Self {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// What the manifest is fetched by: the digest when there is one.
    pub fn reference(&self) -> &str {
        self.digest
            .as_deref()
            .or(self.tag.as_deref())
            .unwrap_or("latest")
    }

    pub fn is_loopback(&self) -> bool {
        is_loopback_host(host_of(&self.registry))
    }

    /// Plain HTTP only for registries on this machine, as Docker does.
    pub fn scheme(&self) -> &'static str {
        if self.is_loopback() { "http" } else { "https" }
    }

    /// `{scheme}://{registry}/v2/{repository}`
    pub fn api_base(&self) -> String {
        format!(
            "{}://{}/v2/{}",
            self.scheme(),
            self.registry,
            self.repository
        )
    }

    pub fn manifest_url(&self) -> String {
        self.manifest_url_for(self.reference())
    }

    pub fn manifest_url_for(&self, reference: &str) -> String {
        format!("{}/manifests/{}", self.api_base(), reference)
    }

    pub fn blob_url(&self, digest: &str) -> String {
        format!("{}/blobs/{}", self.api_base(), digest)
    }

    /// `registry/repository[:tag][@digest]`; one spelling per image, so
    /// `alpine` and `docker.io/library/alpine:latest` are equal.
    pub fn canonical(&self) -> String {
        let mut out = format!("{}/{}", self.registry, self.repository);
        if let Some(tag) = &self.tag {
            out.push(':');
            out.push_str(tag);
        }
        if let Some(digest) = &self.digest {
            out.push('@');
            out.push_str(digest);
        }
        out
    }
}

pub(crate) fn normalize_registry(registry: &str) -> String {
    match registry {
        "docker.io" | "index.docker.io" => DOCKER_HUB.to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn host_of(authority: &str) -> &str {
    authority.split(':').next().unwrap_or_default()
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// DNS name plus optional `:port`; nothing that could change the host or
/// inject into a URL path.
fn validate_registry(registry: &str) -> Result<()> {
    let ok = !registry.is_empty()
        && registry.len() <= 255
        && !registry.contains("..")
        && registry
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    if !ok {
        return Err(invalid(format!("Invalid registry host: {registry:?}")));
    }
    Ok(())
}

/// Path segments of `[a-z0-9._-]`, no empty, `.` or `..` segments.
fn validate_repository(repository: &str) -> Result<()> {
    if repository.is_empty() || repository.len() > 255 {
        return Err(invalid(format!("Invalid repository: {repository:?}")));
    }
    for seg in repository.split('/') {
        if seg.is_empty() || seg == ".." || seg == "." {
            return Err(invalid(format!(
                "Invalid repository segment in {repository:?}"
            )));
        }
        if !seg.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err(invalid(format!(
                "Invalid character in repository {repository:?}"
            )));
        }
    }
    Ok(())
}

/// `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`
fn validate_tag(tag: &str) -> Result<()> {
    let bytes = tag.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if !ok {
        return Err(invalid(format!("Invalid tag: {tag:?}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
