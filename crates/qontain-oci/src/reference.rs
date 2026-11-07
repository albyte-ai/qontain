use crate::digest::validate_digest;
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
        if let Some(legacy) = tag.as_deref().filter(|t| t.starts_with("sha256:")) {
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
mod tests {
    use super::*;

    fn parts(image: &str) -> (String, String, Option<String>, Option<String>) {
        let r = ImageReference::parse(image).unwrap();
        (r.registry, r.repository, r.tag, r.digest)
    }

    #[test]
    fn docker_hub_names_normalize() {
        for image in [
            "alpine",
            "alpine:latest",
            "library/alpine",
            "docker.io/alpine",
            "docker.io/library/alpine:latest",
            "index.docker.io/library/alpine",
            "registry-1.docker.io/library/alpine:latest",
        ] {
            assert_eq!(
                ImageReference::parse(image).unwrap().canonical(),
                "registry-1.docker.io/library/alpine:latest",
                "{image}"
            );
        }
        assert_eq!(
            parts("nvidia/cuda:12.0"),
            (
                DOCKER_HUB.into(),
                "nvidia/cuda".into(),
                Some("12.0".into()),
                None
            )
        );
        assert_eq!(
            parts("ghcr.io/owner/repo:v1"),
            (
                "ghcr.io".into(),
                "owner/repo".into(),
                Some("v1".into()),
                None
            )
        );
    }

    #[test]
    fn digest_references() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let by_digest = ImageReference::parse(&format!("python@{digest}")).unwrap();
        assert_eq!(by_digest.tag, None);
        assert_eq!(by_digest.reference(), digest);
        assert_eq!(
            by_digest.canonical(),
            format!("registry-1.docker.io/library/python@{digest}")
        );
        let both = ImageReference::parse(&format!("ghcr.io/a/b:1.0@{digest}")).unwrap();
        assert_eq!(
            (both.tag.as_deref(), both.reference()),
            (Some("1.0"), digest.as_str())
        );
        let legacy = ImageReference::parse(&format!("repo:{digest}")).unwrap();
        assert_eq!(legacy.digest.as_deref(), Some(digest.as_str()));
        assert!(ImageReference::parse("python@sha256:short").is_err());
        assert!(ImageReference::parse(&format!("repo:{digest}@{digest}")).is_err());
    }

    #[test]
    fn local_registries_use_http() {
        for (input, registry, repository) in [
            (
                "localhost:5000/team/agent:1.0",
                "localhost:5000",
                "team/agent",
            ),
            ("localhost/agent", "localhost", "agent"),
            ("127.0.0.1:5000/agent:2", "127.0.0.1:5000", "agent"),
        ] {
            let img = ImageReference::parse(input).unwrap();
            assert_eq!(
                (img.registry.as_str(), img.repository.as_str()),
                (registry, repository)
            );
            assert_eq!(img.scheme(), "http");
        }
        assert_eq!(
            ImageReference::parse("team/agent:1").unwrap().scheme(),
            "https"
        );
        assert_eq!(
            ImageReference::parse("127.example.com/agent")
                .unwrap()
                .scheme(),
            "https"
        );
    }

    #[test]
    fn urls() {
        let img = ImageReference::parse("python:3.12").unwrap();
        assert_eq!(
            img.manifest_url(),
            "https://registry-1.docker.io/v2/library/python/manifests/3.12"
        );
        assert_eq!(
            img.blob_url("sha256:abc123"),
            "https://registry-1.docker.io/v2/library/python/blobs/sha256:abc123"
        );
    }

    #[test]
    fn parse_rejects_url_injection_and_traversal() {
        for bad in [
            "",
            "  ",
            "x/../../../secret",
            "app:tag/../../etc",
            "img:latest ?a=b",
            "evil.com/repo:tag#frag",
            "lib/name:",
            "UPPER/Case:Tag",
            "reg.io/r:t\nHost: x",
        ] {
            assert!(ImageReference::parse(bad).is_err(), "{bad:?}");
        }
    }
}
