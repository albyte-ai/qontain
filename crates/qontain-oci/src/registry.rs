use anyhow::{Result, bail};
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag: String,
}

impl ImageReference {
    pub fn parse(image: &str) -> Result<Self> {
        let (registry, rest) =
            if image.contains('/') && image.split('/').next().unwrap().contains('.') {
                let parts: Vec<&str> = image.splitn(2, '/').collect();
                (parts[0].to_string(), parts[1].to_string())
            } else {
                (
                    "registry-1.docker.io".to_string(),
                    if image.contains('/') {
                        image.to_string()
                    } else {
                        format!("library/{}", image)
                    },
                )
            };

        let (repository, tag) = if rest.contains(':') {
            let parts: Vec<&str> = rest.splitn(2, ':').collect();
            (parts[0].to_string(), parts[1].to_string())
        } else {
            (rest, "latest".to_string())
        };

        // Every field below is interpolated into live registry URLs
        // (manifest/blob/auth). Validate against OCI-legal charsets so an
        // image ref can't inject '..' (path traversal to a different API
        // path), spaces/'?'/'#' (query/fragment injection), or empty
        // segments (malformed URLs).
        validate_registry(&registry)?;
        validate_repository(&repository)?;
        validate_tag(&tag)?;

        Ok(Self {
            registry,
            repository,
            tag,
        })
    }

    pub fn manifest_url(&self) -> String {
        // tag may be a `sha256:...` digest reference; both tags and digests
        // are valid in the manifests path per the OCI distribution spec.
        format!(
            "https://{}/v2/{}/manifests/{}",
            self.registry, self.repository, self.tag
        )
    }

    pub fn blob_url(&self, digest: &str) -> String {
        format!(
            "https://{}/v2/{}/blobs/{}",
            self.registry, self.repository, digest
        )
    }

    pub fn auth_url(&self) -> String {
        format!(
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{}:pull",
            self.repository
        )
    }
}

/// Registry host: DNS-name plus optional `:port`. No slashes, spaces, or
/// URL metacharacters (would change the host or inject into the path).
fn validate_registry(registry: &str) -> Result<()> {
    if registry.is_empty() || registry.len() > 255 {
        bail!("Invalid registry host: {:?}", registry);
    }
    let ok = registry
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    if !ok || registry.contains("..") {
        bail!("Invalid registry host: {:?}", registry);
    }
    Ok(())
}

/// Repository: one or more path segments of [a-z0-9._-] separated by '/'.
/// Rejects empty segments, '..', uppercase, and URL metacharacters.
fn validate_repository(repository: &str) -> Result<()> {
    if repository.is_empty() || repository.len() > 255 {
        bail!("Invalid repository: {:?}", repository);
    }
    let segments: Vec<&str> = repository.split('/').collect();
    for seg in segments {
        if seg.is_empty() || seg == ".." || seg == "." {
            bail!("Invalid repository segment in {:?}", repository);
        }
        let ok = seg.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
        if !ok {
            bail!("Invalid character in repository {:?}", repository);
        }
    }
    Ok(())
}

/// Tag: OCI tag (`[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`) OR a `sha256:` digest
/// reference. Rejects empty, spaces, '?', '#', '/', and '..'.
fn validate_tag(tag: &str) -> Result<()> {
    if tag.starts_with("sha256:") {
        return validate_digest(tag);
    }
    if tag.is_empty() || tag.len() > 128 {
        bail!("Invalid tag: {:?}", tag);
    }
    let bytes = tag.as_bytes();
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_';
    let rest_ok = bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if !first_ok || !rest_ok {
        bail!("Invalid tag: {:?}", tag);
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct AuthResponse {
    pub token: String,
}

#[derive(Deserialize)]
pub struct Manifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub config: BlobRef,
    pub layers: Vec<BlobRef>,
}

impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 2 {
            bail!(
                "Unsupported manifest schema version: {}",
                self.schema_version
            );
        }
        if self.layers.is_empty() {
            bail!("Manifest has no layers");
        }
        if !self.config.media_type.contains("container.image") {
            bail!("Unexpected config media type: {}", self.config.media_type);
        }
        // Every digest from a (possibly malicious/MITM'd) registry flows
        // into a filesystem cache path and a blob URL. Reject anything that
        // isn't a canonical `sha256:<64 hex>` so it can never path-traverse
        // (e.g. "sha256:../../etc/x") or inject into the URL.
        validate_digest(&self.config.digest)?;
        for layer in &self.layers {
            validate_digest(&layer.digest)?;
        }
        Ok(())
    }
}

/// Enforce the canonical OCI digest form `sha256:<64 lowercase hex>`.
/// This is the single boundary where untrusted digests are sanitized
/// before use as paths or URLs.
pub fn validate_digest(digest: &str) -> Result<()> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        bail!("Invalid digest (expected 'sha256:' prefix): {}", digest);
    };
    // Canonical OCI digests are lowercase hex; enforce it so the character
    // set is exactly [0-9a-f] (no path separators, no traversal, no case
    // ambiguity that could collide cache paths on case-insensitive FSes).
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() && b.is_ascii_hexdigit())
    {
        bail!(
            "Invalid digest (expected 64 lowercase hex chars): {}",
            digest
        );
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct BlobRef {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

pub async fn get_auth_token(image: &ImageReference) -> Result<String> {
    let url = image.auth_url();
    let resp: AuthResponse = reqwest::get(&url)
        .await
        .map_err(|e| anyhow::anyhow!("Auth request failed: {}", e))?
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("Auth response parse failed: {}", e))?;
    Ok(resp.token)
}

pub async fn get_manifest(image: &ImageReference, token: &str) -> Result<Manifest> {
    let client = reqwest::Client::new();
    let resp = client
        .get(image.manifest_url())
        .header("Authorization", format!("Bearer {}", token))
        .header(
            "Accept",
            "application/vnd.docker.distribution.manifest.v2+json",
        )
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Manifest request failed: {}", e))?;

    if !resp.status().is_success() {
        bail!(
            "Failed to fetch manifest for {}:{} (HTTP {})",
            image.repository,
            image.tag,
            resp.status()
        );
    }

    let manifest: Manifest = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("Manifest parse failed: {}", e))?;

    manifest.validate()?;

    Ok(manifest)
}

const MAX_BLOB_SIZE: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB

pub async fn download_blob_to_file(
    image: &ImageReference,
    token: &str,
    digest: &str,
    dest: &std::path::Path,
) -> Result<()> {
    let client = reqwest::Client::new();
    let resp = client
        .get(image.blob_url(digest))
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Blob download failed: {}", e))?;

    if !resp.status().is_success() {
        bail!(
            "Failed to download blob {} (HTTP {})",
            digest,
            resp.status()
        );
    }

    if let Some(content_length) = resp.content_length()
        && content_length > MAX_BLOB_SIZE
    {
        bail!(
            "Blob {} is too large ({} bytes, max {})",
            digest,
            content_length,
            MAX_BLOB_SIZE
        );
    }

    let mut file = tokio::fs::File::create(dest)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to create blob file: {}", e))?;

    let mut stream = resp.bytes_stream();
    let mut total: u64 = 0;

    use tokio::io::AsyncWriteExt;
    use tokio_stream::StreamExt;

    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| anyhow::anyhow!("Blob stream error: {}", e))?;
        total += chunk.len() as u64;
        if total > MAX_BLOB_SIZE {
            bail!(
                "Blob {} exceeded max size during download ({} > {})",
                digest,
                total,
                MAX_BLOB_SIZE
            );
        }
        file.write_all(&chunk)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to write blob chunk: {}", e))?;
    }

    file.flush()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to flush blob file: {}", e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_image() {
        let img = ImageReference::parse("python:3.12").unwrap();
        assert_eq!(img.registry, "registry-1.docker.io");
        assert_eq!(img.repository, "library/python");
        assert_eq!(img.tag, "3.12");
    }

    #[test]
    fn parse_image_with_org() {
        let img = ImageReference::parse("nvidia/cuda:12.0").unwrap();
        assert_eq!(img.registry, "registry-1.docker.io");
        assert_eq!(img.repository, "nvidia/cuda");
        assert_eq!(img.tag, "12.0");
    }

    #[test]
    fn parse_image_with_registry() {
        let img = ImageReference::parse("ghcr.io/owner/repo:v1").unwrap();
        assert_eq!(img.registry, "ghcr.io");
        assert_eq!(img.repository, "owner/repo");
        assert_eq!(img.tag, "v1");
    }

    #[test]
    fn parse_image_no_tag_defaults_latest() {
        let img = ImageReference::parse("ubuntu").unwrap();
        assert_eq!(img.repository, "library/ubuntu");
        assert_eq!(img.tag, "latest");
    }

    #[test]
    fn manifest_url_format() {
        let img = ImageReference::parse("python:3.12").unwrap();
        assert_eq!(
            img.manifest_url(),
            "https://registry-1.docker.io/v2/library/python/manifests/3.12"
        );
    }

    #[test]
    fn blob_url_format() {
        let img = ImageReference::parse("python:3.12").unwrap();
        let url = img.blob_url("sha256:abc123");
        assert_eq!(
            url,
            "https://registry-1.docker.io/v2/library/python/blobs/sha256:abc123"
        );
    }

    #[test]
    fn auth_url_format() {
        let img = ImageReference::parse("python:3.12").unwrap();
        assert!(img.auth_url().contains("library/python"));
        assert!(img.auth_url().contains("scope=repository"));
    }

    #[test]
    fn parse_rejects_url_injection_and_traversal() {
        // Each of these previously flowed into a live manifest/auth URL.
        for bad in [
            "",                       // empty repo -> malformed URL
            "  ",                     // spaces
            "x/../../../secret",      // path traversal in repo
            "app:tag/../../etc",      // traversal via tag
            "img:latest ?a=b",        // space + query injection in tag
            "evil.com/repo:tag#frag", // fragment injection in tag
            "lib/name:",              // empty tag -> .../manifests/
            "UPPER/Case:Tag",         // uppercase repo not allowed
            "reg.io/r:t\nHost: x",    // header/newline injection
        ] {
            assert!(
                ImageReference::parse(bad).is_err(),
                "should reject image ref {bad:?}"
            );
        }
    }

    #[test]
    fn parse_accepts_legal_refs_including_digest_tag() {
        for good in [
            "python:3.12",
            "nvidia/cuda:12.0",
            "ghcr.io/owner/repo:v1",
            "ubuntu",
            "registry.example.com:5000/team/app:1.2.3",
        ] {
            assert!(
                ImageReference::parse(good).is_ok(),
                "should accept {good:?}"
            );
        }
        // Digest reference carried in tag position (this parser's form).
        let by_tag = format!("repo:sha256:{}", "a".repeat(64));
        assert!(
            ImageReference::parse(&by_tag).is_ok(),
            "digest-as-tag should parse"
        );
    }

    #[test]
    fn validate_digest_accepts_canonical_sha256() {
        let ok = format!("sha256:{}", "a".repeat(64));
        assert!(validate_digest(&ok).is_ok());
        assert!(validate_digest(&format!("sha256:{}", "0123456789abcdef".repeat(4))).is_ok());
    }

    #[test]
    fn validate_digest_rejects_traversal_and_malformed() {
        // The attack: a digest that path-traverses when used as a cache path.
        assert!(validate_digest("sha256:../../../../tmp/evil").is_err());
        assert!(validate_digest("sha256:../../etc/shadow").is_err());
        // Wrong prefix, wrong length, non-hex, uppercase, empty.
        assert!(validate_digest("md5:abc").is_err());
        assert!(validate_digest(&format!("sha256:{}", "a".repeat(63))).is_err());
        assert!(validate_digest(&format!("sha256:{}", "a".repeat(65))).is_err());
        assert!(validate_digest("sha256:XYZ").is_err());
        assert!(validate_digest(&format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(validate_digest("").is_err());
        assert!(validate_digest("sha256:").is_err());
    }

    fn blob(digest: &str) -> BlobRef {
        BlobRef {
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            digest: digest.into(),
            size: 1,
        }
    }

    #[test]
    fn manifest_validate_rejects_traversal_digest_in_layer() {
        let good = format!("sha256:{}", "a".repeat(64));
        let m = Manifest {
            schema_version: 2,
            config: BlobRef {
                media_type: "application/vnd.oci.image.config.v1+json container.image".into(),
                digest: good.clone(),
                size: 1,
            },
            layers: vec![blob(&good), blob("sha256:../../../tmp/pwn")],
        };
        let err = m.validate().unwrap_err().to_string();
        assert!(err.contains("Invalid digest"), "unexpected: {err}");
    }
}
