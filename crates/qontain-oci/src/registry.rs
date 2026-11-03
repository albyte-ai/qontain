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
        let first = image.split('/').next().unwrap_or_default();
        let names_registry = first.contains('.') || first.contains(':') || first == "localhost";
        let (registry, rest) = if image.contains('/') && names_registry {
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

    /// Plain HTTP only for registries on this machine, as Docker does.
    pub fn scheme(&self) -> &'static str {
        let host = self.registry.split(':').next().unwrap_or_default();
        if host == "localhost" || host == "127.0.0.1" {
            "http"
        } else {
            "https"
        }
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
        // tag may be a `sha256:...` digest reference; both tags and digests
        // are valid in the manifests path per the OCI distribution spec.
        format!("{}/manifests/{}", self.api_base(), self.tag)
    }

    pub fn blob_url(&self, digest: &str) -> String {
        format!("{}/blobs/{}", self.api_base(), digest)
    }

    /// `registry/repository:tag`
    pub fn canonical(&self) -> String {
        format!("{}/{}:{}", self.registry, self.repository, self.tag)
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
        const CONFIG_MEDIA_TYPES: [&str; 2] = [
            "application/vnd.docker.container.image.v1+json",
            "application/vnd.oci.image.config.v1+json",
        ];
        if !CONFIG_MEDIA_TYPES.contains(&self.config.media_type.as_str()) {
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

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json, \
    application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json";

#[derive(Debug, Deserialize)]
struct ManifestIndex {
    manifests: Vec<IndexEntry>,
}

#[derive(Debug, Deserialize)]
struct IndexEntry {
    digest: String,
    platform: Option<Platform>,
}

#[derive(Debug, Deserialize)]
struct Platform {
    os: String,
    architecture: String,
}

fn host_architecture() -> &'static str {
    oci_architecture(std::env::consts::ARCH, cfg!(target_endian = "little"))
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

/// Pick the linux manifest for this host from a multi-platform index.
fn select_platform_digest(index: &ManifestIndex, arch: &str) -> Option<String> {
    index
        .manifests
        .iter()
        .find(|m| {
            m.platform
                .as_ref()
                .is_some_and(|p| p.os == "linux" && p.architecture == arch)
        })
        .map(|m| m.digest.clone())
}

async fn fetch_manifest_json(
    client: &reqwest::Client,
    image: &ImageReference,
    reference: &str,
    token: &str,
) -> Result<serde_json::Value> {
    let url = format!(
        "https://{}/v2/{}/manifests/{}",
        image.registry, image.repository, reference
    );
    let resp = client
        .get(url)
        .header("Authorization", format!("Bearer {}", token))
        .header("Accept", MANIFEST_ACCEPT)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Manifest request failed: {}", e))?;

    if !resp.status().is_success() {
        bail!(
            "Failed to fetch manifest for {}:{} (HTTP {})",
            image.repository,
            reference,
            resp.status()
        );
    }

    resp.json()
        .await
        .map_err(|e| anyhow::anyhow!("Manifest parse failed: {}", e))
}

pub async fn get_manifest(image: &ImageReference, token: &str) -> Result<Manifest> {
    let client = reqwest::Client::new();
    let mut body = fetch_manifest_json(&client, image, &image.tag, token).await?;

    if body.get("manifests").is_some() {
        let index: ManifestIndex = serde_json::from_value(body)
            .map_err(|e| anyhow::anyhow!("Manifest index parse failed: {}", e))?;
        let arch = host_architecture();
        let digest = select_platform_digest(&index, arch).ok_or_else(|| {
            anyhow::anyhow!(
                "{}:{} has no linux/{} image",
                image.repository,
                image.tag,
                arch
            )
        })?;
        body = fetch_manifest_json(&client, image, &digest, token).await?;
    }

    let manifest: Manifest = serde_json::from_value(body)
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
    fn rust_architectures_map_to_oci_names() {
        for (rust, little, oci) in [
            ("x86_64", true, "amd64"),
            ("x86", true, "386"),
            ("aarch64", true, "arm64"),
            ("powerpc64", true, "ppc64le"),
            ("powerpc64", false, "ppc64"),
            ("riscv64", true, "riscv64"),
            ("s390x", false, "s390x"),
            ("loongarch64", true, "loong64"),
        ] {
            assert_eq!(oci_architecture(rust, little), oci, "{rust}");
        }
    }

    #[test]
    fn selects_linux_manifest_for_host_arch_from_index() {
        let index: ManifestIndex = serde_json::from_str(
            r#"{"manifests": [
                {"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": "sha256:attest", "platform": {"os": "unknown", "architecture": "unknown"}},
                {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            select_platform_digest(&index, "amd64").as_deref(),
            Some("sha256:amd")
        );
        assert_eq!(
            select_platform_digest(&index, "arm64").as_deref(),
            Some("sha256:arm")
        );
        assert_eq!(select_platform_digest(&index, "riscv64"), None);
    }

    #[test]
    fn local_registries_are_recognised_and_use_http() {
        for (input, registry, repository, tag) in [
            (
                "localhost:5000/team/agent:1.0",
                "localhost:5000",
                "team/agent",
                "1.0",
            ),
            ("localhost/agent", "localhost", "agent", "latest"),
            ("127.0.0.1:5000/agent:2", "127.0.0.1:5000", "agent", "2"),
        ] {
            let img = ImageReference::parse(input).unwrap();
            assert_eq!(
                (
                    img.registry.as_str(),
                    img.repository.as_str(),
                    img.tag.as_str()
                ),
                (registry, repository, tag)
            );
            assert_eq!(img.scheme(), "http");
        }
        let hub = ImageReference::parse("team/agent:1").unwrap();
        assert_eq!(hub.canonical(), "registry-1.docker.io/team/agent:1");
        assert_eq!(hub.scheme(), "https");
        assert_eq!(
            ImageReference::parse("ghcr.io/albyte-ai/agent:1")
                .unwrap()
                .blob_url("sha256:x"),
            "https://ghcr.io/v2/albyte-ai/agent/blobs/sha256:x"
        );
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
                media_type: "application/vnd.oci.image.config.v1+json".into(),
                digest: good.clone(),
                size: 1,
            },
            layers: vec![blob(&good), blob("sha256:../../../tmp/pwn")],
        };
        let err = m.validate().unwrap_err().to_string();
        assert!(err.contains("Invalid digest"), "unexpected: {err}");
    }
}
