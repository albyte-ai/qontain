//! Minimal OCI distribution client for pushing and pulling qontain agent
//! images, with the registry auth challenge flow (Bearer token or Basic).

use crate::ImageReference;
use crate::registry::validate_digest;
use anyhow::{Context, Result, bail};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

#[derive(Clone, Debug)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl Credentials {
    /// `QONTAIN_REGISTRY_USER`/`QONTAIN_REGISTRY_PASSWORD`, else the
    /// registry's entry in `~/.docker/config.json` `auths`.
    pub fn for_registry(registry: &str) -> Option<Self> {
        if let (Ok(username), Ok(password)) = (
            std::env::var("QONTAIN_REGISTRY_USER"),
            std::env::var("QONTAIN_REGISTRY_PASSWORD"),
        ) {
            return Some(Self { username, password });
        }
        let home = std::env::var("HOME").ok()?;
        let config = std::fs::read_to_string(format!("{home}/.docker/config.json")).ok()?;
        Self::from_docker_config(&config, registry)
    }

    pub fn from_docker_config(config: &str, registry: &str) -> Option<Self> {
        let config: serde_json::Value = serde_json::from_str(config).ok()?;
        let auths = config.get("auths")?.as_object()?;
        let docker_hub = registry == "registry-1.docker.io";
        let auth = auths.iter().find_map(|(key, value)| {
            let host = key
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or_default();
            let matches = host == registry || (docker_hub && host == "index.docker.io");
            matches.then(|| value.get("auth")?.as_str().map(str::to_string))?
        })?;
        let decoded = base64_decode(&auth)?;
        let (username, password) = String::from_utf8(decoded)
            .ok()?
            .split_once(':')
            .map(|(u, p)| (u.to_string(), p.to_string()))?;
        Some(Self { username, password })
    }
}

pub struct RegistryClient {
    http: reqwest::Client,
    reference: ImageReference,
    credentials: Option<Credentials>,
    scope: String,
    authorization: Mutex<Option<String>>,
}

impl RegistryClient {
    pub fn new(reference: ImageReference, credentials: Option<Credentials>, push: bool) -> Self {
        let actions = if push { "pull,push" } else { "pull" };
        Self {
            http: reqwest::Client::new(),
            scope: format!("repository:{}:{}", reference.repository, actions),
            reference,
            credentials,
            authorization: Mutex::new(None),
        }
    }

    pub fn reference(&self) -> &ImageReference {
        &self.reference
    }

    pub async fn blob_exists(&self, digest: &str) -> Result<bool> {
        let response = self
            .send(
                Method::HEAD,
                &self.reference.blob_url(digest),
                HeaderMap::new(),
                None,
            )
            .await?;
        match response.status() {
            StatusCode::OK => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            status => bail!("checking blob {digest} failed (HTTP {status})"),
        }
    }

    /// Monolithic upload: POST to start, PUT the bytes with the digest.
    pub async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> Result<()> {
        let start = format!("{}/blobs/uploads/", self.reference.api_base());
        let response = self
            .send(Method::POST, &start, HeaderMap::new(), None)
            .await?;
        if response.status() != StatusCode::ACCEPTED {
            bail!("starting blob upload failed (HTTP {})", response.status());
        }
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .context("registry did not return an upload location")?;
        let location = if location.starts_with('/') {
            format!(
                "{}://{}{}",
                self.reference.scheme(),
                self.reference.registry,
                location
            )
        } else {
            location.to_string()
        };
        let separator = if location.contains('?') { '&' } else { '?' };
        let url = format!("{location}{separator}digest={digest}");
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, "application/octet-stream".parse()?);
        let response = self.send(Method::PUT, &url, headers, Some(data)).await?;
        if response.status() != StatusCode::CREATED {
            bail!(
                "uploading blob {digest} failed (HTTP {})",
                response.status()
            );
        }
        Ok(())
    }

    pub async fn put_manifest(&self, manifest: Vec<u8>) -> Result<()> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, OCI_MANIFEST.parse()?);
        let response = self
            .send(
                Method::PUT,
                &self.reference.manifest_url(),
                headers,
                Some(manifest),
            )
            .await?;
        if response.status() != StatusCode::CREATED {
            bail!("pushing manifest failed (HTTP {})", response.status());
        }
        Ok(())
    }

    pub async fn get_manifest(&self) -> Result<Vec<u8>> {
        let mut headers = HeaderMap::new();
        headers.insert(reqwest::header::ACCEPT, OCI_MANIFEST.parse()?);
        let response = self
            .send(Method::GET, &self.reference.manifest_url(), headers, None)
            .await?;
        if response.status() != StatusCode::OK {
            bail!(
                "fetching manifest for {} failed (HTTP {})",
                self.reference.canonical(),
                response.status()
            );
        }
        Ok(response.bytes().await?.to_vec())
    }

    /// Download a blob and check it hashes to its digest.
    pub async fn get_blob(&self, digest: &str) -> Result<Vec<u8>> {
        validate_digest(digest)?;
        let response = self
            .send(
                Method::GET,
                &self.reference.blob_url(digest),
                HeaderMap::new(),
                None,
            )
            .await?;
        if response.status() != StatusCode::OK {
            bail!("fetching blob {digest} failed (HTTP {})", response.status());
        }
        let data = response.bytes().await?.to_vec();
        if sha256_digest(&data) != digest {
            bail!("blob {digest} does not match its digest");
        }
        Ok(data)
    }

    /// Send with the cached authorization; on a 401, answer the challenge
    /// once and retry.
    async fn send(
        &self,
        method: Method,
        url: &str,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response> {
        let build = |authorization: Option<&String>| {
            let mut request = self
                .http
                .request(method.clone(), url)
                .headers(headers.clone());
            if let Some(value) = authorization {
                request = request.header(AUTHORIZATION, value);
            }
            if let Some(body) = &body {
                request = request.body(body.clone());
            }
            request
        };
        let cached = self.authorization.lock().await.clone();
        let response = build(cached.as_ref()).send().await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        let challenge = response
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let authorization = self.answer(&challenge).await?;
        *self.authorization.lock().await = Some(authorization.clone());
        let response = build(Some(&authorization)).send().await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            bail!(
                "registry {} rejected the credentials (HTTP 401)",
                self.reference.registry
            );
        }
        Ok(response)
    }

    async fn answer(&self, challenge: &str) -> Result<String> {
        let (scheme, params) = challenge.split_once(' ').unwrap_or((challenge, ""));
        if scheme.eq_ignore_ascii_case("basic") {
            let creds = self
                .credentials
                .as_ref()
                .context("registry requires credentials; set QONTAIN_REGISTRY_USER/PASSWORD")?;
            return Ok(basic(creds));
        }
        if !scheme.eq_ignore_ascii_case("bearer") {
            bail!("unsupported registry auth challenge: {challenge:?}");
        }
        let params = parse_challenge(params);
        let realm = params
            .iter()
            .find(|(k, _)| k == "realm")
            .map(|(_, v)| v.clone())
            .context("bearer challenge without a realm")?;
        let mut query: Vec<(String, String)> =
            params.into_iter().filter(|(k, _)| k == "service").collect();
        query.push(("scope".into(), self.scope.clone()));
        let mut request = self.http.get(&realm).query(&query);
        if let Some(creds) = &self.credentials {
            request = request.header(AUTHORIZATION, basic(creds));
        }
        let response = request.send().await?;
        if !response.status().is_success() {
            bail!("registry token request failed (HTTP {})", response.status());
        }
        let token: serde_json::Value = response.json().await?;
        let token = token
            .get("token")
            .or_else(|| token.get("access_token"))
            .and_then(|t| t.as_str())
            .context("registry token response has no token")?;
        Ok(format!("Bearer {token}"))
    }
}

pub fn sha256_digest(data: &[u8]) -> String {
    let hash = Sha256::digest(data);
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

fn basic(creds: &Credentials) -> String {
    format!(
        "Basic {}",
        base64_encode(format!("{}:{}", creds.username, creds.password).as_bytes())
    )
}

/// `realm="https://x",service="y",scope="z"` -> pairs.
fn parse_challenge(params: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut rest = params.trim();
    while let Some((key, after)) = rest.split_once('=') {
        let key = key.trim().trim_start_matches(',').trim().to_string();
        let (value, remaining) = if let Some(quoted) = after.strip_prefix('"') {
            let end = quoted.find('"').unwrap_or(quoted.len());
            (
                quoted[..end].to_string(),
                quoted.get(end + 1..).unwrap_or(""),
            )
        } else {
            let end = after.find(',').unwrap_or(after.len());
            (after[..end].to_string(), &after[end..])
        };
        pairs.push((key, value));
        rest = remaining.trim_start_matches(',').trim();
    }
    pairs
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(BASE64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for c in text.trim().bytes().filter(|&c| c != b'=') {
        let value = BASE64.iter().position(|&b| b == c)? as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips() {
        for input in ["", "a", "ab", "abc", "user:p@ss:word", "ünïcode"] {
            assert_eq!(
                base64_decode(&base64_encode(input.as_bytes())).unwrap(),
                input.as_bytes()
            );
        }
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn parses_bearer_challenge_parameters() {
        let params = parse_challenge(
            r#"realm="https://auth.example.com/token",service="registry.example.com",scope="repository:a/b:pull""#,
        );
        assert_eq!(
            params,
            vec![
                ("realm".into(), "https://auth.example.com/token".into()),
                ("service".into(), "registry.example.com".into()),
                ("scope".into(), "repository:a/b:pull".into()),
            ]
        );
    }

    #[test]
    fn reads_docker_config_auths() {
        let config = r#"{"auths": {"https://index.docker.io/v1/": {"auth": "dXNlcjpwYXNz"},
                          "ghcr.io": {"auth": "Z2g6dG9rZW4="}}}"#;
        let hub = Credentials::from_docker_config(config, "registry-1.docker.io").unwrap();
        assert_eq!(
            (hub.username.as_str(), hub.password.as_str()),
            ("user", "pass")
        );
        let ghcr = Credentials::from_docker_config(config, "ghcr.io").unwrap();
        assert_eq!(
            (ghcr.username.as_str(), ghcr.password.as_str()),
            ("gh", "token")
        );
        assert!(Credentials::from_docker_config(config, "quay.io").is_none());
    }

    #[test]
    fn sha256_digest_format() {
        assert_eq!(
            sha256_digest(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
