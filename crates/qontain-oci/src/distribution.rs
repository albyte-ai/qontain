//! OCI distribution client shared by container and agent images: the
//! registry auth challenge flow (Bearer token or Basic), size-capped
//! streaming downloads, and digest verification.

use crate::ImageReference;
use crate::blobs::BlobStore;
use crate::digest::validate_digest;
use crate::error::{OciError, integrity, invalid};
use crate::reference::normalize_registry;
use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, LOCATION, WWW_AUTHENTICATE,
};
use reqwest::{Method, StatusCode, Url};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::Mutex;

pub use crate::digest::sha256_digest;
pub use crate::manifest::OCI_MANIFEST;

pub const USER_ENV: &str = "QONTAIN_REGISTRY_USER";
pub const PASSWORD_ENV: &str = "QONTAIN_REGISTRY_PASSWORD";
/// The only registry the `QONTAIN_REGISTRY_USER`/`PASSWORD` credentials are
/// sent to.
pub const HOST_ENV: &str = "QONTAIN_REGISTRY_HOST";

pub const MAX_MANIFEST_BYTES: u64 = 4 << 20;
const MAX_TOKEN_BYTES: u64 = 1 << 20;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest wait for the next bytes of a response.
pub const READ_TIMEOUT: Duration = Duration::from_secs(60);

fn shared_http() -> reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(CONNECT_TIMEOUT)
                .read_timeout(READ_TIMEOUT)
                .build()
                .expect("HTTP client with the bundled TLS backend")
        })
        .clone()
}

#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// Credentials for one registry, and why none were found if that may
/// surprise the user.
#[derive(Debug, Clone, Default)]
pub struct CredentialLookup {
    pub credentials: Option<Credentials>,
    pub note: Option<String>,
}

impl Credentials {
    pub fn for_registry(registry: &str) -> Option<Self> {
        Self::lookup(registry).credentials
    }

    /// `QONTAIN_REGISTRY_USER`/`PASSWORD` when `QONTAIN_REGISTRY_HOST` names
    /// `registry`, else its entry in `~/.docker/config.json` `auths`.
    /// Docker credential helpers are not run; the note says so.
    pub fn lookup(registry: &str) -> CredentialLookup {
        let docker = std::env::var("HOME")
            .ok()
            .and_then(|home| std::fs::read_to_string(format!("{home}/.docker/config.json")).ok());
        Self::lookup_from(
            registry,
            |name| std::env::var(name).ok().filter(|v| !v.is_empty()),
            docker.as_deref(),
        )
    }

    fn lookup_from(
        registry: &str,
        env: impl Fn(&str) -> Option<String>,
        docker_config: Option<&str>,
    ) -> CredentialLookup {
        let registry = normalize_registry(registry);
        let mut note = None;
        if let (Some(username), Some(password)) = (env(USER_ENV), env(PASSWORD_ENV)) {
            match env(HOST_ENV) {
                Some(host) if normalize_registry(&host) == registry => {
                    return CredentialLookup {
                        credentials: Some(Self { username, password }),
                        note: None,
                    };
                }
                Some(_) => {}
                None => {
                    note = Some(format!(
                        "{USER_ENV} is set but {HOST_ENV} is not, so the credentials were \
                         not used; set {HOST_ENV} to the registry they are for"
                    ));
                }
            }
        }
        if let Some(config) = docker_config {
            if let Some(credentials) = Self::from_docker_config(config, &registry) {
                return CredentialLookup {
                    credentials: Some(credentials),
                    note: None,
                };
            }
            note = note.or_else(|| docker_helper_note(config, &registry));
        }
        CredentialLookup {
            credentials: None,
            note,
        }
    }

    pub fn from_docker_config(config: &str, registry: &str) -> Option<Self> {
        let config: serde_json::Value = serde_json::from_str(config).ok()?;
        let registry = normalize_registry(registry);
        let auth = config
            .get("auths")?
            .as_object()?
            .iter()
            .find(|(key, _)| config_key_host(key) == registry)?
            .1
            .get("auth")?
            .as_str()?;
        let decoded = String::from_utf8(BASE64.decode(auth.trim()).ok()?).ok()?;
        let (username, password) = decoded.split_once(':')?;
        Some(Self {
            username: username.to_string(),
            password: password.to_string(),
        })
    }
}

fn config_key_host(key: &str) -> String {
    let host = key
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or_default();
    normalize_registry(host)
}

fn docker_helper_note(config: &str, registry: &str) -> Option<String> {
    let config: serde_json::Value = serde_json::from_str(config).ok()?;
    let helper = config
        .get("credHelpers")
        .and_then(|h| h.as_object())
        .and_then(|h| h.iter().find(|(key, _)| config_key_host(key) == registry))
        .and_then(|(_, v)| v.as_str())
        .or_else(|| config.get("credsStore").and_then(|v| v.as_str()))?;
    Some(format!(
        "credentials for {registry} may be in the docker credential helper \
         docker-credential-{helper}, which qontain does not run; set {HOST_ENV}, \
         {USER_ENV} and {PASSWORD_ENV} instead"
    ))
}

enum Body<'a> {
    Empty,
    Bytes(&'a [u8]),
    File(&'a Path),
}

pub struct RegistryClient {
    http: reqwest::Client,
    reference: ImageReference,
    origin: Url,
    credentials: Option<Credentials>,
    note: Option<String>,
    scope: String,
    authorization: Mutex<Option<String>>,
}

impl RegistryClient {
    /// A client using `credentials`; with `None` it stays anonymous.
    pub fn new(reference: ImageReference, credentials: Option<Credentials>, push: bool) -> Self {
        let note = match credentials {
            None => Credentials::lookup(&reference.registry).note,
            Some(_) => None,
        };
        Self::build(reference, credentials, note, push)
    }

    /// A client using whatever [`Credentials::lookup`] finds.
    pub fn for_reference(reference: ImageReference, push: bool) -> Self {
        let lookup = Credentials::lookup(&reference.registry);
        Self::build(reference, lookup.credentials, lookup.note, push)
    }

    fn build(
        reference: ImageReference,
        credentials: Option<Credentials>,
        note: Option<String>,
        push: bool,
    ) -> Self {
        let actions = if push { "pull,push" } else { "pull" };
        let origin = Url::parse(&reference.api_base()).expect("validated reference is a URL");
        Self {
            http: shared_http(),
            scope: format!("repository:{}:{}", reference.repository, actions),
            origin,
            reference,
            credentials,
            note,
            authorization: Mutex::new(None),
        }
    }

    pub fn reference(&self) -> &ImageReference {
        &self.reference
    }

    pub async fn blob_exists(&self, digest: &str) -> Result<bool> {
        validate_digest(digest)?;
        let response = self
            .send(
                Method::HEAD,
                &self.reference.blob_url(digest),
                HeaderMap::new(),
                Body::Empty,
            )
            .await?;
        match response.status() {
            StatusCode::OK => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            status => Err(status_error(status, &format!("checking blob {digest}"))),
        }
    }

    /// Monolithic upload from a file: POST to start, PUT the bytes with the
    /// digest.
    pub async fn upload_blob(&self, digest: &str, path: &Path) -> Result<()> {
        validate_digest(digest)?;
        let start = format!("{}/blobs/uploads/", self.reference.api_base());
        let response = self
            .send(Method::POST, &start, HeaderMap::new(), Body::Empty)
            .await?;
        if response.status() != StatusCode::ACCEPTED {
            return Err(status_error(response.status(), "starting blob upload"));
        }
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .context("registry did not return an upload location")?;
        let mut url = Url::parse(&start)?
            .join(location)
            .map_err(|e| invalid(format!("bad upload location {location:?}: {e}")))?;
        url.query_pairs_mut().append_pair("digest", digest);
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, "application/octet-stream".parse()?);
        headers.insert(CONTENT_LENGTH, std::fs::metadata(path)?.len().into());
        let response = self
            .send(Method::PUT, url.as_str(), headers, Body::File(path))
            .await?;
        if response.status() != StatusCode::CREATED {
            return Err(status_error(
                response.status(),
                &format!("uploading blob {digest}"),
            ));
        }
        Ok(())
    }

    pub async fn put_manifest(&self, manifest: &[u8]) -> Result<()> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, OCI_MANIFEST.parse()?);
        let response = self
            .send(
                Method::PUT,
                &self.reference.manifest_url(),
                headers,
                Body::Bytes(manifest),
            )
            .await?;
        if response.status() != StatusCode::CREATED {
            return Err(status_error(response.status(), "pushing manifest"));
        }
        Ok(())
    }

    /// The raw manifest for the client's reference.
    pub async fn get_manifest(&self) -> Result<Vec<u8>> {
        self.fetch_manifest(self.reference.reference(), OCI_MANIFEST)
            .await
    }

    /// Raw manifest bytes, at most [`MAX_MANIFEST_BYTES`]; fetched by digest
    /// they must hash to it.
    pub(crate) async fn fetch_manifest(&self, reference: &str, accept: &str) -> Result<Vec<u8>> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, accept.parse()?);
        let response = self
            .send(
                Method::GET,
                &self.reference.manifest_url_for(reference),
                headers,
                Body::Empty,
            )
            .await?;
        let separator = if reference.starts_with("sha256:") {
            '@'
        } else {
            ':'
        };
        let what = format!(
            "manifest {}/{}{separator}{reference}",
            self.reference.registry, self.reference.repository
        );
        if response.status() != StatusCode::OK {
            return Err(status_error(response.status(), &format!("fetching {what}")));
        }
        let raw = read_capped(response, MAX_MANIFEST_BYTES, &what).await?;
        if reference.starts_with("sha256:") && sha256_digest(&raw) != reference {
            return Err(integrity(format!("{what} does not match its digest")));
        }
        Ok(raw)
    }

    /// Stream a blob into `store`, refusing more than `size` bytes and
    /// anything that does not hash to `digest`.
    pub(crate) async fn download_blob(
        &self,
        store: &BlobStore,
        digest: &str,
        size: u64,
    ) -> Result<PathBuf> {
        validate_digest(digest)?;
        let mut response = self
            .send(
                Method::GET,
                &self.reference.blob_url(digest),
                HeaderMap::new(),
                Body::Empty,
            )
            .await?;
        if response.status() != StatusCode::OK {
            return Err(status_error(
                response.status(),
                &format!("fetching blob {digest}"),
            ));
        }
        if let Some(length) = response.content_length()
            && length > size
        {
            return Err(integrity(format!(
                "blob {digest} is {length} bytes, its descriptor says {size}"
            )));
        }
        let mut writer = store.writer(size)?;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| transport(&e, &self.origin))?
        {
            writer
                .push(&chunk)
                .with_context(|| format!("downloading blob {digest}"))?;
        }
        writer.finish_expecting(digest, size)
    }

    /// Send, attaching the registry authorization only to the registry's
    /// own origin; on a 401 answer the challenge once and retry.
    async fn send(
        &self,
        method: Method,
        url: &str,
        headers: HeaderMap,
        body: Body<'_>,
    ) -> Result<reqwest::Response> {
        let url = Url::parse(url).map_err(|e| invalid(format!("bad registry URL {url}: {e}")))?;
        let ours = same_origin(&url, &self.origin);
        let cached = match ours {
            true => self.authorization.lock().await.clone(),
            false => None,
        };
        let response = self
            .request(&method, &url, &headers, &body, cached.as_deref())
            .await?;
        if response.status() != StatusCode::UNAUTHORIZED || !ours {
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
        let response = self
            .request(&method, &url, &headers, &body, Some(&authorization))
            .await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(self.auth_error(format!(
                "registry {} rejected the credentials (HTTP 401)",
                self.reference.registry
            )));
        }
        Ok(response)
    }

    async fn request(
        &self,
        method: &Method,
        url: &Url,
        headers: &HeaderMap,
        body: &Body<'_>,
        authorization: Option<&str>,
    ) -> Result<reqwest::Response> {
        let mut request = self
            .http
            .request(method.clone(), url.clone())
            .headers(headers.clone());
        if let Some(value) = authorization {
            request = request.header(AUTHORIZATION, value);
        }
        request = match body {
            Body::Empty => request,
            Body::Bytes(bytes) => request.body(bytes.to_vec()),
            Body::File(path) => request.body(tokio::fs::File::open(path).await?),
        };
        request.send().await.map_err(|e| transport(&e, url))
    }

    async fn answer(&self, challenge: &str) -> Result<String> {
        let (scheme, params) = challenge.split_once(' ').unwrap_or((challenge, ""));
        if scheme.eq_ignore_ascii_case("basic") {
            let creds = self.credentials.as_ref().ok_or_else(|| {
                self.auth_error(format!(
                    "registry {} requires credentials",
                    self.reference.registry
                ))
            })?;
            return Ok(basic(creds));
        }
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(self.auth_error(format!(
                "unsupported registry auth challenge: {challenge:?}"
            )));
        }
        let params = parse_challenge(params);
        let realm = params
            .iter()
            .find(|(k, _)| k == "realm")
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| self.auth_error("bearer challenge without a realm".into()))?;
        let realm = Url::parse(realm)
            .map_err(|e| self.auth_error(format!("bad token realm {realm:?}: {e}")))?;
        check_realm(&realm, self.reference.is_loopback())?;
        let mut query: Vec<(String, String)> =
            params.into_iter().filter(|(k, _)| k == "service").collect();
        query.push(("scope".into(), self.scope.clone()));
        let mut request = self.http.get(realm.clone()).query(&query);
        if let Some(creds) = &self.credentials {
            request = request.header(AUTHORIZATION, basic(creds));
        }
        let response = request.send().await.map_err(|e| transport(&e, &realm))?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            let message = match self.credentials {
                Some(_) => "rejected the credentials",
                None => "requires credentials",
            };
            return Err(self.auth_error(format!(
                "registry {} {message} (token request HTTP {status})",
                self.reference.registry
            )));
        }
        if !status.is_success() {
            return Err(status_error(status, "registry token request"));
        }
        let body = read_capped(response, MAX_TOKEN_BYTES, "registry token").await?;
        let token: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| self.auth_error(format!("registry token response is not JSON: {e}")))?;
        let token = token
            .get("token")
            .or_else(|| token.get("access_token"))
            .and_then(|t| t.as_str())
            .ok_or_else(|| self.auth_error("registry token response has no token".into()))?;
        Ok(format!("Bearer {token}"))
    }

    fn auth_error(&self, message: String) -> anyhow::Error {
        let message = match &self.note {
            Some(note) => format!("{message}; {note}"),
            None => message,
        };
        OciError::Auth(message).into()
    }
}

fn same_origin(url: &Url, origin: &Url) -> bool {
    url.scheme() == origin.scheme()
        && url.host_str() == origin.host_str()
        && url.port_or_known_default() == origin.port_or_known_default()
}

/// Credentials go to the token realm, so it must be https unless the
/// registry itself is on this machine.
fn check_realm(realm: &Url, registry_is_loopback: bool) -> Result<()> {
    match realm.scheme() {
        "https" => Ok(()),
        "http" if registry_is_loopback => Ok(()),
        _ => Err(OciError::Auth(format!("refusing token realm {realm}: not https")).into()),
    }
}

fn transport(error: &reqwest::Error, url: &Url) -> anyhow::Error {
    let host = url.host_str().unwrap_or_default();
    let what = if error.is_timeout() {
        "timed out"
    } else {
        "failed"
    };
    OciError::Transport(format!("request to {host} {what}: {error}")).into()
}

fn status_error(status: StatusCode, what: &str) -> anyhow::Error {
    let message = format!("{what} failed (HTTP {status})");
    match status.as_u16() {
        401 | 403 => OciError::Auth(message),
        404 => OciError::NotFound(message),
        408 | 429 | 500..=599 => OciError::Transport(message),
        _ => OciError::Invalid(message),
    }
    .into()
}

async fn read_capped(mut response: reqwest::Response, cap: u64, what: &str) -> Result<Vec<u8>> {
    let too_big = || invalid(format!("{what} is larger than {cap} bytes"));
    if response.content_length().is_some_and(|len| len > cap) {
        return Err(too_big());
    }
    let url = response.url().clone();
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| transport(&e, &url))? {
        if (data.len() + chunk.len()) as u64 > cap {
            return Err(too_big());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

fn basic(creds: &Credentials) -> String {
    format!(
        "Basic {}",
        BASE64.encode(format!("{}:{}", creds.username, creds.password))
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(basic(&hub), "Basic dXNlcjpwYXNz");
    }

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn env_credentials_only_go_to_their_host() {
        let vars = [(USER_ENV, "u"), (PASSWORD_ENV, "p"), (HOST_ENV, "ghcr.io")];
        let found = Credentials::lookup_from("ghcr.io", env(&vars), None);
        assert_eq!(found.credentials.unwrap().username, "u");
        let other = Credentials::lookup_from("registry.evil.example", env(&vars), None);
        assert!(other.credentials.is_none() && other.note.is_none());

        let hub = [
            (USER_ENV, "u"),
            (PASSWORD_ENV, "p"),
            (HOST_ENV, "docker.io"),
        ];
        assert!(
            Credentials::lookup_from("registry-1.docker.io", env(&hub), None)
                .credentials
                .is_some()
        );

        let unscoped = [(USER_ENV, "u"), (PASSWORD_ENV, "p")];
        let lookup = Credentials::lookup_from("ghcr.io", env(&unscoped), None);
        assert!(lookup.credentials.is_none());
        assert!(lookup.note.unwrap().contains(HOST_ENV));
    }

    #[test]
    fn credential_helpers_are_reported() {
        let config = r#"{"auths": {}, "credsStore": "desktop",
                         "credHelpers": {"123.dkr.ecr.us-east-1.amazonaws.com": "ecr-login"}}"#;
        let ecr = Credentials::lookup_from(
            "123.dkr.ecr.us-east-1.amazonaws.com",
            env(&[]),
            Some(config),
        );
        assert!(ecr.credentials.is_none());
        assert!(ecr.note.unwrap().contains("docker-credential-ecr-login"));
        let other = Credentials::lookup_from("ghcr.io", env(&[]), Some(config));
        assert!(other.note.unwrap().contains("docker-credential-desktop"));
    }

    #[test]
    fn token_realms_must_be_https_unless_the_registry_is_local() {
        let http = Url::parse("http://auth.example.com/token").unwrap();
        let https = Url::parse("https://auth.example.com/token").unwrap();
        assert!(check_realm(&https, false).is_ok());
        assert!(check_realm(&http, true).is_ok());
        let err = check_realm(&http, false).unwrap_err();
        assert!(matches!(OciError::find(&err), Some(OciError::Auth(_))));
    }

    #[test]
    fn statuses_map_to_error_kinds() {
        let kind = |code| {
            OciError::find(&status_error(StatusCode::from_u16(code).unwrap(), "x"))
                .unwrap()
                .clone()
        };
        assert!(matches!(kind(404), OciError::NotFound(_)));
        assert!(matches!(kind(401), OciError::Auth(_)));
        assert!(matches!(kind(429), OciError::Transport(_)));
        assert!(matches!(kind(503), OciError::Transport(_)));
        assert!(matches!(kind(400), OciError::Invalid(_)));
    }
}
