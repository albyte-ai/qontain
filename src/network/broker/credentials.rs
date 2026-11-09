//! Broker-held upstream credentials: the header the broker sets on every
//! request to a host, replacing whatever credential the agent sent.
//!
//! The value is a secret. [`Credential`] keeps it out of `Debug` and offers
//! no way to read it back, it is marked sensitive so the HTTP stack does not
//! index it, and nothing in the broker records it: events, logs and metrics
//! only ever say that a credential was injected.
//!
//! A `from_file` credential follows its file: at most once per
//! [`RELOAD_INTERVAL`], on a request that needs it, the broker checks
//! whether the file changed and reads it again, so a rotated key is used
//! without restarting the agent. A file that cannot be read, or holds no
//! usable secret, keeps the previous value in place.

use axum::http::{HeaderName, HeaderValue};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// How often a `from_file` credential's file is checked for a change.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(1);

/// One broker-held credential for one host. Clones share the value, so a
/// reload is seen by every clone.
#[derive(Clone)]
pub struct Credential {
    host: String,
    header: HeaderName,
    value: Arc<RwLock<HeaderValue>>,
    reload: Option<Arc<Reload>>,
    /// A `sigv4` credential signs each request instead; `header` is then
    /// `authorization` and `value` is unused.
    sigv4: Option<Arc<SigV4>>,
}

/// The keys and scope a `sigv4` credential signs with.
struct SigV4 {
    keys: super::sigv4::AwsKeys,
    region: String,
    service: String,
}

/// Where a `from_file` credential is read again from, and when it last was.
struct Reload {
    spec: crate::spec::credentials::CredentialSpec,
    host_key: String,
    path: std::path::PathBuf,
    interval: Duration,
    state: Mutex<ReloadState>,
}

struct ReloadState {
    checked: Option<Instant>,
    stamp: Option<FileStamp>,
}

/// What changes when a file is rewritten or replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    modified: Option<std::time::SystemTime>,
    len: u64,
    inode: u64,
}

fn file_stamp(path: &std::path::Path) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
        inode: meta.ino(),
    })
}

fn sensitive(value: &str, host: &str) -> anyhow::Result<HeaderValue> {
    let mut value = HeaderValue::from_str(value).map_err(|_| {
        anyhow::anyhow!("credential for {host}: the value is not a valid header value")
    })?;
    value.set_sensitive(true);
    Ok(value)
}

impl Credential {
    /// A credential for `host` (a host name, any port). Errors never contain
    /// the value.
    pub fn new(host: &str, header: &str, value: &str) -> anyhow::Result<Self> {
        let normalized = super::egress_host(host)
            .filter(|h| !h.contains(':'))
            .ok_or_else(|| anyhow::anyhow!("credential host {host:?} is not a host name"))?;
        let header = HeaderName::from_bytes(header.trim().to_ascii_lowercase().as_bytes())
            .map_err(|_| {
                anyhow::anyhow!("credential for {host}: invalid header name {header:?}")
            })?;
        let value = sensitive(value, host)?;
        Ok(Self {
            host: normalized,
            header,
            value: Arc::new(RwLock::new(value)),
            reload: None,
            sigv4: None,
        })
    }

    /// From a credential read from a spec; a `from_file` one follows its
    /// file from then on.
    pub fn from_resolved(
        resolved: &crate::spec::credentials::ResolvedCredential,
    ) -> anyhow::Result<Self> {
        Self::from_resolved_every(resolved, RELOAD_INTERVAL)
    }

    fn from_resolved_every(
        resolved: &crate::spec::credentials::ResolvedCredential,
        interval: Duration,
    ) -> anyhow::Result<Self> {
        if let Some(aws) = &resolved.sigv4 {
            let mut credential = Self::new(&resolved.host, "authorization", "unused")?;
            credential.sigv4 = Some(Arc::new(SigV4 {
                keys: super::sigv4::AwsKeys {
                    access_key_id: aws.access_key_id.clone(),
                    secret_access_key: aws.secret_access_key.clone(),
                    session_token: aws.session_token.clone(),
                },
                region: aws.region.clone(),
                service: aws.service.clone(),
            }));
            return Ok(credential);
        }
        let mut credential = Self::new(&resolved.host, &resolved.header, &resolved.value)?;
        if let Some((spec, host_key)) = &resolved.reload
            && let Some(path) = &spec.from_file
        {
            let path = std::path::PathBuf::from(path);
            credential.reload = Some(Arc::new(Reload {
                spec: spec.clone(),
                host_key: host_key.clone(),
                state: Mutex::new(ReloadState {
                    checked: Some(Instant::now()),
                    stamp: file_stamp(&path),
                }),
                path,
                interval,
            }));
        }
        Ok(credential)
    }

    /// The host this credential is for, in `egress_host` form.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The header it is sent in.
    pub fn header(&self) -> &HeaderName {
        &self.header
    }

    /// The value to send, after picking up a changed file.
    pub(super) fn value(&self) -> HeaderValue {
        self.refresh();
        self.current()
    }

    fn current(&self) -> HeaderValue {
        self.value.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Read the file again if it changed since the last check, at most once
    /// per interval. Concurrent requests do not wait for one another: only
    /// one checks, the others use the value in place.
    fn refresh(&self) {
        let Some(reload) = &self.reload else { return };
        let Ok(mut state) = reload.state.try_lock() else {
            return;
        };
        if state
            .checked
            .is_some_and(|at| at.elapsed() < reload.interval)
        {
            return;
        }
        state.checked = Some(Instant::now());
        let stamp = file_stamp(&reload.path);
        if stamp == state.stamp {
            return;
        }
        state.stamp = stamp;
        // Errors name the host and the file, never the secret.
        match reload
            .spec
            .resolve(&reload.host_key)
            .and_then(|value| sensitive(&value, &reload.host_key))
        {
            Ok(value) => {
                *self.value.write().unwrap_or_else(|e| e.into_inner()) = value;
                tracing::info!(host = %self.host, "Reloaded a broker-held credential from its file");
            }
            Err(e) => tracing::warn!(
                host = %self.host,
                error = %e,
                "Keeping the previous broker-held credential: its file changed but cannot be used"
            ),
        }
    }

    /// Whether it signs requests (SigV4) rather than setting a header.
    pub(super) fn is_sigv4(&self) -> bool {
        self.sigv4.is_some()
    }

    /// The header to set and its value, for a header credential.
    pub(super) fn header_value(&self) -> Option<(HeaderName, HeaderValue)> {
        self.sigv4
            .is_none()
            .then(|| (self.header.clone(), self.value()))
    }

    /// Sign a request about to be sent (SigV4 credentials only; others
    /// set their header in [`super::headers::upstream_request`]).
    pub(super) fn sign(
        &self,
        method: &str,
        url: &reqwest::Url,
        headers: &mut axum::http::HeaderMap,
        body: &[u8],
    ) {
        if let Some(aws) = &self.sigv4 {
            let scope = super::sigv4::Scope {
                region: &aws.region,
                service: &aws.service,
                time: crate::state::clock::now_secs(),
            };
            super::sigv4::sign(&aws.keys, &scope, method, url, headers, body);
        }
    }

    /// `text` with every occurrence of the secret replaced, for anything the
    /// broker records about a response (an upstream that reflects request
    /// headers would otherwise put it in the flight recorder).
    pub(super) fn redact<'a>(&self, text: &'a str) -> std::borrow::Cow<'a, str> {
        if let Some(aws) = &self.sigv4 {
            let keys = &aws.keys;
            let needles = [
                Some(keys.secret_access_key.as_str()),
                keys.session_token.as_deref(),
                Some(keys.access_key_id.as_str()),
            ];
            let mut out = std::borrow::Cow::Borrowed(text);
            for needle in needles.into_iter().flatten().filter(|n| !n.is_empty()) {
                if out.contains(needle) {
                    out = out.replace(needle, "<redacted>").into();
                }
            }
            return out;
        }
        let current = self.current();
        let Ok(value) = current.to_str() else {
            return text.into();
        };
        // The whole value, and the secret alone after a scheme.
        let mut needles = vec![value];
        if let Some((_, secret)) = value.split_once(' ')
            && secret.len() >= 8
        {
            needles.push(secret);
        }
        let mut out = std::borrow::Cow::Borrowed(text);
        for needle in needles {
            if out.contains(needle) {
                out = out.replace(needle, "<redacted>").into();
            }
        }
        out
    }

    /// Whether it applies to a request for `host` (`egress_host` form): the
    /// same host name, on any port.
    pub(super) fn applies_to(&self, host: &str) -> bool {
        host.rsplit_once(':').map_or(host, |(name, _)| name) == self.host
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("host", &self.host)
            .field("header", &self.header)
            .field("value", &"<redacted>")
            .field("sigv4", &self.sigv4.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_hide_their_value_and_match_any_port() {
        let c = Credential::new("API.Anthropic.com.", "X-Api-Key", "sk-hidden-1").unwrap();
        assert_eq!(c.host(), "api.anthropic.com");
        assert_eq!(c.header().as_str(), "x-api-key");
        assert!(c.value().is_sensitive());
        assert!(!format!("{c:?}").contains("sk-hidden-1"));
        assert!(c.applies_to("api.anthropic.com"));
        assert!(c.applies_to("api.anthropic.com:443"));
        assert!(!c.applies_to("x.api.anthropic.com"));

        let err = Credential::new("h", "x", "bad\nsk-hidden-2")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("sk-hidden-2"), "{err}");
        assert!(Credential::new("h:443", "x", "v").is_err());

        let bearer = Credential::new("h", "authorization", "Bearer sk-hidden-3").unwrap();
        assert_eq!(
            bearer.redact("got Bearer sk-hidden-3 and sk-hidden-3"),
            "got <redacted> and <redacted>"
        );
        assert!(matches!(
            bearer.redact("nothing here"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert!(Credential::new("h", "bad header", "v").is_err());
    }

    fn file_credential(path: &std::path::Path) -> crate::spec::credentials::ResolvedCredential {
        let spec: crate::spec::credentials::CredentialSpec = serde_yaml::from_str(&format!(
            "{{header: authorization, scheme: Bearer, from_file: {}}}",
            path.display()
        ))
        .unwrap();
        crate::spec::credentials::ResolvedCredential {
            host: "api.example.com".into(),
            header: "authorization".into(),
            value: spec.resolve("api.example.com").unwrap(),
            reload: Some((spec, "api.example.com".into())),
            sigv4: None,
        }
    }

    fn replace(path: &std::path::Path, contents: &str) {
        let tmp = path.with_extension("new");
        std::fs::write(&tmp, contents).unwrap();
        std::fs::rename(&tmp, path).unwrap();
    }

    #[test]
    fn a_file_credential_follows_its_file_and_keeps_its_value_when_the_file_breaks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "sk-first\n").unwrap();
        let c = Credential::from_resolved_every(&file_credential(&path), Duration::ZERO).unwrap();
        let shared = c.clone();
        assert_eq!(c.value(), "Bearer sk-first");

        replace(&path, "sk-second");
        assert_eq!(c.value(), "Bearer sk-second");
        assert!(c.value().is_sensitive());
        // Clones share the value, and redaction uses the current one.
        assert_eq!(shared.value(), "Bearer sk-second");
        assert_eq!(
            c.redact("echo sk-second sk-first"),
            "echo <redacted> sk-first"
        );

        replace(&path, "  \n");
        assert_eq!(c.value(), "Bearer sk-second");
        replace(&path, "bad\u{7}key");
        assert_eq!(c.value(), "Bearer sk-second");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(c.value(), "Bearer sk-second");
        std::fs::write(&path, "sk-third").unwrap();
        assert_eq!(c.value(), "Bearer sk-third");
    }

    #[test]
    fn a_file_credential_is_checked_at_most_once_per_interval() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "sk-first").unwrap();
        let c = Credential::from_resolved_every(&file_credential(&path), Duration::from_secs(3600))
            .unwrap();
        replace(&path, "sk-second");
        assert_eq!(c.value(), "Bearer sk-first");
    }

    #[test]
    fn credentials_from_the_environment_never_reload() {
        let c = Credential::new("h", "x-api-key", "sk-env").unwrap();
        assert!(c.reload.is_none());
        assert_eq!(c.value(), "sk-env");
    }
}
