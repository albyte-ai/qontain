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

use super::REDACTED;
use axum::http::{HeaderName, HeaderValue};
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// How often a `from_file` credential's file is checked for a change.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(1);
/// The secret after a scheme (`Bearer <secret>`) is redacted on its own
/// only from this length: a shorter one would match ordinary words.
const MIN_REDACTED_SECRET_LEN: usize = 8;
/// The stored value of a SigV4 credential, which signs instead of sending
/// a value.
const SIGV4_PLACEHOLDER_VALUE: &str = "unused";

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

/// `host` as a credential holds it: an `egress_host` name or IPv4 address
/// without a port, or an IPv6 address (brackets optional) in canonical
/// form. None for anything else.
pub fn credential_host(host: &str) -> Option<String> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = bare.parse::<Ipv6Addr>() {
        return Some(address.to_string());
    }
    super::egress_host(host).filter(|h| !h.contains(':'))
}

/// The host of a request's `host[:port]`, where an IPv6 address is
/// bracketed with a port or bare without one.
fn without_port(host: &str) -> &str {
    if let Some((address, _port)) = host.strip_prefix('[').and_then(|h| h.split_once(']')) {
        return address;
    }
    if host.parse::<Ipv6Addr>().is_ok() {
        return host;
    }
    host.rsplit_once(':').map_or(host, |(name, _port)| name)
}

impl Credential {
    /// A credential for `host` (a host name or IP address, any port).
    /// Errors never contain the value.
    pub fn new(host: &str, header: &str, value: &str) -> anyhow::Result<Self> {
        let normalized = credential_host(host).ok_or_else(|| {
            anyhow::anyhow!("credential host {host:?} is not a host name or IP address")
        })?;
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
            let mut credential = Self::new(
                &resolved.host,
                axum::http::header::AUTHORIZATION.as_str(),
                SIGV4_PLACEHOLDER_VALUE,
            )?;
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

    /// The host this credential is for, in [`credential_host`] form.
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
                    out = out.replace(needle, REDACTED).into();
                }
            }
            return out;
        }
        let current = self.current();
        // Not `to_str`, which refuses the non-ASCII bytes a value may hold.
        let value = std::str::from_utf8(current.as_bytes())
            .expect("every credential value is built from a string");
        let mut needles = vec![value];
        if let Some((_, secret)) = value.split_once(' ')
            && secret.len() >= MIN_REDACTED_SECRET_LEN
        {
            needles.push(secret);
        }
        let mut out = std::borrow::Cow::Borrowed(text);
        for needle in needles.into_iter().filter(|n| !n.is_empty()) {
            if out.contains(needle) {
                out = out.replace(needle, REDACTED).into();
            }
        }
        out
    }

    /// Whether it applies to a request for `host` (`host[:port]`): the
    /// same host, on any port.
    pub(super) fn applies_to(&self, host: &str) -> bool {
        credential_host(without_port(host)).is_some_and(|name| name == self.host)
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("host", &self.host)
            .field("header", &self.header)
            .field("value", &REDACTED)
            .field("sigv4", &self.sigv4.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests;
