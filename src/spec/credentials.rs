//! Broker-held upstream credentials (`permissions.network.credentials`) and
//! explicitly allowed unmetered endpoints (`permissions.network.unmetered`).
//!
//! A credential names where its secret comes from (a variable of qontain's
//! own environment, or a file), never the secret itself, so a spec carrying
//! one can be printed, stored and shared. The secret is read when the agent
//! starts and lives only in the broker's memory: the agent never sees it.

use super::name::is_env_var_name;
use super::outbound::{OutboundEntry, covers_host};
use crate::network::broker::egress_host;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

/// Allowlisted host -> the credential the broker injects for it.
pub type CredentialMap = BTreeMap<String, CredentialSpec>;

/// Settings of an OAuth client. The broker runs no OAuth flow, so a
/// credential naming one is refused with that reason.
const OAUTH_FIELDS: &[&str] = &[
    "oauth",
    "oauth2",
    "client_id",
    "client_secret",
    "grant_type",
    "token_url",
    "token_endpoint",
    "authorization_url",
    "authorization_endpoint",
    "auth_url",
    "redirect_uri",
    "refresh_token",
    "scope",
    "scopes",
    "issuer",
    "audience",
];

/// Reads an MCP server's `credential`, refusing OAuth client settings with
/// the reason (the broker runs no OAuth flow) instead of "unknown field".
pub fn deserialize_without_oauth<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<CredentialSpec>, D::Error> {
    use serde::de::Error;
    let Some(value) = Option::<serde_json::Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let oauth = value
        .as_object()
        .and_then(|fields| OAUTH_FIELDS.iter().find(|f| fields.contains_key(**f)));
    if let Some(field) = oauth {
        return Err(D::Error::custom(format!(
            "credential: {field} is an OAuth setting, and qontain does not run OAuth flows; \
             obtain a token yourself and set it with header, scheme and from_env or from_file"
        )));
    }
    CredentialSpec::deserialize(value)
        .map(Some)
        .map_err(D::Error::custom)
}

/// One broker-held credential: the header the broker sets on every request
/// to the host, and where the secret is read from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialSpec {
    /// The header to set, e.g. `x-api-key` or `authorization`. Empty for a
    /// `sigv4` credential.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub header: String,
    /// Put before the secret with a space, e.g. `Bearer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// A variable of qontain's own environment holding the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_env: Option<String>,
    /// A file holding the secret (surrounding whitespace is trimmed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_file: Option<String>,
    /// Sign requests with AWS Signature Version 4 instead of setting a
    /// header; nothing else may be set then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sigv4: Option<SigV4Spec>,
}

/// An AWS credential the broker signs requests with.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SigV4Spec {
    /// The signing name, e.g. `bedrock` (for `bedrock-runtime` hosts too).
    pub service: String,
    /// Default: the host's region label (`bedrock-runtime.<region>.amazonaws.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// The variables of qontain's own environment holding the keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_env: Option<AwsEnvVars>,
}

/// Variable names for AWS keys; each defaults to the standard one.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AwsEnvVars {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_access_key: Option<String>,
    /// When named, it must be set; the default `AWS_SESSION_TOKEN` is used
    /// if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
}

impl SigV4Spec {
    /// (access key id, secret access key, session token, whether the
    /// session token must be set) variable names.
    fn vars(&self) -> (&str, &str, &str, bool) {
        let env = self.from_env.as_ref();
        fn pick<'a>(v: Option<&'a String>, default: &'static str) -> &'a str {
            v.map_or(default, String::as_str)
        }
        (
            pick(
                env.and_then(|e| e.access_key_id.as_ref()),
                "AWS_ACCESS_KEY_ID",
            ),
            pick(
                env.and_then(|e| e.secret_access_key.as_ref()),
                "AWS_SECRET_ACCESS_KEY",
            ),
            pick(
                env.and_then(|e| e.session_token.as_ref()),
                "AWS_SESSION_TOKEN",
            ),
            env.is_some_and(|e| e.session_token.is_some()),
        )
    }

    /// The region requests to `host` are signed for.
    pub fn region_for(&self, host: &str) -> Option<String> {
        if let Some(region) = &self.region {
            return Some(region.clone());
        }
        let host = host.to_ascii_lowercase();
        let labels: Vec<&str> = host.split('.').collect();
        match labels[..] {
            [_, region, "amazonaws", "com"] => Some(region.to_string()),
            _ => None,
        }
    }

    fn validate(&self, host: &str) -> Result<(), String> {
        let word = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if !word(&self.service) {
            return Err(format!(
                "sigv4 service {:?} is not a signing name",
                self.service
            ));
        }
        match self.region_for(host) {
            Some(region) if word(&region) => {}
            Some(region) => return Err(format!("sigv4 region {region:?} is not a region")),
            None => {
                return Err(
                    "sigv4 needs a region: the host does not name one, so set region".into(),
                );
            }
        }
        let (id, secret, token, _) = self.vars();
        for var in [id, secret, token] {
            if !is_env_var_name(var) {
                return Err(format!("sigv4 from_env {var:?} is not a variable name"));
            }
        }
        Ok(())
    }

    /// Read the keys from qontain's environment. Errors name variables,
    /// never values.
    pub fn resolve(&self, host: &str) -> anyhow::Result<ResolvedSigV4> {
        let (id, secret, token, token_required) = self.vars();
        let read = |var: &str| -> anyhow::Result<Option<String>> {
            let Some(value) = std::env::var_os(var) else {
                return Ok(None);
            };
            let value = value.into_string().map_err(|_| {
                anyhow::anyhow!(
                    "credential for {host}: environment variable {var} is not valid UTF-8"
                )
            })?;
            let value = value.trim();
            Ok((!value.is_empty()).then(|| value.to_string()))
        };
        let required = |var: &str| -> anyhow::Result<String> {
            read(var)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "credential for {host}: environment variable {var} is not set in qontain's \
                     environment (export it before starting the agent)"
                )
            })
        };
        let session_token = if token_required {
            Some(required(token)?)
        } else {
            read(token)?
        };
        Ok(ResolvedSigV4 {
            region: self
                .region_for(host)
                .ok_or_else(|| anyhow::anyhow!("credential for {host}: sigv4 needs a region"))?,
            service: self.service.clone(),
            access_key_id: required(id)?,
            secret_access_key: required(secret)?,
            session_token,
        })
    }
}

/// AWS keys read for a `sigv4` credential: secrets, never printed, logged
/// or serialized.
pub struct ResolvedSigV4 {
    pub region: String,
    pub service: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for ResolvedSigV4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedSigV4")
            .field("region", &self.region)
            .field("service", &self.service)
            .field("keys", &"<redacted>")
            .finish()
    }
}

/// Headers the broker owns or the HTTP stack recomputes: a credential in
/// one of them would be dropped or would break the request.
const RESERVED_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    crate::network::broker::TOKEN_HEADER,
];

impl CredentialSpec {
    /// Checks that need only the credential: a usable header and scheme,
    /// and exactly one source.
    pub fn validate(&self, host: &str) -> anyhow::Result<()> {
        let context = |what: String| anyhow::anyhow!("credential for {host}: {what}");
        if let Some(sigv4) = &self.sigv4 {
            if !self.header.is_empty()
                || self.scheme.is_some()
                || self.from_env.is_some()
                || self.from_file.is_some()
            {
                return Err(context(
                    "a sigv4 credential takes no header, scheme, from_env or from_file".into(),
                ));
            }
            return sigv4.validate(host).map_err(context);
        }
        if self.header.trim().is_empty() {
            return Err(context("set header (or sigv4)".into()));
        }
        let header = self.header.trim().to_ascii_lowercase();
        if axum::http::HeaderName::from_bytes(header.as_bytes()).is_err() {
            return Err(context(format!(
                "header {:?} is not a valid header name",
                self.header
            )));
        }
        if RESERVED_HEADERS.contains(&header.as_str()) {
            return Err(context(format!(
                "header {header} cannot carry a credential"
            )));
        }
        if let Some(scheme) = &self.scheme
            && (scheme.is_empty()
                || !scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)))
        {
            return Err(context(format!(
                "scheme {scheme:?} must be a single word such as Bearer"
            )));
        }
        match (&self.from_env, &self.from_file) {
            (Some(_), Some(_)) => Err(context(
                "set one of from_env and from_file, not both".into(),
            )),
            (None, None) => Err(context("set from_env or from_file".into())),
            (Some(var), None) if !is_env_var_name(var) => {
                Err(context(format!("from_env {var:?} is not a variable name")))
            }
            (None, Some(path)) if path.trim().is_empty() => {
                Err(context("from_file is empty".into()))
            }
            _ => Ok(()),
        }
    }

    /// The header name, lowercased.
    pub fn header_name(&self) -> String {
        self.header.trim().to_ascii_lowercase()
    }

    /// The header value: the secret, after the scheme if there is one.
    /// Errors name the source, never the secret.
    pub fn resolve(&self, host: &str) -> anyhow::Result<String> {
        self.validate(host)?;
        let (secret, source) = match (&self.from_env, &self.from_file) {
            (Some(var), _) => {
                let value = std::env::var_os(var).ok_or_else(|| {
                    anyhow::anyhow!(
                        "credential for {host}: environment variable {var} is not set in qontain's \
                         environment (export it before starting the agent)"
                    )
                })?;
                let value = value.into_string().map_err(|_| {
                    anyhow::anyhow!(
                        "credential for {host}: environment variable {var} is not valid UTF-8"
                    )
                })?;
                (value, format!("environment variable {var}"))
            }
            (None, Some(path)) => {
                let text = std::fs::read_to_string(path).map_err(|e| {
                    anyhow::anyhow!("credential for {host}: cannot read from_file {path}: {e}")
                })?;
                (text, format!("file {path}"))
            }
            (None, None) => anyhow::bail!(
                "credential for {host}: a sigv4 credential signs requests and has no header value"
            ),
        };
        let secret = secret.trim();
        if secret.is_empty() {
            anyhow::bail!("credential for {host}: {source} is empty");
        }
        let value = match &self.scheme {
            Some(scheme) => format!("{scheme} {secret}"),
            None => secret.to_string(),
        };
        if axum::http::HeaderValue::from_str(&value).is_err() {
            anyhow::bail!("credential for {host}: {source} holds characters a header cannot carry");
        }
        Ok(value)
    }
}

/// The credential's host key in `egress_host` form, or an error. A port is
/// refused: a credential belongs to a host on every port.
fn credential_host(host: &str) -> anyhow::Result<String> {
    if let Some(normalized) = crate::network::broker::credential_host(host) {
        return Ok(normalized);
    }
    if egress_host(host).is_some() {
        anyhow::bail!("credential host {host:?} must not have a port");
    }
    anyhow::bail!("credential host {host:?} is not a valid host name")
}

/// Validate a credential map against the agent's outbound allowlist: every
/// host valid, allowed, and named once; every credential well-formed. A
/// credential or unmetered allowance names a host, whichever ports, methods
/// and paths the allowlist opens on it.
pub fn validate_credentials(
    credentials: &CredentialMap,
    outbound: &[OutboundEntry],
) -> anyhow::Result<()> {
    let mut seen = std::collections::HashSet::new();
    for (host, credential) in credentials {
        let normalized = credential_host(host)?;
        if !seen.insert(normalized.clone()) {
            anyhow::bail!("credential host {host} is declared twice");
        }
        if !covers_host(outbound, &normalized) {
            anyhow::bail!(
                "credential for {host}: the host is not in the outbound allowlist; add it to \
                 outbound"
            );
        }
        credential.validate(host)?;
    }
    Ok(())
}

/// Validate credentials without an allowlist to check against (a compose
/// service whose outbound may come from its image).
pub fn validate_credential_shapes(credentials: &CredentialMap) -> anyhow::Result<()> {
    for (host, credential) in credentials {
        credential_host(host)?;
        credential.validate(host)?;
    }
    Ok(())
}

/// One resolved credential: the host it is for, the header, and its value.
/// The value is the secret: never print, log or serialize it.
pub struct ResolvedCredential {
    pub host: String,
    pub header: String,
    pub value: String,
    /// For a `from_file` credential: the spec and the host key it was
    /// resolved for, so the broker can read the file again when it changes.
    pub reload: Option<(CredentialSpec, String)>,
    /// For a `sigv4` credential (`header` and `value` empty): the keys.
    pub sigv4: Option<ResolvedSigV4>,
}

impl std::fmt::Debug for ResolvedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedCredential")
            .field("host", &self.host)
            .field("header", &self.header)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Read every credential's secret now. Fails on the first that cannot be
/// read, naming its host and source.
pub fn resolve_credentials(credentials: &CredentialMap) -> anyhow::Result<Vec<ResolvedCredential>> {
    credentials
        .iter()
        .map(|(host, credential)| {
            let normalized = credential_host(host)?;
            if let Some(sigv4) = &credential.sigv4 {
                credential.validate(host)?;
                return Ok(ResolvedCredential {
                    sigv4: Some(sigv4.resolve(&normalized)?),
                    host: normalized,
                    header: String::new(),
                    value: String::new(),
                    reload: None,
                });
            }
            Ok(ResolvedCredential {
                host: normalized,
                header: credential.header_name(),
                value: credential.resolve(host)?,
                sigv4: None,
                reload: credential
                    .from_file
                    .is_some()
                    .then(|| (credential.clone(), host.clone())),
            })
        })
        .collect()
}

/// Names of `env_names` that are also a credential's `from_env`: passing
/// the variable to the agent too would hand it the secret the broker holds
/// for it.
pub fn credential_env_conflicts<'a>(
    credentials: &CredentialMap,
    env_names: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let sources: std::collections::HashSet<&str> = credentials
        .values()
        .flat_map(|c| {
            let aws = c.sigv4.as_ref().map(|s| {
                let (id, secret, token, _) = s.vars();
                [id, secret, token]
            });
            c.from_env
                .as_deref()
                .into_iter()
                .chain(aws.into_iter().flatten())
        })
        .collect();
    let mut conflicts: Vec<String> = env_names
        .into_iter()
        .filter(|name| sources.contains(name))
        .map(str::to_string)
        .collect();
    conflicts.sort();
    conflicts.dedup();
    conflicts
}

/// Validate `unmetered` entries: `host` or `host/path-prefix`, the host in
/// the outbound allowlist.
pub fn validate_unmetered(
    entries: &[String],
    outbound: Option<&[OutboundEntry]>,
) -> anyhow::Result<()> {
    for entry in entries {
        let (host, _) = split_unmetered(entry)
            .ok_or_else(|| anyhow::anyhow!("unmetered entry {entry:?} must be host/path-prefix"))?;
        let name = host
            .rsplit_once(':')
            .map_or(host.as_str(), |(name, _)| name);
        if let Some(outbound) = outbound
            && !covers_host(outbound, name)
        {
            anyhow::bail!("unmetered entry {entry}: {host} is not in the outbound allowlist");
        }
    }
    Ok(())
}

/// An `unmetered` entry as (host in `egress_host` form, path prefix without
/// a leading slash), or None if the host is invalid.
pub fn split_unmetered(entry: &str) -> Option<(String, String)> {
    let entry = entry.trim();
    let entry = entry
        .strip_prefix("https://")
        .or_else(|| entry.strip_prefix("http://"))
        .unwrap_or(entry);
    let (host, prefix) = entry.split_once('/').unwrap_or((entry, ""));
    Some((
        egress_host(host)?,
        prefix.trim_start_matches('/').to_string(),
    ))
}

#[cfg(test)]
mod tests;
