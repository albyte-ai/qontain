//! Broker-held upstream credentials (`permissions.network.credentials`) and
//! explicitly allowed unmetered endpoints (`permissions.network.unmetered`).
//!
//! A credential names where its secret comes from (a variable of qontain's
//! own environment, or a file), never the secret itself, so a spec carrying
//! one can be printed, stored and shared. The secret is read when the agent
//! starts and lives only in the broker's memory: the agent never sees it.

use crate::network::broker::{egress_host, host_allowed};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Allowlisted host -> the credential the broker injects for it.
pub type CredentialMap = BTreeMap<String, CredentialSpec>;

/// One broker-held credential: the header the broker sets on every request
/// to the host, and where the secret is read from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialSpec {
    /// The header to set, e.g. `x-api-key` or `authorization`.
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
            (Some(var), None) if var.is_empty() || var.contains('=') || var.contains('\0') => {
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
        let secret = match (&self.from_env, &self.from_file) {
            (Some(var), _) => match std::env::var_os(var) {
                Some(v) if !v.is_empty() => v.into_string().map_err(|_| {
                    anyhow::anyhow!(
                        "credential for {host}: environment variable {var} is not valid UTF-8"
                    )
                })?,
                _ => anyhow::bail!(
                    "credential for {host}: environment variable {var} is not set in qontain's \
                     environment (export it before starting the agent)"
                ),
            },
            (None, Some(path)) => {
                let text = std::fs::read_to_string(path).map_err(|e| {
                    anyhow::anyhow!("credential for {host}: cannot read from_file {path}: {e}")
                })?;
                text.trim().to_string()
            }
            (None, None) => unreachable!("validated"),
        };
        let secret = secret.trim();
        if secret.is_empty() {
            anyhow::bail!("credential for {host}: {} is empty", self.source());
        }
        let value = match &self.scheme {
            Some(scheme) => format!("{scheme} {secret}"),
            None => secret.to_string(),
        };
        if axum::http::HeaderValue::from_str(&value).is_err() {
            anyhow::bail!(
                "credential for {host}: {} holds characters a header cannot carry",
                self.source()
            );
        }
        Ok(value)
    }

    /// Where the secret comes from, for messages.
    pub fn source(&self) -> String {
        match (&self.from_env, &self.from_file) {
            (Some(var), _) => format!("environment variable {var}"),
            (None, Some(path)) => format!("file {path}"),
            (None, None) => "no source".into(),
        }
    }
}

/// The credential's host key in `egress_host` form, or an error. A port is
/// refused: a credential belongs to a host on every port.
fn credential_host(host: &str) -> anyhow::Result<String> {
    let normalized = egress_host(host)
        .ok_or_else(|| anyhow::anyhow!("credential host {host:?} is not a valid host name"))?;
    if normalized.contains(':') {
        anyhow::bail!("credential host {host:?} must not have a port");
    }
    Ok(normalized)
}

/// Outbound entries in `egress_host` form without their ports: a credential
/// or unmetered allowance names a host, whichever ports the allowlist opens.
fn hosts_without_ports(outbound: &[String]) -> Vec<String> {
    outbound
        .iter()
        .filter_map(|h| egress_host(h))
        .map(|h| {
            h.rsplit_once(':')
                .map_or(h.clone(), |(name, _)| name.to_string())
        })
        .collect()
}

/// Validate a credential map against the agent's outbound allowlist: every
/// host valid, allowed, and named once; every credential well-formed.
pub fn validate_credentials(
    credentials: &CredentialMap,
    outbound: &[String],
) -> anyhow::Result<()> {
    let allowlist = hosts_without_ports(outbound);
    let mut seen = std::collections::HashSet::new();
    for (host, credential) in credentials {
        let normalized = credential_host(host)?;
        if !seen.insert(normalized.clone()) {
            anyhow::bail!("credential host {host} is declared twice");
        }
        if !host_allowed(&allowlist, &normalized) {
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
            Ok(ResolvedCredential {
                host: credential_host(host)?,
                header: credential.header_name(),
                value: credential.resolve(host)?,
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
        .filter_map(|c| c.from_env.as_deref())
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
pub fn validate_unmetered(entries: &[String], outbound: Option<&[String]>) -> anyhow::Result<()> {
    let allowlist = outbound.map(hosts_without_ports);
    for entry in entries {
        let (host, _) = split_unmetered(entry)
            .ok_or_else(|| anyhow::anyhow!("unmetered entry {entry:?} must be host/path-prefix"))?;
        let name = host
            .rsplit_once(':')
            .map_or(host.as_str(), |(name, _)| name);
        if let Some(allowlist) = &allowlist
            && !host_allowed(allowlist, name)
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
mod tests {
    use super::*;

    fn credential(yaml: &str) -> CredentialSpec {
        serde_yaml::from_str(yaml).unwrap()
    }

    fn map(yaml: &str) -> CredentialMap {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn credentials_must_name_one_source_and_a_usable_header() {
        let ok = credential("{header: x-api-key, from_env: K}");
        ok.validate("h").unwrap();
        for (yaml, needle) in [
            ("{header: x-api-key}", "set from_env or from_file"),
            (
                "{header: x-api-key, from_env: K, from_file: /f}",
                "not both",
            ),
            (
                "{header: \"bad header\", from_env: K}",
                "not a valid header name",
            ),
            ("{header: Host, from_env: K}", "cannot carry"),
            ("{header: x-qontain-token, from_env: K}", "cannot carry"),
            (
                "{header: authorization, scheme: \"Bear er\", from_env: K}",
                "single word",
            ),
            ("{header: x, from_env: \"\"}", "not a variable name"),
            ("{header: x, from_file: \" \"}", "from_file is empty"),
        ] {
            let err = credential(yaml).validate("h").unwrap_err().to_string();
            assert!(err.contains(needle), "{yaml}: {err}");
        }
        let unknown = serde_yaml::from_str::<CredentialSpec>("{header: x, from_env: K, value: s}");
        assert!(unknown.unwrap_err().to_string().contains("value"));
    }

    #[test]
    fn credential_hosts_must_be_allowlisted_once_without_a_port() {
        let outbound = vec!["anthropic.com".to_string()];
        validate_credentials(
            &map("api.anthropic.com: {header: x-api-key, from_env: K}"),
            &outbound,
        )
        .unwrap();
        for (yaml, needle) in [
            (
                "api.openai.com: {header: x, from_env: K}",
                "not in the outbound allowlist",
            ),
            (
                "\"api.anthropic.com:443\": {header: x, from_env: K}",
                "must not have a port",
            ),
            ("\"a b\": {header: x, from_env: K}", "not a valid host name"),
            (
                "API.anthropic.com: {header: x, from_env: K}\napi.anthropic.com: {header: x, from_env: K}",
                "declared twice",
            ),
        ] {
            let err = validate_credentials(&map(yaml), &outbound)
                .unwrap_err()
                .to_string();
            assert!(err.contains(needle), "{yaml}: {err}");
        }
    }

    #[test]
    fn secrets_resolve_from_the_environment_or_a_file_and_never_appear_in_errors() {
        let var = "QONTAIN_TEST_CREDENTIAL_RESOLVE";
        // SAFETY: the variable name is unique to this test.
        unsafe { std::env::set_var(var, "  sk-from-env\n") };
        let c = credential(&format!(
            "{{header: authorization, scheme: Bearer, from_env: {var}}}"
        ));
        assert_eq!(c.resolve("h").unwrap(), "Bearer sk-from-env");

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        std::fs::write(&file, "sk-from-file\n").unwrap();
        let c = credential(&format!(
            "{{header: x-api-key, from_file: {}}}",
            file.display()
        ));
        assert_eq!(c.resolve("h").unwrap(), "sk-from-file");

        let missing = credential("{header: x, from_env: QONTAIN_TEST_CREDENTIAL_UNSET}");
        let err = missing.resolve("api.example.com").unwrap_err().to_string();
        assert!(
            err.contains("QONTAIN_TEST_CREDENTIAL_UNSET is not set"),
            "{err}"
        );
        assert!(err.contains("api.example.com"), "{err}");

        let bad = "QONTAIN_TEST_CREDENTIAL_BAD";
        // SAFETY: as above.
        unsafe { std::env::set_var(bad, "sk-secret-line\nnext") };
        let err = credential(&format!("{{header: x, from_env: {bad}}}"))
            .resolve("h")
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot carry"), "{err}");
        assert!(!err.contains("sk-secret-line"), "{err}");

        let empty = dir.path().join("empty");
        std::fs::write(&empty, "\n").unwrap();
        let err = credential(&format!("{{header: x, from_file: {}}}", empty.display()))
            .resolve("h")
            .unwrap_err()
            .to_string();
        assert!(err.contains("is empty"), "{err}");
        let err = credential("{header: x, from_file: /nonexistent/qontain-key}")
            .resolve("h")
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot read from_file"), "{err}");

        let resolved = resolve_credentials(&map(&format!(
            "API.Example.com: {{header: X-Key, from_env: {var}}}"
        )))
        .unwrap();
        assert_eq!(resolved[0].host, "api.example.com");
        assert_eq!(resolved[0].header, "x-key");
        assert!(!format!("{resolved:?}").contains("sk-from-env"));
    }

    #[test]
    fn env_conflicts_name_variables_that_are_credential_sources() {
        let credentials =
            map("h: {header: x, from_env: ANTHROPIC_API_KEY}\ng: {header: y, from_file: /f}");
        assert_eq!(
            credential_env_conflicts(
                &credentials,
                ["MODE", "ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY"]
            ),
            ["ANTHROPIC_API_KEY"]
        );
        assert!(credential_env_conflicts(&credentials, ["MODE"]).is_empty());
    }

    #[test]
    fn unmetered_entries_are_host_and_prefix() {
        assert_eq!(
            split_unmetered("API.anthropic.com/v1/messages/batches").unwrap(),
            ("api.anthropic.com".into(), "v1/messages/batches".into())
        );
        assert_eq!(
            split_unmetered("https://api.openai.com//v1/batches").unwrap(),
            ("api.openai.com".into(), "v1/batches".into())
        );
        assert_eq!(split_unmetered("api.openai.com").unwrap().1, "");
        assert!(split_unmetered("bad host/x").is_none());
        let outbound = vec!["api.openai.com".to_string()];
        validate_unmetered(&["api.openai.com/v1/batches".into()], Some(&outbound)).unwrap();
        assert!(validate_unmetered(&["api.anthropic.com/v1".into()], Some(&outbound)).is_err());
        assert!(validate_unmetered(&["/v1".into()], None).is_err());
    }
}
