//! Stdio MCP servers: a `command` qontain launches with the run, in a
//! sandbox of its own, and speaks MCP to over its stdin and stdout. The
//! server is a principal of its own, `<agent>.mcp.<server>`, whose egress
//! goes through the broker under its own `outbound`, `credentials` and
//! `budget`, and whose variables (secrets included) are its alone.

use super::McpServerSpec;
use crate::spec::credentials::validate_credentials;
use crate::spec::name::is_env_var_name;
use serde::{Deserialize, Serialize};

/// What joins an agent's name and a server's into the server's principal.
/// Neither name can contain a `.`, so the principal names one server.
const PRINCIPAL_INFIX: &str = ".mcp.";

/// A variable a stdio server starts with: its value, or where qontain reads
/// it from when the server starts, so a spec carrying a secret can be
/// printed, stored and shared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum McpEnvValue {
    Value(String),
    Secret(EnvSource),
}

/// Where a stdio server's secret is read from: exactly one of a variable
/// of qontain's own environment and a file (surrounding whitespace
/// trimmed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvSource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_file: Option<String>,
}

/// The principal a stdio server's egress is attributed, allowlisted,
/// budgeted and recorded under.
pub fn principal(agent: &str, server: &str) -> String {
    format!("{agent}{PRINCIPAL_INFIX}{server}")
}

/// Checks that need only a stdio server: an absolute command, arguments
/// and variables an exec can carry, and an egress policy of its own that
/// validates as an agent's does.
pub(super) fn validate(spec: &McpServerSpec) -> anyhow::Result<()> {
    if !spec.command.starts_with('/') {
        anyhow::bail!(
            "command {:?} must be the absolute path of the program in the server's sandbox",
            spec.command
        );
    }
    if spec.command.contains('\0') || spec.args.iter().any(|a| a.contains('\0')) {
        anyhow::bail!("command and args must not contain a NUL byte");
    }
    if spec.credential.is_some() {
        anyhow::bail!(
            "credential is for a server at a url; put a stdio server's egress credentials in \
             credentials"
        );
    }
    if spec.private {
        anyhow::bail!("private is for a server at a url; a stdio server has none");
    }
    if spec.image.as_deref().is_some_and(|i| i.trim().is_empty()) {
        anyhow::bail!("image is empty; leave it out to use the agent's runtime.base");
    }
    for (name, value) in &spec.env {
        validate_env(name, value)?;
    }
    validate_credentials(&spec.credentials, &spec.outbound)
        .map_err(|e| anyhow::anyhow!("credentials: {e}"))?;
    if let Some(budget) = &spec.budget {
        budget
            .validate()
            .map_err(|e| anyhow::anyhow!("budget: {e}"))?;
    }
    Ok(())
}

fn validate_env(name: &str, value: &McpEnvValue) -> anyhow::Result<()> {
    if !is_env_var_name(name) {
        anyhow::bail!("env: {name:?} is not a variable name");
    }
    match value {
        McpEnvValue::Value(value) if value.contains('\0') => {
            anyhow::bail!("env {name} contains a NUL byte")
        }
        McpEnvValue::Value(_) => Ok(()),
        McpEnvValue::Secret(source) => match (&source.from_env, &source.from_file) {
            (Some(_), Some(_)) => {
                anyhow::bail!("env {name}: set one of from_env and from_file, not both")
            }
            (None, None) => anyhow::bail!("env {name}: set a value, from_env or from_file"),
            (Some(var), None) if !is_env_var_name(var) => {
                anyhow::bail!("env {name}: from_env {var:?} is not a variable name")
            }
            (None, Some(path)) if path.trim().is_empty() => {
                anyhow::bail!("env {name}: from_file is empty")
            }
            _ => Ok(()),
        },
    }
}

/// The first field only a stdio server takes that `spec` sets.
pub(super) fn stdio_field_set(spec: &McpServerSpec) -> Option<&'static str> {
    [
        ("args", !spec.args.is_empty()),
        ("env", !spec.env.is_empty()),
        ("image", spec.image.is_some()),
        ("outbound", !spec.outbound.is_empty()),
        ("credentials", !spec.credentials.is_empty()),
        ("budget", spec.budget.is_some()),
    ]
    .into_iter()
    .find_map(|(field, is_set)| is_set.then_some(field))
}

/// The server's variables as `NAME=value`, secrets read now. Errors name
/// the variable and its source, never the value.
pub fn resolve_env(spec: &McpServerSpec) -> anyhow::Result<Vec<String>> {
    spec.env
        .iter()
        .map(|(name, value)| Ok(format!("{name}={}", resolve_value(name, value)?)))
        .collect()
}

fn resolve_value(name: &str, value: &McpEnvValue) -> anyhow::Result<String> {
    validate_env(name, value)?;
    let source = match value {
        McpEnvValue::Value(value) => return Ok(value.clone()),
        McpEnvValue::Secret(source) => source,
    };
    let (secret, from) = if let Some(var) = &source.from_env {
        let value = std::env::var(var).map_err(|_| {
            anyhow::anyhow!(
                "env {name}: environment variable {var} is not set in qontain's environment (or \
                 is not UTF-8)"
            )
        })?;
        (value, format!("environment variable {var}"))
    } else {
        let path = source.from_file.as_deref().unwrap_or_default();
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("env {name}: cannot read from_file {path}: {e}"))?;
        (text.trim().to_string(), format!("file {path}"))
    };
    if secret.contains('\0') {
        anyhow::bail!("env {name}: {from} contains a NUL byte");
    }
    Ok(secret)
}

#[cfg(test)]
mod tests;
