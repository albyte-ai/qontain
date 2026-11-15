//! Which headers cross the broker.
//!
//! Hop-by-hop headers (RFC 9110 §7.6.1) describe one connection and are
//! never forwarded, in either direction, along with every header the
//! `Connection` header names. Toward the upstream the broker also drops its
//! own token and anything an agent could use to claim another client
//! identity (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`), and asks for an
//! unencoded response so it can be metered.
//!
//! For a host with a broker-held credential, every header an agent could
//! authenticate with is dropped and the credential is set instead, so the
//! upstream sees only the operator's credential: an agent can neither leak
//! a key it was never given nor swap in an attacker's key to exfiltrate
//! into another account. Allowlisted hosts without a credential get the
//! agent's own headers.

use super::Credential;
use super::auth::TOKEN_HEADER;
use super::sigv4::{AMZ_PREFIX, percent_decode};
use axum::http::{HeaderMap, HeaderName, header};
use std::collections::HashSet;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Recomputed by the HTTP stack for the forwarded message.
const FRAMING: &[&str] = &["host", "content-length"];

const SPOOFABLE: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
];

/// Headers agents authenticate to LLM providers with, dropped on hosts the
/// broker holds a credential for.
pub(super) const AGENT_CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "proxy-authorization",
];

/// Query parameters that carry an API key (Gemini's `?key=`), dropped on
/// hosts the broker holds a credential for.
pub(super) const AGENT_CREDENTIAL_PARAMS: &[&str] = &["key", "api_key", "api-key"];

/// Headers of an agent's request to send upstream. `strip_authorization`
/// is set when `Authorization` carried the broker's own token. With a
/// `credential`, every agent-supplied credential header is replaced by it.
pub(super) fn upstream_request(
    inbound: &HeaderMap,
    strip_authorization: bool,
    credential: Option<&Credential>,
) -> HeaderMap {
    let mut out = filtered(inbound, |name| {
        SPOOFABLE.contains(&name)
            || name == TOKEN_HEADER
            || name == header::ACCEPT_ENCODING.as_str()
            || (strip_authorization && name == header::AUTHORIZATION.as_str())
            || credential.is_some_and(|c| {
                AGENT_CREDENTIAL_HEADERS.contains(&name)
                    || name == c.header().as_str()
                    || (c.is_sigv4() && name.starts_with(AMZ_PREFIX))
            })
    });
    out.insert(
        header::ACCEPT_ENCODING,
        axum::http::HeaderValue::from_static("identity"),
    );
    if let Some((name, value)) = credential.and_then(Credential::header_value) {
        out.insert(name, value);
    }
    out
}

/// The query string to send upstream: unchanged, or without API-key
/// parameters for a host with a broker-held credential.
pub(super) fn upstream_query(
    query: Option<&str>,
    credential: Option<&Credential>,
) -> Option<String> {
    let query = query?;
    let Some(credential) = credential else {
        return Some(query.to_string());
    };
    without_key_params(query, credential.is_sigv4())
}

/// The query string as the flight recorder keeps it: without API-key
/// parameters, whoever's key they carry.
pub(super) fn recorded_query(query: Option<&str>) -> Option<String> {
    without_key_params(query?, false)
}

fn without_key_params(query: &str, sigv4: bool) -> Option<String> {
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            // Upstreams decode parameter names, so `k%65y` is `key` to them.
            let name = percent_decode(pair.split('=').next().unwrap_or_default());
            !AGENT_CREDENTIAL_PARAMS
                .iter()
                .any(|p| name.eq_ignore_ascii_case(p))
                && !(sigv4 && name.to_ascii_lowercase().starts_with(AMZ_PREFIX))
        })
        .collect();
    (!kept.is_empty()).then(|| kept.join("&"))
}

/// Headers of an upstream response to relay to the agent.
pub(super) fn agent_response(upstream: &HeaderMap) -> HeaderMap {
    filtered(upstream, |_| false)
}

fn filtered(headers: &HeaderMap, also_drop: impl Fn(&str) -> bool) -> HeaderMap {
    let listed = connection_listed(headers);
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let n = name.as_str();
        if HOP_BY_HOP.contains(&n) || FRAMING.contains(&n) || listed.contains(name) || also_drop(n)
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// Header names listed in `Connection`, which are hop-by-hop for this
/// connection only.
fn connection_listed(headers: &HeaderMap) -> HashSet<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect()
}

#[cfg(test)]
mod tests;
