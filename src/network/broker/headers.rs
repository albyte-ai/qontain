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
//! agent's own headers, as before.

use super::Credential;
use super::auth::TOKEN_HEADER;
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
                    || (c.is_sigv4() && name.starts_with("x-amz-"))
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
            let name = pair.split('=').next().unwrap_or_default();
            !AGENT_CREDENTIAL_PARAMS
                .iter()
                .any(|p| name.eq_ignore_ascii_case(p))
                && !(sigv4 && name.to_ascii_lowercase().starts_with("x-amz-"))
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
mod tests {
    use super::*;

    fn map(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn hop_by_hop_and_connection_listed_headers_never_cross() {
        let inbound = map(&[
            ("connection", "keep-alive, X-Secret-Hop"),
            ("x-secret-hop", "1"),
            ("keep-alive", "timeout=5"),
            ("te", "trailers"),
            ("trailer", "x-t"),
            ("upgrade", "websocket"),
            ("proxy-authorization", "Basic abc"),
            ("proxy-connection", "keep-alive"),
            ("transfer-encoding", "chunked"),
            ("x-forwarded-for", "1.2.3.4"),
            ("forwarded", "for=1.2.3.4"),
            ("x-real-ip", "1.2.3.4"),
            ("x-qontain-token", "tok"),
            ("accept-encoding", "gzip"),
            ("x-api-key", "k"),
            ("authorization", "Bearer sk"),
        ]);
        let out = upstream_request(&inbound, false, None);
        let names: Vec<_> = out.keys().map(|k| k.as_str()).collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert_eq!(out["x-api-key"], "k");
        assert_eq!(out["authorization"], "Bearer sk");
        assert_eq!(out["accept-encoding"], "identity");

        assert!(!upstream_request(&inbound, true, None).contains_key("authorization"));

        let response = agent_response(&map(&[
            ("connection", "x-up"),
            ("x-up", "1"),
            ("proxy-authenticate", "Basic"),
            ("content-length", "5"),
            ("content-type", "application/json"),
        ]));
        assert_eq!(response.len(), 1);
        assert_eq!(response["content-type"], "application/json");
    }

    #[test]
    fn a_held_credential_replaces_every_agent_credential() {
        let inbound = map(&[
            ("authorization", "Bearer sk-attacker"),
            ("x-api-key", "sk-attacker"),
            ("api-key", "sk-attacker"),
            ("x-goog-api-key", "sk-attacker"),
            ("x-custom-key", "sk-attacker"),
            ("content-type", "application/json"),
        ]);
        let credential = Credential::new("h", "x-custom-key", "sk-operator").unwrap();
        let out = upstream_request(&inbound, false, Some(&credential));
        let values: Vec<_> = out.values().map(|v| v.to_str().unwrap()).collect();
        assert!(!values.iter().any(|v| v.contains("sk-attacker")), "{out:?}");
        assert_eq!(out.get_all("x-custom-key").iter().count(), 1);
        assert_eq!(out["x-custom-key"], "sk-operator");
        assert_eq!(out["content-type"], "application/json");

        let bearer = Credential::new("h", "authorization", "Bearer sk-operator").unwrap();
        let out = upstream_request(&inbound, false, Some(&bearer));
        assert_eq!(out["authorization"], "Bearer sk-operator");
        assert!(!out.contains_key("x-api-key"));
    }

    #[test]
    fn api_key_query_parameters_are_dropped_only_with_a_held_credential() {
        let credential = Credential::new("h", "x-goog-api-key", "k").unwrap();
        assert_eq!(
            upstream_query(Some("alt=sse&key=attacker&KEY=x"), Some(&credential)).as_deref(),
            Some("alt=sse")
        );
        assert_eq!(
            upstream_query(Some("key=attacker"), Some(&credential)),
            None
        );
        assert_eq!(
            upstream_query(Some("alt=sse&key=mine"), None).as_deref(),
            Some("alt=sse&key=mine")
        );
        assert_eq!(upstream_query(None, Some(&credential)), None);
    }
}
