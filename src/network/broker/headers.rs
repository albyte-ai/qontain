//! Which headers cross the broker.
//!
//! Hop-by-hop headers (RFC 9110 §7.6.1) describe one connection and are
//! never forwarded, in either direction, along with every header the
//! `Connection` header names. Toward the upstream the broker also drops its
//! own token and anything an agent could use to claim another client
//! identity (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`), and asks for an
//! unencoded response so it can be metered.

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

/// Headers of an agent's request to send upstream. `strip_authorization`
/// is set when `Authorization` carried the broker's own token.
pub(super) fn upstream_request(inbound: &HeaderMap, strip_authorization: bool) -> HeaderMap {
    let mut out = filtered(inbound, |name| {
        SPOOFABLE.contains(&name)
            || name == TOKEN_HEADER
            || name == header::ACCEPT_ENCODING.as_str()
            || (strip_authorization && name == header::AUTHORIZATION.as_str())
    });
    out.insert(
        header::ACCEPT_ENCODING,
        axum::http::HeaderValue::from_static("identity"),
    );
    out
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
        let out = upstream_request(&inbound, false);
        let names: Vec<_> = out.keys().map(|k| k.as_str()).collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert_eq!(out["x-api-key"], "k");
        assert_eq!(out["authorization"], "Bearer sk");
        assert_eq!(out["accept-encoding"], "identity");

        assert!(!upstream_request(&inbound, true).contains_key("authorization"));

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
}
