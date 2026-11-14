//! The broker token agents present on egress, channels and tools.
//!
//! Agents send it in `X-Qontain-Token`, which leaves `Authorization` free
//! for the agent's own API key (OpenAI-style SDKs put the key there).
//! `Authorization: Bearer <broker token>` is accepted too; that header is
//! then the broker's and is not forwarded.

use super::deny;
use axum::body::Body;
use axum::http::{HeaderMap, Response, StatusCode, header};
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

/// The header agents send the broker token in.
pub const TOKEN_HEADER: &str = "x-qontain-token";

/// How a request authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Authenticated {
    /// `Authorization` carries the broker token, not an upstream credential.
    pub authorization_is_broker_token: bool,
}

/// Check the broker token, if the broker requires one.
pub(super) fn check(
    expected: Option<&str>,
    headers: &HeaderMap,
) -> Result<Authenticated, Box<Response<Body>>> {
    let Some(expected) = expected else {
        return Ok(Authenticated::default());
    };
    let authorization_is_broker_token = bearer(headers).is_some_and(|t| tokens_match(t, expected));
    let dedicated = headers.get(TOKEN_HEADER).map(|v| v.to_str().unwrap_or(""));
    let ok = match dedicated {
        Some(token) => tokens_match(token.trim(), expected),
        None => authorization_is_broker_token,
    };
    if ok {
        Ok(Authenticated {
            authorization_is_broker_token,
        })
    } else {
        Err(Box::new(deny(
            StatusCode::UNAUTHORIZED,
            "missing or invalid broker token (send it as X-Qontain-Token)",
        )))
    }
}

/// The credential of an `Authorization: Bearer` header. The scheme is
/// case-insensitive (RFC 9110 §11.1).
pub(super) fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, credential) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| credential.trim())
}

/// Compare two secrets in time that depends on neither their contents nor
/// their lengths: both are reduced to 128-bit digests under a per-process
/// random key, and the digests are compared without early exit.
pub(super) fn tokens_match(presented: &str, expected: &str) -> bool {
    let (a, b) = (digest(presented.as_bytes()), digest(expected.as_bytes()));
    a.iter()
        .zip(b.iter())
        .fold(0u64, |diff, (x, y)| diff | (x ^ y))
        == 0
}

fn digest(bytes: &[u8]) -> [u64; 2] {
    static KEYS: OnceLock<[std::collections::hash_map::RandomState; 2]> = OnceLock::new();
    let keys = KEYS.get_or_init(Default::default);
    keys.each_ref().map(|key| {
        let mut h = key.build_hasher();
        h.write(bytes);
        h.finish()
    })
}

#[cfg(test)]
mod tests;
