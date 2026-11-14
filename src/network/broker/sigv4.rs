//! AWS Signature Version 4 for requests the broker sends with a broker-held
//! AWS credential (Bedrock). The agent's own signature covers the broker's
//! host and the `/egress/...` path, so it can never verify upstream: the
//! broker drops it and signs the request it actually sends.
//!
//! The broker has the whole request body before sending (it is buffered
//! within the body limit for admission), so the payload is hashed and
//! signed rather than sent as `UNSIGNED-PAYLOAD`. The signed headers are
//! `host`, `x-amz-date` and, with temporary credentials,
//! `x-amz-security-token`.

use super::{REDACTED, hex};
use crate::state::events::sha256_hex;
use axum::http::{HeaderMap, HeaderValue};
use ring::hmac;

/// The prefix of AWS's own headers and query parameters.
pub(super) const AMZ_PREFIX: &str = "x-amz-";
const DATE_HEADER: &str = "x-amz-date";
const SECURITY_TOKEN_HEADER: &str = "x-amz-security-token";
const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const SCOPE_TERMINATOR: &str = "aws4_request";
/// Prepended to the secret key to form the first HMAC key.
const SECRET_KEY_PREFIX: &str = "AWS4";
/// Characters SigV4 never percent-encodes besides ASCII letters and digits.
const UNRESERVED_PUNCTUATION: &[u8] = b"-_.~";
/// `YYYYMMDD`, the date part of an `x-amz-date` timestamp.
const DATE_LEN: usize = 8;

/// AWS access keys. The secret parts never appear in `Debug` output.
#[derive(Clone)]
pub struct AwsKeys {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for AwsKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsKeys")
            .field("access_key_id", &REDACTED)
            .field("secret_access_key", &REDACTED)
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
}

/// RFC 3986 percent-encoding of everything but unreserved characters (and
/// `/` when `keep_slash`), as SigV4 specifies.
fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || UNRESERVED_PUNCTUATION.contains(&b)
            || (keep_slash && b == b'/')
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `s` with each `%XX` escape decoded; malformed escapes are kept as they
/// are and invalid UTF-8 is replaced.
pub(super) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(Ok(v)) = bytes
                .get(i + 1..i + 3)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                .and_then(|h| std::str::from_utf8(h).ok())
                .map(|h| u8::from_str_radix(h, 16))
        {
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The canonical query string: each name and value decoded, encoded
/// strictly, then sorted.
fn canonical_query(query: Option<&str>) -> String {
    let mut pairs: Vec<(String, String)> = query
        .unwrap_or_default()
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                uri_encode(&percent_decode(name), false),
                uri_encode(&percent_decode(value), false),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// What a request is signed for.
pub struct Scope<'a> {
    pub region: &'a str,
    pub service: &'a str,
    /// Seconds since the epoch.
    pub time: u64,
}

/// Sign a request about to be sent to `url`: set `x-amz-date`, the session
/// token if any, and `authorization` in `headers`.
pub fn sign(
    keys: &AwsKeys,
    scope: &Scope,
    method: &str,
    url: &reqwest::Url,
    headers: &mut HeaderMap,
    body: &[u8],
) {
    let amz_date = crate::state::clock::basic_timestamp(scope.time);
    let date = &amz_date[..DATE_LEN];
    let host = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    let mut signed: Vec<(&str, String)> = vec![("host", host), (DATE_HEADER, amz_date.clone())];
    if let Some(token) = &keys.session_token {
        signed.push((SECURITY_TOKEN_HEADER, token.clone()));
    }
    let canonical_headers: String = signed
        .iter()
        .map(|(n, v)| format!("{n}:{}\n", v.trim()))
        .collect();
    let signed_names = signed.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_names}\n{}",
        method.to_ascii_uppercase(),
        uri_encode(url.path(), true),
        canonical_query(url.query()),
        sha256_hex(body),
    );
    let credential_scope = format!(
        "{date}/{}/{}/{SCOPE_TERMINATOR}",
        scope.region, scope.service
    );
    let string_to_sign = format!(
        "{ALGORITHM}\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256(
        format!("{SECRET_KEY_PREFIX}{}", keys.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac_sha256(k_date.as_ref(), scope.region.as_bytes());
    let k_service = hmac_sha256(k_region.as_ref(), scope.service.as_bytes());
    let k_signing = hmac_sha256(k_service.as_ref(), SCOPE_TERMINATOR.as_bytes());
    let signature = hex(hmac_sha256(k_signing.as_ref(), string_to_sign.as_bytes()).as_ref());
    let authorization = format!(
        "{ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_names}, \
         Signature={signature}",
        keys.access_key_id
    );
    // `host` is set by the HTTP client from the URL.
    for (name, value) in signed.into_iter().skip(1) {
        if let Ok(mut value) = HeaderValue::from_str(&value) {
            value.set_sensitive(name == SECURITY_TOKEN_HEADER);
            headers.insert(name, value);
        }
    }
    if let Ok(mut value) = HeaderValue::from_str(&authorization) {
        value.set_sensitive(true);
        headers.insert(axum::http::header::AUTHORIZATION, value);
    }
}

#[cfg(test)]
mod tests;
