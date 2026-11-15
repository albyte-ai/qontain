//! Verifying wire deliveries. The broker signs each delivery with a key only
//! this agent holds (`QONTAIN_WIRE_KEY`); anything else that reaches the
//! agent's port is refused before a channel handler runs.

use axum::http::HeaderMap;
use ring::hmac;
use std::collections::HashMap;
use std::sync::Mutex;

pub const SOURCE_HEADER: &str = "x-qontain-source-agent";
pub const CHANNEL_HEADER: &str = "x-qontain-channel";
pub const TIMESTAMP_HEADER: &str = "x-qontain-timestamp";
pub const DELIVERY_HEADER: &str = "x-qontain-delivery";
pub const SIGNATURE_HEADER: &str = "x-qontain-signature";
pub const WIRE_KEY_ENV: &str = "QONTAIN_WIRE_KEY";
/// Deliveries signed longer ago (or further ahead) than this are refused.
pub const MAX_SKEW_SECS: u64 = 300;
/// First line of the signed text, naming the scheme.
const SIGNATURE_DOMAIN: &str = "qontain-wire-v1";
/// A signature is this prefix and the HMAC-SHA256 in lowercase hex.
const SIGNATURE_PREFIX: &str = "v1=";
/// How long a delivery id is remembered: long enough that a replay is
/// either recognised or already stale.
const SEEN_RETENTION_SECS: u64 = 2 * MAX_SKEW_SECS;

/// The signature the broker sends with a wire delivery.
#[allow(clippy::too_many_arguments)]
pub fn sign_delivery(
    key: &str,
    method: &str,
    path: &str,
    sender: &str,
    channel: &str,
    timestamp: &str,
    delivery: &str,
    body: &[u8],
) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    let tag = hmac::sign(
        &key,
        canonical(method, path, sender, channel, timestamp, delivery, body).as_bytes(),
    );
    format!("{SIGNATURE_PREFIX}{}", hex(tag.as_ref()))
}

fn canonical(
    method: &str,
    path: &str,
    sender: &str,
    channel: &str,
    timestamp: &str,
    delivery: &str,
    body: &[u8],
) -> String {
    let body_hash = hex(ring::digest::digest(&ring::digest::SHA256, body).as_ref());
    [
        SIGNATURE_DOMAIN,
        method,
        path,
        sender,
        channel,
        timestamp,
        delivery,
        &body_hash,
    ]
    .join("\n")
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Lowercase hex only, as [`sign_delivery`] writes it, so a signature has
/// exactly one accepted spelling.
fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| Some(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// The signed headers of one delivery.
struct Delivery<'a> {
    sender: &'a str,
    channel: &'a str,
    timestamp: &'a str,
    id: &'a str,
    signature: &'a str,
}

impl<'a> Delivery<'a> {
    fn from_headers(headers: &'a HeaderMap) -> Option<Self> {
        Some(Self {
            sender: single(headers, SOURCE_HEADER)?,
            channel: single(headers, CHANNEL_HEADER)?,
            timestamp: single(headers, TIMESTAMP_HEADER)?,
            id: single(headers, DELIVERY_HEADER)?,
            signature: single(headers, SIGNATURE_HEADER)?,
        })
    }
}

/// The header's value if it appears exactly once and is not empty: a
/// repeated header would leave it open which value was signed.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok().filter(|v| !v.is_empty()),
        _ => None,
    }
}

/// Seconds since the epoch, from ASCII digits only.
fn parse_timestamp(timestamp: &str) -> Option<u64> {
    if !timestamp.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    timestamp.parse().ok()
}

/// Checks deliveries against this agent's wire key, their age, and the
/// delivery ids already seen.
pub struct WireVerifier {
    key: Option<hmac::Key>,
    seen: Mutex<HashMap<String, u64>>,
}

impl std::fmt::Debug for WireVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WireVerifier(<redacted>)")
    }
}

impl WireVerifier {
    /// An empty key verifies nothing: every delivery is refused.
    pub fn new(key: Option<String>) -> Self {
        Self {
            key: key
                .filter(|k| !k.is_empty())
                .map(|k| hmac::Key::new(hmac::HMAC_SHA256, k.as_bytes())),
            seen: Mutex::default(),
        }
    }

    /// The sender if the delivery is authentic, else why it is refused.
    pub fn check(
        &self,
        method: &str,
        path: &str,
        headers: &HeaderMap,
        body: &[u8],
        now_secs: u64,
    ) -> Result<String, &'static str> {
        let Some(key) = &self.key else {
            return Err("QONTAIN_WIRE_KEY is not set: wire deliveries cannot be verified");
        };
        let delivery = Delivery::from_headers(headers).ok_or("unsigned wire delivery")?;
        let signed_at =
            parse_timestamp(delivery.timestamp).ok_or("invalid wire delivery timestamp")?;
        if now_secs.abs_diff(signed_at) > MAX_SKEW_SECS {
            return Err("stale wire delivery");
        }
        let message = canonical(
            method,
            path,
            delivery.sender,
            delivery.channel,
            delivery.timestamp,
            delivery.id,
            body,
        );
        let tag = delivery
            .signature
            .strip_prefix(SIGNATURE_PREFIX)
            .and_then(unhex);
        if tag.is_none_or(|tag| hmac::verify(key, message.as_bytes(), &tag).is_err()) {
            return Err("invalid wire delivery signature");
        }
        self.remember(delivery.id, now_secs)?;
        Ok(delivery.sender.to_string())
    }

    /// Record `id`, refusing one already seen.
    fn remember(&self, id: &str, now_secs: u64) -> Result<(), &'static str> {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        seen.retain(|_, at| now_secs.saturating_sub(*at) <= SEEN_RETENTION_SECS);
        if seen.insert(id.to_string(), now_secs).is_some() {
            return Err("replayed wire delivery");
        }
        Ok(())
    }
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests;
