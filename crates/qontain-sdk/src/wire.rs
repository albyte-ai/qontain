//! Verifying wire deliveries. The broker signs each delivery with a key only
//! this agent holds (`QONTAIN_WIRE_KEY`); anything else that reaches the
//! agent's port is refused before a channel handler runs.

use axum::http::HeaderMap;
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
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes());
    let tag = ring::hmac::sign(
        &key,
        canonical(method, path, sender, channel, timestamp, delivery, body).as_bytes(),
    );
    format!("v1={}", hex(tag.as_ref()))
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
        "qontain-wire-v1",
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

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Checks deliveries against this agent's wire key, their age, and the
/// delivery ids already seen.
pub struct WireVerifier {
    key: Option<String>,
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
            key: key.filter(|k| !k.is_empty()),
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
        // A repeated header would leave it open which value was signed.
        let header = |name| {
            let mut values = headers.get_all(name).iter();
            match (values.next(), values.next()) {
                (Some(value), None) => value.to_str().ok().filter(|v| !v.is_empty()),
                _ => None,
            }
        };
        let (Some(sender), Some(channel), Some(timestamp), Some(delivery), Some(signature)) = (
            header(SOURCE_HEADER),
            header(CHANNEL_HEADER),
            header(TIMESTAMP_HEADER),
            header(DELIVERY_HEADER),
            header(SIGNATURE_HEADER),
        ) else {
            return Err("unsigned wire delivery");
        };
        let Some(signed_at) = timestamp
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| timestamp.parse::<u64>().ok())
            .flatten()
        else {
            return Err("invalid wire delivery timestamp");
        };
        if now_secs.abs_diff(signed_at) > MAX_SKEW_SECS {
            return Err("stale wire delivery");
        }
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes());
        let message = canonical(method, path, sender, channel, timestamp, delivery, body);
        let tag = signature.strip_prefix("v1=").and_then(unhex);
        if tag.is_none_or(|tag| ring::hmac::verify(&key, message.as_bytes(), &tag).is_err()) {
            return Err("invalid wire delivery signature");
        }
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        seen.retain(|_, at| now_secs.saturating_sub(*at) <= 2 * MAX_SKEW_SECS);
        if seen.insert(delivery.to_string(), now_secs).is_some() {
            return Err("replayed wire delivery");
        }
        Ok(sender.to_string())
    }
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_the_shared_test_vector() {
        assert_eq!(
            sign_delivery(
                "qontain-test-wire-key-0123456789abcdef",
                "POST",
                "/channels/findings",
                "researcher",
                "findings",
                "1700000000",
                "d-1",
                br#"{"topic":"x"}"#,
            ),
            "v1=34860db2b4498bdc98fb9bd4cce18c7208ae6e9c03caf35dc5d4e668980a9882"
        );
    }

    #[test]
    fn the_key_is_never_printed() {
        let verifier = WireVerifier::new(Some("a-secret-wire-key".into()));
        assert!(!format!("{verifier:?}").contains("a-secret"));
    }
}
