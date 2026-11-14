//! Signed wire deliveries. A wire's destination listens on a port any local
//! process can reach, so the receiving agent cannot trust the sender header
//! alone: the broker signs each delivery with a key only the receiving agent
//! holds (`QONTAIN_WIRE_KEY` in its environment), and the SDKs refuse a
//! delivery whose signature, timestamp or delivery id does not check out.
//!
//! The signature is `v1=` and the hex HMAC-SHA256, keyed with the key's
//! UTF-8 bytes, of these lines joined with `\n`: `qontain-wire-v1`, the
//! method, the request path, the sender, the channel, the timestamp (unix
//! seconds), the delivery id, and the hex SHA-256 of the body.

use super::{REDACTED, hex};
use ring::rand::SecureRandom;
use std::sync::Arc;

/// The sending agent's name.
pub const SOURCE_HEADER: &str = "x-qontain-source-agent";
/// The channel the message was sent on.
pub const CHANNEL_HEADER: &str = "x-qontain-channel";
/// When the broker signed the delivery, in unix seconds.
pub const TIMESTAMP_HEADER: &str = "x-qontain-timestamp";
/// A unique id per delivery, so a receiver can refuse a replayed one.
pub const DELIVERY_HEADER: &str = "x-qontain-delivery";
/// The signature over the delivery (see the module docs).
pub const SIGNATURE_HEADER: &str = "x-qontain-signature";
/// The receiving agent's key, set in its environment by qontain.
pub const WIRE_KEY_ENV: &str = "QONTAIN_WIRE_KEY";
/// Deliveries older or newer than this are refused by the SDKs.
pub const MAX_SKEW_SECS: u64 = 300;
/// Shortest key accepted from a configuration.
pub const MIN_KEY_LEN: usize = 32;
/// Bytes of randomness in a generated key.
const GENERATED_KEY_BYTES: usize = 32;
/// The first line of what a signature covers.
const CANONICAL_VERSION: &str = "qontain-wire-v1";
const CANONICAL_SEPARATOR: &str = "\n";
/// Names the signature scheme in the signature header's value.
const SIGNATURE_PREFIX: &str = "v1=";

/// The secret a wire's deliveries are signed with. Never printed.
#[derive(Clone)]
pub struct WireKey(Arc<str>);

impl WireKey {
    /// 32 random bytes, hex-encoded.
    pub fn generate() -> anyhow::Result<Self> {
        let mut bytes = [0u8; GENERATED_KEY_BYTES];
        ring::rand::SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| anyhow::anyhow!("no randomness available for a wire key"))?;
        Ok(Self(hex(&bytes).into()))
    }

    /// A key supplied by the operator (the standalone broker's config).
    pub fn from_secret(secret: &str) -> anyhow::Result<Self> {
        let secret = secret.trim();
        if secret.len() < MIN_KEY_LEN {
            anyhow::bail!("a wire key must be at least {MIN_KEY_LEN} characters");
        }
        Ok(Self(secret.into()))
    }

    /// The key itself, for the receiving agent's environment only.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for WireKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WireKey({REDACTED})")
    }
}

/// What a signature covers.
pub struct Delivery<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub sender: &'a str,
    pub channel: &'a str,
    pub timestamp: u64,
    pub id: &'a str,
    pub body: &'a [u8],
}

impl Delivery<'_> {
    fn canonical(&self) -> String {
        [
            CANONICAL_VERSION,
            self.method,
            self.path,
            self.sender,
            self.channel,
            &self.timestamp.to_string(),
            self.id,
            &sha256_hex(self.body),
        ]
        .join(CANONICAL_SEPARATOR)
    }

    /// The signature header value.
    pub fn sign(&self, key: &WireKey) -> String {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.0.as_bytes());
        let tag = ring::hmac::sign(&key, self.canonical().as_bytes());
        format!("{SIGNATURE_PREFIX}{}", hex(tag.as_ref()))
    }
}

/// Lowercase hex SHA-256 of `bytes`, as a signature covers a body.
pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::state::events::sha256_hex(bytes)
}

#[cfg(test)]
mod tests;
