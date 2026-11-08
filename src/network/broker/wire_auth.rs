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

use ring::rand::SecureRandom;
use std::sync::Arc;

pub const SOURCE_HEADER: &str = "x-qontain-source-agent";
pub const CHANNEL_HEADER: &str = "x-qontain-channel";
pub const TIMESTAMP_HEADER: &str = "x-qontain-timestamp";
pub const DELIVERY_HEADER: &str = "x-qontain-delivery";
pub const SIGNATURE_HEADER: &str = "x-qontain-signature";
/// The receiving agent's key, set in its environment by qontain.
pub const WIRE_KEY_ENV: &str = "QONTAIN_WIRE_KEY";
/// Deliveries older or newer than this are refused by the SDKs.
pub const MAX_SKEW_SECS: u64 = 300;
/// Shortest key accepted from a configuration.
pub const MIN_KEY_LEN: usize = 32;

/// The secret a wire's deliveries are signed with. Never printed.
#[derive(Clone)]
pub struct WireKey(Arc<str>);

impl WireKey {
    /// 32 random bytes, hex-encoded.
    pub fn generate() -> anyhow::Result<Self> {
        let mut bytes = [0u8; 32];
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
        f.write_str("WireKey(<redacted>)")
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
            "qontain-wire-v1",
            self.method,
            self.path,
            self.sender,
            self.channel,
            &self.timestamp.to_string(),
            self.id,
            &sha256_hex(self.body),
        ]
        .join("\n")
    }

    /// The signature header value.
    pub fn sign(&self, key: &WireKey) -> String {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.0.as_bytes());
        let tag = ring::hmac::sign(&key, self.canonical().as_bytes());
        format!("v1={}", hex(tag.as_ref()))
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shared with the SDK tests, so every implementation signs alike.
    #[test]
    fn signature_matches_the_shared_test_vector() {
        let key = WireKey::from_secret("qontain-test-wire-key-0123456789abcdef").unwrap();
        let delivery = Delivery {
            method: "POST",
            path: "/channels/findings",
            sender: "researcher",
            channel: "findings",
            timestamp: 1_700_000_000,
            id: "d-1",
            body: br#"{"topic":"x"}"#,
        };
        assert_eq!(
            delivery.sign(&key),
            "v1=34860db2b4498bdc98fb9bd4cce18c7208ae6e9c03caf35dc5d4e668980a9882"
        );
    }

    #[test]
    fn every_signed_field_changes_the_signature() {
        let key = WireKey::generate().unwrap();
        let base = Delivery {
            method: "POST",
            path: "/channels/a",
            sender: "s",
            channel: "a",
            timestamp: 1,
            id: "i",
            body: b"x",
        };
        let signature = base.sign(&key);
        let variants = [
            Delivery {
                sender: "t",
                ..base
            },
            Delivery {
                path: "/channels/b",
                ..base
            },
            Delivery {
                channel: "b",
                ..base
            },
            Delivery {
                timestamp: 2,
                ..base
            },
            Delivery { id: "j", ..base },
            Delivery { body: b"y", ..base },
        ];
        for variant in variants {
            assert_ne!(variant.sign(&key), signature);
        }
        assert_ne!(base.sign(&WireKey::generate().unwrap()), signature);
    }

    #[test]
    fn keys_are_random_and_never_printed() {
        let (a, b) = (WireKey::generate().unwrap(), WireKey::generate().unwrap());
        assert_eq!(a.expose().len(), 64);
        assert_ne!(a.expose(), b.expose());
        assert!(!format!("{a:?}").contains(a.expose()));
        assert!(WireKey::from_secret("short").is_err());
    }
}
