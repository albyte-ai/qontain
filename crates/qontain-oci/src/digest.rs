use crate::error::invalid;
use anyhow::Result;
use sha2::{Digest, Sha256};

/// The algorithm prefix of the only digests qontain accepts.
pub(crate) const SHA256_PREFIX: &str = "sha256:";
const SHA256_HEX_LEN: usize = 64;

/// `sha256:<64 lowercase hex>`, the only digest form accepted anywhere a
/// digest becomes a path or a URL.
pub fn validate_digest(digest: &str) -> Result<()> {
    hex_of(digest).map(|_| ())
}

/// The hex part of a valid digest, for naming a file after it.
pub(crate) fn hex_of(digest: &str) -> Result<&str> {
    let hex = digest.strip_prefix(SHA256_PREFIX).ok_or_else(|| {
        invalid(format!(
            "Invalid digest (expected '{SHA256_PREFIX}' prefix): {digest}"
        ))
    })?;
    if hex.len() != SHA256_HEX_LEN || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid(format!(
            "Invalid digest (expected {SHA256_HEX_LEN} lowercase hex chars): {digest}"
        )));
    }
    Ok(hex)
}

/// Whether a manifest reference is a digest rather than a tag.
pub(crate) fn is_digest(reference: &str) -> bool {
    reference.starts_with(SHA256_PREFIX)
}

/// The digest of `data`.
pub fn sha256_digest(data: &[u8]) -> String {
    digest_of(Sha256::new_with_prefix(data))
}

/// The digest of everything `hasher` was fed.
pub(crate) fn digest_of(hasher: Sha256) -> String {
    format!("{SHA256_PREFIX}{}", hex(&hasher.finalize()))
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
