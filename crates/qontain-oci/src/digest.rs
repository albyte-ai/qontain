use crate::error::invalid;
use anyhow::Result;
use sha2::{Digest, Sha256};

/// `sha256:<64 lowercase hex>`, the only digest form accepted anywhere a
/// digest becomes a path or a URL.
pub fn validate_digest(digest: &str) -> Result<()> {
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        invalid(format!(
            "Invalid digest (expected 'sha256:' prefix): {digest}"
        ))
    })?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid(format!(
            "Invalid digest (expected 64 lowercase hex chars): {digest}"
        )));
    }
    Ok(())
}

pub fn sha256_digest(data: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(data)))
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
