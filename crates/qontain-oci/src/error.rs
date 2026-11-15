/// Why an image operation failed, so callers can tell "registry unreachable"
/// from "image invalid". Attached to `anyhow::Error`s; find it with
/// [`OciError::find`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OciError {
    /// The registry could not be reached, timed out, rate limited (429) or
    /// failed (5xx). Worth retrying, or falling back to a cached copy.
    #[error("{0}")]
    Transport(String),
    /// The registry refused the credentials, or needs some.
    #[error("{0}")]
    Auth(String),
    /// The image, tag or blob does not exist.
    #[error("{0}")]
    NotFound(String),
    /// The image is malformed, unsupported, for another platform, or breaks
    /// an extraction rule.
    #[error("{0}")]
    Invalid(String),
    /// Content does not match its digest or declared size.
    #[error("{0}")]
    Integrity(String),
}

impl OciError {
    /// The kind attached anywhere in `error`'s chain of causes.
    pub fn find(error: &anyhow::Error) -> Option<&OciError> {
        error.chain().find_map(|e| e.downcast_ref::<OciError>())
    }

    /// Whether `error` is a [`OciError::Transport`], worth a retry.
    pub fn is_transport(error: &anyhow::Error) -> bool {
        matches!(Self::find(error), Some(OciError::Transport(_)))
    }
}

pub(crate) fn invalid(message: impl Into<String>) -> anyhow::Error {
    OciError::Invalid(message.into()).into()
}

pub(crate) fn integrity(message: impl Into<String>) -> anyhow::Error {
    OciError::Integrity(message.into()).into()
}

#[cfg(test)]
mod tests;
