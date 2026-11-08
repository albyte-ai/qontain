//! Broker-held upstream credentials: the header the broker sets on every
//! request to a host, replacing whatever credential the agent sent.
//!
//! The value is a secret. [`Credential`] keeps it out of `Debug` and offers
//! no way to read it back, it is marked sensitive so the HTTP stack does not
//! index it, and nothing in the broker records it: events, logs and metrics
//! only ever say that a credential was injected.

use axum::http::{HeaderName, HeaderValue};

/// One broker-held credential for one host.
#[derive(Clone)]
pub struct Credential {
    host: String,
    header: HeaderName,
    value: HeaderValue,
}

impl Credential {
    /// A credential for `host` (a host name, any port). Errors never contain
    /// the value.
    pub fn new(host: &str, header: &str, value: &str) -> anyhow::Result<Self> {
        let normalized = super::egress_host(host)
            .filter(|h| !h.contains(':'))
            .ok_or_else(|| anyhow::anyhow!("credential host {host:?} is not a host name"))?;
        let header = HeaderName::from_bytes(header.trim().to_ascii_lowercase().as_bytes())
            .map_err(|_| {
                anyhow::anyhow!("credential for {host}: invalid header name {header:?}")
            })?;
        let mut value = HeaderValue::from_str(value).map_err(|_| {
            anyhow::anyhow!("credential for {host}: the value is not a valid header value")
        })?;
        value.set_sensitive(true);
        Ok(Self {
            host: normalized,
            header,
            value,
        })
    }

    /// From a credential read from a spec.
    pub fn from_resolved(
        resolved: &crate::spec::credentials::ResolvedCredential,
    ) -> anyhow::Result<Self> {
        Self::new(&resolved.host, &resolved.header, &resolved.value)
    }

    /// The host this credential is for, in `egress_host` form.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The header it is sent in.
    pub fn header(&self) -> &HeaderName {
        &self.header
    }

    pub(super) fn value(&self) -> &HeaderValue {
        &self.value
    }

    /// `text` with every occurrence of the secret replaced, for anything the
    /// broker records about a response (an upstream that reflects request
    /// headers would otherwise put it in the flight recorder).
    pub(super) fn redact<'a>(&self, text: &'a str) -> std::borrow::Cow<'a, str> {
        let Ok(value) = self.value.to_str() else {
            return text.into();
        };
        // The whole value, and the secret alone after a scheme.
        let mut needles = vec![value];
        if let Some((_, secret)) = value.split_once(' ')
            && secret.len() >= 8
        {
            needles.push(secret);
        }
        let mut out = std::borrow::Cow::Borrowed(text);
        for needle in needles {
            if out.contains(needle) {
                out = out.replace(needle, "<redacted>").into();
            }
        }
        out
    }

    /// Whether it applies to a request for `host` (`egress_host` form): the
    /// same host name, on any port.
    pub(super) fn applies_to(&self, host: &str) -> bool {
        host.rsplit_once(':').map_or(host, |(name, _)| name) == self.host
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("host", &self.host)
            .field("header", &self.header)
            .field("value", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_hide_their_value_and_match_any_port() {
        let c = Credential::new("API.Anthropic.com.", "X-Api-Key", "sk-hidden-1").unwrap();
        assert_eq!(c.host(), "api.anthropic.com");
        assert_eq!(c.header().as_str(), "x-api-key");
        assert!(c.value().is_sensitive());
        assert!(!format!("{c:?}").contains("sk-hidden-1"));
        assert!(c.applies_to("api.anthropic.com"));
        assert!(c.applies_to("api.anthropic.com:443"));
        assert!(!c.applies_to("x.api.anthropic.com"));

        let err = Credential::new("h", "x", "bad\nsk-hidden-2")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("sk-hidden-2"), "{err}");
        assert!(Credential::new("h:443", "x", "v").is_err());

        let bearer = Credential::new("h", "authorization", "Bearer sk-hidden-3").unwrap();
        assert_eq!(
            bearer.redact("got Bearer sk-hidden-3 and sk-hidden-3"),
            "got <redacted> and <redacted>"
        );
        assert!(matches!(
            bearer.redact("nothing here"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert!(Credential::new("h", "bad header", "v").is_err());
    }
}
