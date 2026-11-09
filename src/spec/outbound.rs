//! Outbound allowlist entries (`permissions.network.outbound`, compose and
//! broker config `outbound`).
//!
//! An entry is a string or a map:
//!
//! - `api.example.com`: the host and its subdomains (the original form).
//! - `=api.example.com`: that host only.
//! - `*.example.com`: subdomains only, not `example.com` itself.
//! - `{host: =api.github.com, methods: [GET], paths: [/repos/]}`: requests
//!   with one of `methods` (any if omitted) to a path under one of `paths`
//!   (whole segments; any if omitted).
//!
//! Each host may end in `:port`, which then must match the request's.

use crate::network::broker::AllowEntry;
use serde::{Deserialize, Serialize};

/// One outbound allowlist entry, validated when parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundEntry {
    /// `host`, `=host` or `*.host`.
    Host(String),
    Rule(OutboundRule),
}

/// A structured entry: a host with method and path restrictions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundRule {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
}

impl OutboundRule {
    pub fn compile(&self) -> Result<AllowEntry, String> {
        AllowEntry::rule(&self.host, self.methods.as_deref(), self.paths.as_deref())
    }
}

impl OutboundEntry {
    pub fn compile(&self) -> Result<AllowEntry, String> {
        match self {
            OutboundEntry::Host(host) => AllowEntry::host(host),
            OutboundEntry::Rule(rule) => rule.compile(),
        }
    }

    /// The host as written, with any `=` or `*.` and port.
    pub fn host(&self) -> &str {
        match self {
            OutboundEntry::Host(host) => host,
            OutboundEntry::Rule(rule) => &rule.host,
        }
    }
}

impl From<&str> for OutboundEntry {
    fn from(host: &str) -> Self {
        OutboundEntry::Host(host.to_string())
    }
}

impl From<String> for OutboundEntry {
    fn from(host: String) -> Self {
        OutboundEntry::Host(host)
    }
}

impl PartialEq<&str> for OutboundEntry {
    fn eq(&self, other: &&str) -> bool {
        matches!(self, OutboundEntry::Host(host) if host == other)
    }
}

impl Serialize for OutboundEntry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            OutboundEntry::Host(host) => serializer.serialize_str(host),
            OutboundEntry::Rule(rule) => rule.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for OutboundEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = OutboundEntry;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a host (host, =host or *.host) or a map {host, methods, paths}")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<OutboundEntry, E> {
                let entry = OutboundEntry::Host(v.to_string());
                entry.compile().map_err(E::custom)?;
                Ok(entry)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<OutboundEntry, A::Error> {
                let rule =
                    OutboundRule::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                rule.compile().map_err(serde::de::Error::custom)?;
                Ok(OutboundEntry::Rule(rule))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// The plain entries and the structured rules, as the broker takes them.
pub fn split(entries: &[OutboundEntry]) -> (Vec<String>, Vec<OutboundRule>) {
    let mut hosts = Vec::new();
    let mut rules = Vec::new();
    for entry in entries {
        match entry {
            OutboundEntry::Host(host) => hosts.push(host.clone()),
            OutboundEntry::Rule(rule) => rules.push(rule.clone()),
        }
    }
    (hosts, rules)
}

/// Whether some entry covers host name `name` (no port), whatever its port,
/// methods and paths.
pub fn covers_host(entries: &[OutboundEntry], name: &str) -> bool {
    entries.iter().any(|entry| {
        entry
            .compile()
            .is_ok_and(|e| e.host_pattern().covers_name(name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Result<Vec<OutboundEntry>, String> {
        serde_yaml::from_str(yaml).map_err(|e| e.to_string())
    }

    #[test]
    fn strings_and_maps_parse_and_round_trip() {
        let entries = parse(
            "[api.anthropic.com, \"=api.openai.com\", \"*.example.org\", \
             {host: =api.github.com, methods: [GET], paths: [/repos/]}]",
        )
        .unwrap();
        assert_eq!(entries[0], "api.anthropic.com");
        assert_eq!(entries[1], "=api.openai.com");
        assert_eq!(entries[2].host(), "*.example.org");
        let OutboundEntry::Rule(rule) = &entries[3] else {
            panic!("{entries:?}")
        };
        assert_eq!(rule.methods.as_deref(), Some(&["GET".to_string()][..]));
        let yaml = serde_yaml::to_string(&entries).unwrap();
        assert_eq!(parse(&yaml).unwrap(), entries);
        let json = serde_json::to_string(&entries).unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<OutboundEntry>>(&json).unwrap(),
            entries
        );
        let (hosts, rules) = split(&entries);
        assert_eq!(hosts.len(), 3);
        assert_eq!(rules.len(), 1);
        assert!(covers_host(&entries, "api.github.com"));
        assert!(covers_host(&entries, "a.example.org"));
        assert!(!covers_host(&entries, "example.org"));
        assert!(!covers_host(&entries, "x.api.openai.com"));
    }

    #[test]
    fn a_plain_yaml_scalar_with_equals_is_an_exact_entry() {
        assert_eq!(parse("[=api.openai.com]").unwrap()[0], "=api.openai.com");
    }

    #[test]
    fn bad_entries_are_refused_at_parse_time() {
        for (yaml, needle) in [
            ("[\"bad host\"]", "not a host name"),
            ("[{host: a.com, method: [GET]}]", "unknown field `method`"),
            ("[{host: a.com, paths: [x]}]", "must start with /"),
            ("[{host: a.com, methods: []}]", "methods is empty"),
            ("[{methods: [GET]}]", "missing field `host`"),
            ("[5]", "a host"),
        ] {
            let err = parse(yaml).unwrap_err();
            assert!(err.contains(needle), "{yaml}: {err}");
        }
    }
}
