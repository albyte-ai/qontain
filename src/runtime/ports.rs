//! The one parser for `host:container` port mappings used by every backend.
//!
//! A spec-level `PortMapping` type is planned; once it exists the spec
//! parses ports at load time and this module only converts.

use anyhow::{Context, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortMapping {
    pub host: u16,
    pub container: u16,
}

impl PortMapping {
    pub fn pair(self) -> (u16, u16) {
        (self.host, self.container)
    }
}

/// Parse `host:container`, both in 1-65535.
pub fn parse_port(arg: &str) -> Result<PortMapping> {
    let (host, container) = arg
        .split_once(':')
        .with_context(|| format!("invalid port mapping '{arg}' (expected host:container)"))?;
    let port = |part: &str, which: &str| -> Result<u16> {
        let port: u16 = part
            .trim()
            .parse()
            .with_context(|| format!("invalid {which} port '{part}' in '{arg}'"))?;
        anyhow::ensure!(port != 0, "{which} port cannot be 0 in '{arg}'");
        Ok(port)
    };
    Ok(PortMapping {
        host: port(host, "host")?,
        container: port(container, "container")?,
    })
}

/// Parse every mapping; a host port may be published only once.
pub fn parse_ports(args: &[String]) -> Result<Vec<PortMapping>> {
    let mut seen = std::collections::HashSet::new();
    args.iter()
        .map(|arg| {
            let mapping = parse_port(arg)?;
            anyhow::ensure!(
                seen.insert(mapping.host),
                "host port {} is published twice",
                mapping.host
            );
            Ok(mapping)
        })
        .collect()
}

pub fn pairs(ports: &[PortMapping]) -> Vec<(u16, u16)> {
    ports.iter().map(|p| p.pair()).collect()
}

/// The first published host port of `args`, if any.
pub fn first_host_port(args: &[String]) -> Result<Option<u16>> {
    Ok(args
        .first()
        .map(|a| parse_port(a))
        .transpose()?
        .map(|p| p.host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_mappings() {
        let ports = parse_ports(&["8080:80".into(), "9000:9000".into()]).unwrap();
        assert_eq!(pairs(&ports), vec![(8080, 80), (9000, 9000)]);
        assert!(parse_ports(&[]).unwrap().is_empty());
    }

    #[test]
    fn rejects_malformed_mappings_instead_of_skipping_them() {
        for bad in [
            "8080", "abc:80", "80:xyz", "0:80", "80:0", "70000:80", "1:2:3", ":80", "",
        ] {
            assert!(parse_port(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn a_host_port_cannot_be_published_twice() {
        let err = parse_ports(&["8080:80".into(), "8080:81".into()]).unwrap_err();
        assert!(err.to_string().contains("published twice"), "{err}");
        assert!(parse_ports(&["8080:80".into(), "8081:80".into()]).is_ok());
    }

    #[test]
    fn first_host_port_reports_malformed_ports() {
        assert_eq!(first_host_port(&["18300:80".into()]).unwrap(), Some(18300));
        assert_eq!(first_host_port(&[]).unwrap(), None);
        assert!(first_host_port(&["nope".into()]).is_err());
    }
}
