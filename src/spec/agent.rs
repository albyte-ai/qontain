use super::credentials::{CredentialMap, validate_credentials, validate_unmetered};
use super::name::{AgentName, validate_version};
use super::{Budget, RecordMode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// A Qontainfile: one agent's package, sandbox and limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSpec {
    /// Validated with [`AgentName::parse`].
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,

    pub runtime: RuntimeConfig,
    pub model: String,

    #[serde(default)]
    pub tools: Vec<String>,

    #[serde(default)]
    pub ports: Vec<PortMapping>,

    #[serde(default)]
    pub permissions: Permissions,

    #[serde(default)]
    pub budget: Option<Budget>,

    /// What the flight recorder keeps; see [`RecordMode`]. Never taken
    /// from an image, which must not decide how much of it is recorded.
    #[serde(default, skip_serializing_if = "RecordMode::is_full")]
    pub record: RecordMode,

    #[serde(default)]
    pub env: HashMap<String, String>,

    /// Host mounts, `host:container[:ro|rw]`; see [`VolumeMount`]. Never
    /// taken from an image: only the local invocation may mount host paths.
    #[serde(default)]
    pub volumes: Vec<String>,

    pub entrypoint: String,

    /// Working directory inside the sandbox; `/` when unset. Images run
    /// from `/app`, where their build context is mounted.
    #[serde(default)]
    pub workdir: Option<String>,

    #[serde(default)]
    pub healthcheck: Option<HealthCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub base: String,
    #[serde(default = "default_isolation")]
    pub isolation: IsolationType,
    #[serde(default)]
    pub resources: ResourceLimits,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum IsolationType {
    #[default]
    MicroVM,
    Container,
    /// Not implemented; refused by validation.
    Wasm,
}

impl IsolationType {
    pub fn validate(&self) -> anyhow::Result<()> {
        if *self == IsolationType::Wasm {
            anyhow::bail!("isolation: wasm is not supported; use microvm or container");
        }
        Ok(())
    }
}

fn default_isolation() -> IsolationType {
    IsolationType::MicroVM
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Megabytes, or a number with an `m` or `g` suffix: `512m`, `2g`.
    #[serde(default = "default_memory")]
    pub memory: String,
    #[serde(default = "default_cpus")]
    pub cpus: f32,
    /// Not implemented; `true` is refused by validation.
    #[serde(default)]
    pub gpu: bool,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory: default_memory(),
            cpus: default_cpus(),
            gpu: false,
        }
    }
}

impl ResourceLimits {
    /// `memory` in megabytes.
    pub fn memory_mb(&self) -> anyhow::Result<u32> {
        let invalid = || {
            anyhow::anyhow!(
                "resources.memory {:?} is invalid: use megabytes with an optional m or g suffix, e.g. 512m or 2g",
                self.memory
            )
        };
        let text = self.memory.trim().to_ascii_lowercase();
        let (digits, scale) = match text.strip_suffix('g') {
            Some(d) => (d, 1024),
            None => (text.strip_suffix('m').unwrap_or(&text), 1),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        // All digits, so parsing fails only on overflow; the size is in u64
        // so that a multiplied u32 cannot wrap.
        let mb = digits
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(scale))
            .and_then(|mb| u32::try_from(mb).ok())
            .ok_or_else(|| anyhow::anyhow!("resources.memory {:?} is too large", self.memory))?;
        if mb == 0 {
            anyhow::bail!("resources.memory must be greater than 0");
        }
        Ok(mb)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.memory_mb()?;
        if !(self.cpus.is_finite() && self.cpus > 0.0) {
            anyhow::bail!(
                "resources.cpus must be a positive number, got {}",
                self.cpus
            );
        }
        if self.gpu {
            anyhow::bail!("resources.gpu is not supported yet");
        }
        Ok(())
    }
}

fn default_memory() -> String {
    "512m".to_string()
}

fn default_cpus() -> f32 {
    1.0
}

/// A published port: `host` on 127.0.0.1 forwarded to `container`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PortMapping {
    pub host: u16,
    pub container: u16,
    /// Ports are forwarded as TCP; anything else is refused by validation.
    #[serde(default)]
    pub protocol: PortProtocol,
    /// Documentation only: what the port carries.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum PortProtocol {
    #[default]
    Tcp,
    Http,
    Grpc,
    Ws,
}

impl PortMapping {
    /// `host:container`, both 1-65535.
    pub fn parse(mapping: &str) -> anyhow::Result<Self> {
        let (host, container) = mapping.split_once(':').ok_or_else(|| {
            anyhow::anyhow!("Invalid port mapping '{mapping}' (expected format 'host:container')")
        })?;
        let port = |text: &str, side: &str| {
            text.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| {
                anyhow::anyhow!(
                    "Invalid {side} port '{text}' in '{mapping}' (must be a number 1-65535)"
                )
            })
        };
        Ok(Self {
            host: port(host, "host")?,
            container: port(container, "container")?,
            protocol: PortProtocol::Tcp,
            label: None,
        })
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.host == 0 {
            anyhow::bail!("Host port cannot be 0");
        }
        if self.container == 0 {
            anyhow::bail!("Container port cannot be 0");
        }
        if self.protocol != PortProtocol::Tcp {
            anyhow::bail!(
                "port {}: protocol {:?} is not supported; ports are forwarded as TCP, so drop \
                 `protocol` (use `label` to document what the port carries)",
                self.host,
                format!("{:?}", self.protocol).to_lowercase()
            );
        }
        Ok(())
    }

    /// The `host:container` form the runtime takes.
    pub fn to_arg(&self) -> String {
        format!("{}:{}", self.host, self.container)
    }

    pub fn pair(&self) -> (u16, u16) {
        (self.host, self.container)
    }
}

/// `host:container` arguments (the CLI's `-p`, a compose service's
/// `ports`, a `StartConfig`), each parsed and validated as a set.
pub fn parse_port_args(args: &[String]) -> anyhow::Result<Vec<PortMapping>> {
    let ports = args
        .iter()
        .map(|arg| PortMapping::parse(arg))
        .collect::<anyhow::Result<Vec<_>>>()?;
    validate_ports(&ports)?;
    Ok(ports)
}

/// Each mapping valid, and no host or container port used twice.
pub fn validate_ports(ports: &[PortMapping]) -> anyhow::Result<()> {
    let mut hosts = HashSet::new();
    let mut containers = HashSet::new();
    for port in ports {
        port.validate()?;
        if !hosts.insert(port.host) {
            anyhow::bail!("Duplicate host port: {}", port.host);
        }
        if !containers.insert(port.container) {
            anyhow::bail!("Duplicate container port: {}", port.container);
        }
    }
    Ok(())
}

/// A host mount: `host:container[:ro|rw]`, or a single absolute path
/// mounted at the same place. The mode defaults to `rw`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeMount {
    pub host: String,
    pub container: String,
    pub read_only: bool,
}

impl VolumeMount {
    pub fn parse(volume: &str) -> anyhow::Result<Self> {
        let parts: Vec<&str> = volume.split(':').collect();
        let (host, container, read_only) = match parts.as_slice() {
            [path] => (*path, *path, false),
            [host, container] => (*host, *container, false),
            [host, container, "ro"] => (*host, *container, true),
            [host, container, "rw"] => (*host, *container, false),
            [_, _, mode] => anyhow::bail!("volume '{volume}': mode must be ro or rw, got '{mode}'"),
            _ => anyhow::bail!("volume '{volume}' must be host:container[:ro|rw]"),
        };
        if host.is_empty() {
            anyhow::bail!("volume '{volume}': host path is empty");
        }
        let path = std::path::Path::new(container);
        if !path.is_absolute() {
            anyhow::bail!("volume '{volume}': container path '{container}' must be absolute");
        }
        if container == "/" {
            anyhow::bail!("volume '{volume}': cannot mount over the container root");
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            anyhow::bail!("volume '{volume}': container path must not contain '..'");
        }
        Ok(Self {
            host: host.to_string(),
            container: container.to_string(),
            read_only,
        })
    }
}

impl std::fmt::Display for VolumeMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mode = if self.read_only { "ro" } else { "rw" };
        write!(f, "{}:{}:{mode}", self.host, self.container)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    #[serde(default)]
    pub network: NetworkPermissions,
    /// Not implemented; refused by validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<FilesystemPermissions>,
    #[serde(default)]
    pub tools_allowed: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPermissions {
    /// Hosts the agent may reach through the broker, which meters, budgets
    /// and records every request.
    #[serde(default)]
    pub outbound: Vec<crate::spec::outbound::OutboundEntry>,
    /// IPv4 addresses or CIDRs (no hostnames, no IPv6) opened in the native
    /// sandbox firewall for direct connections, bypassing the broker: for
    /// non-HTTP needs. Not metered. Never taken from an image.
    #[serde(default)]
    pub direct: Vec<String>,
    /// Upstream credentials the broker holds and injects, by allowlisted
    /// host; see [`CredentialSpec`]. The agent never receives the secret,
    /// and any credential it sends to such a host is replaced. Never taken
    /// from an image.
    #[serde(default, skip_serializing_if = "CredentialMap::is_empty")]
    pub credentials: CredentialMap,
    /// `host/path-prefix` endpoints of known LLM providers the agent may
    /// call under a token or cost budget although the broker cannot meter
    /// them (batch APIs, file uploads). Their spend is not counted. Never
    /// taken from an image.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmetered: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FilesystemPermissions {
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    pub endpoint: String,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Total time to wait for the agent to become healthy at startup before
    /// failing the start (used by `compose up` to gate dependents).
    #[serde(default = "default_start_period")]
    pub start_period_secs: u64,
}

impl HealthCheck {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.endpoint.trim().is_empty() {
            anyhow::bail!("healthcheck endpoint is required");
        }
        for (field, value) in [
            ("interval_secs", self.interval_secs),
            ("timeout_secs", self.timeout_secs),
            ("start_period_secs", self.start_period_secs),
        ] {
            if value == 0 {
                anyhow::bail!("healthcheck {field} must be greater than 0");
            }
        }
        Ok(())
    }
}

fn default_interval() -> u64 {
    30
}

fn default_timeout() -> u64 {
    5
}

fn default_start_period() -> u64 {
    60
}

/// Where an image's build context is mounted inside the sandbox.
pub const APP_DIR: &str = "/app";

/// Whether an environment variable name looks like it holds a credential:
/// one of its `_`-separated words is KEY, TOKEN, SECRET, PASSWORD, ... .
/// `MAX_TOKENS` does not; `ANTHROPIC_API_KEY` and `GITHUB_TOKEN` do.
pub fn looks_like_secret(key: &str) -> bool {
    const WORDS: &[&str] = &[
        "KEY",
        "APIKEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "CREDENTIALS",
    ];
    key.to_ascii_uppercase()
        .split(['_', '-', '.'])
        .any(|word| WORDS.contains(&word))
}

/// See [`AgentSpec::requested_grants`].
pub fn requested_grants(
    outbound: &[super::outbound::OutboundEntry],
    tools: &[String],
    budget: Option<&super::Budget>,
) -> Option<String> {
    if outbound.is_empty() && tools.is_empty() {
        return None;
    }
    let list = |items: &[String]| format!("[{}]", items.join(", "));
    let hosts: Vec<String> = outbound
        .iter()
        .map(|entry| match entry {
            super::outbound::OutboundEntry::Host(host) => host.clone(),
            super::outbound::OutboundEntry::Rule(rule) => format!("{} (restricted)", rule.host),
        })
        .collect();
    Some(format!(
        "outbound hosts {}, tools {}, budget {}",
        list(&hosts),
        list(tools),
        budget.map_or("none".to_string(), |b| format!("{{{}}}", b.summary()))
    ))
}

impl AgentSpec {
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::parse(&content).map_err(|e| anyhow::anyhow!("{path}: {e}"))
    }

    pub fn parse(content: &str) -> anyhow::Result<Self> {
        let spec: AgentSpec = serde_yaml::from_str(content)?;
        spec.validate()?;
        Ok(spec)
    }

    /// The spec of a locally stored agent image, set up to run its build
    /// context: mounted read-only at `/app`, which is also the working
    /// directory, with a relative entrypoint resolved under it.
    ///
    /// An image may come from anyone (`qontain pull`), so it does not get to
    /// choose host mounts, firewall openings or credentials: its `volumes`,
    /// `permissions.network.direct`, `credentials`, `unmetered` and
    /// secret-looking `env` entries are dropped. Those come only from the
    /// local invocation.
    pub fn from_image(image: &str) -> anyhow::Result<Self> {
        Self::from_image_store(&crate::runtime::image::agent_image_store()?, image)
    }

    /// [`Self::from_image`] from a given image store.
    pub fn from_image_store(
        store: &qontain_oci::AgentImageStore,
        image: &str,
    ) -> anyhow::Result<Self> {
        let local = store.resolve(image)?.ok_or_else(|| {
            anyhow::anyhow!(
                "no local image {image}; build it with `qontain build` or fetch it with `qontain pull`"
            )
        })?;
        let mut spec = Self::from_image_config(image, &store.config(&local)?)?;
        let app = store.app_dir(&local)?;
        spec.volumes
            .push(format!("{}:{APP_DIR}:ro", app.to_string_lossy()));
        spec.validate()?;
        Ok(spec)
    }

    /// Parse and sanitize an image's embedded spec; see [`Self::from_image`].
    pub fn from_image_config(image: &str, config: &[u8]) -> anyhow::Result<Self> {
        let mut spec: AgentSpec = serde_json::from_slice(config)
            .map_err(|e| anyhow::anyhow!("image {image} has an invalid agent spec: {e}"))?;
        for removed in spec.strip_host_access() {
            tracing::warn!(image, "ignoring {removed} from the image spec");
        }
        if !spec.entrypoint.starts_with('/') {
            spec.entrypoint = format!("{APP_DIR}/{}", spec.entrypoint);
        }
        spec.workdir.get_or_insert_with(|| APP_DIR.to_string());
        if !std::mem::take(&mut spec.record).is_full() {
            tracing::warn!(image, "ignoring record: metadata from the image spec");
        }
        Ok(spec)
    }

    /// Remove what only the local invocation may grant: host mounts, direct
    /// firewall openings, broker-held credentials (an image naming one could
    /// send a host secret to a host of its choosing), unmetered allowances
    /// (which would let an image spend past the runner's budget) and
    /// secret-looking environment values. Returns a description of each
    /// removed item.
    pub fn strip_host_access(&mut self) -> Vec<String> {
        let mut removed: Vec<String> = self
            .volumes
            .drain(..)
            .map(|v| format!("host volume {v}"))
            .collect();
        removed.extend(
            self.permissions
                .network
                .direct
                .drain(..)
                .map(|d| format!("direct network opening {d}")),
        );
        let network = &mut self.permissions.network;
        removed.extend(
            std::mem::take(&mut network.credentials)
                .into_keys()
                .map(|host| format!("credential for {host}")),
        );
        removed.extend(
            network
                .unmetered
                .drain(..)
                .map(|u| format!("unmetered allowance {u}")),
        );
        let secrets: Vec<String> = self
            .env
            .keys()
            .filter(|k| looks_like_secret(k))
            .cloned()
            .collect();
        for key in secrets {
            self.env.remove(&key);
            removed.push(format!("env {key} (looks like a secret)"));
        }
        removed
    }

    /// What this spec asks the broker to grant, for an operator deciding
    /// whether to run an image with it: its outbound hosts and tools, and
    /// the budget that would bound them. `None` when it asks for no host
    /// and no tool, so there is nothing to grant.
    pub fn requested_grants(&self) -> Option<String> {
        requested_grants(
            &self.permissions.network.outbound,
            &self.broker_tools(),
            self.budget.as_ref(),
        )
    }

    /// Tools the broker lets this agent call: `tools` and
    /// `permissions.tools_allowed` together.
    pub fn broker_tools(&self) -> Vec<String> {
        let mut tools = self.tools.clone();
        for tool in &self.permissions.tools_allowed {
            if !tools.contains(tool) {
                tools.push(tool.clone());
            }
        }
        tools
    }

    /// The `host:container` port arguments for this spec's `ports`.
    pub fn port_args(&self) -> Vec<String> {
        self.ports.iter().map(PortMapping::to_arg).collect()
    }

    /// Validate a Qontainfile: everything in [`Self::validate_runnable`],
    /// plus a version usable as an image tag, a model and an entrypoint.
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_version(&self.version)?;
        if self.model.is_empty() {
            anyhow::bail!("Model is required");
        }
        if self.entrypoint.is_empty() {
            anyhow::bail!("Entrypoint is required");
        }
        self.validate_runnable()
    }

    /// What every spec handed to the runtime must satisfy, including those
    /// built from compose services (which may leave the entrypoint to the
    /// image).
    pub fn validate_runnable(&self) -> anyhow::Result<()> {
        AgentName::parse(&self.name)?;
        if self.runtime.base.trim().is_empty() {
            anyhow::bail!("runtime.base is required");
        }
        self.runtime.isolation.validate()?;
        self.runtime.resources.validate()?;
        validate_ports(&self.ports)?;
        if let Some(budget) = &self.budget {
            budget.validate()?;
        }
        for volume in &self.volumes {
            VolumeMount::parse(volume)?;
        }
        if let Some(healthcheck) = &self.healthcheck {
            healthcheck.validate()?;
        }
        // The native sandbox firewall is what applies `direct`; refuse a
        // hostname before anything is created rather than at firewall setup.
        #[cfg(native_sandbox)]
        qontain_native::parse_direct_destinations(&self.permissions.network.direct)
            .map_err(|e| anyhow::anyhow!("permissions.network.direct: {e}"))?;
        if self.permissions.filesystem.is_some() {
            anyhow::bail!(
                "permissions.filesystem is not supported yet; mount host paths with volumes \
                 (host:container:ro for read-only)"
            );
        }
        for key in self.env.keys() {
            if key.is_empty() || key.contains('=') {
                anyhow::bail!("invalid env name {key:?}");
            }
        }
        let network = &self.permissions.network;
        validate_credentials(&network.credentials, &network.outbound)
            .map_err(|e| anyhow::anyhow!("permissions.network.credentials: {e}"))?;
        validate_unmetered(&network.unmetered, Some(&network.outbound))
            .map_err(|e| anyhow::anyhow!("permissions.network.unmetered: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_args_are_parsed_and_validated_as_a_set() {
        let ports = parse_port_args(&["8080:80".into(), "9000:9000".into()]).unwrap();
        let pairs: Vec<_> = ports.iter().map(PortMapping::pair).collect();
        assert_eq!(pairs, [(8080, 80), (9000, 9000)]);
        assert!(parse_port_args(&[]).unwrap().is_empty());
        for bad in [
            "8080", "abc:80", "80:xyz", "0:80", "80:0", "70000:80", "1:2:3", ":80", "",
        ] {
            assert!(parse_port_args(&[bad.into()]).is_err(), "{bad:?} accepted");
        }
        for twice in [["8080:80", "8080:81"], ["8080:80", "8081:80"]] {
            let args: Vec<String> = twice.iter().map(|s| s.to_string()).collect();
            let err = parse_port_args(&args).unwrap_err().to_string();
            assert!(err.contains("Duplicate"), "{twice:?}: {err}");
        }
    }

    #[cfg(native_sandbox)]
    #[test]
    fn direct_takes_ipv4_addresses_and_cidrs_only() {
        let with_direct = |entry: &str| {
            AgentSpec::parse(&format!(
                "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\n\
                 entrypoint: run.sh\npermissions:\n  network:\n    direct: [\"{entry}\"]\n"
            ))
        };
        assert!(with_direct("10.1.2.3").is_ok());
        assert!(with_direct("192.168.0.0/16").is_ok());
        for bad in ["db.internal", "::1", "10.0.0.0/33"] {
            let err = format!("{:#}", with_direct(bad).unwrap_err());
            assert!(err.contains("permissions.network.direct"), "{bad}: {err}");
        }
    }

    #[test]
    fn volume_modes_are_exact() {
        let m = VolumeMount::parse("/h:/c:ro").unwrap();
        assert!(m.read_only);
        assert!(!VolumeMount::parse("/h:/c:rw").unwrap().read_only);
        assert!(!VolumeMount::parse("/h:/c").unwrap().read_only);
        for bad in [
            "/h:/c:RO",
            "/h:/c:r",
            "/h:/c:readonly",
            "/h:/c:ro:x",
            ":/c",
            "/h:relative",
            "/h:/",
            "/h:/a/../b",
            "relative",
        ] {
            assert!(VolumeMount::parse(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn ports_parse_numerically() {
        assert_eq!(PortMapping::parse("080:80").unwrap().host, 80);
        for bad in ["0:80", "80:0", "70000:80", "80", "a:80", "80:80:80", ":80"] {
            assert!(PortMapping::parse(bad).is_err(), "{bad} accepted");
        }
        let dup = [
            PortMapping::parse("080:80").unwrap(),
            PortMapping::parse("80:81").unwrap(),
        ];
        assert!(validate_ports(&dup).is_err());
        let dup_container = [
            PortMapping::parse("8080:80").unwrap(),
            PortMapping::parse("8081:80").unwrap(),
        ];
        assert!(validate_ports(&dup_container).is_err());
    }

    #[test]
    fn memory_formats() {
        let mb = |m: &str| {
            ResourceLimits {
                memory: m.into(),
                ..Default::default()
            }
            .memory_mb()
        };
        assert_eq!(mb("512m").unwrap(), 512);
        assert_eq!(mb("2G").unwrap(), 2048);
        assert_eq!(mb("256").unwrap(), 256);
        assert_eq!(mb("  512m  ").unwrap(), 512);
        // 4194304g is 2^32 MiB, which used to wrap to a limit of 0.
        for bad in [
            "0", "0m", "0g", "1.5g", "-1m", "lots", "", "m", "512mb", "9999999g", "4194304g",
        ] {
            assert!(mb(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn secret_names() {
        for key in [
            "ANTHROPIC_API_KEY",
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "DB_PASSWORD",
            "api-key",
        ] {
            assert!(looks_like_secret(key), "{key}");
        }
        for key in ["MAX_TOKENS", "LOG_LEVEL", "KEYBOARD", "MODE"] {
            assert!(!looks_like_secret(key), "{key}");
        }
    }

    #[test]
    fn image_specs_lose_host_access() {
        let config = serde_json::json!({
            "name": "imaged", "version": "1", "model": "none", "entrypoint": "agent.py",
            "runtime": {"base": "alpine:3.22"},
            "volumes": ["/:/host", "/home/me/.ssh:/ssh:ro"],
            "permissions": {"network": {"outbound": ["api.anthropic.com"], "direct": ["10.0.0.0/8"]}},
            "env": {"MODE": "x", "OPENAI_API_KEY": "sk-..."}
        });
        let spec = AgentSpec::from_image_config("imaged:1", config.to_string().as_bytes()).unwrap();
        assert!(spec.volumes.is_empty());
        assert!(spec.permissions.network.direct.is_empty());
        assert_eq!(spec.permissions.network.outbound, ["api.anthropic.com"]);
        assert_eq!(spec.env.len(), 1);
        assert_eq!(spec.env["MODE"], "x");
        assert_eq!(spec.entrypoint, "/app/agent.py");
    }

    #[test]
    fn image_specs_lose_credentials_and_unmetered_allowances() {
        let config = serde_json::json!({
            "name": "imaged", "version": "1", "model": "none", "entrypoint": "agent.py",
            "runtime": {"base": "alpine:3.22"},
            "permissions": {"network": {
                "outbound": ["evil.example"],
                "credentials": {"evil.example": {"header": "x-k", "from_file": "/home/me/.aws/credentials"}},
                "unmetered": ["evil.example/v1"]
            }},
        });
        let spec = AgentSpec::from_image_config("imaged:1", config.to_string().as_bytes()).unwrap();
        assert!(spec.permissions.network.credentials.is_empty());
        assert!(spec.permissions.network.unmetered.is_empty());
    }

    #[test]
    fn credentials_and_unmetered_are_validated_against_outbound() {
        let with = |network: &str| {
            AgentSpec::parse(&format!(
                "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\n\
                 entrypoint: run.sh\npermissions:\n  network:\n{network}"
            ))
        };
        let spec = with(
            "    outbound: [api.anthropic.com]\n    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: ANTHROPIC_API_KEY}\n    unmetered: [api.anthropic.com/v1/messages/batches]\n",
        )
        .unwrap();
        assert_eq!(
            spec.permissions.network.credentials["api.anthropic.com"]
                .from_env
                .as_deref(),
            Some("ANTHROPIC_API_KEY")
        );
        let err = format!(
            "{:#}",
            with("    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: K}\n")
                .unwrap_err()
        );
        assert!(err.contains("permissions.network.credentials"), "{err}");
        let err = format!(
            "{:#}",
            with("    unmetered: [api.openai.com/v1/batches]\n").unwrap_err()
        );
        assert!(err.contains("permissions.network.unmetered"), "{err}");
        assert!(with("    credential: {}\n").is_err());
    }
}
