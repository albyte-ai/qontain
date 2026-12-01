use super::agent::{
    AgentSpec, HealthCheck, IsolationType, PortMapping, ResourceLimits, RuntimeConfig, VolumeMount,
    validate_ports,
};
use super::credentials::{CredentialMap, validate_credential_shapes, validate_unmetered};
use super::mcp::{McpMap, validate_mcp};
use super::name::{AgentName, is_env_var_name, parse_wire_source};
use super::{Budget, RecordMode};
use crate::network::provider::prices::{PriceMap, validate_prices};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// A compose file: several agents, their wires and a shared cost ceiling.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeSpec {
    #[serde(default = "default_version")]
    pub version: String,
    /// Keys are validated with [`AgentName::parse`].
    pub agents: BTreeMap<String, AgentService>,
    /// Not implemented: every agent gets its own isolated network. A
    /// non-empty map is refused by validation.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub networks: HashMap<String, NetworkConfig>,
    /// Declared agent-to-agent channels: "researcher.findings -> coder".
    /// Messages flow only along declared wires; everything else is denied.
    #[serde(default)]
    pub wires: Vec<WireSpec>,
    /// Aggregate spend ceiling across every agent of the run: the broker's
    /// circuit breaker trips, halting all egress, once their recorded
    /// costs add up to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_cost_usd: Option<f64>,
    /// Price overrides for this run, over `~/.qontain/prices.yaml`; see
    /// [`crate::network::provider::prices`].
    #[serde(default, skip_serializing_if = "PriceMap::is_empty")]
    pub prices: PriceMap,
}

/// One wire declaration: `from: researcher.findings` / `to: coder`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireSpec {
    /// Source as "agent.channel".
    pub from: String,
    /// Destination agent name.
    pub to: String,
    /// Optional JSON-Schema contract for payloads on this wire (see
    /// [`super::schema`]). When set, the broker rejects non-conforming
    /// messages with 422.
    #[serde(default)]
    pub schema: Option<serde_json::Value>,
}

impl WireSpec {
    /// Split "agent.channel" into (agent, channel), both validated.
    pub fn source_parts(&self) -> anyhow::Result<(&str, &str)> {
        parse_wire_source(&self.from)?;
        self.from
            .split_once('.')
            .ok_or_else(|| anyhow::anyhow!("wire 'from' must be 'agent.channel'"))
    }
}

/// Validate wires against the declared agents: valid source and channel
/// names, both ends declared, each `agent.channel` used once, and schemas
/// that only use supported keywords.
pub fn validate_wires(wires: &[WireSpec], is_agent: impl Fn(&str) -> bool) -> anyhow::Result<()> {
    let mut sources = HashSet::new();
    for wire in wires {
        let (from_agent, _) = parse_wire_source(&wire.from)?;
        if !is_agent(from_agent.as_str()) {
            anyhow::bail!(
                "wire '{}' references source agent '{}' which is not defined",
                wire.from,
                from_agent
            );
        }
        if !is_agent(&wire.to) {
            anyhow::bail!(
                "wire '{}' references destination agent '{}' which is not defined",
                wire.from,
                wire.to
            );
        }
        if !sources.insert(wire.from.as_str()) {
            anyhow::bail!(
                "wire '{}' is declared twice; a channel has one destination",
                wire.from
            );
        }
        if let Some(schema) = &wire.schema {
            super::schema::check(schema)
                .map_err(|e| anyhow::anyhow!("wire '{}' schema: {e}", wire.from))?;
        }
    }
    Ok(())
}

/// The only compose file format version.
const COMPOSE_VERSION: &str = "1";

/// The version and model of an agent run from a plain OCI image, which has
/// no spec to name them.
const OCI_AGENT_VERSION: &str = "1.0";
const OCI_AGENT_MODEL: &str = "none";

fn default_version() -> String {
    COMPOSE_VERSION.to_string()
}

/// One agent of a compose file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentService {
    pub image: Option<String>,
    /// Not implemented; refused by validation. Build images with
    /// `qontain build` and reference them with `image:`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// `host:container` mappings; see [`PortMapping::parse`].
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// Host mounts, `host:container[:ro|rw]`. Relative host paths resolve
    /// against the compose file's directory.
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Broker tools the agent may call. Absent: a qontain-built image's own
    /// (see `accept_image_policy`), else none; `[]`: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<String>>,
    /// Not implemented; a non-empty list is refused by validation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    #[serde(default)]
    pub budget: Option<Budget>,
    /// Only 1 is supported.
    #[serde(default)]
    pub replicas: Option<u32>,
    /// Command to run inside the agent container.
    #[serde(default)]
    pub entrypoint: Option<String>,
    /// Readiness probe. When set, `compose up` waits for this endpoint to
    /// become healthy before starting agents that depend on this one.
    #[serde(default)]
    pub healthcheck: Option<HealthCheck>,
    /// Outbound allowlist enforced by the egress broker (and the native
    /// backend's firewall). Absent: a qontain-built image's own (see
    /// `accept_image_policy`), else none; `[]`: no external egress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<Vec<crate::spec::outbound::OutboundEntry>>,
    /// Grant a qontain-built image the outbound hosts and tools its own
    /// spec asks for where this service does not set `outbound:` or
    /// `tools:`. Without it such a service is refused.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_image_policy: bool,
    /// Sandbox for this agent. Defaults to `container` for compose agents.
    #[serde(default)]
    pub isolation: Option<IsolationType>,
    /// Broker-held upstream credentials by allowlisted host, as a
    /// Qontainfile's `permissions.network.credentials`.
    #[serde(default, skip_serializing_if = "CredentialMap::is_empty")]
    pub credentials: CredentialMap,
    /// Provider endpoints allowed under a budget although unmetered, as a
    /// Qontainfile's `permissions.network.unmetered`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmetered: Vec<String>,
    /// What the flight recorder keeps of this agent's traffic (default
    /// `full`). An image's own setting is ignored.
    #[serde(default)]
    pub record: Option<RecordMode>,
    /// MCP servers the agent reaches through the broker, as a
    /// Qontainfile's `permissions.mcp`. An image's own are never used.
    #[serde(default, skip_serializing_if = "McpMap::is_empty")]
    pub mcp: McpMap,
}

/// Accepted only so a non-empty `networks:` can be refused with a clear
/// message.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default)]
    pub internal: bool,
}

impl AgentService {
    /// The validated AgentSpec this service runs as. An `image:` naming a
    /// locally stored agent image (built with `qontain build` or pulled)
    /// starts from that image's sanitized spec with the compose fields
    /// applied on top; anything else is a plain OCI image run with the
    /// compose fields.
    pub fn to_agent_spec(&self, name: &str) -> anyhow::Result<AgentSpec> {
        let name = AgentName::parse(name)?;
        self.validate(name.as_str())?;
        let image = self
            .image
            .clone()
            .ok_or_else(|| anyhow::anyhow!("agent '{name}' must specify 'image'"))?;
        let mut spec = if Self::is_local_image(&name, &image)? {
            self.local_image_spec(&name, &image)?
        } else {
            self.oci_image_spec(image)
        };
        spec.name = name.to_string();
        self.apply_host_access(&mut spec)?;
        spec.validate_runnable()
            .map_err(|e| anyhow::anyhow!("agent '{name}': {e}"))?;
        Ok(spec)
    }

    /// A stored agent image's spec with this service's fields on top,
    /// refused if the image asks for grants the service does not decide.
    fn local_image_spec(&self, name: &AgentName, image: &str) -> anyhow::Result<AgentSpec> {
        let mut spec = AgentSpec::from_image(image)?;
        if let Some(isolation) = &self.isolation {
            spec.runtime.isolation = isolation.clone();
        }
        if let Some(entrypoint) = &self.entrypoint {
            spec.entrypoint = entrypoint.clone();
        }
        if let Some(tools) = &self.tools {
            spec.tools = tools.clone();
            spec.permissions.tools_allowed.clear();
        }
        if let Some(outbound) = &self.outbound {
            spec.permissions.network.outbound = outbound.clone();
        }
        if self.budget.is_some() {
            spec.budget = self.budget.clone();
        }
        if !self.accept_image_policy {
            self.refuse_image_grants(name, image, &spec)?;
        }
        if self.healthcheck.is_some() {
            spec.healthcheck = self.healthcheck.clone();
        }
        Ok(spec)
    }

    /// Refuse an image whose own spec asks for outbound hosts or tools this
    /// service does not set itself: qontain does not grant an image's own
    /// policy.
    fn refuse_image_grants(
        &self,
        name: &AgentName,
        image: &str,
        spec: &AgentSpec,
    ) -> anyhow::Result<()> {
        fn inherited<T>(own: bool, image: Vec<T>) -> Vec<T> {
            if own { Vec::new() } else { image }
        }
        let outbound = inherited(
            self.outbound.is_some(),
            spec.permissions.network.outbound.clone(),
        );
        let tools = inherited(self.tools.is_some(), spec.broker_tools());
        let Some(grants) =
            super::agent::requested_grants(&outbound, &tools, &McpMap::new(), spec.budget.as_ref())
        else {
            return Ok(());
        };
        let unset: Vec<&str> = [
            ("`outbound:`", !outbound.is_empty()),
            ("`tools:`", !tools.is_empty()),
        ]
        .into_iter()
        .filter_map(|(field, asked)| asked.then_some(field))
        .collect();
        anyhow::bail!(
            "agent '{name}': image {image} asks for {grants}, and qontain does not grant \
             an image's own policy. Set {} on the service ([] for none), or add \
             `accept_image_policy: true` to grant what the image asks for",
            unset.join(" and ")
        )
    }

    /// The spec for a plain OCI image, made of this service's fields alone.
    fn oci_image_spec(&self, image: String) -> AgentSpec {
        let mut spec = AgentSpec {
            name: String::new(),
            version: OCI_AGENT_VERSION.to_string(),
            description: String::new(),
            runtime: RuntimeConfig {
                base: image,
                isolation: self.isolation.clone().unwrap_or(IsolationType::Container),
                resources: ResourceLimits::default(),
            },
            model: OCI_AGENT_MODEL.to_string(),
            tools: self.tools.clone().unwrap_or_default(),
            ports: Vec::new(),
            permissions: Default::default(),
            budget: self.budget.clone(),
            record: Default::default(),
            env: Default::default(),
            volumes: Vec::new(),
            // Empty entrypoint = defer to the image's own CMD/ENTRYPOINT.
            entrypoint: self.entrypoint.clone().unwrap_or_default(),
            workdir: None,
            healthcheck: self.healthcheck.clone(),
        };
        spec.permissions.network.outbound = self.outbound.clone().unwrap_or_default();
        spec
    }

    /// Set what only the compose file grants: images carry none of these
    /// (see `AgentSpec::strip_host_access`).
    fn apply_host_access(&self, spec: &mut AgentSpec) -> anyhow::Result<()> {
        spec.volumes.extend(self.volumes.iter().cloned());
        spec.permissions.network.credentials = self.credentials.clone();
        spec.permissions.network.unmetered = self.unmetered.clone();
        spec.permissions.mcp = self.mcp.clone();
        spec.record = self.record.unwrap_or_default();
        spec.ports = self
            .ports
            .iter()
            .map(|p| PortMapping::parse(p))
            .collect::<anyhow::Result<_>>()?;
        Ok(())
    }

    /// Whether `image` names a locally stored agent image. A name that is
    /// not an image reference is an OCI image for the runtime to reject; a
    /// stored image that cannot be read is an error, not a reason to run a
    /// registry image of the same name instead.
    fn is_local_image(name: &AgentName, image: &str) -> anyhow::Result<bool> {
        if qontain_oci::ImageReference::parse(image).is_err() {
            return Ok(false);
        }
        let found = crate::runtime::image::agent_image_store()
            .and_then(|store| store.resolve(image))
            .map_err(|e| anyhow::anyhow!("agent '{name}': local image {image}: {e}"))?;
        Ok(found.is_some())
    }

    /// Checks that need only this service.
    fn validate(&self, name: &str) -> anyhow::Result<()> {
        let context = |e: anyhow::Error| anyhow::anyhow!("agent '{name}': {e}");
        match (&self.image, &self.build) {
            (_, Some(_)) => anyhow::bail!(
                "agent '{name}' uses 'build:', which compose does not support; build the image \
                 with `qontain build` and reference it with 'image:'"
            ),
            (None, None) => anyhow::bail!("agent '{name}' must specify 'image'"),
            (Some(image), None) if image.trim().is_empty() => {
                anyhow::bail!("agent '{name}' has an empty 'image'")
            }
            _ => {}
        }
        match self.replicas {
            Some(0) => anyhow::bail!("agent '{name}' sets replicas=0; remove the agent instead"),
            Some(n) if n > 1 => anyhow::bail!(
                "agent '{name}' sets replicas={n} but multi-replica is not yet supported; \
                 use separate agents instead"
            ),
            _ => {}
        }
        if !self.networks.is_empty() {
            anyhow::bail!(
                "agent '{name}' sets 'networks', which is not supported yet: every agent gets its \
                 own isolated network and talks to others over declared wires"
            );
        }
        if let Some(isolation) = &self.isolation {
            isolation.validate().map_err(context)?;
        }
        if self
            .entrypoint
            .as_deref()
            .is_some_and(|e| e.trim().is_empty())
        {
            anyhow::bail!("agent '{name}' has an empty 'entrypoint'; omit it to use the image's");
        }
        let ports = self
            .ports
            .iter()
            .map(|p| PortMapping::parse(p))
            .collect::<anyhow::Result<Vec<_>>>()
            .map_err(context)?;
        validate_ports(&ports).map_err(context)?;
        for volume in &self.volumes {
            VolumeMount::parse(volume).map_err(context)?;
        }
        if let Some(budget) = &self.budget {
            budget.validate().map_err(context)?;
        }
        if let Some(healthcheck) = &self.healthcheck {
            healthcheck.validate().map_err(context)?;
        }
        for (key, value) in &self.env {
            if !is_env_var_name(key) {
                anyhow::bail!("agent '{name}': invalid env name {key:?}");
            }
            if value.contains('\0') {
                anyhow::bail!("agent '{name}': env {key} contains a NUL byte");
            }
            if key == crate::network::broker::wire_auth::WIRE_KEY_ENV {
                anyhow::bail!("agent '{name}': {key} is set by qontain, not the compose file");
            }
        }
        // The outbound allowlist may come from the image, so the hosts are
        // checked against it in `to_agent_spec`.
        validate_credential_shapes(&self.credentials).map_err(context)?;
        validate_unmetered(&self.unmetered, None).map_err(context)?;
        if let Some(outbound) = &self.outbound {
            super::credentials::validate_credentials(&self.credentials, outbound)
                .map_err(context)?;
            validate_unmetered(&self.unmetered, Some(outbound)).map_err(context)?;
        }
        validate_mcp(&self.mcp, self.outbound.as_deref(), &[])
            .map_err(|e| anyhow::anyhow!("agent '{name}': mcp: {e}"))?;
        Ok(())
    }
}

impl ComposeSpec {
    /// Relative volume host paths resolve against the compose file's
    /// directory, as in docker compose, not the caller's working directory.
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("cannot read {path}: {e}"))?;
        let mut spec: ComposeSpec =
            serde_yaml::from_str(&content).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
        let base = std::path::Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let base = std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
        for service in spec.agents.values_mut() {
            for volume in &mut service.volumes {
                *volume = resolve_volume(volume, &base);
            }
        }
        spec.validate()
            .map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
        Ok(spec)
    }

    /// Parse and validate a compose file.
    pub fn parse(content: &str) -> anyhow::Result<Self> {
        let spec: ComposeSpec = serde_yaml::from_str(content)?;
        spec.validate()?;
        Ok(spec)
    }

    /// Check every agent, its dependencies, ports and wires.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.version != COMPOSE_VERSION {
            anyhow::bail!(
                "unsupported compose version {:?}; only \"1\" exists",
                self.version
            );
        }
        if self.agents.is_empty() {
            anyhow::bail!("at least one agent must be defined");
        }
        if let Some(ceiling) = self.max_total_cost_usd
            && !(ceiling.is_finite() && ceiling > 0.0)
        {
            anyhow::bail!("max_total_cost_usd must be positive and finite, got {ceiling}");
        }
        validate_prices(&self.prices)?;
        if !self.networks.is_empty() {
            anyhow::bail!(
                "'networks' is not supported yet: every agent gets its own isolated network and \
                 talks to others over declared wires"
            );
        }

        let mut all_host_ports: HashMap<u16, &str> = HashMap::new();
        for (name, service) in &self.agents {
            AgentName::parse(name).map_err(|e| anyhow::anyhow!("agent '{name}': {e}"))?;
            service.validate(name)?;
            for dep in &service.depends_on {
                if dep == name {
                    anyhow::bail!("agent '{}' cannot depend on itself", name);
                }
                if !self.agents.contains_key(dep) {
                    anyhow::bail!("agent '{}' depends on '{}' which is not defined", name, dep);
                }
            }
            for port in &service.ports {
                let host = PortMapping::parse(port)?.host;
                if let Some(other) = all_host_ports.insert(host, name) {
                    anyhow::bail!("duplicate host port '{host}' in agents '{other}' and '{name}'");
                }
            }
        }

        self.startup_order()?;
        validate_wires(&self.wires, |agent| self.agents.contains_key(agent))
    }

    /// Agent names with every dependency before its dependents; errors on a cycle.
    pub fn startup_order(&self) -> anyhow::Result<Vec<String>> {
        let mut order = Vec::new();
        let mut state: HashMap<&str, VisitState> = HashMap::new();

        for name in self.agents.keys() {
            self.visit(name, &mut state, &mut order)?;
        }

        Ok(order)
    }

    fn visit<'a>(
        &'a self,
        name: &'a str,
        state: &mut HashMap<&'a str, VisitState>,
        order: &mut Vec<String>,
    ) -> anyhow::Result<()> {
        match state.get(name) {
            Some(VisitState::InProgress) => {
                anyhow::bail!("circular dependency involving '{}'", name);
            }
            Some(VisitState::Done) => return Ok(()),
            None => {}
        }

        state.insert(name, VisitState::InProgress);

        let service = &self.agents[name];
        for dep in &service.depends_on {
            self.visit(dep, state, order)?;
        }

        state.insert(name, VisitState::Done);
        order.push(name.to_string());
        Ok(())
    }
}

/// Resolve a volume's relative host path against `base`. An entry without
/// a container path is left as written: it names the container path too,
/// which must be absolute, so validation refuses a relative one.
fn resolve_volume(volume: &str, base: &std::path::Path) -> String {
    let Some((host, rest)) = volume.split_once(':') else {
        return volume.to_string();
    };
    if host.is_empty() || std::path::Path::new(host).is_absolute() {
        return volume.to_string();
    }
    let resolved: std::path::PathBuf = base
        .join(host)
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect();
    format!("{}:{rest}", resolved.to_string_lossy())
}

#[derive(Clone, Copy)]
enum VisitState {
    InProgress,
    Done,
}

#[cfg(test)]
mod tests;
