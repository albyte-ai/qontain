use anyhow::Result;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

/// Global atomic counter so every container gets a unique /24 subnet.
/// Starts at 1 so the first container gets 10.200.1.0/24.
static SUBNET_COUNTER: AtomicU32 = AtomicU32::new(1);

/// Fixed virtual address agents use to reach the qontain egress broker.
/// Link-local (RFC 3927) so it can never collide with a real destination;
/// same pattern as cloud metadata services. Per-container DNAT rewrites it
/// to the host-side broker, so it is knowable before the container starts.
pub const BROKER_VIRTUAL_IP: &str = "169.254.169.253";

pub struct NetworkConfig {
    pub container_name: String,
    pub allowed_ports: Vec<PortForward>,
    pub deny_all_outbound: bool,
    pub allowed_outbound: Vec<String>,
    /// When set, traffic from this container to BROKER_VIRTUAL_IP is
    /// DNAT'd to the host-side egress broker at this port.
    pub broker_port: Option<u16>,
}

pub struct PortForward {
    pub host_port: u16,
    pub container_port: u16,
}

/// All the state needed to cleanly tear down networking on drop.
pub struct ContainerNetwork {
    /// Name of the host-side veth interface.
    veth_host: String,
    /// IP address of the container (e.g. "10.200.3.2").
    container_ip: String,
    /// The /24 subnet string (e.g. "10.200.3.0/24") used in iptables rules.
    subnet: String,
    /// Every iptables rule we added, stored as (table, chain, rule_args) so
    /// we can delete them with `-D` on cleanup.
    iptables_rules: Vec<(String, String, Vec<String>)>,
}

impl ContainerNetwork {
    /// Unique subnet for this container instance.
    fn allocate_subnet() -> (String, String, String) {
        let id = SUBNET_COUNTER.fetch_add(1, Ordering::Relaxed);
        // We use the third octet for uniqueness: 10.200.<id>.0/24
        // container gets .2, host side gets .1
        let host_ip = format!("10.200.{}.1", id);
        let container_ip = format!("10.200.{}.2", id);
        let subnet = format!("10.200.{}.0/24", id);
        (host_ip, container_ip, subnet)
    }

    /// Set up the host side of the network: create veth pair, assign host IP,
    /// configure iptables.  The container-side veth is NOT yet moved into any
    /// namespace -- call `move_veth_to_netns` after fork.
    pub fn setup_host_side(config: &NetworkConfig) -> Result<Self> {
        let veth_host = veth_host_name(&config.container_name);
        let veth_container = veth_container_name(&config.container_name);
        let (host_ip, container_ip, subnet) = Self::allocate_subnet();

        // Create veth pair (both ends start in the host namespace)
        run_cmd(
            "ip",
            &[
                "link",
                "add",
                &veth_host,
                "type",
                "veth",
                "peer",
                "name",
                &veth_container,
            ],
        )?;
        // From here on, an early return drops `net`, whose Drop removes the
        // veth pair and every iptables rule added so far.
        let mut net = Self {
            veth_host: veth_host.clone(),
            container_ip: container_ip.clone(),
            subnet: subnet.clone(),
            iptables_rules: Vec::new(),
        };

        // Configure host side
        run_cmd(
            "ip",
            &["addr", "add", &format!("{}/24", host_ip), "dev", &veth_host],
        )?;
        run_cmd("ip", &["link", "set", &veth_host, "up"])?;

        // Enable IP forwarding (idempotent)
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")
            .map_err(|e| anyhow::anyhow!("Failed to enable IP forwarding: {}", e))?;

        // Build iptables rules, tracking each one for cleanup

        // Port forwarding (DNAT + FORWARD ACCEPT)
        for port in &config.allowed_ports {
            let dnat_args = vec![
                "-p".into(),
                "tcp".into(),
                "--dport".into(),
                port.host_port.to_string(),
                "-j".into(),
                "DNAT".into(),
                "--to-destination".into(),
                format!("{}:{}", container_ip, port.container_port),
            ];
            run_iptables_rule("-A", "nat", "PREROUTING", &dnat_args)?;
            net.iptables_rules
                .push(("nat".into(), "PREROUTING".into(), dnat_args));

            let fwd_args = vec![
                "-p".into(),
                "tcp".into(),
                "-d".into(),
                container_ip.clone(),
                "--dport".into(),
                port.container_port.to_string(),
                "-j".into(),
                "ACCEPT".into(),
            ];
            run_iptables_rule("-A", "filter", "FORWARD", &fwd_args)?;
            net.iptables_rules
                .push(("filter".into(), "FORWARD".into(), fwd_args));
        }

        // Broker redirect: container -> 169.254.169.253:any  ==>  host gateway:broker_port.
        // DNAT preserves the source address, so the broker can attribute
        // requests to this container by its IP.
        if let Some(broker_port) = config.broker_port {
            let dnat_args = vec![
                "-s".into(),
                subnet.clone(),
                "-d".into(),
                format!("{}/32", BROKER_VIRTUAL_IP),
                "-p".into(),
                "tcp".into(),
                "-j".into(),
                "DNAT".into(),
                "--to-destination".into(),
                format!("{}:{}", host_ip, broker_port),
            ];
            run_iptables_rule("-A", "nat", "PREROUTING", &dnat_args)?;
            net.iptables_rules
                .push(("nat".into(), "PREROUTING".into(), dnat_args));
        }

        // Outbound policy
        if config.deny_all_outbound {
            // Allow specific destinations first (inserted at top of FORWARD)
            for dest in &config.allowed_outbound {
                let allow_args = vec![
                    "-s".into(),
                    subnet.clone(),
                    "-d".into(),
                    dest.clone(),
                    "-j".into(),
                    "ACCEPT".into(),
                ];
                run_iptables_rule("-I", "filter", "FORWARD", &allow_args)?;
                net.iptables_rules
                    .push(("filter".into(), "FORWARD".into(), allow_args));
            }

            // Drop everything else from this subnet
            let drop_args = vec!["-s".into(), subnet.clone(), "-j".into(), "DROP".into()];
            run_iptables_rule("-A", "filter", "FORWARD", &drop_args)?;
            net.iptables_rules
                .push(("filter".into(), "FORWARD".into(), drop_args));
        }

        // Masquerade outbound
        let masq_args = vec![
            "-s".into(),
            subnet.clone(),
            "-j".into(),
            "MASQUERADE".into(),
        ];
        run_iptables_rule("-A", "nat", "POSTROUTING", &masq_args)?;
        net.iptables_rules
            .push(("nat".into(), "POSTROUTING".into(), masq_args));

        tracing::info!(
            veth_host = %veth_host,
            container_ip = %container_ip,
            host_ip = %host_ip,
            "Host-side network configured"
        );

        Ok(net)
    }

    /// Move the container-side veth into the child's network namespace and
    /// configure it with the container IP.  Called from the parent after the
    /// child has called `unshare(CLONE_NEWNET)`.
    pub fn move_veth_to_netns(&self, child_pid: u32, container_name: &str) -> Result<()> {
        let veth_container = veth_container_name(container_name);

        // Move the container end into the child's net namespace
        run_cmd(
            "ip",
            &[
                "link",
                "set",
                &veth_container,
                "netns",
                &child_pid.to_string(),
            ],
        )?;

        // Configure the interface inside the child's namespace via nsenter
        run_cmd(
            "nsenter",
            &[
                &format!("--net=/proc/{}/ns/net", child_pid),
                "--",
                "ip",
                "addr",
                "add",
                &format!("{}/24", self.container_ip),
                "dev",
                &veth_container,
            ],
        )?;
        run_cmd(
            "nsenter",
            &[
                &format!("--net=/proc/{}/ns/net", child_pid),
                "--",
                "ip",
                "link",
                "set",
                &veth_container,
                "up",
            ],
        )?;
        run_cmd(
            "nsenter",
            &[
                &format!("--net=/proc/{}/ns/net", child_pid),
                "--",
                "ip",
                "link",
                "set",
                "lo",
                "up",
            ],
        )?;
        // Default route pointing at the host side of the veth
        let host_ip = self.host_ip();
        run_cmd(
            "nsenter",
            &[
                &format!("--net=/proc/{}/ns/net", child_pid),
                "--",
                "ip",
                "route",
                "add",
                "default",
                "via",
                &host_ip,
            ],
        )?;

        tracing::info!(
            child_pid,
            veth = %veth_container,
            ip = %self.container_ip,
            "Veth moved into container namespace and configured"
        );

        Ok(())
    }

    /// Return the container IP address (e.g. "10.200.3.2").
    pub fn container_ip(&self) -> &str {
        &self.container_ip
    }

    /// Derive the host-side IP from the container IP (replace .2 with .1).
    fn host_ip(&self) -> String {
        // container_ip is "10.200.X.2", host is "10.200.X.1"
        let parts: Vec<&str> = self.container_ip.rsplitn(2, '.').collect();
        format!("{}.1", parts[1])
    }
}

impl Drop for ContainerNetwork {
    fn drop(&mut self) {
        // Delete every iptables rule we added (in reverse order)
        for (table, chain, args) in self.iptables_rules.iter().rev() {
            let args_str: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            if let Err(e) = run_iptables_rule("-D", table, chain, &args_str) {
                tracing::warn!(
                    table,
                    chain,
                    subnet = %self.subnet,
                    error = %e,
                    "Failed to delete iptables rule during cleanup"
                );
            }
        }

        // Delete the veth pair (deleting one end removes both)
        if let Err(e) = run_cmd("ip", &["link", "del", &self.veth_host]) {
            tracing::warn!(
                veth = %self.veth_host,
                error = %e,
                "Failed to delete veth pair during cleanup"
            );
        }

        tracing::info!(
            veth = %self.veth_host,
            subnet = %self.subnet,
            "Network cleaned up"
        );
    }
}

/// Best-effort teardown of a container's host-side veth by name, for
/// reconciling leaks left by a crashed/SIGKILL'd run (where `Drop` never
/// ran). Deleting the host veth removes both ends of the pair. iptables
/// rules for the subnet are the caller's concern (see `flush_subnet_rules`).
/// Returns true if a veth was actually removed.
pub fn cleanup_orphaned_veth(container_name: &str) -> bool {
    let veth = veth_host_name(container_name);
    // Only attempt deletion if the link exists, so a clean host stays quiet.
    let exists = Command::new("ip")
        .args(["link", "show", &veth])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if exists {
        let _ = run_cmd("ip", &["link", "del", &veth]);
        tracing::info!(veth = %veth, "Removed orphaned veth during reconcile");
        true
    } else {
        false
    }
}

/// Generate a deterministic, IFNAMSIZ-safe (<=15 chars) host-side veth name.
fn veth_host_name(container_name: &str) -> String {
    format!("qvh-{}", veth_suffix(container_name))
}

/// Generate a deterministic, IFNAMSIZ-safe container-side veth name.
fn veth_container_name(container_name: &str) -> String {
    format!("qvc-{}", veth_suffix(container_name))
}

/// 11 hex chars of an FNV-1a hash of the full name: agent names share long
/// prefixes (`probe-<uuid>`), so truncating them collides, while a hash keeps
/// the name deterministic for orphan cleanup and within IFNAMSIZ (15).
fn veth_suffix(container_name: &str) -> String {
    let hash = container_name.bytes().fold(0xcbf29ce484222325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    format!("{:011x}", hash & 0xfff_ffff_ffff)
}

fn run_cmd(cmd: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| anyhow::anyhow!("Failed to run '{}': {}", cmd, e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("'{}' failed: {}", cmd, stderr.trim());
    }

    Ok(())
}

/// Helper to run a single iptables rule with the given action (-A, -I, -D).
fn run_iptables_rule<S: AsRef<str>>(
    action: &str,
    table: &str,
    chain: &str,
    rule_args: &[S],
) -> Result<()> {
    let mut args = vec!["-t", table, action, chain];
    let owned: Vec<&str> = rule_args.iter().map(|s| s.as_ref()).collect();
    args.extend_from_slice(&owned);
    run_cmd("iptables", &args)
}

#[cfg(test)]
mod veth_name_tests {
    use super::*;

    #[test]
    fn names_sharing_a_long_prefix_do_not_collide() {
        let a = veth_host_name("probe-microvm-198d3f7e");
        let b = veth_host_name("probe-microvm-cf0bad67");
        assert_ne!(a, b);
        assert_eq!(a, veth_host_name("probe-microvm-198d3f7e"));
        assert!(a.len() <= 15 && veth_container_name("probe-microvm-198d3f7e").len() <= 15);
    }
}
