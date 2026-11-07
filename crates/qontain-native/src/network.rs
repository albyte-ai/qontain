use anyhow::Result;
use std::collections::HashSet;
use std::os::fd::AsRawFd;
use std::process::Command;

/// Host address agents' broker traffic is redirected to. It lives on the
/// `qontain0` dummy interface, outside every agent subnet, so the broker can
/// listen on it before any agent starts and never on a public interface.
pub const BROKER_HOST_IP: &str = "10.200.0.1";
const BROKER_INTERFACE: &str = "qontain0";

/// Create `qontain0` with BROKER_HOST_IP if it does not exist yet.
pub fn ensure_broker_address() -> Result<std::net::Ipv4Addr> {
    let ip: std::net::Ipv4Addr = BROKER_HOST_IP.parse()?;
    let exists = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", BROKER_INTERFACE])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(&format!("inet {BROKER_HOST_IP}/")))
        .unwrap_or(false);
    if !exists {
        let _ = run_cmd("ip", &["link", "add", BROKER_INTERFACE, "type", "dummy"]);
        run_cmd(
            "ip",
            &[
                "addr",
                "replace",
                &format!("{BROKER_HOST_IP}/32"),
                "dev",
                BROKER_INTERFACE,
            ],
        )?;
        run_cmd("ip", &["link", "set", BROKER_INTERFACE, "up"])?;
    }
    Ok(ip)
}

/// Host-wide lock serialising subnet allocation across qontain processes.
const SUBNET_LOCK_PATH: &str = "/run/qontain-network.lock";

/// Fixed virtual address agents use to reach the qontain egress broker.
/// Link-local (RFC 3927) so it can never collide with a real destination;
/// same pattern as cloud metadata services. Per-container DNAT rewrites it
/// to the host-side broker, so it is knowable before the container starts.
pub const BROKER_VIRTUAL_IP: &str = "169.254.169.253";

pub struct NetworkConfig {
    pub container_name: String,
    pub deny_all_outbound: bool,
    pub allowed_outbound: Vec<String>,
    /// When set, traffic from this container to BROKER_VIRTUAL_IP is
    /// DNAT'd to the host-side egress broker at this port.
    pub broker_port: Option<u16>,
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
    /// Pick a 10.200.<id>.0/24 not assigned to any interface on the host.
    /// The kernel's address table is the source of truth, so a crashed run
    /// never leaves a stale reservation behind. Call with `SubnetLock` held
    /// until the host address is assigned.
    fn allocate_subnet() -> Result<(String, String, String)> {
        let output = Command::new("ip")
            .args(["-4", "-o", "addr", "show"])
            .output()
            .map_err(|e| anyhow::anyhow!("Failed to run 'ip addr show': {}", e))?;
        let used = used_subnet_ids(&String::from_utf8_lossy(&output.stdout));
        let id = pick_free_subnet_id(&used)
            .ok_or_else(|| anyhow::anyhow!("No free 10.200.x.0/24 subnet left on this host"))?;
        Ok((
            format!("10.200.{}.1", id),
            format!("10.200.{}.2", id),
            format!("10.200.{}.0/24", id),
        ))
    }

    /// Set up the host side of the network: create veth pair, assign host IP,
    /// configure iptables.  The container-side veth is NOT yet moved into any
    /// namespace -- call `move_veth_to_netns` after fork.
    pub fn setup_host_side(config: &NetworkConfig) -> Result<Self> {
        let veth_host = veth_host_name(&config.container_name);
        let veth_container = veth_container_name(&config.container_name);
        let subnet_lock = SubnetLock::acquire()?;
        let (host_ip, container_ip, subnet) = Self::allocate_subnet()?;
        purge_stale_rules(&subnet);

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
        drop(subnet_lock);
        run_cmd("ip", &["link", "set", &veth_host, "up"])?;

        // Enable IP forwarding (idempotent)
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")
            .map_err(|e| anyhow::anyhow!("Failed to enable IP forwarding: {}", e))?;

        // Build iptables rules, tracking each one for cleanup

        // Broker redirect: container -> 169.254.169.253:any  ==>  BROKER_HOST_IP:broker_port.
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
                format!("{}:{}", BROKER_HOST_IP, broker_port),
            ];
            run_iptables_rule("-A", "nat", "PREROUTING", &dnat_args)?;
            net.iptables_rules
                .push(("nat".into(), "PREROUTING".into(), dnat_args));
        }

        // The agent reaches the host itself only for the broker and for
        // replies on connections the host opened (port forwarding). -I puts
        // each rule first, so add them in reverse: replies, broker, reject.
        // REJECT rather than DROP: a microVM's connect() is made by the VMM
        // on the host, and a dropped SYN stalls it for minutes.
        let mut input_rules = vec![vec![
            "-s".to_string(),
            subnet.clone(),
            "-j".into(),
            "REJECT".into(),
        ]];
        if let Some(broker_port) = config.broker_port {
            input_rules.push(vec![
                "-s".into(),
                subnet.clone(),
                "-d".into(),
                BROKER_HOST_IP.into(),
                "-p".into(),
                "tcp".into(),
                "--dport".into(),
                broker_port.to_string(),
                "-j".into(),
                "ACCEPT".into(),
            ]);
        }
        input_rules.push(vec![
            "-s".into(),
            subnet.clone(),
            "-m".into(),
            "conntrack".into(),
            "--ctstate".into(),
            "ESTABLISHED,RELATED".into(),
            "-j".into(),
            "ACCEPT".into(),
        ]);
        for args in input_rules {
            run_iptables_rule("-I", "filter", "INPUT", &args)?;
            net.iptables_rules
                .push(("filter".into(), "INPUT".into(), args));
        }

        // Outbound policy
        if config.deny_all_outbound {
            // Replies to allowed connections. FORWARD's policy is DROP on
            // hosts running Docker, which would otherwise drop them.
            if !config.allowed_outbound.is_empty() {
                let reply_args = vec![
                    "-d".into(),
                    subnet.clone(),
                    "-m".into(),
                    "conntrack".into(),
                    "--ctstate".into(),
                    "ESTABLISHED,RELATED".into(),
                    "-j".into(),
                    "ACCEPT".into(),
                ];
                run_iptables_rule("-I", "filter", "FORWARD", &reply_args)?;
                net.iptables_rules
                    .push(("filter".into(), "FORWARD".into(), reply_args));
            }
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

            // Reject everything else from this subnet
            let drop_args = vec!["-s".into(), subnet.clone(), "-j".into(), "REJECT".into()];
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
/// Exclusive flock on SUBNET_LOCK_PATH; released when dropped.
struct SubnetLock {
    _file: std::fs::File,
}

impl SubnetLock {
    fn acquire() -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(SUBNET_LOCK_PATH)
            .map_err(|e| anyhow::anyhow!("Failed to open {}: {}", SUBNET_LOCK_PATH, e))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            anyhow::bail!(
                "Failed to lock {}: {}",
                SUBNET_LOCK_PATH,
                std::io::Error::last_os_error()
            );
        }
        Ok(Self { _file: file })
    }
}

/// Third octets of every 10.200.x.y address in `ip -4 -o addr show` output.
fn used_subnet_ids(ip_addr_output: &str) -> HashSet<u8> {
    ip_addr_output
        .split_whitespace()
        .filter_map(|token| token.strip_prefix("10.200."))
        .filter_map(|rest| rest.split('.').next()?.parse().ok())
        .collect()
}

/// A free subnet has no interface, so any iptables rule still naming it was
/// left by a qontain process that died without cleaning up (SIGKILL, OOM),
/// and would misroute the next agent given this subnet. Remove them.
fn purge_stale_rules(subnet: &str) {
    for table in ["filter", "nat"] {
        let Ok(output) = Command::new("iptables").args(["-t", table, "-S"]).output() else {
            continue;
        };
        for rule in stale_rules(&String::from_utf8_lossy(&output.stdout), subnet) {
            let mut args = vec!["-t", table, "-D"];
            args.extend(rule.iter().map(String::as_str));
            if run_cmd("iptables", &args).is_ok() {
                tracing::warn!(table, rule = %rule.join(" "), "Removed a stale rule left by a crashed run");
            }
        }
    }
}

/// The chain and arguments of each `iptables -S` rule whose source or
/// destination is `subnet`.
fn stale_rules(listing: &str, subnet: &str) -> Vec<Vec<String>> {
    listing
        .lines()
        .filter_map(|line| line.strip_prefix("-A "))
        .map(|rule| {
            rule.split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .filter(|args| {
            args.windows(2)
                .any(|w| (w[0] == "-s" || w[0] == "-d") && w[1] == subnet)
        })
        .collect()
}

fn pick_free_subnet_id(used: &HashSet<u8>) -> Option<u8> {
    (1..=254).find(|id| !used.contains(id))
}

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
    fn stale_rules_are_the_ones_sourced_from_the_subnet() {
        let listing = "-P INPUT ACCEPT\n\
            -A INPUT -s 10.200.1.0/24 -j REJECT --reject-with icmp-port-unreachable\n\
            -A INPUT -s 10.200.11.0/24 -j REJECT --reject-with icmp-port-unreachable\n\
            -A PREROUTING -s 10.200.1.0/24 -d 169.254.169.253/32 -p tcp -j DNAT --to-destination 10.200.0.1:44763\n\
            -A FORWARD -d 10.200.1.0/24 -j ACCEPT\n";
        let rules = stale_rules(listing, "10.200.1.0/24");
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0][..3], ["INPUT", "-s", "10.200.1.0/24"]);
        assert_eq!(rules[1][0], "PREROUTING");
        assert_eq!(rules[2][..3], ["FORWARD", "-d", "10.200.1.0/24"]);
        assert!(stale_rules(listing, "10.200.2.0/24").is_empty());
    }

    #[test]
    fn subnet_ids_come_from_assigned_addresses() {
        let output = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n\
                      7: qvh-0a1b2c3d4e5    inet 10.200.1.1/24 scope global qvh-0a1b2c3d4e5\n\
                      9: qvh-ffeeddccbba    inet 10.200.3.1/24 scope global qvh-ffeeddccbba\n\
                      2: ens5    inet 10.42.0.88/26 brd 10.42.0.127 scope global ens5\n";
        let used = used_subnet_ids(output);
        assert_eq!(used, HashSet::from([1, 3]));
        assert_eq!(pick_free_subnet_id(&used), Some(2));
        assert_eq!(pick_free_subnet_id(&HashSet::new()), Some(1));
        assert_eq!(pick_free_subnet_id(&(1..=254).collect()), None);
    }

    #[test]
    fn names_sharing_a_long_prefix_do_not_collide() {
        let a = veth_host_name("probe-microvm-198d3f7e");
        let b = veth_host_name("probe-microvm-cf0bad67");
        assert_ne!(a, b);
        assert_eq!(a, veth_host_name("probe-microvm-198d3f7e"));
        assert!(a.len() <= 15 && veth_container_name("probe-microvm-198d3f7e").len() <= 15);
    }
}
