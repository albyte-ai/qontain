//! Agent networking: a veth pair per sandbox and a firewall that lets the
//! agent reach only the egress broker and its `direct` destinations.
//!
//! Each agent's filter rules live in its own chains, entered from the top
//! of INPUT and FORWARD by matching the agent's host-side interface, so a
//! spoofed source address cannot dodge them and rules added later by other
//! software cannot land in front of the final REJECT. IPv6 is switched off
//! inside the sandbox and on the host veth, and ip6tables drops anything
//! from or to the veth regardless.

mod range;
mod rules;

use anyhow::{Result, anyhow, bail};
use qontain_firewall::{Family, Item};
use range::{OwnInterfaces, SUBNET_PREFIX_LEN, Subnet, route_device};
use rules::{
    AGENT_TABLES, AgentFirewall, VETH_HOST_PREFIX, live_interfaces, purge_commands,
    veth_container_name, veth_host_name,
};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

pub use qontain_firewall::FIREWALL_CHECK_INTERVAL;
pub(crate) use qontain_firewall::FirewallGuard;
pub use range::{AgentRange, Ipv4Cidr, SUBNET_ENV, parse_direct_destinations};
pub use rules::BROKER_VIRTUAL_IP;

const BROKER_INTERFACE: &str = "qontain0";
/// qontain's interfaces, whose routes are not another network's.
const OWN_INTERFACES: OwnInterfaces = OwnInterfaces {
    veth_prefix: VETH_HOST_PREFIX,
    broker: BROKER_INTERFACE,
};
/// Host-wide lock serialising subnet allocation across qontain processes.
const SUBNET_LOCK_PATH: &str = "/run/qontain-network.lock";
const PROC_NET_ROUTE: &str = "/proc/net/route";
const IPV6_CONF: &str = "/proc/sys/net/ipv6/conf";
const IPV4_CONF: &str = "/proc/sys/net/ipv4/conf";
/// The interface names of the IPv6 switches that cover every interface of
/// a namespace, existing and future.
const ALL_INTERFACES: [&str; 2] = ["all", "default"];
/// What a /proc/sys switch reads when it is on.
const SWITCH_ON: &str = "1";

/// The host as networking changes it: its commands and its /proc/sys.
/// [`System`] is the real one; tests stand in for it.
pub(crate) trait Host: Send + Sync {
    /// Run `program` to completion.
    fn output(&self, program: &str, args: &[&str]) -> std::io::Result<Output>;
    /// Run `iptables` or `ip6tables`, waiting for the xtables lock.
    fn iptables(&self, family: Family, args: &[String]) -> Result<()>;
    /// The `-S` listing of a table.
    fn list(&self, family: Family, table: &str) -> Result<String>;
    fn exists(&self, path: &Path) -> bool;
    fn read(&self, path: &Path) -> std::io::Result<String>;
    fn write(&self, path: &Path, value: &str) -> std::io::Result<()>;
    /// Hold the host-wide subnet lock until the result is dropped.
    fn lock_subnets(&self) -> Result<Box<dyn Send>>;
    /// Switch IPv6 off in the network namespace of `pid`.
    fn disable_ipv6_in_netns(&self, pid: u32) -> Result<()>;
}

/// This host.
pub(crate) struct System;

impl Host for System {
    fn output(&self, program: &str, args: &[&str]) -> std::io::Result<Output> {
        Command::new(program).args(args).output()
    }

    fn iptables(&self, family: Family, args: &[String]) -> Result<()> {
        qontain_firewall::apply(family, args)
    }

    fn list(&self, family: Family, table: &str) -> Result<String> {
        qontain_firewall::list(family, table)
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read(&self, path: &Path) -> std::io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn write(&self, path: &Path, value: &str) -> std::io::Result<()> {
        std::fs::write(path, value)
    }

    fn lock_subnets(&self) -> Result<Box<dyn Send>> {
        lock_file(Path::new(SUBNET_LOCK_PATH)).map(|file| Box::new(file) as Box<dyn Send>)
    }

    fn disable_ipv6_in_netns(&self, pid: u32) -> Result<()> {
        let netns = std::fs::File::open(format!("/proc/{pid}/ns/net"))
            .map_err(|e| anyhow!("Failed to open the sandbox network namespace: {e}"))?;
        // setns on one thread leaves the rest of this process where it was,
        // so a short-lived thread does it.
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: setns takes a descriptor `netns` keeps open.
                    if unsafe { libc::setns(netns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                        bail!(
                            "Failed to enter the sandbox network namespace: {}",
                            std::io::Error::last_os_error()
                        );
                    }
                    disable_ipv6(self, &ALL_INTERFACES).map(|_| ())
                })
                .join()
                .map_err(|_| anyhow!("IPv6 setup thread panicked"))?
        })
    }
}

/// An exclusive flock on `path`, held while the file is open.
fn lock_file(path: &Path) -> Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(|e| anyhow!("Failed to open {}: {e}", path.display()))?;
    // SAFETY: flock on a descriptor `file` owns.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        bail!(
            "Failed to lock {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(file)
}

/// Run `program`, failing with its stderr unless it succeeds.
fn run(host: &dyn Host, program: &str, args: &[&str]) -> Result<()> {
    let output = host
        .output(program, args)
        .map_err(|e| anyhow!("Failed to run '{program}': {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("'{program}' failed: {}", stderr.trim());
    }
    Ok(())
}

/// The stdout of `program`, whatever its status.
fn stdout(host: &dyn Host, program: &str, args: &[&str]) -> Result<String> {
    let output = host
        .output(program, args)
        .map_err(|e| anyhow!("Failed to run '{program} {}': {e}", args.join(" ")))?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

impl AgentRange {
    /// Refuse this range if the host already routes it somewhere else:
    /// agents would shadow those destinations. Routes over qontain's own
    /// interfaces and the default route do not count.
    pub fn check_host_routes(&self) -> Result<()> {
        check_host_routes(&System, self)
    }
}

/// [`AgentRange::check_host_routes`] against `host`'s routing table.
fn check_host_routes(host: &dyn Host, range: &AgentRange) -> Result<()> {
    let routes = host
        .read(Path::new(PROC_NET_ROUTE))
        .map_err(|e| anyhow!("Failed to read {PROC_NET_ROUTE}: {e}"))?;
    range.ensure_unrouted(&routes, &OWN_INTERFACES)
}

/// Create `qontain0` with the broker address of [`AgentRange::from_env`]
/// if it does not exist yet.
pub fn ensure_broker_address() -> Result<std::net::Ipv4Addr> {
    ensure_broker_address_on(&System, AgentRange::from_env()?)
}

fn ensure_broker_address_on(host: &dyn Host, range: AgentRange) -> Result<std::net::Ipv4Addr> {
    let ip = range.broker_ip();
    let exists = host
        .output("ip", &["-4", "-o", "addr", "show", "dev", BROKER_INTERFACE])
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(&format!("inet {ip}/")))
        .unwrap_or(false);
    if exists {
        return Ok(ip);
    }
    check_host_routes(host, &range)?;
    // It may exist without the address.
    let _ = run(
        host,
        "ip",
        &["link", "add", BROKER_INTERFACE, "type", "dummy"],
    );
    run(
        host,
        "ip",
        &[
            "addr",
            "replace",
            &format!("{ip}/32"),
            "dev",
            BROKER_INTERFACE,
        ],
    )?;
    run(host, "ip", &["link", "set", BROKER_INTERFACE, "up"])?;
    Ok(ip)
}

/// A sandbox's network as its start asks for it.
pub struct NetworkConfig {
    /// The sandbox's name, which its interfaces and chains are named after.
    pub container_name: String,
    /// IPv4 addresses or CIDRs the agent may reach directly.
    pub allowed_outbound: Vec<String>,
    /// When set, traffic from this container to BROKER_VIRTUAL_IP is
    /// DNAT'd to the host-side egress broker at this port.
    pub broker_port: Option<u16>,
}

/// All the state needed to cleanly tear down networking on drop.
pub struct ContainerNetwork {
    host: Arc<dyn Host>,
    veth_host: String,
    veth_container: String,
    subnet: Subnet,
    /// Installed firewall items, removed in reverse on drop.
    installed: Vec<Item>,
    /// IPv6 state of the host veth.
    host_ipv6: Ipv6,
}

impl ContainerNetwork {
    /// Create the veth pair, address the host end and install the
    /// firewall. The container end moves into the sandbox in `attach`.
    pub fn setup_host_side(config: &NetworkConfig) -> Result<Self> {
        Self::setup_on(Arc::new(System), AgentRange::from_env()?, config)
    }

    fn setup_on(host: Arc<dyn Host>, range: AgentRange, config: &NetworkConfig) -> Result<Self> {
        let direct = parse_direct_destinations(&config.allowed_outbound)?;
        let veth_host = veth_host_name(&config.container_name);
        let veth_container = veth_container_name(&config.container_name);
        let subnet_lock = host.lock_subnets()?;
        let subnet = allocate_subnet(host.as_ref(), range)?;
        purge_stale_rules(host.as_ref(), Some(subnet));

        run(
            host.as_ref(),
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
        // veth pair and every firewall item installed so far.
        let mut net = Self {
            host,
            veth_host: veth_host.clone(),
            veth_container,
            subnet,
            installed: Vec::new(),
            host_ipv6: Ipv6::Unsupported,
        };
        net.run(&[
            "addr",
            "add",
            &format!("{}/{SUBNET_PREFIX_LEN}", subnet.host_ip()),
            "dev",
            &veth_host,
        ])?;
        drop(subnet_lock);
        net.host_ipv6 = disable_ipv6(net.host.as_ref(), &[&veth_host])?;
        net.run(&["link", "set", &veth_host, "up"])?;
        if !direct.is_empty() {
            enable_forwarding(net.host.as_ref(), &veth_host, &direct)?;
        }
        let firewall = AgentFirewall {
            veth: &veth_host,
            subnet,
            broker_port: config.broker_port,
            direct: &direct,
        };
        for item in firewall.items() {
            net.install(item)?;
        }
        tracing::info!(
            veth_host = %veth_host,
            container_ip = %subnet.container_ip(),
            "Host-side network configured"
        );
        Ok(net)
    }

    fn run(&self, ip_args: &[&str]) -> Result<()> {
        run(self.host.as_ref(), "ip", ip_args)
    }

    /// Check this firewall every [`FIREWALL_CHECK_INTERVAL`] from a thread
    /// of its own until the guard is dropped (before the network is); see
    /// [`qontain_firewall::guard`].
    pub(crate) fn guard(
        &self,
        fail_closed: impl FnOnce() + Send + 'static,
    ) -> Result<FirewallGuard> {
        qontain_firewall::guard(&self.veth_host, self.installed.clone(), fail_closed)
    }

    fn install(&mut self, item: Item) -> Result<()> {
        let v6 = item.family() == Family::V6;
        if v6 && self.host_ipv6 == Ipv6::Unsupported {
            // No IPv6 in this kernel: nothing for ip6tables to filter.
            return Ok(());
        }
        match self.host.iptables(item.family(), &item.install_args()) {
            Ok(()) => {
                self.installed.push(item);
                Ok(())
            }
            // IPv6 is already off on the veth, and attach() turns it off in
            // the sandbox or fails, so the ip6tables rules are a second line.
            Err(e) if v6 => {
                let reason = if tool_missing(self.host.as_ref(), Family::V6) {
                    "ip6tables is not installed".to_string()
                } else {
                    e.to_string()
                };
                tracing::warn!(
                    veth = %self.veth_host,
                    reason = %reason,
                    "No ip6tables rules for this agent; relying on IPv6 being disabled on the veth and in the sandbox"
                );
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Move the container end of the veth into the sandbox's network
    /// namespace (that of `child_pid`), address it, route through the host
    /// end, and disable IPv6 in the namespace.
    pub fn attach(&self, child_pid: u32) -> Result<()> {
        let veth = &self.veth_container;
        self.run(&["link", "set", veth, "netns", &child_pid.to_string()])?;
        let netns = format!("--net=/proc/{child_pid}/ns/net");
        let address = format!("{}/{SUBNET_PREFIX_LEN}", self.subnet.container_ip());
        let gateway = self.subnet.host_ip().to_string();
        for ip_args in [
            vec!["addr", "add", &address, "dev", veth],
            vec!["link", "set", veth, "up"],
            vec!["link", "set", "lo", "up"],
            vec!["route", "add", "default", "via", &gateway],
        ] {
            let mut args = vec![netns.as_str(), "--", "ip"];
            args.extend(ip_args);
            run(self.host.as_ref(), "nsenter", &args)?;
        }
        self.host.disable_ipv6_in_netns(child_pid)?;
        tracing::info!(child_pid, veth = %veth, ip = %self.subnet.container_ip(), "Veth attached to the sandbox");
        Ok(())
    }

    /// The container's IP address (e.g. "10.200.3.2").
    pub fn container_ip(&self) -> String {
        self.subnet.container_ip().to_string()
    }

    /// The sandbox's slot (its subnet's third octet), unique among live
    /// sandboxes on this host.
    pub fn slot(&self) -> u8 {
        self.subnet.slot
    }
}

impl Drop for ContainerNetwork {
    fn drop(&mut self) {
        for item in self.installed.iter().rev() {
            for args in item.remove_args() {
                if let Err(e) = self.host.iptables(item.family(), &args) {
                    tracing::warn!(rule = %args.join(" "), error = %e, "Failed to remove firewall rule");
                }
            }
        }
        if let Err(e) = self.run(&["link", "del", &self.veth_host]) {
            tracing::warn!(veth = %self.veth_host, error = %e, "Failed to delete veth pair during cleanup");
        }
        tracing::info!(veth = %self.veth_host, subnet = %self.subnet.cidr(), "Network cleaned up");
    }
}

/// Pick a /24 of `range` not assigned to any interface on the host,
/// refusing a range the host routes elsewhere. The kernel's address table
/// is the source of truth, so a crashed run never leaves a stale
/// reservation behind. Call with the subnet lock held until the host
/// address is assigned.
fn allocate_subnet(host: &dyn Host, range: AgentRange) -> Result<Subnet> {
    check_host_routes(host, &range)?;
    let addresses = stdout(host, "ip", &["-4", "-o", "addr", "show"])?;
    let slot = range.free_slot(&addresses).ok_or_else(|| {
        anyhow!("No free /24 left in the agent subnet {range} ({SUBNET_ENV}) on this host")
    })?;
    Ok(range.agent(slot))
}

/// Best-effort teardown of a container's host-side veth and firewall
/// chains by name, for reconciling leaks left by a crashed or SIGKILL'd run
/// (where `Drop` never ran). Returns true if a veth was actually removed.
pub fn cleanup_orphaned_veth(container_name: &str) -> bool {
    cleanup_orphaned_veth_on(&System, container_name)
}

fn cleanup_orphaned_veth_on(host: &dyn Host, container_name: &str) -> bool {
    let veth = veth_host_name(container_name);
    let exists = host
        .output("ip", &["link", "show", &veth])
        .map(|o| o.status.success())
        .unwrap_or(false);
    if exists {
        let _ = run(host, "ip", &["link", "del", &veth]);
        tracing::info!(veth = %veth, "Removed orphaned veth during reconcile");
        if let Ok(_lock) = host.lock_subnets() {
            purge_stale_rules(host, None);
        }
    }
    exists
}

#[derive(Debug, PartialEq, Eq)]
enum Ipv6 {
    Disabled,
    /// The kernel has no IPv6 (built without it, or `ipv6.disable=1`).
    Unsupported,
}

/// Set disable_ipv6 for each interface (or "all"/"default") of the calling
/// thread's network namespace, and check it took.
fn disable_ipv6(host: &dyn Host, interfaces: &[&str]) -> Result<Ipv6> {
    let conf = Path::new(IPV6_CONF);
    if !host.exists(conf) {
        return Ok(Ipv6::Unsupported);
    }
    for interface in interfaces {
        let path = conf.join(interface).join("disable_ipv6");
        host.write(&path, SWITCH_ON)
            .map_err(|e| anyhow!("Failed to disable IPv6 via {}: {e}", path.display()))?;
        let value = host
            .read(&path)
            .map_err(|e| anyhow!("Failed to read {}: {e}", path.display()))?;
        if value.trim() != SWITCH_ON {
            bail!("IPv6 is still enabled: {} reads {value:?}", path.display());
        }
    }
    Ok(Ipv6::Disabled)
}

/// Enable IPv4 forwarding on just the interfaces direct traffic crosses:
/// the agent's veth, and each host interface that routes to a direct
/// destination (replies arrive there). The host-wide ip_forward switch is
/// left alone; any egress interface this turns on is logged, and stays on.
fn enable_forwarding(host: &dyn Host, veth: &str, direct: &[Ipv4Cidr]) -> Result<()> {
    let mut interfaces = vec![veth.to_string()];
    for dest in direct {
        let route = stdout(
            host,
            "ip",
            &["-4", "route", "get", &dest.network().to_string()],
        )?;
        let device = route_device(&route)
            .ok_or_else(|| anyhow!("no route to direct destination {dest}: {}", route.trim()))?;
        if !interfaces.contains(&device) {
            interfaces.push(device);
        }
    }
    for interface in interfaces {
        let path: PathBuf = Path::new(IPV4_CONF).join(&interface).join("forwarding");
        let current = host
            .read(&path)
            .map_err(|e| anyhow!("Failed to read {}: {e}", path.display()))?;
        if current.trim() == SWITCH_ON {
            continue;
        }
        host.write(&path, SWITCH_ON)
            .map_err(|e| anyhow!("Failed to enable forwarding via {}: {e}", path.display()))?;
        if interface != veth {
            tracing::warn!(interface = %interface, "Enabled IPv4 forwarding on this host interface for an agent's direct destinations");
        }
    }
    Ok(())
}

fn tool_missing(host: &dyn Host, family: Family) -> bool {
    matches!(
        host.output(family.tool(), &["--version"]),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// Remove firewall state a qontain process that died without cleaning up
/// (SIGKILL, OOM) left behind: rules naming `subnet`, rules on qontain
/// veths that no longer exist, and the chains of those veths.
fn purge_stale_rules(host: &dyn Host, subnet: Option<Subnet>) {
    let live = host
        .output("ip", &["-o", "link", "show"])
        .map(|o| live_interfaces(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    // Without the list of live interfaces every veth would look dead.
    if live.is_empty() {
        return;
    }
    let subnet = subnet.map(|s| s.cidr());
    for (family, table) in AGENT_TABLES {
        let Ok(listing) = host.list(family, table) else {
            continue;
        };
        let subnet = (family == Family::V4)
            .then_some(subnet.as_deref())
            .flatten();
        for args in purge_commands(table, &listing, subnet, &live) {
            if host.iptables(family, &args).is_ok() {
                tracing::warn!(table, command = %args.join(" "), "Removed firewall state left by a crashed run");
            }
        }
    }
}

#[cfg(test)]
mod tests;
