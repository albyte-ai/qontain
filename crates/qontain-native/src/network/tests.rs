use super::*;
use crate::test_support::{Scratch, is_root};
use rstest::rstest;
use std::collections::HashMap;
use std::os::unix::process::ExitStatusExt;
use std::sync::Mutex;

const NAME: &str = "agent";
const ROUTES: &str = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                      eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\n";
const EGRESS: &str = "ens5";

/// A host that records what is done to it and fails what it is told to.
#[derive(Default)]
struct State {
    /// Every command run and file written, in order.
    log: Vec<String>,
    /// A logged entry starting with this fails.
    failing: Option<String>,
    files: HashMap<PathBuf, String>,
    /// What disable_ipv6 reads back, if not what was written.
    ipv6_reads: Option<String>,
    has_ipv6: bool,
    ip6tables_missing: bool,
    addresses: String,
    links: String,
    broker_address: String,
    listings: HashMap<(Family, String), String>,
    route: String,
}

#[derive(Clone)]
struct FakeHost(Arc<Mutex<State>>);

impl FakeHost {
    fn new() -> Self {
        let state = State {
            has_ipv6: true,
            links: format!("1: lo: <LOOPBACK>\n2: {EGRESS}: <UP>\n"),
            route: format!("1.2.3.0 via 10.0.0.1 dev {EGRESS} src 10.0.0.9"),
            ..State::default()
        };
        let host = Self(Arc::new(Mutex::new(state)));
        host.set(PROC_NET_ROUTE, ROUTES);
        host
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    fn set(&self, path: &str, value: &str) {
        self.state().files.insert(path.into(), value.into());
    }

    fn fail(&self, prefix: &str) {
        self.state().failing = Some(prefix.into());
    }

    fn log(&self) -> Vec<String> {
        self.state().log.clone()
    }

    /// Log `entry`; false if it is to fail.
    fn record(&self, entry: String) -> bool {
        let mut state = self.state();
        let fails = state.failing.as_ref().is_some_and(|f| entry.starts_with(f));
        state.log.push(entry);
        !fails
    }
}

fn status(ok: bool) -> Output {
    Output {
        status: std::process::ExitStatus::from_raw(if ok { 0 } else { 1 << 8 }),
        stdout: Vec::new(),
        stderr: b"boom".to_vec(),
    }
}

impl Host for FakeHost {
    fn output(&self, program: &str, args: &[&str]) -> std::io::Result<Output> {
        let command = format!("{program} {}", args.join(" "));
        if program == "ip6tables" && self.state().ip6tables_missing {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        let ok = self.record(command.clone());
        let state = self.state();
        let stdout = match args {
            ["-4", "-o", "addr", "show"] => state.addresses.clone(),
            ["-4", "-o", "addr", "show", "dev", _] => state.broker_address.clone(),
            ["-o", "link", "show"] => state.links.clone(),
            ["-4", "route", "get", _] => state.route.clone(),
            ["link", "show", veth] if !state.links.contains(veth) => return Ok(status(false)),
            _ => String::new(),
        };
        Ok(Output {
            stdout: stdout.into_bytes(),
            ..status(ok)
        })
    }

    fn iptables(&self, family: Family, args: &[String]) -> Result<()> {
        if !self.record(format!("{} {}", family.tool(), args.join(" "))) {
            bail!("'{}' failed: boom", family.tool());
        }
        Ok(())
    }

    fn list(&self, family: Family, table: &str) -> Result<String> {
        self.record(format!("{} -t {table} -S", family.tool()));
        let state = self.state();
        state
            .listings
            .get(&(family, table.to_string()))
            .cloned()
            .ok_or_else(|| anyhow!("cannot list {table}"))
    }

    fn exists(&self, path: &Path) -> bool {
        path == Path::new(IPV6_CONF) && self.state().has_ipv6
    }

    fn read(&self, path: &Path) -> std::io::Result<String> {
        let state = self.state();
        if path.ends_with("disable_ipv6")
            && let Some(value) = &state.ipv6_reads
        {
            return Ok(value.clone());
        }
        state
            .files
            .get(path)
            .cloned()
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    }

    fn write(&self, path: &Path, value: &str) -> std::io::Result<()> {
        if !self.record(format!("write {}={value}", path.display())) {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        self.state().files.insert(path.to_path_buf(), value.into());
        Ok(())
    }

    fn lock_subnets(&self) -> Result<Box<dyn Send>> {
        if !self.record("lock subnets".into()) {
            bail!("Failed to lock {SUBNET_LOCK_PATH}");
        }
        Ok(Box::new(()))
    }

    fn disable_ipv6_in_netns(&self, pid: u32) -> Result<()> {
        if !self.record(format!("disable ipv6 in {pid}")) {
            bail!("Failed to enter the sandbox network namespace");
        }
        Ok(())
    }
}

fn config(direct: &[&str], broker: Option<u16>) -> NetworkConfig {
    NetworkConfig {
        container_name: NAME.into(),
        allowed_outbound: direct.iter().map(|d| d.to_string()).collect(),
        broker_port: broker,
    }
}

fn setup(host: &FakeHost, direct: &[&str]) -> Result<ContainerNetwork> {
    // The forwarding switches of the veth and of the egress interface.
    for interface in [veth_host_name(NAME).as_str(), EGRESS] {
        host.set(&format!("{IPV4_CONF}/{interface}/forwarding"), "0");
    }
    ContainerNetwork::setup_on(
        Arc::new(host.clone()),
        AgentRange::default(),
        &config(direct, Some(4000)),
    )
}

fn veth() -> String {
    veth_host_name(NAME)
}

/// The iptables commands that installed items, in order.
fn installs(log: &[String]) -> Vec<String> {
    log.iter()
        .filter(|l| {
            l.starts_with("ip")
                && l.contains("tables -t ")
                && (l.contains(" -N ") || l.contains(" -A ") || l.contains(" -I "))
        })
        .cloned()
        .collect()
}

#[test]
fn a_network_is_set_up_in_order_and_taken_down_in_reverse() {
    let host = FakeHost::new();
    host.state().addresses = "7: qvh-x    inet 10.200.1.1/24 scope global qvh-x\n".into();
    let net = setup(&host, &["1.2.3.0/24"]).unwrap();
    assert_eq!(net.slot(), 2);
    assert_eq!(net.container_ip(), "10.200.2.2");
    let veth = veth();
    let log = host.log();
    let position = |entry: &str| {
        log.iter()
            .position(|l| l.starts_with(entry))
            .unwrap_or_else(|| panic!("{entry} missing from {log:#?}"))
    };
    let order = [
        "lock subnets".to_string(),
        "ip -4 -o addr show".to_string(),
        "ip -o link show".to_string(),
        format!(
            "ip link add {veth} type veth peer name {}",
            veth_container_name(NAME)
        ),
        format!("ip addr add 10.200.2.1/24 dev {veth}"),
        format!("write {IPV6_CONF}/{veth}/disable_ipv6=1"),
        format!("ip link set {veth} up"),
        "ip -4 route get 1.2.3.0".to_string(),
        format!("write {IPV4_CONF}/{veth}/forwarding=1"),
        format!("write {IPV4_CONF}/{EGRESS}/forwarding=1"),
        "iptables -t filter -N QONTAIN-IN-".to_string(),
        "ip6tables -t filter -I FORWARD 1 -o".to_string(),
    ];
    let positions: Vec<usize> = order.iter().map(|e| position(e)).collect();
    assert!(positions.windows(2).all(|w| w[0] < w[1]), "{log:#?}");
    let installed = installs(&log);
    assert_eq!(installed.len(), net.installed.len());

    let before = log.len();
    drop(net);
    let teardown = host.log()[before..].to_vec();
    let mut expected: Vec<String> = Vec::new();
    for item in installed_items(&host, &["1.2.3.0/24"]).iter().rev() {
        for args in item.remove_args() {
            expected.push(format!("{} {}", item.family().tool(), args.join(" ")));
        }
    }
    expected.push(format!("ip link del {veth}"));
    assert_eq!(teardown, expected);
}

/// The firewall a setup on `host` installs.
fn installed_items(host: &FakeHost, direct: &[&str]) -> Vec<Item> {
    let direct: Vec<Ipv4Cidr> = direct.iter().map(|d| Ipv4Cidr::parse(d).unwrap()).collect();
    let slot = AgentRange::default()
        .free_slot(&host.state().addresses)
        .unwrap();
    AgentFirewall {
        veth: &veth(),
        subnet: AgentRange::default().agent(slot),
        broker_port: Some(4000),
        direct: &direct,
    }
    .items()
}

/// A failure at any step leaves nothing behind: whatever was installed is
/// removed in reverse, and the veth is deleted once it exists.
#[rstest]
#[case::the_lock("lock subnets", false)]
#[case::the_veth("ip link add", false)]
#[case::the_host_address("ip addr add", true)]
#[case::ipv6_on_the_veth("write /proc/sys/net/ipv6", true)]
#[case::bringing_the_veth_up("ip link set qvh-", true)]
#[case::the_route_to_a_direct_destination("ip -4 route get", true)]
#[case::forwarding("write /proc/sys/net/ipv4", true)]
#[case::the_first_chain("iptables -t filter -N QONTAIN-IN-", true)]
#[case::a_rule_of_an_own_chain("iptables -t filter -A QONTAIN-FWD-", true)]
#[case::the_dnat_rule("iptables -t nat -I PREROUTING", true)]
#[case::a_jump("iptables -t filter -I FORWARD 1 -o", true)]
fn a_failed_setup_removes_everything_it_had_done(#[case] step: &str, #[case] veth_made: bool) {
    let host = FakeHost::new();
    host.fail(step);
    if step == "ip -4 route get" {
        host.state().route = "unreachable".into();
    }
    assert!(setup(&host, &["1.2.3.0/24"]).is_err());
    let log = host.log();
    let failed = log.iter().position(|l| l.starts_with(step)).unwrap();
    let done = &log[..failed];
    let mut expected: Vec<String> = Vec::new();
    for install in installs(done).iter().rev() {
        let undo = install
            .replacen(" -N ", " -X ", 1)
            .replacen(" -I INPUT 1 ", " -D INPUT ", 1)
            .replacen(" -I FORWARD 1 ", " -D FORWARD ", 1)
            .replacen(" -I PREROUTING 1 ", " -D PREROUTING ", 1)
            .replacen(" -A ", " -D ", 1);
        if install.contains(" -N ") {
            expected.push(install.replacen(" -N ", " -F ", 1));
        }
        expected.push(undo);
    }
    if veth_made {
        expected.push(format!("ip link del {}", veth()));
    }
    assert_eq!(log[failed + 1..], expected[..], "{log:#?}");
}

#[test]
fn ip6tables_rules_that_cannot_be_installed_are_neither_fatal_nor_removed() {
    let host = FakeHost::new();
    host.fail("ip6tables -t filter -I INPUT");
    let net = setup(&host, &[]).unwrap();
    assert!(
        net.installed.iter().all(|i| i.family() == Family::V4
            || !matches!(i, Item::Rule { chain, .. } if chain == "INPUT"))
    );
    assert_eq!(
        net.installed
            .iter()
            .filter(|i| i.family() == Family::V6)
            .count(),
        2
    );
    host.state().ip6tables_missing = true;
    host.fail("ip6tables");
    let without = setup(&host, &[]).unwrap();
    assert!(without.installed.iter().all(|i| i.family() == Family::V4));
}

#[test]
fn without_ipv6_in_the_kernel_there_is_nothing_for_ip6tables_to_filter() {
    let host = FakeHost::new();
    host.state().has_ipv6 = false;
    let net = setup(&host, &[]).unwrap();
    assert!(net.installed.iter().all(|i| i.family() == Family::V4));
    assert!(
        !host
            .log()
            .iter()
            .any(|l| l.starts_with("ip6tables -t filter -I") || l.contains("disable_ipv6"))
    );
}

#[test]
fn ipv6_that_stays_on_refuses_the_start() {
    let host = FakeHost::new();
    host.state().ipv6_reads = Some("0\n".into());
    let error = setup(&host, &[]).err().unwrap().to_string();
    assert!(error.contains("IPv6 is still enabled"), "{error}");
    assert_eq!(
        host.log().last().unwrap(),
        &format!("ip link del {}", veth())
    );
}

#[test]
fn forwarding_already_on_is_left_as_it_is() {
    let host = FakeHost::new();
    host.set(&format!("{IPV4_CONF}/{}/forwarding", veth()), "0");
    host.set(&format!("{IPV4_CONF}/{EGRESS}/forwarding"), "1\n");
    enable_forwarding(&host, &veth(), &[Ipv4Cidr::parse("1.2.3.0/24").unwrap()]).unwrap();
    let writes: Vec<String> = host
        .log()
        .into_iter()
        .filter(|l| l.starts_with("write"))
        .collect();
    assert_eq!(
        writes,
        [format!("write {IPV4_CONF}/{}/forwarding=1", veth())]
    );
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What `f` logs, as text. Only reliable in a test that runs alone: a
/// thread that reaches a log call site first, while no subscriber exists,
/// can leave it cached as disabled.
fn logs_of(f: impl FnOnce()) -> String {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    String::from_utf8(captured.0.lock().unwrap().clone()).unwrap()
}

#[test]
fn a_host_interface_turned_on_for_forwarding_is_warned_about_and_the_veth_is_not() {
    if !is_alone() {
        return passes_alone(
            "a_host_interface_turned_on_for_forwarding_is_warned_about_and_the_veth_is_not",
            &[],
        );
    }
    let host = FakeHost::new();
    host.set(&format!("{IPV4_CONF}/{}/forwarding", veth()), "0");
    host.set(&format!("{IPV4_CONF}/{EGRESS}/forwarding"), "0");
    let logs = logs_of(|| {
        enable_forwarding(&host, &veth(), &[Ipv4Cidr::parse("1.2.3.0/24").unwrap()]).unwrap();
    });
    let warnings: Vec<&str> = logs.lines().filter(|l| l.contains("WARN")).collect();
    assert_eq!(warnings.len(), 1, "{logs}");
    assert!(
        warnings[0].contains(&format!("interface={EGRESS}")),
        "{logs}"
    );
}

#[test]
fn a_forwarding_switch_that_cannot_be_read_is_an_error() {
    let host = FakeHost::new();
    let error = enable_forwarding(&host, "qvh-none", &[])
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Failed to read /proc/sys/net/ipv4/conf/qvh-none/forwarding"),
        "{error}"
    );
}

#[test]
fn no_free_slot_refuses_the_start_before_anything_is_made() {
    let host = FakeHost::new();
    host.state().addresses = (1..=254)
        .map(|slot| format!("inet 10.200.{slot}.1/24\n"))
        .collect();
    let error = setup(&host, &[]).err().unwrap().to_string();
    assert!(error.contains("No free /24"), "{error}");
    assert!(!host.log().iter().any(|l| l.starts_with("ip link add")));
}

#[test]
fn a_range_the_host_routes_refuses_the_start_before_anything_is_made() {
    let host = FakeHost::new();
    host.set(
        PROC_NET_ROUTE,
        &format!("{ROUTES}tun0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\n"),
    );
    let error = setup(&host, &[]).err().unwrap().to_string();
    assert!(error.contains("on tun0"), "{error}");
    assert!(!host.log().iter().any(|l| l.starts_with("ip link")));
}

#[test]
fn a_bad_direct_destination_refuses_the_start_before_anything_is_done() {
    let host = FakeHost::new();
    assert!(setup(&host, &["example.com"]).is_err());
    assert!(host.log().is_empty());
}

#[test]
fn a_failed_removal_does_not_stop_the_rest_of_the_teardown() {
    let host = FakeHost::new();
    let net = setup(&host, &[]).unwrap();
    host.fail("iptables -t filter -D INPUT");
    let before = host.log().len();
    drop(net);
    let teardown = host.log()[before..].to_vec();
    assert!(
        teardown
            .iter()
            .any(|l| l.starts_with("iptables -t filter -X QONTAIN-IN-"))
    );
    assert_eq!(teardown.last().unwrap(), &format!("ip link del {}", veth()));
}

#[test]
fn attaching_moves_the_veth_in_addresses_it_routes_and_turns_ipv6_off() {
    let host = FakeHost::new();
    let net = setup(&host, &[]).unwrap();
    let before = host.log().len();
    net.attach(4242).unwrap();
    let peer = veth_container_name(NAME);
    let ns = "nsenter --net=/proc/4242/ns/net -- ip";
    assert_eq!(
        host.log()[before..],
        [
            format!("ip link set {peer} netns 4242"),
            format!("{ns} addr add 10.200.1.2/24 dev {peer}"),
            format!("{ns} link set {peer} up"),
            format!("{ns} link set lo up"),
            format!("{ns} route add default via 10.200.1.1"),
            "disable ipv6 in 4242".to_string(),
        ]
    );
}

#[rstest]
#[case::moving_the_veth("ip link set qvc-")]
#[case::the_default_route("nsenter --net=/proc/4242/ns/net -- ip route")]
#[case::ipv6("disable ipv6")]
fn a_failed_attach_is_an_error(#[case] step: &str) {
    let host = FakeHost::new();
    let net = setup(&host, &[]).unwrap();
    host.fail(step);
    assert!(net.attach(4242).is_err());
    assert!(host.log().last().unwrap().starts_with(step));
}

#[test]
fn a_purge_deletes_a_dead_runs_rules_and_chains_in_every_table() {
    let host = FakeHost::new();
    let dead = "-N QONTAIN-IN-dead0000000\n-A INPUT -i qvh-dead0000000 -j QONTAIN-IN-dead0000000\n";
    host.state()
        .listings
        .insert((Family::V4, "filter".into()), dead.into());
    host.state().listings.insert(
        (Family::V6, "filter".into()),
        "-A INPUT -s 10.200.5.0/24 -j DROP\n".into(),
    );
    purge_stale_rules(&host, Some(AgentRange::default().agent(5)));
    let deletes: Vec<String> = host
        .log()
        .into_iter()
        .filter(|l| l.contains(" -D ") || l.contains(" -F ") || l.contains(" -X "))
        .collect();
    assert_eq!(
        deletes,
        [
            "iptables -t filter -D INPUT -i qvh-dead0000000 -j QONTAIN-IN-dead0000000",
            "iptables -t filter -F QONTAIN-IN-dead0000000",
            "iptables -t filter -X QONTAIN-IN-dead0000000",
        ],
        "ip6tables rules naming the subnet are not the subnet's"
    );
}

#[test]
fn without_the_live_interfaces_nothing_is_purged() {
    let host = FakeHost::new();
    host.state().links = String::new();
    purge_stale_rules(&host, None);
    assert_eq!(host.log(), ["ip -o link show"]);
}

#[test]
fn an_orphaned_veth_is_deleted_and_the_firewall_purged() {
    let host = FakeHost::new();
    host.state()
        .links
        .push_str(&format!("9: {}@if8: <UP>\n", veth()));
    assert!(cleanup_orphaned_veth_on(&host, NAME));
    let log = host.log();
    assert_eq!(log[1], format!("ip link del {}", veth()));
    assert_eq!(log[2], "lock subnets");
    assert!(log.iter().any(|l| l == "iptables -t filter -S"));
}

#[test]
fn without_an_orphaned_veth_nothing_is_touched() {
    let host = FakeHost::new();
    assert!(!cleanup_orphaned_veth_on(&host, NAME));
    assert_eq!(host.log(), [format!("ip link show {}", veth())]);
}

#[test]
fn the_broker_address_is_made_once() {
    let host = FakeHost::new();
    let ip = ensure_broker_address_on(&host, AgentRange::default()).unwrap();
    assert_eq!(ip.to_string(), "10.200.0.1");
    assert_eq!(
        host.log()[1..],
        [
            "ip link add qontain0 type dummy",
            "ip addr replace 10.200.0.1/32 dev qontain0",
            "ip link set qontain0 up",
        ]
    );
    let host = FakeHost::new();
    host.state().broker_address = "3: qontain0    inet 10.200.0.1/32 scope global qontain0".into();
    ensure_broker_address_on(&host, AgentRange::default()).unwrap();
    assert_eq!(host.log().len(), 1, "an existing address was changed");
}

#[test]
fn a_broker_address_that_cannot_be_made_is_an_error() {
    let host = FakeHost::new();
    host.fail("ip addr replace");
    let error = ensure_broker_address_on(&host, AgentRange::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains("'ip' failed: boom"), "{error}");
    let host = FakeHost::new();
    host.set(
        PROC_NET_ROUTE,
        &format!("{ROUTES}tun0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\n"),
    );
    assert!(ensure_broker_address_on(&host, AgentRange::default()).is_err());
    assert!(!host.log().iter().any(|l| l.starts_with("ip link")));
}

#[test]
fn a_missing_route_table_is_an_error() {
    let host = FakeHost::new();
    host.state().files.clear();
    let error = check_host_routes(&host, &AgentRange::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains(PROC_NET_ROUTE), "{error}");
}

#[test]
fn a_program_that_cannot_run_is_an_error_naming_it() {
    let error = run(&System, "/nonexistent/qontain-tool", &[])
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Failed to run '/nonexistent/qontain-tool'"),
        "{error}"
    );
    let error = stdout(&System, "/nonexistent/qontain-tool", &["x"])
        .unwrap_err()
        .to_string();
    assert!(error.contains("/nonexistent/qontain-tool x"), "{error}");
    assert_eq!(
        stdout(&System, "sh", &["-c", "echo hi; exit 3"]).unwrap(),
        "hi\n"
    );
    let error = run(&System, "sh", &["-c", "echo nope >&2; exit 1"])
        .unwrap_err()
        .to_string();
    assert_eq!(error, "'sh' failed: nope");
}

#[test]
fn the_system_host_reads_and_writes_files_and_takes_locks() {
    let scratch = Scratch::new("network-system");
    let file = scratch.path("value");
    System.write(&file, "1").unwrap();
    assert_eq!(System.read(&file).unwrap(), "1");
    assert!(System.exists(&file) && !System.exists(&scratch.path("missing")));
    let lock = lock_file(&scratch.path("lock")).unwrap();
    drop(lock);
    let error = lock_file(&scratch.path("missing/lock"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("Failed to open"), "{error}");
}

#[test]
fn without_root_the_hosts_tables_and_namespaces_are_out_of_reach() {
    if is_root() {
        eprintln!("SKIP: root reaches them");
        return;
    }
    assert!(
        System
            .iptables(Family::V4, &["-t".into(), "filter".into(), "-S".into()])
            .is_err()
    );
    assert!(System.list(Family::V4, "filter").is_err());
    let error = System
        .disable_ipv6_in_netns(std::process::id())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Failed to enter the sandbox network namespace"),
        "{error}"
    );
    let error = System
        .disable_ipv6_in_netns(u32::MAX)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Failed to open the sandbox network namespace"),
        "{error}"
    );
}

#[test]
fn a_missing_ip6tables_is_told_apart_from_a_failing_one() {
    let host = FakeHost::new();
    assert!(!tool_missing(&host, Family::V6));
    host.state().ip6tables_missing = true;
    assert!(tool_missing(&host, Family::V6));
}

/// Set in the copy of this binary [`passes_alone`] starts.
const ALONE_ENV: &str = "QONTAIN_NETWORK_TEST_ALONE";
/// `unshare` and its arguments for a new user namespace, where this user is
/// root, with a network namespace of its own.
const OWN_NETWORK: [&str; 4] = ["unshare", "--user", "--map-root-user", "--net"];
/// The other end of the veth a test makes.
const PEER: &str = "qtest-peer";
/// A dummy interface a test routes over.
const DUMMY: &str = "qtest0";
/// A /24 a test routes over [`DUMMY`], and the range that contains it.
const ROUTED: &str = "10.77.5.0/24";
const RANGE_WITH_ROUTED: &str = "10.77.0.0/16";

/// Whether this process is the copy [`passes_alone`] started.
fn is_alone() -> bool {
    std::env::var_os(ALONE_ENV).is_some()
}

/// Run the test `name` of this module alone in a copy of this binary,
/// started through `launcher` (a program and its arguments, or nothing),
/// and fail unless it passes there.
fn passes_alone(name: &str, launcher: &[&str]) {
    let binary = std::env::current_exe().unwrap();
    let mut command = match launcher {
        [] => Command::new(&binary),
        [program, args @ ..] => {
            let mut command = Command::new(program);
            command.args(args).arg(&binary);
            command
        }
    };
    let output = command
        .args(["--exact", &format!("network::tests::{name}")])
        .env(ALONE_ENV, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{stderr}"
    );
}

/// [`passes_alone`] in a network namespace of the test's own, or skip if
/// `unshare` cannot make one here.
fn passes_in_a_network_of_its_own(name: &str) {
    let probe = Command::new(OWN_NETWORK[0])
        .args(&OWN_NETWORK[1..])
        .arg("true")
        .status();
    if !probe.is_ok_and(|status| status.success()) {
        eprintln!("SKIP: unshare cannot make an unprivileged network namespace here");
        return;
    }
    passes_alone(name, &OWN_NETWORK);
}

#[test]
fn an_orphaned_veth_on_the_host_is_found_and_removed() {
    if !is_alone() {
        return passes_in_a_network_of_its_own("an_orphaned_veth_on_the_host_is_found_and_removed");
    }
    let veth = veth_host_name(NAME);
    let made = ["link", "add", &veth, "type", "veth", "peer", "name", PEER];
    run(&System, "ip", &made).unwrap();
    assert!(cleanup_orphaned_veth(NAME));
    assert!(run(&System, "ip", &["link", "show", &veth]).is_err());
}

#[test]
fn a_range_the_host_routes_elsewhere_is_refused() {
    if !is_alone() {
        return passes_in_a_network_of_its_own("a_range_the_host_routes_elsewhere_is_refused");
    }
    let commands: [&[&str]; 3] = [
        &["link", "add", DUMMY, "type", "dummy"],
        &["link", "set", DUMMY, "up"],
        &["route", "add", ROUTED, "dev", DUMMY],
    ];
    for args in commands {
        run(&System, "ip", args).unwrap();
    }
    let error = AgentRange::parse(RANGE_WITH_ROUTED)
        .unwrap()
        .check_host_routes()
        .unwrap_err()
        .to_string();
    assert!(error.contains("overlaps the host route"), "{error}");
    AgentRange::default().check_host_routes().unwrap();
}
