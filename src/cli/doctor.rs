//! `qontain doctor`: whether this host and build can run agents, and what
//! to change when they cannot.

use clap::Args;

#[derive(Args, Debug, Clone, Default)]
pub struct DoctorArgs {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub status: Status,
    pub what: String,
    /// What to do about a warning or failure.
    pub fix: Option<String>,
}

fn ok(what: impl Into<String>) -> Check {
    Check {
        status: Status::Ok,
        what: what.into(),
        fix: None,
    }
}

fn warn(what: impl Into<String>, fix: impl Into<String>) -> Check {
    Check {
        status: Status::Warn,
        what: what.into(),
        fix: Some(fix.into()),
    }
}

fn fail(what: impl Into<String>, fix: impl Into<String>) -> Check {
    Check {
        status: Status::Fail,
        what: what.into(),
        fix: Some(fix.into()),
    }
}

pub async fn execute(_args: DoctorArgs) -> anyhow::Result<()> {
    let checks = checks();
    print!("{}", render(&checks));
    if checks.iter().any(|c| c.status == Status::Fail) {
        anyhow::bail!("this host cannot run qontain agents as it is; see the failures above");
    }
    Ok(())
}

pub fn render(checks: &[Check]) -> String {
    let mut out = String::new();
    for check in checks {
        let mark = match check.status {
            Status::Ok => "ok  ",
            Status::Warn => "warn",
            Status::Fail => "FAIL",
        };
        out.push_str(&format!("{mark} {}\n", check.what));
        if let Some(fix) = &check.fix {
            out.push_str(&format!("     {fix}\n"));
        }
    }
    let count = |s| checks.iter().filter(|c| c.status == s).count();
    out.push_str(&format!(
        "\n{} ok, {} warnings, {} failures\n",
        count(Status::Ok),
        count(Status::Warn),
        count(Status::Fail)
    ));
    out
}

fn checks() -> Vec<Check> {
    let mut checks = vec![build_features()];
    checks.extend(platform_checks());
    checks.push(guest_helper());
    checks.push(state_dir());
    checks.extend(settings());
    checks
}

fn build_features() -> Check {
    let features: Vec<&str> = [
        (cfg!(native_sandbox), "namespace sandbox"),
        (cfg!(krun_any), "microVMs"),
        (cfg!(feature = "docker"), "docker backend"),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect();
    if features.is_empty() {
        fail(
            "this build has no backend that can run agents",
            "install with install.sh --microvm (see INSTALL.md), or build from source with --features docker",
        )
    } else {
        ok(format!("build: {}", features.join(", ")))
    }
}

#[cfg(target_os = "linux")]
fn platform_checks() -> Vec<Check> {
    let mut checks = Vec::new();
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        checks.push(ok("running as root (run and compose up need it on Linux)"));
    } else {
        checks.push(warn(
            "not running as root",
            "qontain run and compose up need root on Linux for namespaces, cgroups and iptables; \
             run them with sudo (state stays in your own ~/.qontain)",
        ));
    }
    checks.push(kvm());
    checks.push(cgroup_v2(std::path::Path::new("/sys/fs/cgroup")));
    checks.push(user_namespaces(
        std::fs::read_to_string("/proc/sys/user/max_user_namespaces").ok(),
    ));
    checks.push(landlock());
    checks.push(tool("iptables", true));
    checks.push(tool("ip6tables", false));
    checks.push(subnet());
    if cfg!(feature = "docker") {
        checks.push(docker());
    }
    checks
}

#[cfg(target_os = "macos")]
fn platform_checks() -> Vec<Check> {
    let mut checks = Vec::new();
    if std::env::consts::ARCH == "aarch64" {
        checks.push(ok("Apple Silicon"));
    } else {
        checks.push(fail(
            "Intel Mac: libkrun supports macOS only on Apple Silicon",
            "use the docker backend (`--features docker`), or run on an Apple Silicon Mac",
        ));
    }
    #[cfg(krun_any)]
    checks.push(if qontain::runtime::microvm::sandbox_requested() {
        ok("VMM sandbox profile on")
    } else {
        warn(
            "VMM sandbox profile off (QONTAIN_MACOS_SANDBOX=0)",
            "unset QONTAIN_MACOS_SANDBOX to confine each VMM",
        )
    });
    #[cfg(not(krun_any))]
    checks.push(warn(
        "microVMs: not in this build",
        "isolation: microvm agents are refused; reinstall with install.sh --microvm (see INSTALL.md)",
    ));
    checks
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_checks() -> Vec<Check> {
    vec![fail(
        "unsupported operating system",
        "qontain runs on Linux and macOS",
    )]
}

#[cfg(target_os = "linux")]
fn kvm() -> Check {
    if !cfg!(krun_any) {
        return warn(
            "microVMs: not in this build",
            "isolation: microvm agents are refused; reinstall with install.sh --microvm (see INSTALL.md)",
        );
    }
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
    {
        Ok(_) => ok("microVMs: /dev/kvm is usable"),
        Err(e) => warn(
            format!("microVMs: /dev/kvm is not usable ({e})"),
            "isolation: microvm agents are refused here; use a host with KVM (bare metal or \
             nested virtualization), or set QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1 to run them \
             in the namespace sandbox",
        ),
    }
}

#[cfg(target_os = "linux")]
fn cgroup_v2(root: &std::path::Path) -> Check {
    if root.join("cgroup.controllers").exists() {
        ok("cgroup v2")
    } else {
        fail(
            "cgroup v2 is not mounted at /sys/fs/cgroup",
            "the namespace sandbox and microVMs need the unified cgroup hierarchy; boot with \
             systemd.unified_cgroup_hierarchy=1 (default on current distributions)",
        )
    }
}

#[cfg(target_os = "linux")]
fn user_namespaces(max: Option<String>) -> Check {
    match max.as_deref().map(str::trim).map(str::parse::<u64>) {
        Some(Ok(0)) => fail(
            "user namespaces are disabled (user.max_user_namespaces = 0)",
            "sysctl -w user.max_user_namespaces=15000",
        ),
        Some(Ok(_)) | None => ok("user namespaces"),
        Some(Err(_)) => warn(
            "cannot read user.max_user_namespaces",
            "check that user namespaces are enabled",
        ),
    }
}

#[cfg(target_os = "linux")]
fn landlock() -> Check {
    #[cfg(native_sandbox)]
    if let Some(abi) = qontain_native::landlock::abi_version() {
        return ok(format!("Landlock (ABI {abi}) confines microVM VMMs"));
    }
    warn(
        "Landlock is unavailable",
        "microVM VMMs run without Landlock's filesystem confinement; Linux 5.19+ with \
         lsm=...,landlock enables it",
    )
}

#[cfg(target_os = "linux")]
fn tool(name: &str, required: bool) -> Check {
    let found = std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path)
            .chain(["/usr/sbin", "/sbin"].map(std::path::PathBuf::from))
            .any(|dir| dir.join(name).is_file())
    });
    match (found, required) {
        (true, _) => ok(name.to_string()),
        (false, true) => fail(
            format!("{name} is not installed"),
            format!("install {name} (the iptables or iptables-nft package)"),
        ),
        (false, false) => warn(
            format!("{name} is not installed"),
            "agents rely on IPv6 being disabled in the sandbox alone; install ip6tables for a \
             second line",
        ),
    }
}

#[cfg(target_os = "linux")]
fn subnet() -> Check {
    #[cfg(native_sandbox)]
    {
        match qontain_native::AgentRange::from_env() {
            Err(e) => fail(
                e.to_string(),
                "set QONTAIN_SUBNET to a /16 such as 10.200.0.0/16",
            ),
            Ok(range) => match range.check_host_routes() {
                Ok(()) => ok(format!("agent subnet {range} is unused on this host")),
                Err(e) => fail(
                    e.to_string(),
                    "agents cannot start until QONTAIN_SUBNET names a free /16",
                ),
            },
        }
    }
    #[cfg(not(native_sandbox))]
    ok("agent subnet: not used by this build")
}

#[cfg(target_os = "linux")]
fn docker() -> Check {
    match std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
    {
        Ok(out) if out.status.success() => ok(format!(
            "docker daemon {}",
            String::from_utf8_lossy(&out.stdout).trim()
        )),
        _ => warn(
            "docker daemon not reachable",
            "isolation: container agents use the namespace sandbox instead; start docker to use \
             the docker backend",
        ),
    }
}

#[cfg(krun_any)]
fn guest_helper() -> Check {
    match qontain::runtime::microvm::guest_helper() {
        Ok(path) => ok(format!("guest helper {}", path.display())),
        Err(e) => {
            let fix = "install it next to qontain (install.sh does), or set QONTAIN_GUEST";
            if qontain::runtime::microvm::uses_vsock_network() {
                fail(format!("guest helper: {e}"), fix)
            } else {
                warn(
                    format!("guest helper: {e} (needed for vsock microVMs)"),
                    fix,
                )
            }
        }
    }
}

#[cfg(not(krun_any))]
fn guest_helper() -> Check {
    ok("guest helper: not used by this build")
}

fn state_dir() -> Check {
    match qontain::state::paths::qontain_dir() {
        Ok(dir) => match std::fs::create_dir_all(&dir) {
            Ok(()) => ok(format!("state directory {}", dir.display())),
            Err(e) => fail(
                format!("state directory {}: {e}", dir.display()),
                "make it writable, or point QONTAIN_HOME at a directory that is",
            ),
        },
        Err(e) => fail(
            format!("state directory: {e}"),
            "set QONTAIN_HOME to a directory you own",
        ),
    }
}

fn settings() -> Vec<Check> {
    let mut checks = Vec::new();
    if let Some(path) = std::env::var_os(qontain::network::broker::EXTRA_CA_ENV) {
        checks.push(
            match qontain::network::broker::load_ca_bundle(std::path::Path::new(&path)) {
                Ok(certs) => ok(format!(
                    "{}: {} certificates",
                    qontain::network::broker::EXTRA_CA_ENV,
                    certs.len()
                )),
                Err(e) => fail(
                    e.to_string(),
                    "fix or unset it; brokers refuse to start with it",
                ),
            },
        );
    }
    let allow = qontain::network::broker::destination::ALLOW_PRIVATE_ENV;
    if std::env::var_os(allow).is_some() {
        checks.push(
            match qontain::network::broker::destination::Destinations::from_env() {
                Ok(_) => ok(format!("{allow} parses")),
                Err(e) => fail(
                    e.to_string(),
                    "brokers ignore an invalid allowance, so agents reach no private address",
                ),
            },
        );
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_shows_fixes_and_counts() {
        let text = render(&[
            ok("cgroup v2"),
            warn("ip6tables is not installed", "install it"),
            fail("iptables is not installed", "install iptables"),
        ]);
        assert_eq!(
            text,
            "ok   cgroup v2\n\
             warn ip6tables is not installed\n     install it\n\
             FAIL iptables is not installed\n     install iptables\n\
             \n1 ok, 1 warnings, 1 failures\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_v1_and_disabled_user_namespaces_fail() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(cgroup_v2(dir.path()).status, Status::Fail);
        std::fs::write(dir.path().join("cgroup.controllers"), "cpu memory").unwrap();
        assert_eq!(cgroup_v2(dir.path()).status, Status::Ok);
        assert_eq!(user_namespaces(Some("0\n".into())).status, Status::Fail);
        assert_eq!(user_namespaces(Some("15000\n".into())).status, Status::Ok);
        assert_eq!(user_namespaces(Some("x".into())).status, Status::Warn);
    }

    #[test]
    fn every_check_that_is_not_ok_says_what_to_do() {
        for check in checks() {
            assert_eq!(check.fix.is_some(), check.status != Status::Ok, "{check:?}");
        }
    }
}
