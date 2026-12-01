//! End-to-end sandbox properties. These need root (namespaces, cgroups,
//! iptables), so they skip otherwise; CI's privileged job and the e2e host
//! run them as root, where a skip is a failure:
//!
//!   sudo -E env PATH=$PATH QONTAIN_REQUIRE_PRIVILEGED_TESTS=1 \
//!     cargo test -p qontain-native --test sandbox_root -- --test-threads=1
//!
//! (The test target keeps the name CI runs it by; the file is named after
//! src/sandbox.rs, the code it exercises.)
//!
//! Each test builds a tiny rootfs from the host's own sh, cat, sleep and ls
//! (plus their shared libraries) and reads the results the workload writes
//! to a volume.

#![cfg(target_os = "linux")]

mod common;

use common::status_field;
use qontain_native::{
    NativeContainer, NativeContainerConfig, RootfsMode, SandboxOptions, SandboxStdio,
};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

fn privileged() -> bool {
    common::privileged(true)
}

/// A scratch directory tree: rootfs/ and out/ (the workload's volume).
struct Fixture {
    base: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!("qontain-root-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let fixture = Self { base };
        build_rootfs(&fixture.rootfs());
        std::fs::create_dir_all(fixture.out()).unwrap();
        // The workload's host uid is a sandbox uid, not the owner.
        for dir in [&fixture.base, &fixture.out()] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        fixture
    }

    fn rootfs(&self) -> PathBuf {
        self.base.join("rootfs")
    }

    fn out(&self) -> PathBuf {
        self.base.join("out")
    }

    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.out().join(file)).unwrap_or_default()
    }

    fn config(&self, name: &str, script: &str) -> NativeContainerConfig {
        NativeContainerConfig {
            name: name.into(),
            root_path: self.rootfs().display().to_string(),
            entrypoint: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            env: vec!["PATH=/bin".into()],
            workdir: "/".into(),
            memory_bytes: 128 * 1024 * 1024,
            cpu_millicores: 1000,
            pids_max: 64,
            ports: vec![],
            volumes: vec![(self.out().display().to_string(), "/out".into(), false)],
            allowed_outbound: vec![],
            broker_port: None,
            vmm: None,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// Copy each binary and the libraries `ldd` lists into `root`.
fn build_rootfs(root: &Path) {
    let mut files: Vec<PathBuf> = Vec::new();
    for name in ["sh", "cat", "sleep", "ls"] {
        let bin = ["/bin", "/usr/bin"]
            .iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|p| p.exists())
            .unwrap_or_else(|| panic!("{name} not found on the host"));
        let bin = std::fs::canonicalize(bin).unwrap();
        let ldd = Command::new("ldd").arg(&bin).output().unwrap();
        for token in String::from_utf8_lossy(&ldd.stdout).split_whitespace() {
            if token.starts_with('/') {
                files.push(PathBuf::from(token));
            }
        }
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::copy(&bin, root.join("bin").join(name)).unwrap();
    }
    for file in files {
        let target = root.join(file.strip_prefix("/").unwrap());
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::copy(&file, &target).unwrap();
    }
    for dir in ["etc", "proc", "dev", "tmp", "out"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    let scratch = root.join("scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::os::unix::fs::symlink("/tmp", root.join("evil")).unwrap();
}

#[test]
fn the_workload_has_no_groups_capabilities_terminal_or_host_identity() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("identity");
    let script = "cat /proc/self/status > /out/status; cat /proc/self/cgroup > /out/cgroup; \
                  cat /proc/self/stat > /out/stat; echo $$ > /out/pid; ls /dev > /out/dev; \
                  cat /proc/sys/net/ipv6/conf/all/disable_ipv6 > /out/ipv6 2>&1; \
                  echo written > /scratch/probe";
    let mut sandbox = NativeContainer::start(&fixture.config("root-identity", script)).unwrap();
    assert_eq!(sandbox.wait().unwrap(), 0);

    let status = fixture.read("status");
    assert_eq!(status_field(&status, "Uid"), "1000\t1000\t1000\t1000");
    assert_eq!(status_field(&status, "Gid"), "1000\t1000\t1000\t1000");
    assert_eq!(status_field(&status, "Groups"), "");
    for caps in ["CapEff", "CapPrm", "CapAmb", "CapInh"] {
        assert_eq!(status_field(&status, caps), "0000000000000000", "{caps}");
    }
    assert_eq!(status_field(&status, "NoNewPrivs"), "1");
    assert_eq!(status_field(&status, "Seccomp"), "2");

    // The cgroup namespace hides the host's cgroup path.
    assert_eq!(fixture.read("cgroup").trim(), "0::/");

    // A new session without a controlling terminal: no TIOCSTI target.
    let stat = fixture.read("stat");
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    assert_eq!(fields[4], "0", "tty_nr: {stat}");
    assert_eq!(fields[3], fixture.read("pid").trim(), "session: {stat}");
    assert!(
        !fixture.read("dev").lines().any(|l| l == "tty"),
        "/dev/tty exposed"
    );

    let ipv6 = fixture.read("ipv6");
    assert!(
        ipv6.trim() == "1" || ipv6.contains("No such file"),
        "IPv6 enabled: {ipv6}"
    );

    // Files the workload creates belong to its dedicated host uid.
    let owner = std::fs::metadata(fixture.out().join("status"))
        .unwrap()
        .uid();
    assert_eq!(owner, sandbox.workload_host_uid());
    assert!(owner >= qontain_native::namespace::ID_MAP_BASE);

    // Writes to the root land in the sandbox's layer, never in the image.
    assert!(
        !fixture.rootfs().join("scratch/probe").exists(),
        "the shared image was written"
    );
    let layer = sandbox.layer_dir().expect("overlay layer").to_path_buf();
    assert!(layer.join("upper/scratch/probe").exists());
    drop(sandbox);
    assert!(!layer.exists(), "managed layer not removed");
}

#[test]
fn a_read_only_root_rejects_writes() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("readonly");
    let options = SandboxOptions {
        rootfs: RootfsMode::ReadOnly,
        ..SandboxOptions::default()
    };
    let script = "(echo x > /scratch/probe) 2> /out/err; echo $? > /out/code; \
                  (echo ok > /tmp/t) 2> /out/tmp_err; echo $? > /out/tmp_code; \
                  echo tmp > /out/tmp";
    let mut sandbox =
        NativeContainer::start_with(&fixture.config("root-readonly", script), &options).unwrap();
    let status = sandbox.wait().unwrap();
    assert_eq!(
        fixture.read("tmp_code").trim(),
        "0",
        "/tmp must stay writable: {}",
        fixture.read("tmp_err")
    );
    assert_eq!(status, 0);
    assert_ne!(fixture.read("code").trim(), "0");
    assert!(
        fixture.read("err").contains("Read-only"),
        "{}",
        fixture.read("err")
    );
    assert_eq!(fixture.read("tmp").trim(), "tmp", "/tmp must stay writable");
    assert!(!fixture.rootfs().join("scratch/probe").exists());
}

/// A mount beneath a read-only volume's host directory is not brought into
/// the sandbox, where it would keep its own, writable, flags.
#[test]
fn a_mount_inside_a_read_only_volume_is_not_writable() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("nested");
    let volume = fixture.base.join("volume");
    let nested = volume.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "-o", "mode=1777,size=1m", "tmpfs"])
        .arg(&nested)
        .status()
        .unwrap();
    assert!(mounted.success());
    let mut config = fixture.config(
        "root-nested",
        "(echo x > /volume/nested/probe) 2> /out/err; echo $? > /out/code",
    );
    config
        .volumes
        .push((volume.display().to_string(), "/volume".into(), true));
    let result = NativeContainer::start(&config).and_then(|mut sandbox| sandbox.wait());
    let probe_written = nested.join("probe").exists();
    let _ = Command::new("umount").arg(&nested).status();
    assert_eq!(result.unwrap(), 0);
    assert_ne!(fixture.read("code").trim(), "0", "{}", fixture.read("err"));
    assert!(!probe_written, "wrote through a read-only volume");
}

/// As root, images live in `/root/.qontain/images`: directories the
/// workload's uid cannot search, and namespace root cannot either.
#[test]
fn an_image_under_a_directory_the_workload_cannot_search_still_runs() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("private");
    let private = fixture.base.join("private");
    std::fs::create_dir(&private).unwrap();
    std::fs::write(private.join("secret"), "x").unwrap();
    let rootfs = private.join("images/rootfs");
    std::fs::create_dir(private.join("images")).unwrap();
    std::fs::rename(fixture.rootfs(), &rootfs).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = fixture.config("root-private", "echo ok > /out/ok");
    config.root_path = rootfs.display().to_string();
    for rootfs_mode in [RootfsMode::default(), RootfsMode::ReadOnly] {
        let options = SandboxOptions {
            rootfs: rootfs_mode,
            ..SandboxOptions::default()
        };
        let _ = std::fs::remove_file(fixture.out().join("ok"));
        let mut sandbox = NativeContainer::start_with(&config, &options).unwrap();
        assert_eq!(sandbox.wait().unwrap(), 0);
        assert_eq!(fixture.read("ok").trim(), "ok");
    }
    // Nothing was changed on the host.
    let mode = std::fs::metadata(&private).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(private.join("secret").exists());
}

#[test]
fn a_volume_target_behind_an_image_symlink_is_refused() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("symlink");
    let mut config = fixture.config("root-symlink", "true");
    let marker = format!("qontain-symlink-escape-{}", std::process::id());
    config.volumes.push((
        fixture.out().display().to_string(),
        format!("/evil/{marker}"),
        true,
    ));
    let err = NativeContainer::start(&config)
        .err()
        .expect("started")
        .to_string();
    assert!(err.contains("mount point"), "{err}");
    assert!(
        !Path::new("/tmp").join(&marker).exists(),
        "followed the image symlink on the host"
    );
}

#[test]
fn stop_signals_reach_the_workload_and_its_status_comes_back() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("signal");
    let script = "trap 'exit 42' TERM; echo up > /out/up; while :; do sleep 0.1; done";
    let mut sandbox = NativeContainer::start(&fixture.config("root-signal", script)).unwrap();
    let started = (0..100).any(|_| {
        let up = fixture.read("up").contains("up");
        if !up {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        up
    });
    assert!(started, "the workload never started");
    // The supervisors run as container root and the workload as its own
    // uid, so forwarding needs CAP_KILL: without it the signal is lost.
    sandbox.signal_stop().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let code = loop {
        if let Some(code) = sandbox.try_wait().unwrap() {
            break code;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "SIGTERM never reached the workload"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(code, 42);
    // Reaped: signalling again must not reach a recycled pid.
    sandbox.kill().unwrap();
}

#[test]
fn a_workload_given_pipes_reads_and_writes_them_and_its_exit_closes_them() {
    use std::io::{BufRead, Read, Write};
    use std::os::fd::AsRawFd;
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("stdio");
    let (stdin_read, mut stdin_write) = std::io::pipe().unwrap();
    let (mut stdout_read, stdout_write) = std::io::pipe().unwrap();
    let (mut stderr_read, stderr_write) = std::io::pipe().unwrap();
    let options = SandboxOptions {
        stdio: Some(SandboxStdio {
            stdin: stdin_read.as_raw_fd(),
            stdout: stdout_write.as_raw_fd(),
            stderr: stderr_write.as_raw_fd(),
        }),
        ..Default::default()
    };
    let script = "read line; echo \"got $line\"; echo oops >&2";
    let mut sandbox =
        NativeContainer::start_with(&fixture.config("root-stdio", script), &options).unwrap();
    drop((stdin_read, stdout_write, stderr_write));
    stdin_write.write_all(b"ping\n").unwrap();
    let mut answer = String::new();
    std::io::BufReader::new(&mut stdout_read)
        .read_line(&mut answer)
        .unwrap();
    assert_eq!(answer, "got ping\n");
    let mut errors = String::new();
    stderr_read.read_to_string(&mut errors).unwrap();
    assert_eq!(errors, "oops\n");
    let mut rest = Vec::new();
    stdout_read.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty(), "stdout ends when the workload exits");
    assert_eq!(sandbox.wait().unwrap(), 0);
}

#[test]
fn the_firewall_lives_in_per_agent_chains_and_goes_with_the_sandbox() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("firewall");
    let mut config = fixture.config("root-firewall", "sleep 30");
    config.broker_port = Some(45999);
    let sandbox = NativeContainer::start(&config).unwrap();
    let listing = |table: &str| {
        String::from_utf8_lossy(
            &Command::new("iptables")
                .args(["-t", table, "-S"])
                .output()
                .unwrap()
                .stdout,
        )
        .into_owned()
    };
    let filter = listing("filter");
    let chains: Vec<&str> = filter
        .lines()
        .filter_map(|l| l.strip_prefix("-N QONTAIN-IN-"))
        .collect();
    assert!(!chains.is_empty(), "no per-agent INPUT chain:\n{filter}");
    let jump = filter
        .lines()
        .find(|l| l.starts_with("-A INPUT -i qvh-") && l.contains("-j QONTAIN-IN-"))
        .expect("INPUT jump");
    let first_input_rule = filter.lines().find(|l| l.starts_with("-A INPUT ")).unwrap();
    assert_eq!(
        first_input_rule, jump,
        "the jump must be the first INPUT rule"
    );

    // Every sandbox process runs as an id from the sandbox's own range.
    let procs = std::fs::read_to_string(sandbox.cgroup.path().join("cgroup.procs")).unwrap();
    let base = sandbox.id_map().host_id(0).unwrap();
    for pid in procs.lines() {
        let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
            continue;
        };
        let uid: u32 = status_field(&status, "Uid")
            .split('\t')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            uid >= base && uid < base + qontain_native::namespace::ID_MAP_SIZE,
            "pid {pid} uid {uid}"
        );
    }

    drop(sandbox);
    let filter = listing("filter");
    for chain in chains {
        assert!(!filter.contains(chain), "chain {chain} left behind");
    }
    assert!(!listing("nat").contains("45999"), "DNAT rule left behind");
}

#[test]
fn a_deleted_firewall_jump_comes_back_or_the_sandbox_stops() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("drift");
    let mut config = fixture.config("root-drift", "sleep 30");
    config.broker_port = Some(45998);
    let mut sandbox = NativeContainer::start(&config).unwrap();
    let input = || {
        String::from_utf8_lossy(
            &Command::new("iptables")
                .args(["-S", "INPUT"])
                .output()
                .unwrap()
                .stdout,
        )
        .into_owned()
    };
    let jump = input()
        .lines()
        .find(|l| l.starts_with("-A INPUT -i qvh-") && l.contains("-j QONTAIN-IN-"))
        .expect("INPUT jump")
        .to_string();
    let mut delete = vec!["-D".to_string()];
    delete.extend(jump.split_whitespace().skip(1).map(String::from));
    assert!(
        Command::new("iptables")
            .args(&delete)
            .status()
            .unwrap()
            .success()
    );
    assert!(!input().contains(&jump), "the jump was not deleted");

    let deadline = std::time::Instant::now() + qontain_native::network::FIREWALL_CHECK_INTERVAL * 5;
    loop {
        let rules = input();
        if rules.contains(&jump) {
            let first = rules.lines().find(|l| l.starts_with("-A INPUT "));
            assert_eq!(first, Some(jump.as_str()), "restored, but not first");
            break;
        }
        if sandbox.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the jump stayed deleted and the sandbox kept running"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
