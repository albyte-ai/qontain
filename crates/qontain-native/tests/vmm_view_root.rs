//! The confinement of a vsock-only VMM: no network, a minimal root, a
//! dedicated unprivileged host uid. The VMM here is the host's sh, run the
//! way qontain runs `qontain __krun-exec`, so the checks need no KVM.
//!
//! The root-gated tests need root and cgroup v2; CI's privileged job and the
//! e2e host run them as root, where a skip is a failure:
//!
//!   sudo -E env PATH=$PATH QONTAIN_REQUIRE_PRIVILEGED_TESTS=1 \
//!     cargo test -p qontain-native --test vmm_view_root -- --test-threads=1

#![cfg(target_os = "linux")]

use qontain_native::{
    NativeContainer, NativeContainerConfig, RootfsMode, SandboxNetwork, SandboxOptions, ViewBind,
    VmmLaunch, VmmView,
};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn privileged() -> bool {
    let ok =
        unsafe { libc::geteuid() } == 0 && Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    if !ok {
        qontain_native::skip_privileged_test("needs root and cgroup v2");
    }
    ok
}

/// root/ (the guest root), out/ (results, read-write), ro/ (a read-only
/// volume), sockets/ (handed to the VMM) and a secret beside them.
struct Fixture {
    base: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!("qontain-view-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let fixture = Self { base };
        for dir in ["root", "out", "ro", "sockets"] {
            let path = fixture.path(dir);
            std::fs::create_dir_all(&path).unwrap();
            // Writable by any uid, so only the mount can refuse a write.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        std::fs::set_permissions(
            fixture.path("sockets"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::write(fixture.path("secret"), "host secret").unwrap();
        std::fs::write(fixture.path("ro/data"), "volume data").unwrap();
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.base.join(name)
    }

    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.path("out").join(file)).unwrap_or_default()
    }

    fn config(&self, name: &str, script: &str) -> NativeContainerConfig {
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        NativeContainerConfig {
            name: name.into(),
            root_path: self.path("root").display().to_string(),
            entrypoint: String::new(),
            args: vec![],
            env: vec![],
            workdir: "/".into(),
            memory_bytes: 128 * 1024 * 1024,
            cpu_millicores: 1000,
            pids_max: 64,
            ports: vec![],
            volumes: vec![],
            allowed_outbound: vec![],
            broker_port: None,
            vmm: Some(VmmLaunch {
                program: sh.display().to_string(),
                args: vec!["-c".into(), script.into()],
                env: vec![
                    "PATH=/usr/bin:/bin:/usr/sbin:/sbin".into(),
                    format!("SECRET={}", self.path("secret").display()),
                ],
            }),
        }
    }

    fn options(&self) -> SandboxOptions {
        SandboxOptions {
            network: SandboxNetwork::None,
            rootfs: RootfsMode::Private,
            vmm_view: VmmView::Minimal {
                root_at: "/vm/root".into(),
                binds: vec![
                    ViewBind {
                        host: self.path("out"),
                        at: "/vm/out".into(),
                        read_only: false,
                    },
                    ViewBind {
                        host: self.path("ro"),
                        at: "/vm/ro".into(),
                        read_only: true,
                    },
                    ViewBind {
                        host: self.path("sockets"),
                        at: "/vm/sockets".into(),
                        read_only: false,
                    },
                ],
            },
            vmm_owned: vec![self.path("sockets")],
            ..SandboxOptions::default()
        }
    }

    fn wait_for(&self, file: &str) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if self.path("out").join(file).exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn status_field<'a>(status: &'a str, key: &str) -> &'a str {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .map(str::trim)
        .unwrap_or_else(|| panic!("{key} missing from:\n{status}"))
}

fn host_interfaces() -> Vec<String> {
    std::fs::read_dir("/sys/class/net")
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect()
}

const PROBE: &str = r#"
o=/vm/out
cat /proc/self/status > $o/status
ls -a / > $o/root_ls; ls -a /etc > $o/etc_ls; ls -a /dev > $o/dev_ls
for p in /home /root /tmp /var /run /etc/passwd /etc/shadow /sys "$SECRET"; do
  if [ -e "$p" ]; then echo "$p" >> $o/visible; fi
done
cat /vm/ro/data > $o/ro_read
(echo x > /vm/ro/probe) 2> $o/ro_err; echo $? > $o/ro_code
(echo x > /vm/root/probe) 2> $o/root_err; echo $? > $o/root_code
(echo x > /probe) 2> $o/view_err; echo $? > $o/view_code
(echo x > /vm/sockets/owned) 2> $o/owned_err; echo $? > $o/owned_code
# A nested user namespace has every capability over its own copy of the
# mounts, and still cannot make a locked read-only bind writable.
(unshare -Urm sh -c 'mount -o remount,bind,rw /vm/ro && echo x > /vm/ro/remounted') \
  > $o/remount 2>&1; echo $? > $o/remount_code
cat /proc/net/dev > $o/netdev
echo ready > $o/ready
while [ ! -e $o/release ]; do sleep 0.05; done
"#;

#[test]
fn the_vmm_sees_only_its_view_as_an_unprivileged_host_uid_without_a_network() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("confined");
    let before = host_interfaces();
    let config = fixture.config("vmm-view-confined", PROBE);
    let mut sandbox = NativeContainer::start_with(&config, &fixture.options()).unwrap();
    assert!(fixture.wait_for("ready"), "the VMM never got ready");

    // Every process of the sandbox runs as a host uid of its own range,
    // never root, in a user namespace other than the host's: whatever
    // capabilities init holds are over that namespace only.
    let base = sandbox.id_map().host_id(0).unwrap();
    assert!(base >= qontain_native::namespace::ID_MAP_BASE);
    let host_userns = std::fs::read_link("/proc/self/ns/user").unwrap();
    let procs = std::fs::read_to_string(sandbox.cgroup.path().join("cgroup.procs")).unwrap();
    let mut seen = 0;
    for pid in procs.lines() {
        let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
            continue;
        };
        for key in ["Uid", "Gid"] {
            for id in status_field(&status, key).split('\t') {
                let id: u32 = id.parse().unwrap();
                assert!(
                    id >= base && id < base + qontain_native::namespace::ID_MAP_SIZE,
                    "pid {pid} {key} {id}"
                );
            }
        }
        let userns = std::fs::read_link(format!("/proc/{pid}/ns/user")).unwrap();
        assert_ne!(
            userns, host_userns,
            "pid {pid} is in the host user namespace"
        );
        seen += 1;
    }
    assert!(seen >= 3, "expected child1, init and the VMM: {procs}");
    // The VMM itself holds no capability even in its own namespace.
    let status = fixture.read("status");
    assert_eq!(status_field(&status, "Uid"), "1000\t1000\t1000\t1000");
    for caps in ["CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd"] {
        assert_eq!(status_field(&status, caps), "0000000000000000", "{caps}");
    }
    let owner = std::fs::metadata(fixture.path("out/status")).unwrap().uid();
    assert_eq!(owner, sandbox.workload_host_uid());
    assert_ne!(owner, 0);

    // No veth, and only loopback in its network namespace.
    assert!(sandbox.container_ip().is_empty());
    let added: Vec<String> = host_interfaces()
        .into_iter()
        .filter(|i| !before.contains(i))
        .collect();
    assert!(added.is_empty(), "host interfaces appeared: {added:?}");
    let netdev = fixture.read("netdev");
    let interfaces: Vec<&str> = netdev
        .lines()
        .skip(2)
        .filter_map(|l| l.split(':').next())
        .map(str::trim)
        .collect();
    assert_eq!(interfaces, ["lo"], "{netdev}");

    // Nothing of the host's tree outside the view.
    assert_eq!(fixture.read("visible"), "", "host paths visible to the VMM");
    let program = std::fs::canonicalize("/bin/sh").unwrap();
    let program_top = program.components().nth(1).unwrap();
    let program_top = program_top.as_os_str().to_str().unwrap();
    for entry in fixture.read("root_ls").lines() {
        assert!(
            [".", "..", "dev", "etc", "proc", "usr", "vm"].contains(&entry)
                || entry.starts_with("lib")
                || entry == program_top,
            "unexpected /{entry} in the VMM's root"
        );
    }
    for entry in fixture.read("etc_ls").lines() {
        assert!(
            [".", "..", "ld.so.cache", "ld.so.conf", "ld.so.conf.d"].contains(&entry),
            "unexpected /etc/{entry}"
        );
    }
    for entry in fixture.read("dev_ls").lines() {
        assert!(
            [".", "..", "kvm", "null", "zero", "random", "urandom"].contains(&entry),
            "unexpected /dev/{entry}"
        );
    }

    // A read-only volume is readable and refuses writes at the mount, even
    // though its directory is world-writable, and even after a nested user
    // namespace tries to remount it.
    assert_eq!(fixture.read("ro_read"), "volume data");
    assert_ne!(fixture.read("ro_code").trim(), "0");
    assert!(
        fixture.read("ro_err").contains("Read-only"),
        "{}",
        fixture.read("ro_err")
    );
    assert!(!fixture.path("ro/probe").exists());
    assert_ne!(
        fixture.read("remount_code").trim(),
        "0",
        "{}",
        fixture.read("remount")
    );
    assert!(
        !fixture.path("ro/remounted").exists(),
        "a read-only volume was remounted writable: {}",
        fixture.read("remount")
    );

    // The guest root and the handed-over socket directory are writable; the
    // view itself is not.
    assert_eq!(
        fixture.read("root_code").trim(),
        "0",
        "{}",
        fixture.read("root_err")
    );
    assert_eq!(
        std::fs::metadata(fixture.path("root/probe")).unwrap().uid(),
        sandbox.workload_host_uid()
    );
    assert_eq!(
        fixture.read("owned_code").trim(),
        "0",
        "{}",
        fixture.read("owned_err")
    );
    assert_eq!(
        std::fs::metadata(fixture.path("sockets")).unwrap().uid(),
        sandbox.workload_host_uid()
    );
    assert_ne!(fixture.read("view_code").trim(), "0");

    std::fs::write(fixture.path("out/release"), "").unwrap();
    assert_eq!(sandbox.wait().unwrap(), 0);
    drop(sandbox);
    assert!(
        !Path::new(qontain_native::view::VIEW_STAGING_ROOT)
            .join("vmm-view-confined")
            .exists(),
        "staging directory left behind"
    );
}

#[test]
fn two_sandboxes_without_a_network_get_distinct_uid_ranges() {
    if !privileged() {
        return;
    }
    let fixture = Fixture::new("ranges");
    let script =
        "echo ready > /vm/out/ready-$$; while [ ! -e /vm/out/release ]; do sleep 0.05; done";
    let a = NativeContainer::start_with(&fixture.config("vmm-view-a", script), &fixture.options())
        .unwrap();
    let b = NativeContainer::start_with(&fixture.config("vmm-view-b", script), &fixture.options())
        .unwrap();
    assert_ne!(a.id_map(), b.id_map());
    assert_ne!(a.workload_host_uid(), b.workload_host_uid());
    std::fs::write(fixture.path("out/release"), "").unwrap();
}

/// Refused before anything on the host changes, so unprivileged.
#[test]
fn a_sandbox_without_a_network_refuses_network_settings() {
    let fixture = Fixture::new("refused");
    let start = |config: &NativeContainerConfig, options: &SandboxOptions| {
        NativeContainer::start_with(config, options)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| panic!("{} started", config.name))
    };
    let options = fixture.options();
    let mut ports = fixture.config("vmm-view-ports", "true");
    ports.ports = vec![(8080, 80)];
    assert!(start(&ports, &options).contains("without a network"));
    let mut broker = fixture.config("vmm-view-broker", "true");
    broker.broker_port = Some(1);
    assert!(start(&broker, &options).contains("without a network"));

    let mut agent = fixture.config("vmm-view-agent", "true");
    agent.vmm = None;
    assert!(start(&agent, &options).contains("only for a VMM"));

    let mut relative = fixture.config("vmm-view-rel", "true");
    relative.vmm.as_mut().unwrap().program = "sh".into();
    assert!(start(&relative, &options).contains("absolute"));

    let mut overlapping = fixture.options();
    if let VmmView::Minimal { binds, .. } = &mut overlapping.vmm_view {
        binds.push(ViewBind {
            host: fixture.path("ro"),
            at: "/vm/root/inside".into(),
            read_only: true,
        });
    }
    assert!(start(&fixture.config("vmm-view-overlap", "true"), &overlapping).contains("overlap"));
}
