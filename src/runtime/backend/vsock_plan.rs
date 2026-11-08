//! What a vsock-only microVM is given: its vsock ports, the guest helper's
//! arguments, its shared directories, the only paths the VMM may write
//! and, on Linux, the minimal root the confined VMM sees them in. Pure, so
//! it is tested on every build, not just where libkrun links.
//!
//! Paths given to the VMM are as the VMM sees them: host paths on macOS,
//! where it runs as the user, and paths in its minimal root on Linux,
//! where it runs in qontain-native's sandbox as an unprivileged uid of its
//! own (see [`VmmView`]). Paths the host itself uses (the sockets it
//! connects to) are always host paths.
#![cfg_attr(not(krun_any), allow(dead_code))]

use crate::spec::agent::PortMapping;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// Guest vsock port the broker is reached on, and where `qontain-guest`
/// serves it inside the guest.
pub const BROKER_VSOCK_PORT: u32 = 1024;
pub const BROKER_GUEST_URL: &str = "http://127.0.0.1:9118";
/// Published ports use consecutive guest vsock ports from here.
pub const PUBLISH_VSOCK_BASE: u32 = 2000;
/// Where the guest helper is placed inside the agent's root filesystem.
pub const GUEST_HELPER_PATH: &str = "/.qontain/qontain-guest";
/// In the confined VMM's minimal root: the guest's root filesystem, the
/// directory of its vsock sockets, and its volumes (`/vm/volumes/<n>`).
pub const VIEW_ROOT: &str = "/vm/root";
pub const VIEW_SOCKETS: &str = "/vm/sockets";
pub const VIEW_VOLUMES: &str = "/vm/volumes";

/// How the VMM sees the host's files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmmView {
    /// As they are on the host (macOS).
    #[cfg_attr(krun_sandbox, allow(dead_code))]
    Host,
    /// Through the minimal root the Linux sandbox builds from
    /// [`VsockPlan::binds`].
    #[cfg_attr(not(krun_sandbox), allow(dead_code))]
    Minimal,
}

/// virtio-fs shares directories only. Sharing a file's parent instead
/// would hand the agent everything beside it, so a file volume is refused.
pub fn check_shareable(host: &str, container: &str) -> anyhow::Result<()> {
    let meta = std::fs::metadata(host)
        .map_err(|e| anyhow::anyhow!("volume {container}: cannot read {host}: {e}"))?;
    if !meta.is_dir() {
        anyhow::bail!(
            "volume {container}: {host} is not a directory; this microVM shares only \
             directories with its guest. Put the file in a directory of its own and mount that"
        );
    }
    Ok(())
}

/// Address an agent's broker socket is attributed to. 0.0.0.0/8 is never a
/// real TCP source, so it cannot be confused with an agent on the IP path.
/// There are only 254² of them, so a start checks that no live agent
/// already has its address.
pub fn attribution_addr(agent: &str) -> SocketAddr {
    let hash = agent.bytes().fold(0xcbf29ce484222325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    let [a, b] = [(hash % 254) as u8 + 1, ((hash >> 8) % 254) as u8 + 1];
    SocketAddr::from((Ipv4Addr::new(0, 77, a, b), 0))
}

/// The directory of the agent's vsock sockets. On Linux it belongs to the
/// VMM's uid, which creates the published ports' sockets in it.
pub fn sockets_dir(run_dir: &Path) -> PathBuf {
    run_dir.join("vsock")
}

pub fn broker_socket(run_dir: &Path) -> PathBuf {
    socket_in(&sockets_dir(run_dir), BROKER_SOCKET)
}

/// The host socket a published port is relayed through, keyed by the
/// host port: two host ports may publish the same guest port.
pub fn published_socket(run_dir: &Path, host_port: u16) -> PathBuf {
    socket_in(&sockets_dir(run_dir), &published_name(host_port))
}

const BROKER_SOCKET: &str = "broker.sock";

fn published_name(host_port: u16) -> String {
    format!("port-{host_port}.sock")
}

fn socket_in(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockPort {
    pub port: u32,
    pub host_socket: PathBuf,
    pub host_connects: bool,
}

/// A host volume shared with the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    pub host: String,
    pub guest: String,
    pub read_only: bool,
}

/// A host directory placed in the VMM's minimal root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub host: PathBuf,
    pub at: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct VsockPlan {
    /// Vsock ports, with sockets as the VMM sees them.
    pub vsock: Vec<VsockPort>,
    pub helper_args: Vec<String>,
    /// (virtio-fs tag, directory as the VMM sees it) pairs the guest mounts.
    pub shares: Vec<(String, String)>,
    /// The guest's root filesystem as the VMM sees it.
    pub root: String,
    /// Paths the sandboxed VMM may write, as it sees them: on the host the
    /// agent's run directory (which holds its own root filesystem and
    /// sockets), in a minimal root the guest root and sockets; and the
    /// read-write volumes. Never a read-only volume, and never the image
    /// cache.
    pub writable: Vec<String>,
    /// (host port, host socket) pairs to publish on the host's loopback.
    pub forwards: Vec<(u16, PathBuf)>,
    /// For a minimal root: what to place in it besides the guest root (the
    /// sockets directory and the volumes), read-only volumes read-only.
    pub binds: Vec<Bind>,
}

/// Plan a VM whose own root filesystem is `root` (on the host), seen
/// through `view`.
pub fn plan(
    run_dir: &Path,
    root: &Path,
    brokered: bool,
    volumes: &[Volume],
    ports: &[PortMapping],
    entrypoint: &str,
    view: VmmView,
) -> VsockPlan {
    let host_sockets = sockets_dir(run_dir);
    let vmm_sockets = match view {
        VmmView::Host => host_sockets.clone(),
        VmmView::Minimal => PathBuf::from(VIEW_SOCKETS),
    };
    let mut plan = match view {
        VmmView::Host => VsockPlan {
            root: root.to_string_lossy().into_owned(),
            writable: vec![run_dir.to_string_lossy().into_owned()],
            ..Default::default()
        },
        VmmView::Minimal => VsockPlan {
            root: VIEW_ROOT.to_string(),
            writable: vec![VIEW_ROOT.to_string(), VIEW_SOCKETS.to_string()],
            binds: vec![Bind {
                host: host_sockets.clone(),
                at: vmm_sockets.clone(),
                read_only: false,
            }],
            ..Default::default()
        },
    };
    if brokered {
        plan.vsock.push(VsockPort {
            port: BROKER_VSOCK_PORT,
            host_socket: socket_in(&vmm_sockets, BROKER_SOCKET),
            host_connects: false,
        });
        plan.helper_args
            .extend(["--broker".to_string(), BROKER_VSOCK_PORT.to_string()]);
    }
    for (i, volume) in volumes.iter().enumerate() {
        let tag = format!("qontain{i}");
        let mode = if volume.read_only { ":ro" } else { "" };
        plan.helper_args.extend([
            "--mount".to_string(),
            format!("{tag}:{}{mode}", volume.guest),
        ]);
        let shared = match view {
            VmmView::Host => volume.host.clone(),
            VmmView::Minimal => {
                let at = Path::new(VIEW_VOLUMES).join(i.to_string());
                plan.binds.push(Bind {
                    host: PathBuf::from(&volume.host),
                    at: at.clone(),
                    read_only: volume.read_only,
                });
                at.to_string_lossy().into_owned()
            }
        };
        if !volume.read_only {
            plan.writable.push(shared.clone());
        }
        plan.shares.push((tag, shared));
    }
    for (i, mapping) in ports.iter().enumerate() {
        let port = PUBLISH_VSOCK_BASE + i as u32;
        let socket = published_socket(run_dir, mapping.host);
        plan.vsock.push(VsockPort {
            port,
            host_socket: socket_in(&vmm_sockets, &published_name(mapping.host)),
            host_connects: true,
        });
        plan.helper_args.extend([
            "--publish".to_string(),
            format!("{port}:{}", mapping.container),
        ]);
        plan.forwards.push((mapping.host, socket));
    }
    plan.helper_args
        .extend(["--exec".to_string(), entrypoint.to_string()]);
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_volumes_are_refused_and_directories_shared() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        std::fs::write(&file, "{}").unwrap();
        let check = |host: &Path| check_shareable(&host.display().to_string(), "/app/config.json");
        let err = check(&file).unwrap_err().to_string();
        assert!(err.contains("not a directory"), "{err}");
        check(dir.path()).unwrap();
        assert!(check(&dir.path().join("missing")).is_err());
    }

    fn volume(host: &str, guest: &str, read_only: bool) -> Volume {
        Volume {
            host: host.into(),
            guest: guest.into(),
            read_only,
        }
    }

    fn two_volumes() -> [Volume; 2] {
        [
            volume("/data/ro", "/ro", true),
            volume("/data/rw", "/rw", false),
        ]
    }

    #[test]
    fn read_only_volumes_are_never_writable_by_the_vmm() {
        let run = Path::new("/home/u/.qontain/run/w");
        let plan = plan(
            run,
            &run.join("rootfs"),
            true,
            &two_volumes(),
            &[],
            "agent.sh",
            VmmView::Host,
        );
        assert_eq!(plan.writable, ["/home/u/.qontain/run/w", "/data/rw"]);
        assert!(!plan.writable.iter().any(|w| w == "/data/ro"));
        // The guest still mounts both, the read-only one read-only.
        assert_eq!(plan.shares.len(), 2);
        assert!(plan.helper_args.contains(&"qontain0:/ro:ro".to_string()));
        assert!(plan.helper_args.contains(&"qontain1:/rw".to_string()));
        assert_eq!(plan.root, "/home/u/.qontain/run/w/rootfs");
        assert!(plan.binds.is_empty(), "the host view needs no binds");
    }

    #[test]
    fn a_minimal_view_binds_read_only_volumes_read_only_where_libkrun_shares_them() {
        let run = Path::new("/root/.qontain/run/w");
        let ports = [PortMapping::parse("8080:80").unwrap()];
        let plan = plan(
            run,
            &run.join("rootfs"),
            true,
            &two_volumes(),
            &ports,
            "agent.sh",
            VmmView::Minimal,
        );
        assert_eq!(plan.root, VIEW_ROOT);
        assert_eq!(
            plan.binds,
            [
                Bind {
                    host: run.join("vsock"),
                    at: VIEW_SOCKETS.into(),
                    read_only: false,
                },
                Bind {
                    host: "/data/ro".into(),
                    at: "/vm/volumes/0".into(),
                    read_only: true,
                },
                Bind {
                    host: "/data/rw".into(),
                    at: "/vm/volumes/1".into(),
                    read_only: false,
                },
            ]
        );
        // libkrun shares exactly the bound paths, so a read-only volume is
        // read-only on the host side whatever the guest does.
        assert_eq!(
            plan.shares,
            [
                ("qontain0".to_string(), "/vm/volumes/0".to_string()),
                ("qontain1".to_string(), "/vm/volumes/1".to_string()),
            ]
        );
        assert_eq!(plan.writable, [VIEW_ROOT, VIEW_SOCKETS, "/vm/volumes/1"]);
        // The VMM uses its own paths; the host connects to host paths.
        let sockets: Vec<&Path> = plan.vsock.iter().map(|p| p.host_socket.as_path()).collect();
        assert_eq!(
            sockets,
            [
                Path::new("/vm/sockets/broker.sock"),
                Path::new("/vm/sockets/port-8080.sock")
            ]
        );
        assert_eq!(plan.forwards, [(8080, run.join("vsock/port-8080.sock"))]);
        assert!(
            !plan
                .binds
                .iter()
                .any(|b| b.host.starts_with(run.join("rootfs")))
        );
    }

    #[test]
    fn two_host_ports_for_one_guest_port_get_their_own_sockets() {
        let run = Path::new("/r");
        let ports = [
            PortMapping::parse("8080:80").unwrap(),
            PortMapping::parse("8081:80").unwrap(),
        ];
        let plan = plan(
            run,
            Path::new("/r/rootfs"),
            false,
            &[],
            &ports,
            "a",
            VmmView::Host,
        );
        let sockets: Vec<&PathBuf> = plan.forwards.iter().map(|(_, s)| s).collect();
        assert_eq!(
            sockets,
            [
                &run.join("vsock/port-8080.sock"),
                &run.join("vsock/port-8081.sock")
            ]
        );
        assert_eq!(plan.vsock.len(), 2);
        assert!(
            plan.helper_args
                .ends_with(&["--exec".to_string(), "a".to_string()])
        );
    }

    #[test]
    fn the_broker_socket_is_in_the_sockets_dir() {
        let plan = plan(
            Path::new("/r"),
            Path::new("/r/rootfs"),
            true,
            &[],
            &[],
            "a",
            VmmView::Host,
        );
        assert_eq!(plan.vsock[0].host_socket, Path::new("/r/vsock/broker.sock"));
        assert_eq!(broker_socket(Path::new("/r")), plan.vsock[0].host_socket);
        assert!(!plan.vsock[0].host_connects);
    }

    #[test]
    fn attribution_addresses_are_stable_and_never_routable() {
        let a = attribution_addr("worker");
        assert_eq!(a, attribution_addr("worker"));
        assert_ne!(a, attribution_addr("worker-2"));
        let std::net::IpAddr::V4(ip) = a.ip() else {
            panic!("ipv4")
        };
        assert_eq!(&ip.octets()[..2], &[0, 77]);
        assert!(ip.octets()[2] > 0 && ip.octets()[3] > 0);
    }
}
