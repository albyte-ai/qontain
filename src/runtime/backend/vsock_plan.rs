//! What a vsock-only microVM is given: its vsock ports, the guest helper's
//! arguments, its shared directories and, for the macOS sandbox profile,
//! the only host paths the VMM may write. Pure, so it is tested on every
//! build, not just where libkrun links.
#![cfg_attr(not(krun_any), allow(dead_code))]

use crate::runtime::ports::PortMapping;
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

pub fn broker_socket(run_dir: &Path) -> PathBuf {
    run_dir.join("broker.sock")
}

/// The host socket a published port is relayed through, keyed by the
/// host port: two host ports may publish the same guest port.
pub fn published_socket(run_dir: &Path, host_port: u16) -> PathBuf {
    run_dir.join(format!("port-{host_port}.sock"))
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

#[derive(Debug, Clone, Default)]
pub struct VsockPlan {
    pub vsock: Vec<VsockPort>,
    pub helper_args: Vec<String>,
    /// (virtio-fs tag, host directory) pairs the guest mounts.
    pub shares: Vec<(String, String)>,
    /// Host paths the sandboxed VMM may write: the agent's run directory
    /// (which holds its own root filesystem and sockets) and its
    /// read-write volumes. Never a read-only volume, and never the image
    /// cache.
    pub writable: Vec<String>,
    /// (host port, socket) pairs to publish on the host's loopback.
    pub forwards: Vec<(u16, PathBuf)>,
}

pub fn plan(
    run_dir: &Path,
    brokered: bool,
    volumes: &[Volume],
    ports: &[PortMapping],
    entrypoint: &str,
) -> VsockPlan {
    let mut plan = VsockPlan {
        writable: vec![run_dir.to_string_lossy().into_owned()],
        ..Default::default()
    };
    if brokered {
        plan.vsock.push(VsockPort {
            port: BROKER_VSOCK_PORT,
            host_socket: broker_socket(run_dir),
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
        plan.shares.push((tag, volume.host.clone()));
        if !volume.read_only {
            plan.writable.push(volume.host.clone());
        }
    }
    for (i, mapping) in ports.iter().enumerate() {
        let port = PUBLISH_VSOCK_BASE + i as u32;
        let socket = published_socket(run_dir, mapping.host);
        plan.vsock.push(VsockPort {
            port,
            host_socket: socket.clone(),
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

    fn volume(host: &str, guest: &str, read_only: bool) -> Volume {
        Volume {
            host: host.into(),
            guest: guest.into(),
            read_only,
        }
    }

    #[test]
    fn read_only_volumes_are_never_writable_by_the_vmm() {
        let run = Path::new("/home/u/.qontain/run/w");
        let plan = plan(
            run,
            true,
            &[
                volume("/data/ro", "/ro", true),
                volume("/data/rw", "/rw", false),
            ],
            &[],
            "agent.sh",
        );
        assert_eq!(plan.writable, ["/home/u/.qontain/run/w", "/data/rw"]);
        assert!(!plan.writable.iter().any(|w| w == "/data/ro"));
        // The guest still mounts both, the read-only one read-only.
        assert_eq!(plan.shares.len(), 2);
        assert!(plan.helper_args.contains(&"qontain0:/ro:ro".to_string()));
        assert!(plan.helper_args.contains(&"qontain1:/rw".to_string()));
    }

    #[test]
    fn two_host_ports_for_one_guest_port_get_their_own_sockets() {
        let run = Path::new("/r");
        let ports = [
            PortMapping {
                host: 8080,
                container: 80,
            },
            PortMapping {
                host: 8081,
                container: 80,
            },
        ];
        let plan = plan(run, false, &[], &ports, "a");
        let sockets: Vec<&PathBuf> = plan.forwards.iter().map(|(_, s)| s).collect();
        assert_eq!(
            sockets,
            [&run.join("port-8080.sock"), &run.join("port-8081.sock")]
        );
        assert_eq!(plan.vsock.len(), 2);
        assert!(
            plan.helper_args
                .ends_with(&["--exec".to_string(), "a".to_string()])
        );
    }

    #[test]
    fn the_broker_socket_is_in_the_run_dir() {
        let plan = plan(Path::new("/r"), true, &[], &[], "a");
        assert_eq!(plan.vsock[0].host_socket, Path::new("/r/broker.sock"));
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
