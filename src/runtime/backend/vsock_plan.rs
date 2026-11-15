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

/// In the agent's run directory: its vsock sockets, the broker's among
/// them.
const SOCKETS_DIR: &str = "vsock";
const BROKER_SOCKET: &str = "broker.sock";

/// virtio-fs tags are this plus the volume's index.
const SHARE_TAG_PREFIX: &str = "qontain";

/// `qontain-guest` arguments: relay the broker from a vsock port, mount a
/// share, relay a published port, and run the agent.
const HELPER_BROKER: &str = "--broker";
const HELPER_MOUNT: &str = "--mount";
const HELPER_PUBLISH: &str = "--publish";
const HELPER_EXEC: &str = "--exec";
const READ_ONLY_SUFFIX: &str = ":ro";

/// Attribution addresses are in 0.77.0.0/16, both last octets 1 to 254.
const ATTRIBUTION_PREFIX: [u8; 2] = [0, 77];
const ATTRIBUTION_OCTET_VALUES: u64 = 254;
/// 64-bit FNV-1a, a stable hash of the agent's name.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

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
    let hash = agent.bytes().fold(FNV_OFFSET_BASIS, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(FNV_PRIME)
    });
    let octet = |bits: u64| (bits % ATTRIBUTION_OCTET_VALUES) as u8 + 1;
    let [a, b] = ATTRIBUTION_PREFIX;
    SocketAddr::from((Ipv4Addr::new(a, b, octet(hash), octet(hash >> 8)), 0))
}

/// The directory of the agent's vsock sockets. On Linux it belongs to the
/// VMM's uid, which creates the published ports' sockets in it.
pub fn sockets_dir(run_dir: &Path) -> PathBuf {
    run_dir.join(SOCKETS_DIR)
}

pub fn broker_socket(run_dir: &Path) -> PathBuf {
    sockets_dir(run_dir).join(BROKER_SOCKET)
}

/// The host socket a published port is relayed through, keyed by the
/// host port: two host ports may publish the same guest port.
pub fn published_socket(run_dir: &Path, host_port: u16) -> PathBuf {
    sockets_dir(run_dir).join(published_name(host_port))
}

fn published_name(host_port: u16) -> String {
    format!("port-{host_port}.sock")
}

/// A vsock port and the Unix socket on the host side of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockPort {
    pub port: u32,
    pub host_socket: PathBuf,
    /// The host connects (a published port) rather than listens (the
    /// broker).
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

/// Everything a vsock VM is started with; see [`plan`].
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
    let mut plan = base_plan(run_dir, root, view);
    let vmm_sockets = match view {
        VmmView::Host => sockets_dir(run_dir),
        VmmView::Minimal => PathBuf::from(VIEW_SOCKETS),
    };
    if brokered {
        plan.vsock.push(VsockPort {
            port: BROKER_VSOCK_PORT,
            host_socket: vmm_sockets.join(BROKER_SOCKET),
            host_connects: false,
        });
        plan.helper_args
            .extend([HELPER_BROKER.to_string(), BROKER_VSOCK_PORT.to_string()]);
    }
    for (i, volume) in volumes.iter().enumerate() {
        plan.share(i, volume, view);
    }
    for (i, mapping) in ports.iter().enumerate() {
        let port = PUBLISH_VSOCK_BASE + i as u32;
        plan.vsock.push(VsockPort {
            port,
            host_socket: vmm_sockets.join(published_name(mapping.host)),
            host_connects: true,
        });
        plan.helper_args.extend([
            HELPER_PUBLISH.to_string(),
            format!("{port}:{}", mapping.container),
        ]);
        plan.forwards
            .push((mapping.host, published_socket(run_dir, mapping.host)));
    }
    plan.helper_args
        .extend([HELPER_EXEC.to_string(), entrypoint.to_string()]);
    plan
}

/// The root and what the VMM may write before any volume: on the host its
/// run directory; in a minimal root the guest root and the sockets, which
/// are bound in.
fn base_plan(run_dir: &Path, root: &Path, view: VmmView) -> VsockPlan {
    match view {
        VmmView::Host => VsockPlan {
            root: root.to_string_lossy().into_owned(),
            writable: vec![run_dir.to_string_lossy().into_owned()],
            ..Default::default()
        },
        VmmView::Minimal => VsockPlan {
            root: VIEW_ROOT.to_string(),
            writable: vec![VIEW_ROOT.to_string(), VIEW_SOCKETS.to_string()],
            binds: vec![Bind {
                host: sockets_dir(run_dir),
                at: PathBuf::from(VIEW_SOCKETS),
                read_only: false,
            }],
            ..Default::default()
        },
    }
}

impl VsockPlan {
    /// Share volume `index` with the guest, writable by the VMM only if
    /// the volume is.
    fn share(&mut self, index: usize, volume: &Volume, view: VmmView) {
        let tag = format!("{SHARE_TAG_PREFIX}{index}");
        let mode = if volume.read_only {
            READ_ONLY_SUFFIX
        } else {
            ""
        };
        self.helper_args.extend([
            HELPER_MOUNT.to_string(),
            format!("{tag}:{}{mode}", volume.guest),
        ]);
        let shared = match view {
            VmmView::Host => volume.host.clone(),
            VmmView::Minimal => {
                let at = Path::new(VIEW_VOLUMES).join(index.to_string());
                self.binds.push(Bind {
                    host: PathBuf::from(&volume.host),
                    at: at.clone(),
                    read_only: volume.read_only,
                });
                at.to_string_lossy().into_owned()
            }
        };
        if !volume.read_only {
            self.writable.push(shared.clone());
        }
        self.shares.push((tag, shared));
    }
}

#[cfg(test)]
mod tests;
