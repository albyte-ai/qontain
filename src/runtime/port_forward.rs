//! Publishing an agent's ports on the host's loopback.

use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::task::JoinHandle;

/// How long a listener whose accept failed (e.g. out of file descriptors)
/// waits before accepting again, rather than spinning.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// Publishes an agent's declared ports on the host's loopback only: each
/// `127.0.0.1:host_port` connection is relayed to the agent. Dropping it
/// stops the listeners.
pub struct PortForwarder {
    tasks: Vec<JoinHandle<()>>,
}

/// Where a published port's connections go.
#[derive(Clone, Debug)]
pub enum Target {
    Tcp(SocketAddr),
    /// A Unix socket, e.g. the host end of a microVM's vsock port. It may
    /// live in a directory the agent's VMM owns, so the path is never
    /// followed through a symlink (see [`connect_unix`]).
    Unix(PathBuf),
}

impl PortForwarder {
    /// Relay `127.0.0.1:host_port` to `agent_ip:container_port`.
    pub async fn start(agent_ip: IpAddr, ports: &[(u16, u16)]) -> Result<Self> {
        let targets: Vec<(u16, Target)> = ports
            .iter()
            .map(|&(host, container)| (host, Target::Tcp(SocketAddr::new(agent_ip, container))))
            .collect();
        Self::start_targets(&targets).await
    }

    pub async fn start_targets(ports: &[(u16, Target)]) -> Result<Self> {
        let mut forwarder = Self { tasks: Vec::new() };
        for (host_port, target) in ports {
            let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *host_port);
            let listener = TcpListener::bind(bind)
                .await
                .with_context(|| format!("cannot publish port {host_port} on 127.0.0.1"))?;
            forwarder
                .tasks
                .push(tokio::spawn(accept_loop(listener, target.clone())));
        }
        Ok(forwarder)
    }
}

impl Drop for PortForwarder {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn accept_loop(listener: TcpListener, target: Target) {
    loop {
        let Ok((inbound, _)) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_RETRY).await;
            continue;
        };
        tokio::spawn(relay(inbound, target.clone()));
    }
}

/// Copy one connection to and from the agent until either side closes.
async fn relay(mut inbound: TcpStream, target: Target) {
    let relayed = match &target {
        Target::Tcp(addr) => match TcpStream::connect(addr).await {
            Ok(mut out) => tokio::io::copy_bidirectional(&mut inbound, &mut out).await,
            Err(e) => Err(e),
        },
        Target::Unix(path) => match connect_unix(path).await {
            Ok(mut out) => tokio::io::copy_bidirectional(&mut inbound, &mut out).await,
            Err(e) => Err(e),
        },
    };
    if let Err(e) = relayed {
        tracing::debug!(?target, error = %e, "port forward: agent not reachable");
    }
}

/// Connect to the socket at `path` itself. On Linux a vsock VMM, which
/// runs as its own uid, owns the directory its sockets are in: it could
/// replace one with a symlink to any socket on the host (a container
/// daemon's, say), and qontain, as root, would relay a published port to
/// it. So the path is opened without following a final symlink, checked to
/// be a socket, and connected to through /proc/self/fd, which reaches that
/// very inode.
#[cfg(target_os = "linux")]
async fn connect_unix(path: &std::path::Path) -> std::io::Result<UnixStream> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    let socket = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    if !socket.metadata()?.file_type().is_socket() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a socket", path.display()),
        ));
    }
    let stream = UnixStream::connect(format!("/proc/self/fd/{}", socket.as_raw_fd())).await;
    drop(socket);
    stream
}

/// macOS: the VMM runs as the user who owns the directory anyway.
#[cfg(not(target_os = "linux"))]
async fn connect_unix(path: &std::path::Path) -> std::io::Result<UnixStream> {
    UnixStream::connect(path).await
}

#[cfg(test)]
mod tests;
