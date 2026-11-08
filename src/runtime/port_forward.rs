use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::task::JoinHandle;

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
        let Ok((mut inbound, _)) = listener.accept().await else {
            // e.g. out of file descriptors; don't spin.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        let target = target.clone();
        tokio::spawn(async move {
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
        });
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
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Publish `target` on a free host port. A port found free can be taken
    /// (e.g. as another test's outgoing port) before it is bound again, so
    /// try a few.
    async fn publish(target: Target) -> (u16, PortForwarder) {
        let mut last = None;
        for _ in 0..20 {
            let port = TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            match PortForwarder::start_targets(&[(port, target.clone())]).await {
                Ok(forwarder) => return (port, forwarder),
                Err(e) => last = Some(e),
            }
        }
        panic!("no free port: {:?}", last);
    }

    #[tokio::test]
    async fn relays_loopback_connections_to_the_agent_until_dropped() {
        let agent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let agent_port = agent.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = agent.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    s.read_exact(&mut buf).await.unwrap();
                    s.write_all(&buf.map(|b| b.to_ascii_uppercase()))
                        .await
                        .unwrap();
                });
            }
        });
        let (host_port, forwarder) = publish(Target::Tcp(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            agent_port,
        )))
        .await;
        let mut client = TcpStream::connect(("127.0.0.1", host_port)).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"PING");

        drop(forwarder);
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            TcpStream::connect(("127.0.0.1", host_port)).await.is_err(),
            "listener closed"
        );
    }

    #[tokio::test]
    async fn relays_to_a_unix_socket_target() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let agent = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = agent.accept().await.unwrap();
            s.write_all(b"pong").await.unwrap();
        });
        let (host_port, _forwarder) = publish(Target::Unix(socket)).await;
        let mut client = TcpStream::connect(("127.0.0.1", host_port)).await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_symlinked_unix_target_is_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("elsewhere.sock");
        let _listener = tokio::net::UnixListener::bind(&real).unwrap();
        let link = dir.path().join("port-1.sock");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(super::connect_unix(&link).await.is_err());
        let file = dir.path().join("plain");
        std::fs::write(&file, "").unwrap();
        assert!(super::connect_unix(&file).await.is_err());
        super::connect_unix(&real).await.unwrap();
    }

    #[tokio::test]
    async fn a_taken_host_port_is_a_clear_error() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = taken.local_addr().unwrap().port();
        let err = PortForwarder::start(IpAddr::V4(Ipv4Addr::LOCALHOST), &[(port, 80)])
            .await
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .contains(&format!("cannot publish port {port}")),
            "{err}"
        );
    }
}
