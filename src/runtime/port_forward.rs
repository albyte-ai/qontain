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
    /// A Unix socket, e.g. the host end of a microVM's vsock port.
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
                Target::Unix(path) => match UnixStream::connect(path).await {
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
