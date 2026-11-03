use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Publishes an agent's declared ports on the host's loopback only: each
/// `127.0.0.1:host_port` connection is relayed to `agent_ip:container_port`.
/// Dropping it stops the listeners.
pub struct PortForwarder {
    tasks: Vec<JoinHandle<()>>,
}

impl PortForwarder {
    pub async fn start(agent_ip: IpAddr, ports: &[(u16, u16)]) -> Result<Self> {
        let mut forwarder = Self { tasks: Vec::new() };
        for &(host_port, container_port) in ports {
            let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port);
            let listener = TcpListener::bind(bind)
                .await
                .with_context(|| format!("cannot publish port {host_port} on 127.0.0.1"))?;
            let target = SocketAddr::new(agent_ip, container_port);
            forwarder
                .tasks
                .push(tokio::spawn(accept_loop(listener, target)));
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

async fn accept_loop(listener: TcpListener, target: SocketAddr) {
    loop {
        let Ok((mut inbound, _)) = listener.accept().await else {
            // e.g. out of file descriptors; don't spin.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        tokio::spawn(async move {
            match TcpStream::connect(target).await {
                Ok(mut outbound) => {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
                Err(e) => tracing::debug!(%target, error = %e, "port forward: agent not reachable"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
        let host_port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let forwarder =
            PortForwarder::start(IpAddr::V4(Ipv4Addr::LOCALHOST), &[(host_port, agent_port)])
                .await
                .unwrap();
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
