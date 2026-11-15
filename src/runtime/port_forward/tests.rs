use super::*;
use rstest::rstest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ATTEMPTS: usize = 20;
const DEADLINE: Duration = Duration::from_secs(5);

/// Publish `target` on a free host port. A port found free can be taken
/// (e.g. as another test's outgoing port) before it is bound again, so
/// try a few.
async fn publish(target: Target) -> (u16, PortForwarder) {
    crate::runtime::testing::trace_everything();
    let mut last = None;
    for _ in 0..ATTEMPTS {
        let port = free_port().await;
        match PortForwarder::start_targets(&[(port, target.clone())]).await {
            Ok(forwarder) => return (port, forwarder),
            Err(e) => last = Some(e),
        }
    }
    panic!("no free port: {last:?}");
}

async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// An agent that answers each 4-byte message with it upper-cased.
async fn upper_casing_agent() -> SocketAddr {
    let agent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = agent.local_addr().unwrap();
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
    addr
}

async fn exchange(port: u16, message: &[u8; 4]) -> [u8; 4] {
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(message).await.unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).await.unwrap();
    reply
}

#[tokio::test]
async fn relays_loopback_connections_to_the_agent_until_dropped() {
    let agent = upper_casing_agent().await;
    let (host_port, forwarder) = publish(Target::Tcp(agent)).await;
    assert_eq!(&exchange(host_port, b"ping").await, b"PING");
    assert_eq!(
        &exchange(host_port, b"pong").await,
        b"PONG",
        "each connection"
    );

    drop(forwarder);
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while TcpStream::connect(("127.0.0.1", host_port)).await.is_ok() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "listener still open"
        );
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn ports_are_published_to_the_agents_address() {
    let agent = upper_casing_agent().await;
    for _ in 0..ATTEMPTS {
        let host_port = free_port().await;
        if let Ok(_forwarder) = PortForwarder::start(agent.ip(), &[(host_port, agent.port())]).await
        {
            assert_eq!(&exchange(host_port, b"abcd").await, b"ABCD");
            return;
        }
    }
    panic!("no free port");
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

#[rstest]
#[case::tcp(false)]
#[case::unix(true)]
#[tokio::test]
async fn a_connection_to_an_agent_that_is_not_listening_is_closed(#[case] unix: bool) {
    let dir = tempfile::tempdir().unwrap();
    let target = if unix {
        Target::Unix(dir.path().join("missing.sock"))
    } else {
        Target::Tcp(SocketAddr::from(([127, 0, 0, 1], free_port().await)))
    };
    let (host_port, _forwarder) = publish(target).await;
    let mut client = TcpStream::connect(("127.0.0.1", host_port)).await.unwrap();
    let mut buf = Vec::new();
    let read = tokio::time::timeout(DEADLINE, client.read_to_end(&mut buf))
        .await
        .expect("the connection was left open");
    assert!(read.is_err() || buf.is_empty(), "{buf:?}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_unix_target_is_connected_only_if_it_is_a_socket_itself() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("elsewhere.sock");
    let _listener = tokio::net::UnixListener::bind(&real).unwrap();
    let link = dir.path().join("port-1.sock");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(connect_unix(&link).await.is_err(), "followed a symlink");
    let file = dir.path().join("plain");
    std::fs::write(&file, "").unwrap();
    let err = connect_unix(&file).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("is not a socket"), "{err}");
    connect_unix(&real).await.unwrap();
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
