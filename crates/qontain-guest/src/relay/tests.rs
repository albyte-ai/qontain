use super::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::mpsc;
use std::time::Instant;

const DEADLINE: Duration = Duration::from_secs(10);

fn loopback_listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// A connected TCP pair on 127.0.0.1.
fn tcp_pair() -> (TcpStream, TcpStream) {
    let (listener, port) = loopback_listener();
    let client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    (client, listener.accept().unwrap().0)
}

fn read_all(mut stream: impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    out
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < DEADLINE, "timed out waiting for {what}");
        std::thread::yield_now();
    }
}

#[test]
fn relays_refuse_connections_beyond_the_cap() {
    let limit = ConnectionLimit::new(2);
    let a = limit.try_acquire().unwrap();
    let _b = limit.try_acquire().unwrap();
    assert!(limit.try_acquire().is_none());
    drop(a);
    assert!(limit.try_acquire().is_some());
}

#[test]
fn a_relay_copies_both_ways_and_passes_on_each_close() {
    let (mut tcp_client, tcp_server) = tcp_pair();
    let (mut vsock_host, vsock_guest) = UnixStream::pair().unwrap();
    let relayed = std::thread::spawn(move || relay(tcp_server, vsock_guest));
    tcp_client.write_all(b"request").unwrap();
    tcp_client.shutdown(Shutdown::Write).unwrap();
    let mut request = [0u8; 7];
    vsock_host.read_exact(&mut request).unwrap();
    assert_eq!(&request, b"request");
    vsock_host.write_all(b"reply").unwrap();
    vsock_host.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut tcp_client), b"reply");
    assert_eq!(
        read_all(&mut vsock_host),
        b"",
        "the TCP side's close reached vsock"
    );
    relayed.join().unwrap();
}

#[test]
fn the_accept_loop_retries_after_a_failed_accept() {
    let (tx, rx) = mpsc::channel();
    let mut attempts = 0;
    std::thread::spawn(move || {
        accept_loop(
            move || {
                attempts += 1;
                match attempts {
                    1 => Err(io::Error::other("out of descriptors")),
                    2 => Ok(attempts),
                    _ => loop {
                        std::thread::park();
                    },
                }
            },
            move |connection| tx.send(connection).unwrap(),
        )
    });
    assert_eq!(rx.recv_timeout(DEADLINE).unwrap(), 2);
}

#[test]
fn the_accept_loop_closes_connections_over_the_cap() {
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = std::sync::Mutex::new(release_rx);
    let handled = Arc::new(AtomicUsize::new(0));
    let (listener, port) = loopback_listener();
    let counter = handled.clone();
    std::thread::spawn(move || {
        accept_loop(
            || listener.accept().map(|(stream, _)| stream),
            move |_stream: TcpStream| {
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = release_rx.lock().unwrap().recv();
            },
        )
    });
    let held: Vec<TcpStream> = (0..MAX_RELAY_CONNECTIONS)
        .map(|_| TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap())
        .collect();
    wait_until("every slot to fill", || {
        handled.load(Ordering::SeqCst) == MAX_RELAY_CONNECTIONS
    });
    let refused = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    assert_eq!(
        read_all(refused),
        b"",
        "the connection over the cap is closed"
    );
    assert_eq!(handled.load(Ordering::SeqCst), MAX_RELAY_CONNECTIONS);
    drop(release_tx);
    drop(held);
}

#[test]
fn accepted_unix_connections_are_relayed_to_the_published_port() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vsock");
    let unix = UnixListener::bind(&path).unwrap();
    let listener = UnixStream::from(OwnedFd::from(unix));
    let (agent, port) = loopback_listener();
    std::thread::spawn(move || accept_loop(|| accept(&listener), to_published_port(port)));

    let mut host = UnixStream::connect(&path).unwrap();
    host.write_all(b"ping").unwrap();
    host.shutdown(Shutdown::Write).unwrap();
    let (mut served, _) = agent.accept().unwrap();
    assert_eq!(read_all(&mut served), b"ping");
    served.write_all(b"pong").unwrap();
    drop(served);
    assert_eq!(read_all(&mut host), b"pong");
}

#[test]
fn a_host_connection_to_a_port_nothing_listens_on_is_closed() {
    let (listener, port) = loopback_listener();
    drop(listener);
    let (host, guest) = UnixStream::pair().unwrap();
    to_published_port(port)(guest);
    assert_eq!(read_all(host), b"");
}

#[test]
fn a_guest_connection_is_closed_when_the_broker_is_unreachable() {
    let (client, server) = tcp_pair();
    to_broker(1)(server);
    assert_eq!(read_all(client), b"");
}

#[test]
fn accepting_on_a_socket_that_does_not_listen_is_an_error() {
    let (socket, _peer) = UnixStream::pair().unwrap();
    assert!(accept(&socket).is_err());
}

#[test]
fn vsock_addresses_name_the_family_cid_and_port() {
    let addr = vsock_addr(libc::VMADDR_CID_HOST, 1024);
    assert_eq!(addr.svm_family, libc::AF_VSOCK as libc::sa_family_t);
    assert_eq!(addr.svm_cid, libc::VMADDR_CID_HOST);
    assert_eq!(addr.svm_port, 1024);
}
