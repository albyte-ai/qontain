//! Relays between TCP on the guest's loopback and vsock ports on the host,
//! the guest's only way out.

use std::io;
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Guest-side broker address; the runtime points QONTAIN_BROKER here.
pub const BROKER_GUEST_PORT: u16 = 9118;
/// Concurrent connections each relay carries; more are refused, so a
/// connection flood cannot exhaust the guest's threads.
const MAX_RELAY_CONNECTIONS: usize = 64;
/// Wait after a failed accept (out of fds, say) before trying again, so the
/// relay does not spin.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const VSOCK_BACKLOG: libc::c_int = 64;

/// Relay connections to 127.0.0.1:[`BROKER_GUEST_PORT`] to the broker on
/// host vsock port `vsock_port`.
pub fn start_broker_relay(vsock_port: u32) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, BROKER_GUEST_PORT))?;
    std::thread::spawn(move || {
        accept_loop(
            || listener.accept().map(|(stream, _)| stream),
            to_broker(vsock_port),
        )
    });
    Ok(())
}

/// Relay connections the host makes to vsock port `vsock_port` to
/// 127.0.0.1:`tcp_port` in the guest.
pub fn start_publish_relay(vsock_port: u32, tcp_port: u16) -> io::Result<()> {
    let listener = vsock_listen(vsock_port)?;
    std::thread::spawn(move || accept_loop(|| accept(&listener), to_published_port(tcp_port)));
    Ok(())
}

/// Relay a guest connection to the broker over vsock.
fn to_broker(vsock_port: u32) -> impl Fn(TcpStream) + Send + Sync + 'static {
    move |inbound| match vsock_connect(vsock_port) {
        Ok(outbound) => relay(inbound, outbound),
        Err(e) => eprintln!("qontain-guest: broker unreachable over vsock: {e}"),
    }
}

/// Relay a host connection to the agent's port on the guest's loopback.
fn to_published_port(tcp_port: u16) -> impl Fn(UnixStream) + Send + Sync + 'static {
    move |inbound| match TcpStream::connect((Ipv4Addr::LOCALHOST, tcp_port)) {
        Ok(outbound) => relay(outbound, inbound),
        Err(e) => eprintln!("qontain-guest: nothing listening on 127.0.0.1:{tcp_port}: {e}"),
    }
}

/// Hand each accepted connection to `handle` on its own thread, refusing
/// (closing) those over [`MAX_RELAY_CONNECTIONS`]. Never returns.
fn accept_loop<S: Send + 'static>(
    mut accept: impl FnMut() -> io::Result<S>,
    handle: impl Fn(S) + Send + Sync + 'static,
) {
    let limit = ConnectionLimit::new(MAX_RELAY_CONNECTIONS);
    let handle = Arc::new(handle);
    loop {
        let connection = match accept() {
            Ok(connection) => connection,
            Err(_) => {
                std::thread::sleep(ACCEPT_RETRY_DELAY);
                continue;
            }
        };
        let Some(slot) = limit.try_acquire() else {
            continue;
        };
        let handle = handle.clone();
        std::thread::spawn(move || {
            let _slot = slot;
            handle(connection);
        });
    }
}

/// Counts a relay's open connections.
#[derive(Clone)]
struct ConnectionLimit {
    open: Arc<AtomicUsize>,
    max: usize,
}

/// Held while a connection is open.
struct ConnectionSlot(Arc<AtomicUsize>);

impl ConnectionLimit {
    fn new(max: usize) -> Self {
        Self {
            open: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    fn try_acquire(&self) -> Option<ConnectionSlot> {
        // The slot's Drop gives the count back, also when over the cap.
        let slot = ConnectionSlot(self.open.clone());
        (self.open.fetch_add(1, Ordering::AcqRel) < self.max).then_some(slot)
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Copy both ways until either side closes.
fn relay(tcp: TcpStream, vsock: UnixStream) {
    let (Ok(mut tcp_read), Ok(mut vsock_read)) = (tcp.try_clone(), vsock.try_clone()) else {
        return;
    };
    let (mut tcp_write, mut vsock_write) = (tcp, vsock);
    let up = std::thread::spawn(move || {
        let _ = io::copy(&mut tcp_read, &mut vsock_write);
        let _ = vsock_write.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut vsock_read, &mut tcp_write);
    let _ = tcp_write.shutdown(Shutdown::Write);
    let _ = up.join();
}

/// Accept on a listening stream socket; vsock sockets are stream sockets,
/// so UnixStream's read, write and shutdown work on them unchanged.
fn accept(listener: &UnixStream) -> io::Result<UnixStream> {
    // SAFETY: `listener` is an open socket for the duration of the call, and
    // null address pointers ask accept4 not to report the peer address.
    let fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: accept4 returned a new descriptor that nothing else owns.
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

fn vsock_socket() -> io::Result<OwnedFd> {
    // SAFETY: socket(2) takes no pointers; the result is checked below.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn vsock_addr(cid: u32, port: u32) -> libc::sockaddr_vm {
    // SAFETY: sockaddr_vm is plain old data, for which all zeroes is valid.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = cid;
    addr.svm_port = port;
    addr
}

const VSOCK_ADDR_LEN: libc::socklen_t = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;

fn vsock_connect(port: u32) -> io::Result<UnixStream> {
    let socket = vsock_socket()?;
    let addr = vsock_addr(libc::VMADDR_CID_HOST, port);
    // SAFETY: `addr` is a valid sockaddr_vm of VSOCK_ADDR_LEN bytes that
    // outlives the call, and `socket` is open.
    let ret = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            VSOCK_ADDR_LEN,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(UnixStream::from(socket))
}

fn vsock_listen(port: u32) -> io::Result<UnixStream> {
    let socket = vsock_socket()?;
    let addr = vsock_addr(libc::VMADDR_CID_ANY, port);
    // SAFETY: as in vsock_connect: a valid sockaddr_vm and an open socket.
    let bound = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            VSOCK_ADDR_LEN,
        )
    };
    // SAFETY: listen(2) takes no pointers and `socket` is open.
    if bound < 0 || unsafe { libc::listen(socket.as_raw_fd(), VSOCK_BACKLOG) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(UnixStream::from(socket))
}

/// The guest may boot with `lo` down; the relays listen on 127.0.0.1.
/// Best effort: without the privilege to change it, `lo` is left as is.
pub fn bring_up_loopback() {
    // SAFETY: socket(2) takes no pointers; the result is checked below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return;
    }
    // SAFETY: socket returned a new descriptor that nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: ifreq is plain old data, for which all zeroes is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(b"lo\0") {
        *dst = *src as libc::c_char;
    }
    // SAFETY: `request` is a valid ifreq naming a NUL-terminated interface,
    // as SIOCGIFFLAGS and SIOCSIFFLAGS expect, and `socket` is open.
    unsafe {
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut request) == 0 {
            request.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS as _, &request);
        }
    }
}

#[cfg(test)]
mod tests;
