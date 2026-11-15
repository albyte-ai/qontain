//! A loopback address every connection to is refused.
//!
//! Declared as `mod common { pub mod refused_connections; }`.
#![allow(dead_code)]

use std::net::SocketAddr;

/// A port held bound but not listening, so a connection to it is refused
/// and no other test can start listening on it meanwhile.
pub struct RefusingPort {
    pub addr: SocketAddr,
    _held: tokio::net::TcpSocket,
}

impl RefusingPort {
    pub fn new() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().expect("create a socket");
        socket
            .bind(super::network::LOOPBACK_ANY_PORT)
            .expect("bind a loopback port");
        let addr = socket.local_addr().expect("a bound socket has an address");
        Self {
            addr,
            _held: socket,
        }
    }
}
