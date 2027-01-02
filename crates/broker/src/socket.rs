//! Opening one TCP connection to one address, and the socket that comes out of it.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{SocketAddr, TcpStream};

use tokio::net::TcpSocket;

use crate::config::KeepAlive;
use crate::error::{AttemptFailure, Family};
use crate::sys;

/// A connected TCP socket of the main process, made by the broker or accepted by its listener, and
/// ready to go to a worker with [`hand_over`](crate::hand_over).
///
/// What it is:
///
/// - **inherited by nobody**, so no other process the main process starts gets it. On Windows that is
///   set once more for every socket here, whoever made it;
/// - **blocking**, the mode a socket has by default. On Linux and macOS the mode belongs to the
///   socket that the worker's descriptor shares, so `asya_connect_ipc` sets the one it needs where it is
///   used; on Windows the relay in this process does;
/// - **`TCP_NODELAY`** on: interactive sessions send small writes (a key press, a mouse move)
///   that must leave at once, not wait for an acknowledgement under Nagle's algorithm (RFC 896);
///   SSH and RDP frame and batch their own data, and OpenSSH and FreeRDP set it too;
/// - **TCP keep-alive** and **a limit for data nobody acknowledges**, both from [`KeepAlive`], so
///   a peer that vanished ends the session in about two minutes instead of hours;
/// - an IPv6 socket reaches **IPv6 alone** (`IPV6_V6ONLY`), so never an IPv4 host through a mapped
///   address (`::ffff:a.b.c.d`) that slipped past the checks.
///
/// It offers no way to read or write: the main process parses nothing a server wrote
/// (ARCHITECTURE section 2.1). Its only use is to be handed over.
pub struct BrokeredSocket {
    pub(crate) stream: TcpStream,
    peer: SocketAddr,
}

impl BrokeredSocket {
    /// Sets a connected socket up as described above.
    pub(crate) fn new(
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        keepalive: &KeepAlive,
    ) -> io::Result<Self> {
        stream.set_nodelay(true)?;
        let stream = stream.into_std()?;
        stream.set_nonblocking(false)?;
        sys::configure(&stream, keepalive)?;
        Ok(Self { stream, peer })
    }

    /// The address of the other end.
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
}

impl fmt::Debug for BrokeredSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokeredSocket")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// Makes one connection attempt to one address.
pub(crate) trait Connect {
    /// What a successful attempt yields.
    type Stream: Send + 'static;

    /// Starts the attempt. The future owns everything it needs; dropping it abandons the attempt
    /// and closes its socket.
    fn connect(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = Result<Self::Stream, AttemptFailure>> + Send + 'static;
}

/// Connects real TCP sockets on the Tokio reactor.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TcpConnector {
    pub(crate) keepalive: KeepAlive,
}

impl Connect for TcpConnector {
    type Stream = BrokeredSocket;

    fn connect(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = Result<BrokeredSocket, AttemptFailure>> + Send + 'static {
        let keepalive = self.keepalive;
        async move {
            let fail = |e: io::Error| AttemptFailure::from_io(&e, &addr);
            let socket = new_socket(Family::of(&addr)).map_err(fail)?;
            let stream = socket.connect(addr).await.map_err(fail)?;
            // Only now, so that the limit for unacknowledged data does not shorten the tries to
            // connect, which the attempt's timeout already bounds.
            BrokeredSocket::new(stream, addr, &keepalive).map_err(fail)
        }
    }
}

/// A socket of one family that no child process inherits and that does not block. An IPv6 one is
/// for IPv6 alone.
pub(crate) fn new_socket(family: Family) -> io::Result<TcpSocket> {
    match family {
        Family::Ipv4 => TcpSocket::new_v4(),
        Family::Ipv6 => {
            let socket = TcpSocket::new_v6()?;
            sys::only_ipv6(&socket)?;
            Ok(socket)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use tokio::net::TcpListener;

    use super::*;

    /// What `sys/` sets is tested there; this is what every system shares.
    #[tokio::test]
    async fn a_connection_sends_small_writes_at_once_and_knows_its_peer() {
        let connector = TcpConnector {
            keepalive: KeepAlive::default(),
        };
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        // Left out where there is no IPv6.
        let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.ok();
        for listener in [Some(v4), v6].into_iter().flatten() {
            let address = listener.local_addr().unwrap();
            let socket = connector.connect(address).await.unwrap();
            assert!(socket.stream.nodelay().unwrap());
            assert_eq!(socket.peer(), address);
            assert_eq!(socket.stream.peer_addr().unwrap(), address);
        }
    }

    #[tokio::test]
    async fn an_ipv6_socket_does_not_reach_ipv4_through_a_mapped_address() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), port));
        if let Ok(socket) = new_socket(Family::Ipv6) {
            assert!(socket.connect(mapped).await.is_err());
        }
    }
}
