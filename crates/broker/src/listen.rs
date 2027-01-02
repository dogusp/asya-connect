//! Listening on this computer's loopback address, for a browser to come back to: the redirect URI
//! of an OIDC sign-in (`http://localhost:<port>/oidc/callback`, RFC 8252 section 7.3). The
//! vault-client helper serves it, but neither listens nor accepts: the listener stays in the main
//! process, and each connection it accepts is handed over like any other (docs/PORT.md 6.1, D8).
//!
//! - For `localhost` both loopback addresses are bound, `127.0.0.1` and `::1`: a browser may
//!   resolve `localhost` to either (RFC 6761 section 6.3), and an address left unbound could be
//!   taken by another program on this computer, which would then receive the sign-in's code.
//!   `::1` is left out only when this computer has no IPv6 loopback at all; when another program
//!   already holds it, opening fails ([`ListenError::InUse`]).
//! - For `127.0.0.1`, only that address.
//! - Nobody else can listen on the same port meanwhile, and no child process inherits a listener.
//! - Any program on this computer can connect, not only the browser, so what connects is as
//!   untrusted as a server, and only so many connections are accepted in all.

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};

use crate::config::KeepAlive;
use crate::error::Family;
use crate::socket::{BrokeredSocket, new_socket};
use crate::sys;

/// The most connections waiting to be accepted on one listener.
const BACKLOG: u32 = 16;

/// How long to wait after the system could not give a connection, before asking it again: it may
/// have run out of descriptors, and would say so again at once.
const PAUSE: Duration = Duration::from_millis(100);

/// The host a redirect URI names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackHost {
    /// `localhost`: `127.0.0.1`, and `::1` where this computer has it.
    Localhost,
    /// `127.0.0.1` only.
    Ipv4,
}

/// Why the listeners could not be opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListenError {
    /// The port is 0: a redirect URI names a fixed port, which the server must allow.
    #[error("the sign-in's port must be from 1 to 65535")]
    NoPort,
    /// Another program already listens there, and would receive the browser's return.
    #[error(
        "another program on this computer already uses {address}; close it, or use another port"
    )]
    InUse {
        /// The address.
        address: SocketAddr,
    },
    /// The system refused for another reason.
    #[error("{address} could not be opened for the sign-in (error {errno})")]
    Failed {
        /// The address.
        address: SocketAddr,
        /// The `errno`, or Windows' error code.
        errno: i32,
    },
}

/// The listeners of one sign-in: `127.0.0.1` first, then `::1` if it was opened.
pub struct LoopbackListeners {
    listeners: Vec<(SocketAddr, TcpListener)>,
    /// How many more connections are accepted.
    left: usize,
}

impl LoopbackListeners {
    /// The next connection, ready for [`hand_over`](crate::hand_over); `None` once as many as were
    /// allowed have been given. The listeners stay open then, and until they are dropped: a port
    /// given up during a sign-in could be taken by another program.
    ///
    /// Cancel safe: no connection is lost when this is dropped. A connection that ended before it
    /// was accepted is passed over, and when the system has no room for one this waits.
    pub async fn accept(&mut self) -> Option<BrokeredSocket> {
        while self.left > 0 {
            let accepted = poll_fn(|cx| self.poll_accept(cx)).await;
            let socket = accepted.and_then(|(stream, peer)| {
                // Fails for a connection that is over already.
                BrokeredSocket::new(stream, peer, &KeepAlive::default())
            });
            match socket {
                Ok(socket) => {
                    self.left -= 1;
                    return Some(socket);
                }
                Err(error) => {
                    tracing::debug!(%error, "a connection to the sign-in's port was not accepted");
                    tokio::time::sleep(PAUSE).await;
                }
            }
        }
        None
    }

    /// The first connection that waits on any listener.
    fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<(TcpStream, SocketAddr)>> {
        for (_, listener) in &self.listeners {
            if let Poll::Ready(accepted) = listener.poll_accept(cx) {
                return Poll::Ready(accepted);
            }
        }
        Poll::Pending
    }

    /// The addresses listened on.
    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.listeners.iter().map(|(address, _)| *address)
    }

    /// How many there are: one or two.
    pub fn len(&self) -> usize {
        self.listeners.len()
    }

    /// Never true: there is always the IPv4 one.
    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty()
    }
}

impl fmt::Debug for LoopbackListeners {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.addresses()).finish()
    }
}

/// Opens the listeners for a redirect URI on `host` and `port`. They accept `connections` in all;
/// for a sign-in that is `asya_connect_ipc::vault::MAX_BROWSER_STREAMS`.
///
/// # Errors
///
/// [`ListenError::NoPort`] for port 0; [`ListenError::InUse`] when another program listens on
/// one of the addresses; [`ListenError::Failed`] otherwise.
///
/// # Panics
///
/// Outside a Tokio runtime with I/O enabled, as every Tokio socket.
pub fn listen_loopback(
    host: LoopbackHost,
    port: u16,
    connections: usize,
) -> Result<LoopbackListeners, ListenError> {
    if port == 0 {
        return Err(ListenError::NoPort);
    }
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut listeners = vec![(v4, listen(v4)?)];
    if host == LoopbackHost::Localhost {
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        match listen(v6) {
            Ok(listener) => listeners.push((v6, listener)),
            Err(ListenError::Failed { errno, .. }) if sys::has_no_ipv6(errno) => {
                tracing::debug!(port, "no IPv6 loopback: listening on 127.0.0.1 only");
            }
            Err(error) => return Err(error),
        }
    }
    Ok(LoopbackListeners {
        listeners,
        left: connections,
    })
}

/// One listening socket on `address`.
fn listen(address: SocketAddr) -> Result<TcpListener, ListenError> {
    let open = || {
        let socket = new_socket(Family::of(&address))?;
        sys::prepare_listener(&socket)?;
        socket.bind(address)?;
        socket.listen(BACKLOG)
    };
    open().map_err(|error: io::Error| {
        let errno = error.raw_os_error().unwrap_or(sys::NO_CODE);
        if sys::is_taken(errno) {
            ListenError::InUse { address }
        } else {
            ListenError::Failed { address, errno }
        }
    })
}

#[cfg(test)]
mod tests;
