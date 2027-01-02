//! Listening on this computer, always in this process: a session's worker neither listens nor accepts, on
//! any system, and each connection is handed over like any other (docs/PORT.md 6.1, D8).
//!
//! Two things need it:
//!
//! - **A sign-in in the browser** ([`listen_loopback`]): the redirect URI of OIDC
//!   (`http://localhost:<port>/oidc/callback`, RFC 8252 section 7.3), which the vault-client helper serves.
//! - **A session's tunnels** ([`listen`]), on the addresses that the user gave them (docs/SSH.md 10.2).
//!
//! The same holds for both:
//!
//! - For `localhost` both loopback addresses are bound, `127.0.0.1` and `::1`: a browser may
//!   resolve `localhost` to either (RFC 6761 section 6.3), and an address left unbound could be
//!   taken by another program on this computer, which would then receive the sign-in's code, or what was
//!   meant for the tunnel. `::1` is left out only when this computer has no IPv6 loopback at all; when
//!   another program already holds it, opening fails ([`ListenError::InUse`]). In the same way every
//!   address is `0.0.0.0` and `::`, each with a socket of its own; and on macOS the loopback ones besides,
//!   as another program could take these from under it ([`sys::EVERY_ADDRESS_LEAVES_LOOPBACK`]).
//! - For `127.0.0.1`, only that address.
//! - **No other name is listened on.** Resolved it could come to mean any address, the one that faces the
//!   network among them ([`ListenOn::parse`]).
//! - Nobody else can listen on the same address and port meanwhile, and no child process inherits a
//!   listener.
//! - Any program on this computer can connect, not only the browser, and a web page can make the
//!   browser itself connect as often as it likes. So what connects is as untrusted as a server, and only
//!   so many connections live at once ([`Limits`]). One more waits in the system's queue until one of
//!   them has ended; it is not refused, so nobody can use up the browser's own place for good.

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::KeepAlive;
use crate::error::Family;
use crate::socket::{BrokeredSocket, new_socket};
use crate::sys;

/// The most connections waiting to be accepted on one listener.
const BACKLOG: u32 = 16;

/// How long to wait after the system had no room for a connection, before asking it again: it would
/// say the same again at once.
const PAUSE: Duration = Duration::from_millis(100);

/// How many ports [`free_port_after`] tries.
const TRIES: u16 = 20;

/// The loopback addresses that a redirect URI or a tunnel names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackHost {
    /// `localhost`: `127.0.0.1`, and `::1` where this computer has it.
    Localhost,
    /// `127.0.0.1` only.
    Ipv4,
}

/// Which addresses of this computer are listened on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenOn {
    /// Only programs of this computer can connect.
    Loopback(LoopbackHost),
    /// This address alone, which is one of this computer's.
    Address(IpAddr),
    /// Every IPv4 address (`0.0.0.0`): whoever reaches this computer can connect.
    AllIpv4,
    /// Every address (`::`), and the IPv4 ones alone where this computer has no IPv6.
    All,
}

impl ListenOn {
    /// What a tunnel's `listen_host` means: an address, `0.0.0.0`, `::` or `localhost`, in any case.
    /// `None` for any other name, which could come to mean every address there is.
    pub fn parse(host: &str) -> Option<Self> {
        if host.eq_ignore_ascii_case("localhost") {
            return Some(Self::Loopback(LoopbackHost::Localhost));
        }
        host.parse().ok().map(Self::from)
    }

    /// What is bound, the IPv4 address first.
    fn addresses(self) -> Vec<IpAddr> {
        let (v4, v6) = (IpAddr::V4, IpAddr::V6);
        let mut addresses = match self {
            Self::Loopback(LoopbackHost::Ipv4) => return vec![v4(Ipv4Addr::LOCALHOST)],
            Self::Loopback(LoopbackHost::Localhost) => {
                return vec![v4(Ipv4Addr::LOCALHOST), v6(Ipv6Addr::LOCALHOST)];
            }
            // Written as an address it means the same.
            Self::Address(address) if address.is_unspecified() => {
                return Self::from(address).addresses();
            }
            Self::Address(address) => return vec![address],
            Self::AllIpv4 => vec![v4(Ipv4Addr::UNSPECIFIED)],
            Self::All => vec![v4(Ipv4Addr::UNSPECIFIED), v6(Ipv6Addr::UNSPECIFIED)],
        };
        if sys::EVERY_ADDRESS_LEAVES_LOOPBACK {
            addresses.push(v4(Ipv4Addr::LOCALHOST));
            if self == Self::All {
                addresses.push(v6(Ipv6Addr::LOCALHOST));
            }
        }
        addresses
    }
}

impl From<IpAddr> for ListenOn {
    fn from(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(every) if every.is_unspecified() => Self::AllIpv4,
            IpAddr::V6(every) if every.is_unspecified() => Self::All,
            address => Self::Address(address),
        }
    }
}

/// Why the listeners could not be opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListenError {
    /// The port is 0: a redirect URI names a fixed port, which the server must allow, and a tunnel one
    /// that programs are set to.
    #[error("the port must be from 1 to 65535")]
    NoPort,
    /// Another program already listens there, and would receive what connects. On Windows also a port
    /// that the system set aside, which it tells in no other way.
    #[error(
        "another program on this computer already uses {address}; close it, or use another port"
    )]
    InUse {
        /// The address.
        address: SocketAddr,
    },
    /// The user may not listen there: a port under 1024 on Linux, and on macOS such a port on one
    /// address, as macOS gives it only on all of them.
    #[error("this computer lets only an administrator listen on {address}")]
    NoRight {
        /// The address.
        address: SocketAddr,
    },
    /// This computer does not have the address, at least not now.
    #[error("this computer has no address {}", .address.ip())]
    NotHere {
        /// The address.
        address: SocketAddr,
    },
    /// The system refused for another reason.
    #[error("{address} could not be opened (error {errno})")]
    Failed {
        /// The address.
        address: SocketAddr,
        /// The `errno`, or Windows' error code.
        errno: i32,
    },
}

/// How many connections the listeners give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// At once: each counts until its [`Place`] is dropped.
    pub at_once: usize,
    /// In all. `None` for what lasts, as a tunnel does. A sign-in ends within minutes, and its browser
    /// needs a few; with `Some` a program on this computer does not get endless tries at the code.
    pub in_all: Option<usize>,
}

/// The place of one connection among those that live at once. **Keep it until the connection has
/// ended**: on Linux and macOS whoever has the socket says so, on Windows also the relay's end does.
#[derive(Debug)]
pub struct Place {
    _permit: OwnedSemaphorePermit,
}

/// A connection somebody made to the listeners.
#[derive(Debug)]
pub struct Accepted {
    /// The connection, ready for [`hand_over`](crate::hand_over).
    pub socket: BrokeredSocket,
    /// Its place.
    pub place: Place,
}

/// The listeners of a sign-in, which are always on the loopback addresses.
pub type LoopbackListeners = Listeners;

/// The listeners of one sign-in or one tunnel, one for each address: the IPv4 one first.
pub struct Listeners {
    listeners: Vec<(SocketAddr, TcpListener)>,
    places: Arc<Semaphore>,
    /// How many more connections are accepted, if that is limited.
    left: Option<usize>,
    /// Which listener is asked first the next time.
    turn: usize,
}

impl Listeners {
    /// The next connection; `None` once as many as were allowed in all have been given. The listeners
    /// stay open then, and until they are dropped: a port given up during a sign-in could be taken by
    /// another program. While [`Limits::at_once`] of them live this waits.
    ///
    /// Cancel safe: no connection is lost when this is dropped. A connection that ended before it
    /// was accepted is passed over, and when the system has no room for one this waits.
    pub async fn accept(&mut self) -> Option<Accepted> {
        while self.left != Some(0) {
            // Never closed.
            let permit = Arc::clone(&self.places).acquire_owned().await.ok()?;
            let accepted = poll_fn(|cx| self.poll_accept(cx)).await;
            let socket = accepted.and_then(|(stream, peer)| {
                // Fails for a connection that is over already.
                BrokeredSocket::new(stream, peer, &KeepAlive::default())
            });
            match socket {
                Ok(socket) => {
                    self.left = self.left.map(|left| left - 1);
                    return Some(Accepted {
                        socket,
                        place: Place { _permit: permit },
                    });
                }
                Err(error) => {
                    tracing::debug!(%error, "a connection to this computer was not accepted");
                    // Any other error is the end of that one connection, and the next may wait already.
                    if error.raw_os_error().is_some_and(sys::is_out_of_room) {
                        tokio::time::sleep(PAUSE).await;
                    }
                }
            }
        }
        None
    }

    /// A connection that waits on any listener. They take turns, so a flood on one does not keep the
    /// other's from being accepted.
    fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(TcpStream, SocketAddr)>> {
        for step in 0..self.listeners.len() {
            let at = (self.turn + step) % self.listeners.len();
            if let Poll::Ready(accepted) = self.listeners[at].1.poll_accept(cx) {
                self.turn = at + 1;
                return Poll::Ready(accepted);
            }
        }
        Poll::Pending
    }

    /// The addresses listened on.
    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.listeners.iter().map(|(address, _)| *address)
    }

    /// How many there are: one to four, by how many addresses [`listen`]'s place stands for here.
    pub fn len(&self) -> usize {
        self.listeners.len()
    }

    /// Never true: there is always one.
    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty()
    }
}

impl fmt::Debug for Listeners {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.addresses()).finish()
    }
}

/// Opens the listeners for a redirect URI on `host` and `port` ([`listen`]).
///
/// # Errors
///
/// As [`listen`].
///
/// # Panics
///
/// As [`listen`].
pub fn listen_loopback(
    host: LoopbackHost,
    port: u16,
    limits: Limits,
) -> Result<LoopbackListeners, ListenError> {
    listen(ListenOn::Loopback(host), port, limits)
}

/// Opens the listeners on `port` of these addresses: all of them, or none. They give as many
/// connections as `limits` allows.
///
/// # Errors
///
/// [`ListenError::NoPort`] for port 0; [`ListenError::InUse`] when another program listens on
/// one of the addresses; [`ListenError::NoRight`], [`ListenError::NotHere`], and [`ListenError::Failed`]
/// otherwise.
///
/// # Panics
///
/// Outside a Tokio runtime with I/O enabled, as every Tokio socket.
pub fn listen(on: ListenOn, port: u16, limits: Limits) -> Result<Listeners, ListenError> {
    Ok(Listeners {
        listeners: open_all(on, port)?,
        places: Arc::new(Semaphore::new(limits.at_once)),
        left: limits.in_all,
        turn: 0,
    })
}

/// The next port after `port` that is free on all of these addresses, for an offer to use it instead. At
/// most 20 are tried. Another program can take it before it is used.
///
/// # Panics
///
/// As [`listen`].
pub fn free_port_after(on: ListenOn, port: u16) -> Option<u16> {
    (1..=TRIES)
        .map_while(|step| port.checked_add(step))
        .find(|port| open_all(on, *port).is_ok())
}

fn open_all(on: ListenOn, port: u16) -> Result<Vec<(SocketAddr, TcpListener)>, ListenError> {
    if port == 0 {
        return Err(ListenError::NoPort);
    }
    let mut listeners = Vec::new();
    for address in on.addresses() {
        let address = SocketAddr::from((address, port));
        match open(address) {
            Ok(listener) => listeners.push((address, listener)),
            // Never the first one. A loopback address beside `0.0.0.0` that takes rights is one that no
            // other program could take either.
            Err(errno)
                if !listeners.is_empty()
                    && (address.is_ipv6() && sys::has_no_ipv6(errno)
                        || address.ip().is_loopback() && sys::is_forbidden(errno)) =>
            {
                tracing::debug!(port, errno, "one of several addresses is not listened on");
            }
            Err(errno) => return Err(refused(address, errno)),
        }
    }
    Ok(listeners)
}

/// One listening socket on `address`, or the system's error number.
fn open(address: SocketAddr) -> Result<TcpListener, i32> {
    let open = || {
        let socket = new_socket(Family::of(&address))?;
        sys::prepare_listener(&socket)?;
        socket.bind(address)?;
        socket.listen(BACKLOG)
    };
    open().map_err(|error: io::Error| error.raw_os_error().unwrap_or(sys::NO_CODE))
}

fn refused(address: SocketAddr, errno: i32) -> ListenError {
    if sys::is_taken(errno) {
        ListenError::InUse { address }
    } else if sys::is_forbidden(errno) {
        ListenError::NoRight { address }
    } else if sys::is_not_here(errno) {
        ListenError::NotHere { address }
    } else {
        ListenError::Failed { address, errno }
    }
}

#[cfg(test)]
mod tests;
