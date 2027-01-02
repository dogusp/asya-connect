//! Linux and macOS: the connection is the socket.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use rustix::fs::FileType;
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketType, sockopt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::StreamHandles;
use crate::error::{Error, HandleRejection};

pub(super) const COUNT: usize = 1;

/// A copy to keep until the receiver took the connection.
pub(super) fn keep(socket: &OwnedFd) -> Option<io::Result<OwnedFd>> {
    Some(socket.try_clone())
}

impl StreamHandles {
    /// A connected TCP socket of the main process, to hand over.
    pub fn from_socket(socket: OwnedFd) -> Self {
        Self(vec![socket])
    }
}

/// A connection to a server.
#[derive(Debug)]
pub struct ServerStream(TcpStream);

impl ServerStream {
    pub(super) fn from_handles(handles: Vec<OwnedFd>) -> Result<Self, Error> {
        let actual = handles.len();
        let [socket] = <[OwnedFd; COUNT]>::try_from(handles).map_err(|_| {
            Error::from(HandleRejection::WrongCount {
                expected: COUNT,
                actual,
            })
        })?;
        check(&socket)?;
        let socket = std::net::TcpStream::from(socket);
        // The mode belongs to the socket, which the main process's copy shares.
        socket.set_nonblocking(true)?;
        Ok(Self(TcpStream::from_std(socket)?))
    }
}

/// Checks that `socket` is a stream socket of IPv4 or IPv6 with somebody at the other end.
fn check(socket: &OwnedFd) -> Result<(), Error> {
    let stat = rustix::fs::fstat(socket).map_err(io::Error::from)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Socket {
        return Err(HandleRejection::NotASocket.into());
    }
    if sockopt::socket_type(socket).map_err(io::Error::from)? != SocketType::STREAM {
        return Err(HandleRejection::WrongSocketType.into());
    }
    match rustix::net::getsockname(socket) {
        Ok(name)
            if name.address_family() == AddressFamily::INET
                || name.address_family() == AddressFamily::INET6 => {}
        Ok(_) => return Err(HandleRejection::WrongSocketFamily.into()),
        // What macOS says of a connection that was reset.
        Err(Errno::INVAL) => return Err(no_peer(socket)),
        Err(errno) => return Err(Error::Io(errno.into())),
    }
    match rustix::net::getpeername(socket) {
        Ok(Some(_)) => Ok(()),
        Ok(None) | Err(Errno::NOTCONN | Errno::INVAL) => Err(no_peer(socket)),
        Err(errno) => Err(Error::Io(errno.into())),
    }
}

/// Why a socket has nobody at the other end. The server may have ended the connection between the
/// moment it was made and now: then the socket holds the reason, and that is the connection's
/// error, not a mistake of the main process.
fn no_peer(socket: &OwnedFd) -> Error {
    match sockopt::socket_error(socket) {
        Ok(Err(reason)) => Error::ConnectionLost(reason.into()),
        Ok(Ok(())) | Err(_) => HandleRejection::NotConnected.into(),
    }
}

impl AsFd for ServerStream {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsyncRead for ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, room)
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    /// Ends our side only.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The server's end of a connection made for a test.
#[cfg(test)]
pub(crate) struct TestServer(std::net::TcpStream);

#[cfg(test)]
impl TestServer {
    /// Exactly `count` bytes, or fewer at the end.
    pub(crate) fn read(&mut self, count: usize) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        io::Read::read_to_end(&mut io::Read::take(&self.0, count as u64), &mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        io::Write::write_all(&mut self.0, bytes)
    }

    /// Ends the connection with a reset.
    pub(crate) fn reset(self) -> io::Result<()> {
        sockopt::set_socket_linger(&self.0, Some(std::time::Duration::ZERO))?;
        Ok(())
    }
}

/// A connection, and its server's end.
#[cfg(test)]
pub(crate) fn connected_for_test() -> io::Result<(StreamHandles, TestServer)> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let client = std::net::TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    Ok((
        StreamHandles::from_socket(client.into()),
        TestServer(server),
    ))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};

    use super::*;

    fn rejected(socket: OwnedFd) -> Option<HandleRejection> {
        match check(&socket) {
            Err(Error::HandleRejected(why)) => Some(why),
            _ => None,
        }
    }

    #[test]
    fn what_is_no_connection_is_refused() -> Result<(), Error> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        assert_eq!(
            rejected(listener.into()),
            Some(HandleRejection::NotConnected)
        );
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        assert_eq!(rejected(udp.into()), Some(HandleRejection::WrongSocketType));
        let (local, _peer) = std::os::unix::net::UnixStream::pair()?;
        assert_eq!(
            rejected(local.into()),
            Some(HandleRejection::WrongSocketFamily)
        );
        let (pipe, _write) = io::pipe()?;
        assert_eq!(rejected(pipe.into()), Some(HandleRejection::NotASocket));
        let idle = rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None)
            .map_err(io::Error::from)?;
        assert_eq!(rejected(idle), Some(HandleRejection::NotConnected));
        Ok(())
    }

    #[test]
    fn a_connection_the_server_reset_is_lost_and_not_refused() -> Result<(), Error> {
        let (handles, server) = connected_for_test()?;
        server.reset()?;
        // On the loopback the reset is there when `close` returns.
        let socket = handles.into_handles().pop().ok_or(Error::Closed)?;
        assert!(matches!(
            check(&socket),
            Err(Error::ConnectionLost(reason))
                if reason.kind() == io::ErrorKind::ConnectionReset
        ));
        Ok(())
    }

    #[test]
    fn a_connection_the_server_closed_can_still_be_read() -> Result<(), Error> {
        let (handles, mut server) = connected_for_test()?;
        server.write(b"banner")?;
        drop(server);
        let socket = handles.into_handles().pop().ok_or(Error::Closed)?;
        assert!(check(&socket).is_ok());
        Ok(())
    }

    #[test]
    fn a_connection_on_its_way_is_kept_until_it_was_taken() -> Result<(), Error> {
        let mut streams = super::super::UntakenStreams::default();
        let (handles, mut server) = connected_for_test()?;
        let sent = streams.hand_over(crate::SocketId(1), handles)?;
        // The message, and the connection in it, got lost: it is still open.
        drop(sent);
        server.write(b"x")?;
        streams.took(crate::SocketId(1))?;
        // Now nothing of it is left: the server sees its end.
        assert!(server.read(1).map_or(true, |rest| rest.is_empty()));
        Ok(())
    }
}
