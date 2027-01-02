//! Linux and macOS: the connection is the socket.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use rustix::fs::{FileType, OFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, Shutdown, SocketType, sockopt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::StreamHandles;
use crate::error::{Error, HandleRejection};
use crate::raw::{ClosedElsewhere, Closer};

pub(super) const COUNT: usize = 1;

/// What is kept of a connection on its way.
pub(super) type Kept = ClosedElsewhere;

/// Makes what is kept, and has the thread that closes it.
#[derive(Debug)]
pub(super) struct Keeper {
    /// Started for the first connection.
    closer: Option<Closer>,
    /// [`Closer::start`], apart from tests.
    start: fn() -> io::Result<Closer>,
}

impl Default for Keeper {
    fn default() -> Self {
        Self {
            closer: None,
            start: Closer::start,
        }
    }
}

impl Keeper {
    /// A copy to keep until the receiver took the connection. The connection is made non-blocking
    /// here, so that the worker needs no right to change that.
    pub(super) fn keep(&mut self, socket: &OwnedFd) -> Option<io::Result<Kept>> {
        Some(self.copy(socket))
    }

    fn copy(&mut self, socket: &OwnedFd) -> io::Result<Kept> {
        // First: without the thread the connection is given to nobody.
        let closer = match self.closer.take() {
            Some(closer) => closer,
            None => (self.start)()?,
        };
        let closer = self.closer.insert(closer);
        rustix::io::ioctl_fionbio(socket, true)?;
        Ok(ClosedElsewhere::new(socket.try_clone()?, closer))
    }

    /// How many copies wait to be closed.
    pub(super) fn closing(&self) -> usize {
        self.closer.as_ref().map_or(0, Closer::waiting)
    }
}

/// Ends the connection for everybody who has it. An error means that it is over already.
pub(super) fn end(kept: &Kept) {
    let _ = rustix::net::shutdown(kept, Shutdown::Both);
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
        // The main process did it already, as the mode belongs to the socket and not to a
        // descriptor; only a sender that does without [`super::UntakenStreams`] leaves it to us.
        let ready =
            rustix::fs::fcntl_getfl(&socket).is_ok_and(|flags| flags.contains(OFlags::NONBLOCK));
        let socket = std::net::TcpStream::from(socket);
        if !ready {
            socket.set_nonblocking(true)?;
        }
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
    use std::io::{IoSlice, Write};
    use std::mem::MaybeUninit;
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};

    use super::*;
    use crate::stream::{MAX_UNTAKEN_STREAMS, UntakenStreams};

    /// How long the last close of a [`spoil`]ed socket waits where it is made: 8 seconds. What
    /// `SO_LINGER` counts is seconds on Linux and hundredths of one on macOS.
    const LINGER: Duration = Duration::from_secs(if cfg!(target_os = "macos") { 800 } else { 8 });

    /// Far less than that, and far more than a close needs.
    const AT_ONCE: Duration = Duration::from_secs(3);

    /// What a worker that means harm does to a connection: it writes more than the server takes,
    /// asks for the close to wait for that, and makes the socket one that waits.
    fn spoil(socket: &OwnedFd) -> Result<(), Error> {
        let stream = std::net::TcpStream::from(socket.try_clone()?);
        // Little is enough, and many of them stay small together.
        sockopt::set_socket_send_buffer_size(&stream, 16 * 1024).map_err(io::Error::from)?;
        stream.set_nonblocking(true)?;
        let bytes = vec![0; 64 * 1024];
        loop {
            match (&stream).write(&bytes) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        sockopt::set_socket_linger(&stream, Some(LINGER)).map_err(io::Error::from)?;
        stream.set_nonblocking(false)?;
        Ok(())
    }

    /// Sends `socket` into a channel whose other end never looks.
    fn put_into(channel: &UnixStream, socket: &OwnedFd) -> io::Result<()> {
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let handles = [socket.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&handles)));
        rustix::net::sendmsg(
            channel,
            &[IoSlice::new(b"x")],
            &mut control,
            SendFlags::empty(),
        )?;
        Ok(())
    }

    #[test]
    fn a_connection_the_worker_spoiled_is_let_go_of_at_once() -> Result<(), Error> {
        let mut streams = UntakenStreams::default();
        for forgotten in [false, true] {
            let id = crate::SocketId(u32::from(forgotten));
            let (handles, _server) = connected_for_test()?;
            let worker = streams.hand_over(id, handles)?;
            for socket in &worker {
                spoil(socket)?;
            }
            drop(worker);
            let start = Instant::now();
            if forgotten {
                assert!(streams.forget(id));
            } else {
                streams.took(id)?;
            }
            assert!(start.elapsed() < AT_ONCE, "{:?}", start.elapsed());
        }
        Ok(())
    }

    /// Holds up the thread of `closer` for [`LINGER`]: a spoiled connection inside another socket,
    /// where nothing can be put back first. It stands for a worker that wins the race and sets its
    /// option again right before the close.
    fn hold_up(closer: &Closer) -> Result<TestServer, Error> {
        let (ours, theirs) = UnixStream::pair()?;
        let (handles, server) = connected_for_test()?;
        let socket = handles.into_handles().pop().ok_or(Error::Closed)?;
        spoil(&socket)?;
        put_into(&theirs, &socket)?;
        drop(socket);
        drop(ClosedElsewhere::new(ours.into(), closer));
        Ok(server)
    }

    #[test]
    fn a_spoiled_connection_inside_a_closed_channel_holds_up_nobody() -> Result<(), Error> {
        let closer = Closer::start()?;
        let start = Instant::now();
        let _server = hold_up(&closer)?;
        assert!(start.elapsed() < AT_ONCE, "{:?}", start.elapsed());
        Ok(())
    }

    #[test]
    fn many_spoiled_connections_hold_up_one_thread_and_then_no_more_are_given() -> Result<(), Error>
    {
        let closer = Closer::start()?;
        let _server = hold_up(&closer)?;
        let mut streams = UntakenStreams::default();
        streams.keeper.closer = Some(closer);
        let mut servers = Vec::new();
        let mut closing = Duration::ZERO;
        for id in 1..MAX_UNTAKEN_STREAMS {
            let id = crate::SocketId(u32::try_from(id).unwrap_or(u32::MAX));
            let (handles, server) = connected_for_test()?;
            servers.push(server);
            for socket in streams.hand_over(id, handles)? {
                spoil(&socket)?;
            }
            let start = Instant::now();
            streams.took(id)?;
            closing += start.elapsed();
        }
        assert!(closing < AT_ONCE, "{closing:?}");
        assert_eq!(streams.keeper.closing(), MAX_UNTAKEN_STREAMS);
        // The bound: this one is never given to the worker, and is closed here, unspoiled.
        let (one_more, mut server) = connected_for_test()?;
        let id = crate::SocketId(0);
        let start = Instant::now();
        assert!(matches!(
            streams.hand_over(id, one_more),
            Err(Error::Io(busy)) if busy.kind() == io::ErrorKind::ResourceBusy
        ));
        assert_eq!(server.read(1)?, b"");
        drop(streams);
        assert!(start.elapsed() < AT_ONCE, "{:?}", start.elapsed());
        Ok(())
    }

    #[test]
    fn without_a_thread_to_close_it_a_connection_is_given_to_nobody() -> Result<(), Error> {
        let mut streams = UntakenStreams::default();
        streams.keeper.start = || Closer::start_on(|_| Err(io::ErrorKind::WouldBlock.into()));
        let id = crate::SocketId(1);
        let (handles, mut server) = connected_for_test()?;
        assert!(matches!(streams.hand_over(id, handles), Err(Error::Io(_))));
        assert!(!streams.is_on_its_way(id));
        assert_eq!(server.read(1)?, b"", "it was closed");
        // With a thread the next one goes.
        streams.keeper.start = Closer::start;
        let (handles, _server) = connected_for_test()?;
        assert_eq!(streams.hand_over(id, handles)?.len(), COUNT);
        streams.took(id)
    }

    #[test]
    fn a_connection_is_ended_although_the_worker_keeps_it() -> Result<(), Error> {
        let mut streams = UntakenStreams::default();
        for ended in [true, false] {
            let id = crate::SocketId(1);
            let (handles, mut server) = connected_for_test()?;
            let ender = streams.ender(&handles)?;
            let worker = streams.hand_over(id, handles)?;
            streams.took(id)?;
            if ended {
                ender.end();
                assert_eq!(server.read(1)?, b"");
            } else {
                // Only let go of: the worker's stays as it is.
                drop(ender);
                for socket in &worker {
                    rustix::io::write(socket, b"x").map_err(io::Error::from)?;
                }
                assert_eq!(server.read(1)?, b"x");
            }
            drop(worker);
        }
        Ok(())
    }

    #[test]
    fn a_connection_is_handed_over_ready_for_the_worker() -> Result<(), Error> {
        let mut streams = UntakenStreams::default();
        let (handles, _server) = connected_for_test()?;
        for socket in streams.hand_over(crate::SocketId(1), handles)? {
            let flags = rustix::fs::fcntl_getfl(&socket).map_err(io::Error::from)?;
            assert!(flags.contains(OFlags::NONBLOCK));
        }
        Ok(())
    }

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
        let mut streams = UntakenStreams::default();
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
