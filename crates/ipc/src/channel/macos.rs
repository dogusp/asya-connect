//! macOS: a stream Unix socket pair with our own frame ([`crate::framed`]), descriptors passed with
//! `SCM_RIGHTS` on a frame's first byte.
//!
//! macOS has no sequenced-packet Unix sockets. What its kernel does otherwise than Linux', and
//! what follows (XNU `bsd/kern/uipc_usrreq.c`, `uipc_syscalls.c`; measured by `macos-channel`):
//!
//! - When the room for descriptors is too small, the kernel has already put them into the
//!   process: they would stay open, unknown. So every read, of a payload too, has room for more
//!   than one message can carry (254), and too many are closed and break the channel.
//! - Descriptors arrive without close-on-exec, which is set at once. The gap is harmless: every
//!   process we start inherits only what it is given (`POSIX_SPAWN_CLOEXEC_DEFAULT`).
//! - There is no `MSG_NOSIGNAL` on every version we run on, so both ends are set to raise no
//!   `SIGPIPE`.
//! - The buffers are 8 KiB unless they are set.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::task::{Context, Poll};
use std::time::Instant;

use rustix::event::PollFlags;
use rustix::io::{Errno, FdFlags};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType, sockopt,
};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::framing::{AsyncFrames, Came, Frames, Wire, Wrote};
use super::{MAX_HANDLES_PER_PACKET, MAX_LAST_WORDS_BYTES, Packet};
use crate::error::{Error, HandleRejection};
use crate::framed::{Carried, Frame, HEADER_BYTES, HandlesIn, header as frame_header};
use crate::handle::{BorrowedRaw, OwnedRaw};
use crate::raw;

/// The buffers of both ends, each way: four of the largest packets.
const SOCKET_BUFFER_BYTES: usize = 256 * 1024;

/// The most descriptors one message can carry; the kernel refuses to send more.
const MAX_DESCRIPTORS: usize = 254;

/// Room for all of them.
const RECV_SPACE: usize = rustix::cmsg_space!(ScmRights(MAX_DESCRIPTORS));

/// Room for those of a frame.
const SEND_SPACE: usize = rustix::cmsg_space!(ScmRights(MAX_HANDLES_PER_PACKET));

/// Nobody needs to be told who the peer is.
pub(super) fn this_process() -> io::Result<Option<OwnedRaw>> {
    Ok(None)
}

/// A descriptor is the kernel's once it was sent; ours is closed either way.
impl Carried for OwnedFd {
    fn delivered(self) {}
}

/// Whether the other end is gone.
fn is_gone(error: &io::Error) -> bool {
    matches!(
        Errno::from_io_error(error),
        Some(Errno::PIPE | Errno::CONNRESET | Errno::NOTCONN | Errno::DESTADDRREQ)
    )
}

/// `None` for "not now".
fn or_nothing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

fn packet(frame: Frame<OwnedFd>) -> Packet {
    Packet {
        bytes: frame.payload,
        handles: frame.beside,
    }
}

/// Reads what is there into `bytes`, with every descriptor that comes: 0 bytes at the end,
/// `WouldBlock` when nothing is there.
fn receive_with_all_descriptors(
    socket: BorrowedFd<'_>,
    bytes: &mut [u8],
) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut space = [MaybeUninit::<u8>::uninit(); RECV_SPACE];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let got = loop {
        match rustix::net::recvmsg(
            socket,
            &mut [IoSliceMut::new(bytes)],
            &mut control,
            RecvFlags::empty(),
        ) {
            Ok(got) => break got,
            Err(Errno::INTR) => {}
            // The other side closed with something of ours unread: nothing more comes.
            Err(Errno::CONNRESET) => return Ok((0, Vec::new())),
            Err(errno) => return Err(errno.into()),
        }
    };
    let mut handles = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(came) = message {
            handles.extend(came);
        }
    }
    for handle in &handles {
        rustix::io::fcntl_setfd(handle, FdFlags::CLOEXEC)?;
    }
    if got.flags.contains(ReturnFlags::CTRUNC) {
        // Cannot be with this room; if it ever is, descriptors were lost open.
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((got.bytes, handles))
}

/// Writes what goes of `bytes`, `handles` with the first byte; `WouldBlock` when nothing goes now.
/// The kernel takes the descriptors with the first piece it takes, or nothing at all.
fn send_with_descriptors(
    socket: BorrowedFd<'_>,
    bytes: &[u8],
    handles: &[OwnedFd],
) -> io::Result<usize> {
    let handles: Vec<BorrowedFd<'_>> = handles.iter().map(AsFd::as_fd).collect();
    let mut space = [MaybeUninit::<u8>::uninit(); SEND_SPACE];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !handles.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&handles)) {
        return Err(Errno::NOBUFS.into());
    }
    loop {
        match rustix::net::sendmsg(
            socket,
            &[IoSlice::new(bytes)],
            &mut control,
            SendFlags::empty(),
        ) {
            Ok(sent) => return Ok(sent),
            Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
}

/// An end that waits in the kernel.
#[derive(Debug)]
pub(super) struct Raw {
    socket: OwnedFd,
    frames: Frames<OwnedFd, OwnedFd>,
}

impl Raw {
    pub(super) fn pair() -> io::Result<(Raw, OwnedRaw)> {
        let (main, worker) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::empty(),
            None,
        )?;
        for end in [&main, &worker] {
            rustix::io::fcntl_setfd(end, FdFlags::CLOEXEC)?;
            sockopt::set_socket_nosigpipe(end, true)?;
            sockopt::set_socket_send_buffer_size(end, SOCKET_BUFFER_BYTES)?;
            sockopt::set_socket_recv_buffer_size(end, SOCKET_BUFFER_BYTES)?;
            // Belongs to the socket, not to a descriptor of it: the worker's stays so too.
            rustix::io::ioctl_fionbio(end, true)?;
        }
        let main = Raw {
            socket: main,
            frames: Frames::new(HandlesIn::Refused),
        };
        Ok((main, worker))
    }

    /// Takes the worker's end, if it is a stream Unix socket.
    pub(super) fn worker_end(socket: OwnedFd) -> Result<Raw, Error> {
        let ours = rustix::net::getsockname(&socket)
            .is_ok_and(|name| name.address_family() == AddressFamily::UNIX)
            && sockopt::socket_type(&socket) == Ok(SocketType::STREAM);
        if !ours {
            return Err(HandleRejection::NotAChannel.into());
        }
        Ok(Raw {
            socket,
            frames: Frames::new(HandlesIn::Beside),
        })
    }

    pub(super) fn bind_peer(&mut self, _peer: Option<OwnedRaw>) {}

    pub(super) fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.socket.as_fd()
    }

    pub(super) fn last_words(&self) -> io::Result<LastWords> {
        Ok(LastWords {
            socket: self.socket.try_clone()?,
        })
    }

    pub(super) fn send(
        &self,
        bytes: &[u8],
        handles: Vec<OwnedRaw>,
        by: Instant,
    ) -> Result<(), Error> {
        // Nothing else waits here: every send before this one wrote all of it, or broke the writer.
        self.frames.push(bytes, handles, &[])?;
        let socket = self.socket.as_fd();
        self.frames.flush_all(
            |bytes, handles| {
                loop {
                    let sent = or_nothing(send_with_descriptors(socket, bytes, handles))?;
                    if sent.is_some() || !raw::wait(socket, PollFlags::OUT, Some(by))? {
                        return Ok(sent);
                    }
                }
            },
            is_gone,
        )
    }

    pub(super) fn recv(&self, by: Option<Instant>) -> Result<Packet, Error> {
        let socket = self.socket.as_fd();
        let frame = self.frames.read(|room| {
            loop {
                let came = or_nothing(receive_with_all_descriptors(socket, room))?;
                if came.is_some() || !raw::wait(socket, PollFlags::IN, by)? {
                    return Ok(came);
                }
            }
        })?;
        frame.map(packet).ok_or(Error::Timeout)
    }

    pub(super) fn into_async(self) -> Result<AsyncRaw, Error> {
        Ok(AsyncRaw(AsyncFrames::new(
            raw::register(self.socket)?,
            self.frames,
        )))
    }
}

impl Wire for AsyncFd<OwnedFd> {
    type In = OwnedFd;
    type Out = OwnedFd;

    fn try_read(&self, room: &mut [u8]) -> Came<OwnedFd> {
        or_nothing(self.try_io(Interest::READABLE, |socket| {
            receive_with_all_descriptors(socket.as_fd(), room)
        }))
    }

    fn try_write(&self, bytes: &[u8], handles: &[OwnedFd]) -> Wrote {
        or_nothing(self.try_io(Interest::WRITABLE, |socket| {
            send_with_descriptors(socket.as_fd(), bytes, handles)
        }))
    }

    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_read_ready(cx).map_ok(drop)
    }

    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_ready(cx).map_ok(drop)
    }

    async fn writable(&self) -> io::Result<()> {
        AsyncFd::writable(self).await.map(drop)
    }

    fn is_gone(error: &io::Error) -> bool {
        is_gone(error)
    }
}

/// An end inside Tokio.
#[derive(Debug)]
pub(super) struct AsyncRaw(AsyncFrames<AsyncFd<OwnedFd>>);

impl AsyncRaw {
    pub(super) fn try_send(&self, bytes: &[u8], handles: Vec<OwnedRaw>) -> Result<(), Error> {
        self.0.try_send(bytes, handles, &[])
    }

    pub(super) async fn send(&self, bytes: &[u8]) -> Result<(), Error> {
        self.0.send(bytes).await
    }

    /// The kernel keeps what it took after this process ended.
    pub(super) async fn send_last(&self, bytes: &[u8], by: Instant) -> Result<(), Error> {
        tokio::time::timeout_at(by.into(), async {
            self.0.send(bytes).await?;
            self.0.drain().await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    pub(super) async fn recv(&self) -> Result<Packet, Error> {
        self.0.recv().await.map(packet)
    }

    pub(super) fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.0.wire().get_ref().as_fd()
    }
}

/// See [`super::LastWords`].
#[derive(Debug)]
pub(super) struct LastWords {
    socket: OwnedFd,
}

impl LastWords {
    pub(super) fn say(&self, message: &[u8]) -> bool {
        let mut frame = [0; HEADER_BYTES + MAX_LAST_WORDS_BYTES];
        let len = HEADER_BYTES + message.len();
        let Some(frame) = frame.get_mut(..len) else {
            return false;
        };
        let (head, payload) = frame.split_at_mut(HEADER_BYTES);
        head.copy_from_slice(&frame_header(0, message.len() as u32));
        payload.copy_from_slice(message);
        rustix::net::send(&self.socket, frame, SendFlags::empty()) == Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{joined, soon};
    use crate::framed::FramingError;

    /// Sends what this crate never would.
    fn send_raw(from: BorrowedFd<'_>, bytes: &[u8], handles: &[BorrowedFd<'_>]) -> io::Result<()> {
        let mut space = [MaybeUninit::<u8>::uninit(); RECV_SPACE];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !handles.is_empty() {
            assert!(control.push(SendAncillaryMessage::ScmRights(handles)));
        }
        rustix::net::sendmsg(
            from,
            &[IoSlice::new(bytes)],
            &mut control,
            SendFlags::empty(),
        )?;
        Ok(())
    }

    /// The reading end of a pipe, and the writing end, which breaks when every copy of the
    /// first is closed.
    fn traced() -> io::Result<(OwnedFd, io::PipeWriter)> {
        let (read, write) = io::pipe()?;
        Ok((read.into(), write))
    }

    fn all_closed(write: &mut io::PipeWriter) -> bool {
        // Rust programs ignore SIGPIPE, so this is an error and nothing else.
        io::Write::write(write, b"x").is_err_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
    }

    #[test]
    fn a_descriptor_from_a_worker_is_closed_and_breaks_the_channel() -> Result<(), Error> {
        for count in [1, 4, MAX_DESCRIPTORS] {
            let (main, worker) = joined()?;
            let (read, mut write) = traced()?;
            let handles = vec![read.as_fd(); count];
            let stated = u8::try_from(count.min(4)).unwrap_or(4);
            send_raw(worker.raw_handle(), &frame_header(stated, 1), &handles)?;
            drop(handles);
            drop(read);
            assert!(!all_closed(&mut write));
            assert!(matches!(
                main.recv(Some(soon())),
                Err(Error::Framing(FramingError::LooseHandles))
            ));
            assert!(all_closed(&mut write));
            assert!(matches!(
                main.recv(Some(soon())),
                Err(Error::Framing(FramingError::Broken))
            ));
        }
        Ok(())
    }

    #[test]
    fn descriptors_beside_a_payload_are_closed_too() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let (read, mut write) = traced()?;
        send_raw(main.raw_handle(), &frame_header(1, 4), &[read.as_fd()])?;
        send_raw(main.raw_handle(), b"ab", &[read.as_fd(); 3])?;
        drop(read);
        assert!(matches!(
            worker.recv(Some(soon())),
            Err(Error::Framing(FramingError::LooseHandles))
        ));
        assert!(all_closed(&mut write));
        Ok(())
    }

    #[test]
    fn a_header_that_lies_about_its_descriptors_breaks_the_channel() -> Result<(), Error> {
        for (stated, sent) in [(2, 1), (0, 1), (1, 4), (4, MAX_DESCRIPTORS)] {
            let (main, worker) = joined()?;
            let (read, mut write) = traced()?;
            let handles = vec![read.as_fd(); sent];
            send_raw(main.raw_handle(), &frame_header(stated, 1), &handles)?;
            drop(handles);
            drop(read);
            assert!(matches!(
                worker.recv(Some(soon())),
                Err(Error::Framing(FramingError::HandleCount { .. }))
            ));
            assert!(all_closed(&mut write));
        }
        Ok(())
    }

    #[test]
    fn received_descriptors_are_close_on_exec() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let (read, _write) = traced()?;
        main.send(b"x", vec![read], soon())?;
        for handle in worker.recv(Some(soon()))?.handles {
            let flags = rustix::io::fcntl_getfd(&handle).map_err(io::Error::from)?;
            assert!(flags.contains(FdFlags::CLOEXEC));
        }
        Ok(())
    }

    #[test]
    fn a_handle_that_could_not_be_sent_is_closed() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let (read, mut write) = traced()?;
        drop(worker);
        assert!(main.send(b"x", vec![read], soon()).is_err());
        assert!(all_closed(&mut write));
        Ok(())
    }

    #[test]
    fn a_peer_that_stops_in_the_middle_is_an_error() -> Result<(), Error> {
        let (main, worker) = joined()?;
        send_raw(worker.raw_handle(), &frame_header(0, 9), &[])?;
        send_raw(worker.raw_handle(), b"half", &[])?;
        drop(worker);
        assert!(matches!(
            main.recv(Some(soon())),
            Err(Error::Framing(FramingError::EndInside))
        ));
        Ok(())
    }

    #[test]
    fn another_kind_of_socket_is_no_channel() -> Result<(), Error> {
        let udp = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        assert!(matches!(
            Raw::worker_end(udp.into()),
            Err(Error::HandleRejected(HandleRejection::NotAChannel))
        ));
        Ok(())
    }
}
