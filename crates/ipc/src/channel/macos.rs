//! macOS: a stream Unix socket pair with our own frame ([`crate::framed`]), descriptors passed with
//! `SCM_RIGHTS` on a frame's first byte.
//!
//! macOS has no sequenced-packet Unix sockets. What its kernel does otherwise than Linux', and
//! what follows (XNU `bsd/kern/uipc_usrreq.c`, `uipc_syscalls.c`; measured by `macos-channel`):
//!
//! - When the room for descriptors is too small, the kernel has already put them into the
//!   process: they would stay open, unknown. So every read, of a payload too, has room for more
//!   than one message can carry (254), and too many are closed and break the channel.
//! - The main process takes none at all, so it looks before it reads ([`descriptors_wait`]): what
//!   a worker sends beside bytes stays in the kernel's buffer, not in this process, and the
//!   channel is broken.
//! - What is left in that buffer is closed with the last descriptor of the channel, and closing a
//!   socket can wait ([`raw::ClosedElsewhere`]). So the main process closes its end on the thread
//!   of its [`raw::Closer`], which [`Raw::pair`] starts before there is a worker, and so it does
//!   with its descriptors of what it sent: a worker may have spoiled a connection before the send
//!   returned.
//! - Descriptors arrive without close-on-exec, which is set at once. The gap is harmless: every
//!   process we start inherits only what it is given (`POSIX_SPAWN_CLOEXEC_DEFAULT`).
//! - There is no `MSG_NOSIGNAL` on every version we run on, so both ends are set to raise no
//!   `SIGPIPE`.
//! - The buffers are 8 KiB unless they are set.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::task::{Context, Poll};
use std::time::Instant;

use rustix::event::PollFlags;
use rustix::io::{Errno, FdFlags};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, Shutdown, SocketFlags, SocketType,
    sockopt,
};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::framing::{AsyncFrames, Came, Frames, Wire, Wrote};
use super::{MAX_HANDLES_PER_PACKET, MAX_LAST_WORDS_BYTES, Packet};
use crate::error::{Error, HandleRejection};
use crate::framed::{
    Carried, Frame, FramingError, HEADER_BYTES, HandlesIn, header as frame_header,
};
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

/// Room for descriptors in which not even the head of a control message fits (`struct cmsghdr` has
/// 12 bytes): see [`descriptors_wait`].
#[repr(C, align(8))]
struct NoRoom([MaybeUninit<u8>; 8]);

// `repr(C)` and a `cmsghdr` of three 32-bit numbers; rustix hands the room on from its first
// aligned byte, which is the first.
const _: () = assert!(size_of::<NoRoom>() == 8 && align_of::<NoRoom>() >= align_of::<u32>());

/// The most descriptors of one channel that may wait to be closed. Above it nothing more goes to the
/// worker, which then holds them up.
const MAX_CLOSING: usize = 64;

/// A descriptor of this side: its end of the channel, or one that it sends.
#[derive(Debug)]
pub(super) enum Descriptor {
    /// The main process's. The worker has it too, or can put sockets into its buffer.
    Main(raw::ClosedElsewhere),
    /// The worker's: what it has is the main process's.
    Worker(OwnedFd),
}

/// This side's end.
#[derive(Debug)]
pub(super) struct Socket(Descriptor);

impl Socket {
    /// What is to be sent, closed the way this side closes.
    fn to_send(&self, handles: Vec<OwnedRaw>) -> Result<Vec<Descriptor>, Error> {
        match &self.0 {
            Descriptor::Main(socket) => {
                let closer = socket.closer();
                if !handles.is_empty() && closer.waiting() >= MAX_CLOSING {
                    return Err(Error::PeerBacklogged);
                }
                Ok(handles
                    .into_iter()
                    .map(|handle| Descriptor::Main(raw::ClosedElsewhere::new(handle, closer)))
                    .collect())
            }
            Descriptor::Worker(_) => Ok(handles.into_iter().map(Descriptor::Worker).collect()),
        }
    }
}

impl AsFd for Socket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsFd for Descriptor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Main(socket) => socket.as_fd(),
            Self::Worker(socket) => socket.as_fd(),
        }
    }
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Descriptor::Main(socket) = &self.0 {
            // The worker sees the end now, whenever the other thread closes the rest. Only our
            // sending is shut: shutting the other way would close here what waits there.
            let _ = rustix::net::shutdown(socket, Shutdown::Write);
        }
    }
}

/// Nobody needs to be told who the peer is.
pub(super) fn this_process() -> io::Result<Option<OwnedRaw>> {
    Ok(None)
}

/// A descriptor is the kernel's once it was sent; ours is closed either way.
impl Carried for Descriptor {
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

/// Whether descriptors wait beside the next bytes. Takes nothing, and puts nothing into this
/// process: XNU gives a look (`MSG_PEEK`) the control message with its descriptors blanked
/// (`soreceive_ctl`, `sopeek_scm_rights`), and says `MSG_CTRUNC` when it does not fit the room
/// (`copyout_control`). In this room it never fits, so there is nothing here that could be taken
/// for a descriptor. A control message starts a record of its own (`sbappendcontrol`), so none can
/// join the bytes that were looked at. Measured by `macos-channel` (docs/PORT.md, M3).
fn descriptors_wait(socket: BorrowedFd<'_>) -> io::Result<bool> {
    let mut room = NoRoom([MaybeUninit::uninit(); 8]);
    let mut control = RecvAncillaryBuffer::new(&mut room.0);
    let mut byte = [0];
    loop {
        match rustix::net::recvmsg(
            socket,
            &mut [IoSliceMut::new(&mut byte)],
            &mut control,
            RecvFlags::PEEK,
        ) {
            Ok(seen) => return Ok(seen.flags.contains(ReturnFlags::CTRUNC)),
            Err(Errno::INTR) => {}
            // The end, which the read itself reports.
            Err(Errno::CONNRESET) => return Ok(false),
            Err(errno) => return Err(errno.into()),
        }
    }
}

/// Reads what is there into `bytes`: `None` when it is not for this side, as descriptors came with
/// it. `WouldBlock` when nothing is there.
fn receive(socket: &Socket, bytes: &mut [u8]) -> io::Result<Option<(usize, Vec<OwnedFd>)>> {
    if matches!(socket.0, Descriptor::Main(_)) && descriptors_wait(socket.as_fd())? {
        return Ok(None);
    }
    receive_with_all_descriptors(socket.as_fd(), bytes).map(Some)
}

/// What [`receive`] gave, as the frames want it.
fn came(received: io::Result<Option<(usize, Vec<OwnedFd>)>>) -> Came<OwnedFd> {
    match or_nothing(received)? {
        None => Ok(None),
        Some(None) => Err(FramingError::LooseHandles.into()),
        Some(piece) => Ok(piece),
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
    handles: &[Descriptor],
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
    socket: Socket,
    frames: Frames<OwnedFd, Descriptor>,
}

impl Raw {
    pub(super) fn pair() -> io::Result<(Raw, OwnedRaw)> {
        Self::pair_closed_by(&raw::Closer::start()?)
    }

    fn pair_closed_by(closer: &raw::Closer) -> io::Result<(Raw, OwnedRaw)> {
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
            socket: Socket(Descriptor::Main(raw::ClosedElsewhere::new(main, closer))),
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
            socket: Socket(Descriptor::Worker(socket)),
            frames: Frames::new(HandlesIn::Beside),
        })
    }

    pub(super) fn bind_peer(&mut self, _peer: Option<OwnedRaw>) {}

    pub(super) fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.socket.as_fd()
    }

    pub(super) fn last_words(&self) -> io::Result<LastWords> {
        Ok(LastWords {
            socket: self.socket.as_fd().try_clone_to_owned()?,
        })
    }

    pub(super) fn send(
        &self,
        bytes: &[u8],
        handles: Vec<OwnedRaw>,
        by: Instant,
    ) -> Result<(), Error> {
        // Nothing else waits here: every send before this one wrote all of it, or broke the writer.
        self.frames
            .push(bytes, self.socket.to_send(handles)?, &[])?;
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
        let frame = self.frames.read(|room| {
            loop {
                let came = came(receive(&self.socket, room))?;
                if came.is_some() || !raw::wait(self.socket.as_fd(), PollFlags::IN, by)? {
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

impl Wire for AsyncFd<Socket> {
    type In = OwnedFd;
    type Out = Descriptor;

    fn try_read(&self, room: &mut [u8]) -> Came<OwnedFd> {
        came(self.try_io(Interest::READABLE, |socket| receive(socket, room)))
    }

    fn try_write(&self, bytes: &[u8], handles: &[Descriptor]) -> Wrote {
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
pub(super) struct AsyncRaw(AsyncFrames<AsyncFd<Socket>>);

impl AsyncRaw {
    pub(super) fn try_send(&self, bytes: &[u8], handles: Vec<OwnedRaw>) -> Result<(), Error> {
        let handles = self.0.wire().get_ref().to_send(handles)?;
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

    /// The same, for what another thread closes.
    fn all_closed_soon(write: &mut io::PipeWriter) -> bool {
        let by = soon();
        while !all_closed(write) {
            if by <= Instant::now() {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        true
    }

    /// How many descriptors of this process are `file`. The system gives the lowest free numbers,
    /// so looking at the first few thousand is enough for a test.
    fn open_here(file: &std::fs::File) -> io::Result<usize> {
        let wanted = rustix::fs::fstat(file)?;
        Ok((0..4096)
            .filter(|number| {
                // SAFETY: only asks about the number, for this one call; one that is not open
                // gives an error.
                let fd = unsafe { BorrowedFd::borrow_raw(*number) };
                rustix::fs::fstat(fd)
                    .is_ok_and(|stat| (stat.st_dev, stat.st_ino) == (wanted.st_dev, wanted.st_ino))
            })
            .count())
    }

    #[test]
    fn a_descriptor_from_a_worker_is_never_open_in_the_main_process() -> Result<(), Error> {
        // A file nobody else in this process has open.
        let file = std::fs::File::open(std::env::current_exe()?)?;
        let (main, worker) = joined()?;
        let many = [file.as_fd(); MAX_DESCRIPTORS];
        send_raw(worker.raw_handle(), &frame_header(4, 1), &many)?;
        assert!(matches!(
            main.recv(Some(soon())),
            Err(Error::Framing(FramingError::LooseHandles))
        ));
        assert_eq!(open_here(&file)?, 1, "only the one this test holds");
        Ok(())
    }

    #[test]
    fn a_descriptor_from_a_worker_never_gets_in_and_breaks_the_channel() -> Result<(), Error> {
        for count in [1, 4, MAX_DESCRIPTORS] {
            let (main, worker) = joined()?;
            let (read, mut write) = traced()?;
            let handles = vec![read.as_fd(); count];
            let stated = u8::try_from(count.min(4)).unwrap_or(4);
            send_raw(worker.raw_handle(), &frame_header(stated, 1), &handles)?;
            drop(handles);
            assert!(matches!(
                main.recv(Some(soon())),
                Err(Error::Framing(FramingError::LooseHandles))
            ));
            drop(read);
            assert!(!all_closed(&mut write), "it waits in the kernel's buffer");
            assert!(matches!(
                main.recv(Some(soon())),
                Err(Error::Framing(FramingError::Broken))
            ));
            drop(main);
            assert!(all_closed_soon(&mut write));
        }
        Ok(())
    }

    #[test]
    fn a_descriptor_without_a_byte_or_in_the_middle_of_a_frame_breaks_the_channel()
    -> Result<(), Error> {
        for before in [&b""[..], &frame_header(0, 4), b"\xC0"] {
            for bytes in [&b""[..], b"ab"] {
                let (main, worker) = joined()?;
                let (read, mut write) = traced()?;
                if !before.is_empty() {
                    send_raw(worker.raw_handle(), before, &[])?;
                }
                send_raw(worker.raw_handle(), bytes, &[read.as_fd()])?;
                assert!(matches!(
                    main.recv(Some(soon())),
                    Err(Error::Framing(FramingError::LooseHandles))
                ));
                drop(read);
                drop(main);
                assert!(all_closed_soon(&mut write));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_descriptor_breaks_the_channel_inside_tokio_too() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let main = main.into_async()?;
        let (read, mut write) = traced()?;
        send_raw(worker.raw_handle(), &frame_header(1, 1), &[read.as_fd()])?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Framing(FramingError::LooseHandles))
        ));
        drop(read);
        drop(main);
        assert!(all_closed_soon(&mut write));
        Ok(())
    }

    #[test]
    fn without_a_thread_to_close_it_there_is_no_channel() {
        let none = raw::Closer::start_on(|_| Err(io::ErrorKind::WouldBlock.into()));
        assert!(
            none.and_then(|closer| Raw::pair_closed_by(&closer))
                .is_err()
        );
    }

    #[test]
    fn a_worker_that_holds_up_what_it_was_sent_gets_no_more() -> Result<(), Error> {
        // A thread that is held up for good.
        let mut thread = None;
        let closer = raw::Closer::start_on(|work| {
            thread = Some(work);
            Ok(())
        })?;
        let (main, worker) = Raw::pair_closed_by(&closer)?;
        for sent in 0..MAX_CLOSING {
            assert_eq!(closer.waiting(), sent, "none was closed here");
            let handle = std::fs::File::open("/dev/null")?.into();
            main.send(b"x", vec![handle], soon())?;
        }
        let handle = std::fs::File::open("/dev/null")?.into();
        assert!(matches!(
            main.send(b"x", vec![handle], soon()),
            Err(Error::PeerBacklogged)
        ));
        // What has no descriptor still goes.
        main.send(b"end", Vec::new(), soon())?;
        drop(main);
        assert_eq!(closer.waiting(), MAX_CLOSING + 1, "and its own end");
        drop(worker);
        drop(closer);
        // The thread goes on: it closes everything and ends.
        thread.ok_or(Error::Closed)?();
        Ok(())
    }

    #[test]
    fn the_worker_sees_the_end_at_once() -> Result<(), Error> {
        let (main, worker) = joined()?;
        main.send(b"last", Vec::new(), soon())?;
        drop(main);
        assert_eq!(worker.recv(Some(soon()))?.bytes, b"last");
        assert!(matches!(worker.recv(Some(soon())), Err(Error::Closed)));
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
