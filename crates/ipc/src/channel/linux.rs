//! Linux: a `SOCK_SEQPACKET` Unix socket pair, one message per packet, descriptors passed with
//! `SCM_RIGHTS`.
//!
//! The kernel keeps packet boundaries on a sequenced-packet socket, so a message can never be
//! split, merged or forged by a misbehaving peer: what a `recvmsg` returns is exactly what one
//! `sendmsg` sent, or the call reports that it had to cut it (`MSG_TRUNC`, `MSG_CTRUNC`), which
//! is refused here. A packet is sent whole by one call or not at all, so nothing waits in a
//! buffer of ours: the kernel's holds what the other side has not read yet.
//!
//! The packet code is written once ([`send_once`], [`recv_once`]), never waiting; [`Raw`] waits
//! with `poll`, [`AsyncRaw`] for readiness through Tokio.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};
use tokio::io::unix::AsyncFd;
use zeroize::{Zeroize as _, Zeroizing};

use super::{MAX_HANDLES_PER_PACKET, Packet};
use crate::MAX_PACKET_BYTES;
use crate::error::{Error, HandleRejection};
use crate::handle::{BorrowedRaw, OwnedRaw};
use crate::raw;

/// The send buffer of each end. Above the largest packet with room to spare, so that a full-size
/// message always fits, and small enough that a worker that stops reading is noticed early. The
/// kernel caps the request at `net.core.wmem_max` and doubles it for its bookkeeping.
const SEND_BUFFER_BYTES: usize = 4 * MAX_PACKET_BYTES;

/// The size of the send-side control buffer (with room for rustix to align it).
const CONTROL_SPACE: usize = rustix::cmsg_space!(ScmRights(MAX_HANDLES_PER_PACKET));

/// Linux aligns control messages to `sizeof(long)` (`CMSG_ALIGN`).
const fn cmsg_align(len: usize) -> usize {
    let align = size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// `CMSG_SPACE` for exactly [`MAX_HANDLES_PER_PACKET`] descriptors: the aligned `struct cmsghdr`
/// (`size_t cmsg_len; int cmsg_level; int cmsg_type;`) followed by the aligned descriptors.
///
/// The receive buffer must be exactly this large, not larger: the kernel installs as many
/// descriptors as fit in the buffer it is given, so any slack would silently raise the limit.
const RECV_CONTROL_LEN: usize = cmsg_align(size_of::<usize>() + 2 * size_of::<i32>())
    + cmsg_align(MAX_HANDLES_PER_PACKET * size_of::<i32>());

/// The receive control buffer, aligned for `struct cmsghdr` so that rustix uses all of it from
/// its first byte.
#[repr(C, align(8))]
struct RecvControl([MaybeUninit<u8>; RECV_CONTROL_LEN]);

// `struct cmsghdr` is aligned like `size_t`; checked when compiling.
const _: () = assert!(align_of::<RecvControl>() >= align_of::<usize>());

/// Which side an end is, and so whether handles may come to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// The main process: gives handles, takes none.
    Main,
    /// A worker or helper.
    Worker,
}

/// Nobody needs to be told who the peer is.
pub(super) fn this_process() -> io::Result<Option<OwnedRaw>> {
    Ok(None)
}

/// Sends one packet without waiting.
fn send_once(fd: BorrowedFd<'_>, bytes: &[u8], handles: &[OwnedFd]) -> Result<(), Errno> {
    let handles: Vec<BorrowedFd<'_>> = handles.iter().map(AsFd::as_fd).collect();
    let mut space = [MaybeUninit::<u8>::uninit(); CONTROL_SPACE];
    let mut control = SendAncillaryBuffer::new(&mut space);
    // The callers limited `handles` to what CONTROL_SPACE holds, so the push succeeds; if it
    // ever did not, sending without the descriptors would be wrong, so refuse.
    if !handles.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&handles)) {
        return Err(Errno::NOBUFS);
    }
    loop {
        let sent = rustix::net::sendmsg(
            fd,
            &[IoSlice::new(bytes)],
            &mut control,
            SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
        );
        return match sent {
            Err(Errno::INTR) => continue,
            Err(errno) => Err(errno),
            // A sequenced packet is sent whole or not at all.
            Ok(sent) if sent != bytes.len() => Err(Errno::MSGSIZE),
            Ok(_) => Ok(()),
        };
    }
}

/// Receives one packet without waiting. The outer `Err` is the system call's own failure
/// (`EAGAIN` among them); the inner result is the packet or why it was refused.
fn recv_once(fd: BorrowedFd<'_>, role: Role) -> Result<Result<Packet, Error>, Errno> {
    let mut room_for_bytes = vec![0u8; MAX_PACKET_BYTES];
    let mut space = RecvControl([MaybeUninit::uninit(); RECV_CONTROL_LEN]);
    // The main process takes no descriptor, so it gives no room for one: the kernel then drops
    // what a worker sent without ever putting it into this process, and says so.
    // Dropping closes it, in this call and on this thread, and closing a socket waits for as long as
    // its `SO_LINGER` says. Nothing here can prevent that: the worker's seccomp filter does, which
    // allows no `SO_LINGER` (`SETTABLE_SOCKET_OPTIONS` in the sandbox crate).
    let room: &mut [MaybeUninit<u8>] = match role {
        Role::Worker => &mut space.0,
        Role::Main => &mut [],
    };
    let mut control = RecvAncillaryBuffer::new(room);
    let received = loop {
        let received = rustix::net::recvmsg(
            fd,
            &mut [IoSliceMut::new(&mut room_for_bytes)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
        );
        match received {
            // `ECONNRESET`: when a peer closes its end with packets of ours still unread, the
            // kernel reports this once, before the packets that peer sent and that are still
            // queued here. Those are read first; the end comes after them as an empty read.
            Err(Errno::INTR | Errno::CONNRESET) => {}
            Err(errno) => return Err(errno),
            Ok(received) => break received,
        }
    };
    // Keep only what arrived: a packet may wait in a queue, and most are a few bytes. It can be what
    // the user typed, so nothing of it stays in the large buffer.
    let arrived = room_for_bytes.get_mut(..received.bytes).unwrap_or_default();
    let mut bytes = Zeroizing::new(arrived.to_vec());
    arrived.zeroize();
    // Own every descriptor first, so that each return below closes them. Anything left in the
    // control buffer (another kind of control message) is dropped with it; rustix closes
    // descriptors it did not hand out.
    let mut handles = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(came) = message {
            handles.extend(came);
        }
    }
    if received.flags.contains(ReturnFlags::CTRUNC) {
        return Ok(Err(match role {
            Role::Worker => Error::ControlTruncated,
            Role::Main => Error::HandleFromWorker,
        }));
    }
    if received.flags.contains(ReturnFlags::TRUNC) {
        return Ok(Err(Error::Truncated {
            max: MAX_PACKET_BYTES,
        }));
    }
    // An empty read is how the kernel reports that the other end closed, but a peer can also
    // send an empty packet. It is the end only if the other end has shut down (`POLLRDHUP`) and
    // no bytes are left queued (`FIONREAD` sums the queued packets of a sequenced-packet socket):
    // otherwise packets the peer sent before closing would be lost. An empty packet that is the
    // last thing a peer sent before it closed cannot be told from the end, and means the same.
    if received.bytes == 0 {
        let end = peer_hung_up(fd)? && rustix::io::ioctl_fionread(fd)? == 0;
        return Ok(Err(if end {
            Error::Closed
        } else {
            Error::EmptyPacket
        }));
    }
    Ok(Ok(Packet {
        bytes: std::mem::take(&mut *bytes),
        handles,
    }))
}

/// Whether the other end has shut down, asked without waiting.
fn peer_hung_up(fd: BorrowedFd<'_>) -> Result<bool, Errno> {
    let mut fds = [PollFd::new(&fd, PollFlags::RDHUP)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        match rustix::event::poll(&mut fds, Some(&now)) {
            Ok(_) => {
                return Ok(fds[0]
                    .revents()
                    .intersects(PollFlags::RDHUP | PollFlags::HUP));
            }
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(errno),
        }
    }
}

/// Turns a failed send into the crate's error: a vanished peer is [`Error::Closed`].
///
/// `EPIPE` is the rule; `ECONNRESET` comes once when the peer closed with packets of ours unread.
/// `ECONNREFUSED` comes from kernels before 6.2 (read in 5.11 and 6.1, `unix_dgram_sendmsg`) when
/// the send meets the other end while it is closing, and after it `ENOTCONN`, as those kernels
/// then take the socket for an unconnected one; newer ones say `EPIPE` there too.
fn send_error(errno: Errno) -> Error {
    match errno {
        Errno::PIPE | Errno::CONNRESET | Errno::CONNREFUSED | Errno::NOTCONN => Error::Closed,
        other => Error::Io(other.into()),
    }
}

/// An end that waits in the kernel.
#[derive(Debug)]
pub(super) struct Raw {
    fd: OwnedFd,
    role: Role,
}

impl Raw {
    pub(super) fn pair() -> io::Result<(Raw, OwnedRaw)> {
        let (main, worker) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        for end in [&main, &worker] {
            rustix::net::sockopt::set_socket_send_buffer_size(end, SEND_BUFFER_BYTES)?;
        }
        let main = Raw {
            fd: main,
            role: Role::Main,
        };
        Ok((main, worker))
    }

    /// Takes the worker's end, if it is a sequenced-packet Unix socket.
    pub(super) fn worker_end(fd: OwnedFd) -> Result<Raw, Error> {
        let ours = rustix::net::getsockname(&fd)
            .is_ok_and(|name| name.address_family() == AddressFamily::UNIX)
            && rustix::net::sockopt::socket_type(&fd) == Ok(SocketType::SEQPACKET);
        if !ours {
            return Err(HandleRejection::NotAChannel.into());
        }
        Ok(Raw {
            fd,
            role: Role::Worker,
        })
    }

    pub(super) fn bind_peer(&mut self, _peer: Option<OwnedRaw>) {}

    pub(super) fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.fd.as_fd()
    }

    pub(super) fn last_words(&self) -> io::Result<LastWords> {
        Ok(LastWords {
            fd: self.fd.try_clone()?,
        })
    }

    pub(super) fn send(
        &self,
        bytes: &[u8],
        handles: Vec<OwnedRaw>,
        by: Instant,
    ) -> Result<(), Error> {
        loop {
            match send_once(self.fd.as_fd(), bytes, &handles) {
                Ok(()) => return Ok(()),
                Err(Errno::AGAIN) => {
                    if !raw::wait(self.fd.as_fd(), PollFlags::OUT, Some(by))? {
                        return Err(Error::Timeout);
                    }
                }
                Err(errno) => return Err(send_error(errno)),
            }
        }
    }

    pub(super) fn recv(&self, by: Option<Instant>) -> Result<Packet, Error> {
        loop {
            match recv_once(self.fd.as_fd(), self.role) {
                Ok(result) => return result,
                Err(Errno::AGAIN) => {
                    if !raw::wait(self.fd.as_fd(), PollFlags::IN, by)? {
                        return Err(Error::Timeout);
                    }
                }
                Err(errno) => return Err(Error::Io(errno.into())),
            }
        }
    }

    pub(super) fn into_async(self) -> Result<AsyncRaw, Error> {
        Ok(AsyncRaw {
            fd: raw::register(self.fd)?,
            role: self.role,
        })
    }
}

/// An end inside Tokio.
#[derive(Debug)]
pub(super) struct AsyncRaw {
    fd: AsyncFd<OwnedFd>,
    role: Role,
}

impl AsyncRaw {
    pub(super) fn try_send(&self, bytes: &[u8], handles: Vec<OwnedRaw>) -> Result<(), Error> {
        match send_once(self.fd.get_ref().as_fd(), bytes, &handles) {
            Ok(()) => Ok(()),
            Err(Errno::AGAIN) => Err(Error::PeerBacklogged),
            Err(errno) => Err(send_error(errno)),
        }
    }

    pub(super) async fn send(&self, bytes: &[u8]) -> Result<(), Error> {
        loop {
            let mut guard = self.fd.writable().await?;
            match send_once(guard.get_inner().as_fd(), bytes, &[]) {
                Ok(()) => return Ok(()),
                Err(Errno::AGAIN) => guard.clear_ready(),
                Err(errno) => return Err(send_error(errno)),
            }
        }
    }

    /// The kernel keeps what was sent after this process ended.
    pub(super) async fn send_last(&self, bytes: &[u8], by: Instant) -> Result<(), Error> {
        tokio::time::timeout_at(by.into(), self.send(bytes))
            .await
            .map_err(|_| Error::Timeout)?
    }

    pub(super) async fn recv(&self) -> Result<Packet, Error> {
        loop {
            let mut guard = self.fd.readable().await?;
            match recv_once(guard.get_inner().as_fd(), self.role) {
                Ok(result) => return result,
                Err(Errno::AGAIN) => guard.clear_ready(),
                Err(errno) => return Err(Error::Io(errno.into())),
            }
        }
    }

    pub(super) fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.fd.get_ref().as_fd()
    }
}

/// See [`super::LastWords`].
#[derive(Debug)]
pub(super) struct LastWords {
    fd: OwnedFd,
}

impl LastWords {
    pub(super) fn say(&self, message: &[u8]) -> bool {
        rustix::net::send(&self.fd, message, SendFlags::NOSIGNAL | SendFlags::DONTWAIT).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{joined, soon};

    /// Sends what this crate never would.
    fn send_raw(from: BorrowedFd<'_>, bytes: &[u8], handles: &[BorrowedFd<'_>]) -> io::Result<()> {
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(253))];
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

    /// The reading end of a pipe, and the writing end, which says when every copy of the first
    /// is closed: nothing of it is left anywhere, in this process or on the way.
    fn traced() -> io::Result<(OwnedFd, OwnedFd)> {
        let (read, write) = io::pipe()?;
        Ok((read.into(), write.into()))
    }

    fn all_closed(write: &OwnedFd) -> io::Result<bool> {
        let mut fds = [PollFd::new(write, PollFlags::OUT)];
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        rustix::event::poll(&mut fds, Some(&now))?;
        Ok(fds[0].revents().contains(PollFlags::ERR))
    }

    #[test]
    fn a_descriptor_from_a_worker_never_gets_in() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let (read, write) = traced()?;
        send_raw(worker.raw_handle(), b"x", &[read.as_fd()])?;
        send_raw(worker.raw_handle(), b"", &[read.as_fd()])?;
        send_raw(worker.raw_handle(), b"many", &[read.as_fd(); 253])?;
        drop(read);
        for _ in 0..3 {
            assert!(!all_closed(&write)?);
            assert!(matches!(
                main.recv(Some(soon())),
                Err(Error::HandleFromWorker)
            ));
        }
        assert!(all_closed(&write)?);
        Ok(())
    }

    #[test]
    fn a_worker_gets_as_many_as_a_packet_may_carry_and_keeps_none_of_more() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let (read, write) = traced()?;
        let most = [read.as_fd(); MAX_HANDLES_PER_PACKET];
        send_raw(main.raw_handle(), b"x", &most)?;
        assert_eq!(
            worker.recv(Some(soon()))?.handles.len(),
            MAX_HANDLES_PER_PACKET
        );
        send_raw(
            main.raw_handle(),
            b"x",
            &[read.as_fd(); MAX_HANDLES_PER_PACKET + 1],
        )?;
        drop(read);
        assert!(matches!(
            worker.recv(Some(soon())),
            Err(Error::ControlTruncated)
        ));
        assert!(all_closed(&write)?);
        Ok(())
    }

    #[test]
    fn a_handle_that_could_not_be_sent_is_closed() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let (read, write) = traced()?;
        drop(worker);
        assert!(main.send(b"x", vec![read], soon()).is_err());
        assert!(all_closed(&write)?);
        Ok(())
    }

    #[test]
    fn received_descriptors_are_close_on_exec() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let (read, _write) = traced()?;
        main.send(b"x", vec![read], soon())?;
        for handle in worker.recv(Some(soon()))?.handles {
            let flags = rustix::io::fcntl_getfd(&handle).map_err(io::Error::from)?;
            assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        }
        Ok(())
    }

    #[test]
    fn a_packet_that_is_too_large_is_cut_and_refused() -> Result<(), Error> {
        let (main, worker) = joined()?;
        send_raw(worker.raw_handle(), &vec![0; MAX_PACKET_BYTES + 1], &[])?;
        assert!(matches!(
            main.recv(Some(soon())),
            Err(Error::Truncated { .. })
        ));
        Ok(())
    }

    #[test]
    fn an_empty_packet_is_not_the_end_while_something_follows() -> Result<(), Error> {
        for closed in [false, true] {
            let (main, worker) = joined()?;
            send_raw(worker.raw_handle(), &[], &[])?;
            worker.send(b"after", Vec::new(), soon())?;
            let keep = (!closed).then_some(worker);
            assert!(matches!(main.recv(Some(soon())), Err(Error::EmptyPacket)));
            assert_eq!(main.recv(Some(soon()))?.bytes, b"after");
            drop(keep);
            assert!(matches!(main.recv(Some(soon())), Err(Error::Closed)));
        }
        Ok(())
    }

    #[test]
    fn an_empty_packet_just_before_the_end_ends_the_channel() -> Result<(), Error> {
        let (main, worker) = joined()?;
        worker.send(b"last", Vec::new(), soon())?;
        send_raw(worker.raw_handle(), &[], &[])?;
        drop(worker);
        assert_eq!(main.recv(Some(soon()))?.bytes, b"last");
        for _ in 0..2 {
            assert!(matches!(main.recv(Some(soon())), Err(Error::Closed)));
        }
        Ok(())
    }

    #[tokio::test]
    async fn empty_packets_are_told_from_the_end_inside_tokio_too() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let main = main.into_async()?;
        send_raw(worker.raw_handle(), &[], &[])?;
        assert!(matches!(main.recv().await, Err(Error::EmptyPacket)));
        send_raw(worker.raw_handle(), &[], &[])?;
        worker.send(b"after", Vec::new(), soon())?;
        drop(worker);
        assert!(matches!(main.recv().await, Err(Error::EmptyPacket)));
        assert_eq!(main.recv().await?.bytes, b"after");
        assert!(matches!(main.recv().await, Err(Error::Closed)));
        Ok(())
    }

    #[test]
    fn a_reset_is_reported_to_a_send_as_the_end() -> Result<(), Error> {
        let (main, worker) = joined()?;
        main.send(b"unread", Vec::new(), soon())?;
        drop(worker);
        // First the reset, then the broken pipe.
        assert_eq!(
            send_once(main.raw_handle(), b"x", &[]),
            Err(Errno::CONNRESET)
        );
        assert_eq!(send_once(main.raw_handle(), b"x", &[]), Err(Errno::PIPE));
        for errno in [
            Errno::PIPE,
            Errno::CONNRESET,
            Errno::CONNREFUSED,
            Errno::NOTCONN,
        ] {
            assert!(matches!(send_error(errno), Error::Closed));
        }
        assert!(matches!(send_error(Errno::NOBUFS), Error::Io(_)));
        Ok(())
    }

    #[test]
    fn both_ends_have_room_for_the_largest_packet() -> Result<(), Error> {
        let (main, worker) = joined()?;
        for end in [&main, &worker] {
            // The kernel doubles the request (or its cap, `net.core.wmem_max`).
            let size = rustix::net::sockopt::socket_send_buffer_size(end.raw_handle())
                .map_err(io::Error::from)?;
            assert!(size >= 2 * MAX_PACKET_BYTES);
        }
        Ok(())
    }

    #[test]
    fn another_kind_of_socket_is_no_channel() -> Result<(), Error> {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair()?;
        let udp = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        for other in [OwnedFd::from(stream), OwnedFd::from(udp)] {
            assert!(matches!(
                Raw::worker_end(other),
                Err(Error::HandleRejected(HandleRejection::NotAChannel))
            ));
        }
        Ok(())
    }
}
