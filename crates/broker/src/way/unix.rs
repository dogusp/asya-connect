//! Linux and macOS: a worker's end is one of a pair of Unix sockets.

use std::io;
use std::os::unix::net::UnixStream;
use std::pin::Pin;
use std::task::{Context, Poll};

use asya_connect_ipc::StreamHandles;
use rustix::net::{Shutdown, sockopt};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use super::{End, Sink};

/// What the system keeps in each direction. Linux' own choice is three times as much, and macOS' 8 KiB,
/// which would make each block eight turns. A worker may ask for more, up to the system's limit.
const BUFFER_BYTES: usize = 64 * 1024;

pub(super) fn worker_end() -> io::Result<(StreamHandles, End)> {
    // Neither is inherited by a program that is started from here.
    let (ours, workers) = UnixStream::pair()?;
    for socket in [&ours, &workers] {
        sockopt::set_socket_send_buffer_size(socket, BUFFER_BYTES)?;
        sockopt::set_socket_recv_buffer_size(socket, BUFFER_BYTES)?;
    }
    ours.set_nonblocking(true)?;
    let (from, to) = tokio::net::UnixStream::from_std(ours)?.into_split();
    let end = End {
        from: Box::new(FromWorker(from)),
        to: Box::new(to),
    };
    Ok((StreamHandles::from_socket(workers.into()), end))
}

/// Its `shutdown` ends this direction alone, and so does dropping it. That the worker is gone is known
/// from the next write: the socket says it earlier only in a way that macOS mixes up with half an end.
impl Sink for OwnedWriteHalf {}

/// The half that is read. When it is dropped, nobody reads here any more, and the worker's next write is
/// refused instead of filling a buffer that nobody empties.
struct FromWorker(OwnedReadHalf);

impl AsyncRead for FromWorker {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, room)
    }
}

impl Drop for FromWorker {
    fn drop(&mut self) {
        // An error means that the worker is gone.
        let socket: &tokio::net::UnixStream = self.0.as_ref();
        let _ = rustix::net::shutdown(socket, Shutdown::Read);
    }
}
