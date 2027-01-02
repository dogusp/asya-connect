//! A way between a worker and something that is no server: another worker, behind whose server the next
//! one is reached (a jump host), a proxy command, or the display that programs with windows are shown on
//! (docs/SSH.md 6.1).
//!
//! ```text
//! worker <--> its end | this process: two copies | the other's end <--> worker, program or display
//! ```
//!
//! - **The workers never meet.** Each has one end of a pair of its own, and this process copies between
//!   the pairs. So neither can send the other a descriptor, and each keeps its own only until the way is
//!   over.
//! - **It never looks at a byte**, as a relay does not. What goes by here is what one server sends
//!   through another, or what a program says.
//! - **Each direction ends by itself.** What one side ended, the other reads as the end, after the last
//!   byte, and can go on writing (RFC 9293 section 3.6).
//! - **A slow reader slows the writer down.** One block waits here in each direction, and as much in the
//!   system's own buffer.
//! - **Nobody is told why it ended.** A worker that reads the end asks no more: the reason is the other
//!   session's, or the program's ([`RunningProxy`](crate::RunningProxy)).
//! - **It lasts as long as both use it.** An end that is silent and never closed keeps it, until the
//!   session ends that has it among its [`Relays`](crate::Relays).
//!
//! On **Linux and macOS** (`way/unix.rs`) a worker's end is a Unix socket, which the worker tells from a
//! server's by its family ([`StreamKind::Relayed`]); on **Windows** (`way/windows.rs`) it is two pipes, as
//! a server's is.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use asya_connect_ipc::{StreamHandles, StreamKind};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};

use crate::handover::Handover;
use crate::relay::BLOCK_BYTES;

#[cfg_attr(unix, path = "way/unix.rs")]
#[cfg_attr(windows, path = "way/windows.rs")]
mod system;

/// Where the bytes of one direction go.
trait Sink: AsyncWrite + Send + Unpin {
    /// Ready once nobody reads on the other side any more, where the system says so without being
    /// written to. Where it does not, the next write fails.
    fn poll_gone(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

/// One end, as this process has it. Each half is closed by itself.
struct End {
    from: Box<dyn AsyncRead + Send + Unpin>,
    to: Box<dyn Sink>,
}

/// Something of this process's own, whose end is its `shutdown`.
struct Other<W>(W);

impl<W: AsyncWrite + Send + Unpin> Sink for Other<W> {}

impl<W: AsyncWrite + Unpin> AsyncWrite for Other<W> {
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

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// A pipe to write into, which says that nothing more comes by being closed: it knows no other way.
pub(crate) struct ClosedAtTheEnd<W>(Option<W>);

impl<W> ClosedAtTheEnd<W> {
    pub(crate) fn new(pipe: W) -> Self {
        Self(Some(pipe))
    }

    /// The pipe, until it was closed.
    fn pipe(&mut self) -> io::Result<&mut W> {
        self.0
            .as_mut()
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ClosedAtTheEnd<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.pipe()?).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.pipe()?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(pipe) = &mut self.0 {
            let flushed = ready!(Pin::new(pipe).poll_flush(cx));
            // What is in it is still read, and then the end.
            self.0 = None;
            return Poll::Ready(flushed);
        }
        Poll::Ready(Ok(()))
    }
}

/// Both ends of a way as this process has them, and the copying between them. Nothing is copied until
/// [`run`](Self::run); dropping it closes both.
pub struct Way {
    one: End,
    other: End,
}

impl fmt::Debug for Way {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Way").finish_non_exhaustive()
    }
}

impl Way {
    /// A way between two workers: an end for each, and the way, to be started among the
    /// [`Relays`](crate::Relays) of the session that is reached through it.
    ///
    /// # Errors
    ///
    /// The system gave no sockets or pipes, or there is no runtime to copy on.
    ///
    /// # Panics
    ///
    /// In a Tokio runtime without I/O; Asya Connect's have it.
    pub fn new() -> io::Result<(Handover, Handover, Self)> {
        let (one_handles, one) = worker_end()?;
        let (other_handles, other) = worker_end()?;
        Ok((
            handover(one_handles),
            handover(other_handles),
            Self { one, other },
        ))
    }

    /// A way between a worker and something of this process. Its `shutdown` must end what the other side
    /// reads, as a socket's does.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    ///
    /// # Panics
    ///
    /// As [`new`](Self::new).
    pub fn to(
        other: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    ) -> io::Result<(Handover, Self)> {
        let (handles, one) = worker_end()?;
        let (from, to) = split(other);
        let other = End {
            from: Box::new(from),
            to: Box::new(Other(to)),
        };
        Ok((handover(handles), Self { one, other }))
    }

    /// Copies in both directions until both are over.
    pub async fn run(self) {
        let Self { one, other } = self;
        tokio::join!(copy(one.from, other.to), copy(other.from, one.to));
    }
}

fn worker_end() -> io::Result<(StreamHandles, End)> {
    // Registering a socket or a pipe outside a runtime would panic.
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    system::worker_end()
}

fn handover(handles: StreamHandles) -> Handover {
    Handover {
        kind: StreamKind::Relayed,
        handles,
        relay: None,
    }
}

/// Copies until `from` ends, which `to` is then told, or until nobody takes anything any more. Both
/// halves are closed when this returns, so whoever still writes into `from` is refused, and the other
/// direction goes on by itself.
async fn copy(mut from: Box<dyn AsyncRead + Send + Unpin>, mut to: Box<dyn Sink>) {
    let mut block = vec![0; BLOCK_BYTES];
    loop {
        let read = tokio::select! {
            biased;
            () = std::future::poll_fn(|cx| to.poll_gone(cx)) => return,
            read = from.read(&mut block) => read,
        };
        // An error is a pipe's way to say that its other end is closed; a socket's, that it broke.
        let Ok(count @ 1..) = read else {
            break;
        };
        if to.write_all(&block[..count]).await.is_err() || to.flush().await.is_err() {
            return;
        }
    }
    // Fails when nobody is there any more.
    let _ = to.shutdown().await;
}

#[cfg(test)]
mod tests;
