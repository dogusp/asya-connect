//! Windows: a worker's end is two pipes, as that of a server's connection is (docs/PORT.md 3.1).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use asya_connect_ipc::StreamHandles;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::NamedPipeServer;

use super::{ClosedAtTheEnd, End, Sink};
use crate::raw::{self, Direction, OtherEnd};

pub(super) fn worker_end() -> io::Result<(StreamHandles, End)> {
    let (down, workers_down) = raw::pipe(Direction::Down, OtherEnd::Worker)?;
    let (up, workers_up) = raw::pipe(Direction::Up, OtherEnd::Worker)?;
    let end = End {
        from: Box::new(raw::register(up)?),
        to: Box::new(Down(ClosedAtTheEnd::new(raw::register(down)?))),
    };
    Ok((StreamHandles::from_pipes(workers_down, workers_up), end))
}

/// The pipe that the worker reads.
struct Down(ClosedAtTheEnd<NamedPipeServer>);

impl Sink for Down {
    /// The worker cannot write into this pipe, so a read of it waits for as long as the worker has its
    /// end; measured by `windows-relay` (W3).
    fn poll_gone(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Ok(pipe) = self.0.pipe() else {
            return Poll::Ready(());
        };
        let mut nothing = [0; 64];
        loop {
            let mut room = ReadBuf::new(&mut nothing);
            match ready!(Pin::new(&mut *pipe).poll_read(cx, &mut room)) {
                Ok(()) if !room.filled().is_empty() => {}
                Ok(()) | Err(_) => return Poll::Ready(()),
            }
        }
    }
}

impl AsyncWrite for Down {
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
