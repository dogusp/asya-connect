//! Windows: the connection is two pipes, "down" from the server and "up" to it. The socket stays in
//! the main process, which copies (docs/PORT.md 3.1), and says why a connection broke
//! ([`crate::ToWorker::StreamEnded`]), as a pipe only ends.

use std::io;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::NamedPipeClient;

use super::StreamHandles;
use crate::error::{Error, HandleRejection};
use crate::message::StreamKind;
use crate::raw;

pub(super) const COUNT: usize = 2;

/// What is kept of a connection on its way.
pub(super) type Kept = OwnedHandle;

/// Nothing is kept: a pipe on its way stays open, and a second handle here would hide from the
/// relay that the worker closed its own.
#[derive(Debug, Default)]
pub(super) struct Keeper;

impl Keeper {
    pub(super) fn keep(&mut self, _pipe: &OwnedHandle) -> Option<io::Result<Kept>> {
        None
    }

    /// Nothing waits to be closed.
    pub(super) fn closing(&self) -> usize {
        0
    }
}

/// Never called, as nothing is kept: whoever runs the relay ends the connection with it.
pub(super) fn end(_kept: &Kept) {}

impl StreamHandles {
    /// The worker's ends of the two pipes: the one it reads and the one it writes. Both are opened
    /// for overlapped use, from the client's side.
    pub fn from_pipes(down: OwnedHandle, up: OwnedHandle) -> Self {
        Self(vec![down, up])
    }
}

/// A connection: to a server, or to what the main process relays.
#[derive(Debug)]
pub struct ServerStream {
    down: NamedPipeClient,
    /// `None` once our side ended.
    up: Option<NamedPipeClient>,
}

impl ServerStream {
    /// Two pipes, whatever is at the other end of them.
    pub(super) fn from_handles(
        handles: Vec<OwnedHandle>,
        _kind: StreamKind,
    ) -> Result<Self, Error> {
        let actual = handles.len();
        let [down, up] = <[OwnedHandle; COUNT]>::try_from(handles).map_err(|_| {
            Error::from(HandleRejection::WrongCount {
                expected: COUNT,
                actual,
            })
        })?;
        if !raw::is_pipe(down.as_handle()) || !raw::is_pipe(up.as_handle()) {
            return Err(HandleRejection::NotAPipe.into());
        }
        Ok(Self {
            down: raw::register_client(down)?,
            up: Some(raw::register_client(up)?),
        })
    }

    /// Ends our side by closing its pipe, which is how the relay learns of it. What was written
    /// goes first: the runtime closes the pipe in its event loop, after the write under way. So the
    /// loop must turn once more before the process ends (measured by `windows-relay`).
    fn windows_relay_end_of_writing(&mut self) {
        self.up = None;
    }
}

impl AsyncRead for ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.down).poll_read(cx, room) {
            // A pipe says its end as an error; here it is the end of the stream.
            Poll::Ready(Err(error)) if raw::is_gone(&error) => Poll::Ready(Ok(())),
            other => other,
        }
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.up {
            Some(up) => Pin::new(up).poll_write(cx, bytes),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.up {
            Some(up) => Pin::new(up).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    /// Ends our side only.
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.windows_relay_end_of_writing();
        Poll::Ready(Ok(()))
    }
}

/// The relay's ends of a connection made for a test.
#[cfg(test)]
pub(crate) struct TestServer {
    down: OwnedHandle,
    up: OwnedHandle,
    event: OwnedHandle,
}

#[cfg(test)]
impl TestServer {
    /// Exactly `count` bytes, or fewer at the end.
    pub(crate) fn read(&mut self, count: usize) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; count];
        let mut got = 0;
        while let Some(room) = bytes.get_mut(got..).filter(|room| !room.is_empty()) {
            let by = Some(crate::channel::soon());
            match raw::read_by(self.up.as_handle(), room, &self.event, by)? {
                Some(0) => break,
                Some(count) => got += count,
                None => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
        bytes.truncate(got);
        Ok(bytes)
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let by = crate::channel::soon();
        match raw::write_by(self.down.as_handle(), bytes, &self.event, by)? {
            Some(count) if count == bytes.len() => Ok(()),
            _ => Err(io::ErrorKind::TimedOut.into()),
        }
    }
}

/// A connection, and the relay's ends of it.
#[cfg(test)]
pub(crate) fn connected_for_test() -> io::Result<(StreamHandles, TestServer)> {
    let (down, workers_down) = raw::pipe_pair()?;
    let (up, workers_up) = raw::pipe_pair()?;
    let server = TestServer {
        down,
        up,
        event: raw::event()?,
    };
    Ok((StreamHandles::from_pipes(workers_down, workers_up), server))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::SecretPages;

    #[tokio::test]
    async fn what_is_no_pipe_is_refused() -> Result<(), Error> {
        let (pipe, _other) = raw::pipe_pair()?;
        let memory = SecretPages::create(1)?.for_worker()?;
        assert!(matches!(
            StreamHandles::from_pipes(pipe, memory).into_stream(),
            Err(Error::HandleRejected(HandleRejection::NotAPipe))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn a_relayed_connection_is_two_pipes_too() -> Result<(), Error> {
        let (handles, mut server) = connected_for_test()?;
        let mut stream = handles.into_stream_of(StreamKind::Relayed)?;
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"x").await?;
        assert_eq!(server.read(1)?, b"x");
        Ok(())
    }
}
