//! A connection to a server as a worker has it, and how it is handed over: made and connected by
//! the main process, never by the worker.
//!
//! On Linux and macOS the worker gets the socket itself. On Windows it gets two pipes, one for each
//! direction, and the main process copies between them and the socket it keeps
//! (docs/PORT.md 3.1). [`ServerStream`] is the same to use on all three.
//!
//! **A handed-over connection is kept by its sender until the receiver says it has it**
//! ([`UntakenStreams`]): macOS shuts down a socket that only a message on its way still holds,
//! whenever any process closes a local socket (XNU `unp_gc`). What is kept is a socket the receiver
//! has too, so closing it is made where a receiver that means harm cannot hold up the sender.

use std::collections::BTreeMap;
use std::io;

use crate::error::{Error, HandleRejection};
use crate::handle::OwnedRaw;
use crate::message::SocketId;

#[cfg_attr(unix, path = "stream/unix.rs")]
#[cfg_attr(windows, path = "stream/windows.rs")]
mod sys;

pub use sys::ServerStream;

/// The most connections that may be on their way to one worker. One more, and the worker does not
/// read its messages.
pub const MAX_UNTAKEN_STREAMS: usize = 64;

/// The handles of one connection, before the receiver looked at them.
#[derive(Debug)]
pub struct StreamHandles(Vec<OwnedRaw>);

impl StreamHandles {
    /// How many handles a connection is on this system.
    pub const COUNT: usize = sys::COUNT;

    /// The handles that came with a message.
    ///
    /// # Errors
    ///
    /// [`Error::HandleRejected`] for another number than [`COUNT`](Self::COUNT).
    pub fn from_received(handles: Vec<OwnedRaw>) -> Result<Self, Error> {
        if handles.len() == Self::COUNT {
            Ok(Self(handles))
        } else {
            Err(HandleRejection::WrongCount {
                expected: Self::COUNT,
                actual: handles.len(),
            }
            .into())
        }
    }

    /// The handles, to be sent.
    pub(crate) fn into_handles(self) -> Vec<OwnedRaw> {
        self.0
    }

    /// Checks that the handles are a connection, and makes it ready for this runtime.
    ///
    /// # Errors
    ///
    /// [`Error::HandleRejected`] naming what is wrong; [`Error::ConnectionLost`] when the server
    /// ended the connection since it was made (found here on Linux and macOS; on Windows the main
    /// process says so); [`Error::NoRuntime`] outside a Tokio runtime.
    pub fn into_stream(self) -> Result<ServerStream, Error> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(Error::NoRuntime);
        }
        ServerStream::from_handles(self.0)
    }
}

/// The sender's side of handing connections over: keeps what must be kept of each until the
/// receiver took it, and knows which numbers are in use.
#[derive(Debug, Default)]
pub struct UntakenStreams {
    kept: BTreeMap<SocketId, Vec<sys::Kept>>,
}

impl UntakenStreams {
    /// Notes that `stream` is being handed over as `id`, and gives the handles to send. If they
    /// could not be sent, call [`forget`](Self::forget).
    ///
    /// # Errors
    ///
    /// [`Error::StreamInUse`]; [`Error::PeerBacklogged`] when [`MAX_UNTAKEN_STREAMS`] are on their
    /// way already; [`Error::Io`] when the system refuses a second handle.
    pub fn hand_over(
        &mut self,
        id: SocketId,
        stream: StreamHandles,
    ) -> Result<Vec<OwnedRaw>, Error> {
        if self.kept.contains_key(&id) {
            return Err(Error::StreamInUse { id: id.0 });
        }
        if self.kept.len() >= MAX_UNTAKEN_STREAMS {
            return Err(Error::PeerBacklogged);
        }
        let kept: io::Result<Vec<sys::Kept>> = stream.0.iter().filter_map(sys::keep).collect();
        self.kept.insert(id, kept?);
        Ok(stream.into_handles())
    }

    /// The receiver has `id`: what was kept of it is closed. This never waits, whatever the
    /// receiver did to the connection.
    ///
    /// # Errors
    ///
    /// [`Error::Unexpected`] for a number that is not on its way.
    pub fn took(&mut self, id: SocketId) -> Result<(), Error> {
        self.forget(id).then_some(()).ok_or(Error::Unexpected {
            expected: "Took for a connection that was handed over",
            actual: "another Took",
        })
    }

    /// Lets go of `id`; whether it was on its way.
    pub fn forget(&mut self, id: SocketId) -> bool {
        self.kept.remove(&id).is_some()
    }
}

#[cfg(test)]
pub(crate) use sys::connected_for_test;

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn bytes_cross_both_ways_and_each_way_ends_by_itself() -> Result<(), Error> {
        let (handles, mut server) = connected_for_test()?;
        let mut stream = handles.into_stream()?;
        stream.write_all(b"from the worker").await?;
        stream.flush().await?;
        assert_eq!(server.read(15)?, b"from the worker");
        server.write(b"from the server")?;
        let mut room = [0; 15];
        stream.read_exact(&mut room).await?;
        assert_eq!(&room, b"from the server");
        // Our side ends; the other way still works.
        stream.shutdown().await?;
        assert!(stream.write_all(b"x").await.is_err());
        // Lets a system that closes in its event loop do so.
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(server.read(1)?, b"");
        server.write(b"bye")?;
        drop(server);
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await?;
        assert_eq!(rest, b"bye");
        Ok(())
    }

    #[test]
    fn a_connection_outside_a_runtime_is_an_error() -> Result<(), Error> {
        let (handles, _server) = connected_for_test()?;
        assert!(matches!(handles.into_stream(), Err(Error::NoRuntime)));
        Ok(())
    }

    #[test]
    fn another_number_of_handles_is_no_connection() {
        assert!(matches!(
            StreamHandles::from_received(Vec::new()),
            Err(Error::HandleRejected(HandleRejection::WrongCount { .. }))
        ));
    }

    #[test]
    fn a_number_is_used_once_until_it_was_taken() -> Result<(), Error> {
        let mut streams = UntakenStreams::default();
        let (one, _server) = connected_for_test()?;
        let (two, _server) = connected_for_test()?;
        let (three, _server) = connected_for_test()?;
        assert_eq!(
            streams.hand_over(SocketId(5), one)?.len(),
            StreamHandles::COUNT
        );
        assert!(matches!(
            streams.hand_over(SocketId(5), two),
            Err(Error::StreamInUse { id: 5 })
        ));
        assert!(matches!(
            streams.took(SocketId(6)),
            Err(Error::Unexpected { .. })
        ));
        streams.took(SocketId(5))?;
        assert!(streams.took(SocketId(5)).is_err());
        streams.hand_over(SocketId(5), three)?;
        assert!(streams.forget(SocketId(5)));
        assert!(!streams.forget(SocketId(5)));
        Ok(())
    }

    #[test]
    fn a_receiver_that_takes_nothing_is_noticed() -> Result<(), Error> {
        let mut streams = UntakenStreams::default();
        for id in 0..MAX_UNTAKEN_STREAMS {
            // What they are does not matter here.
            streams
                .kept
                .insert(SocketId(u32::try_from(id).unwrap_or(u32::MAX)), Vec::new());
        }
        let (one_more, _server) = connected_for_test()?;
        assert!(matches!(
            streams.hand_over(SocketId(u32::MAX), one_more),
            Err(Error::PeerBacklogged)
        ));
        Ok(())
    }
}
