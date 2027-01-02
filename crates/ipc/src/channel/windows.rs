//! Windows: a byte pipe with our own frame ([`crate::framed`]), handles duplicated into the worker
//! and named in the frame by their numbers there.
//!
//! - **A handle is put into the worker when its frame joins the queue**, and is taken back if the
//!   frame is not written. The worker's process is the one [`super::Channel::bind_peer`] named.
//! - **The main process never makes anything of a number**: it refuses a frame that states handles.
//! - **Before there is a runtime**, and for the last message of a process, reads and writes wait for
//!   an event with a deadline. The last message must go this way: the runtime copies what is
//!   written and says "written" before the system took it, so a process that ended then could take
//!   its last words with it. The pipe keeps the order of both ways, as it keeps the writes that
//!   wait in the order they were made. What the pipe took, the other side can read after this end
//!   is gone.

use std::io;
use std::os::windows::io::{AsHandle, BorrowedHandle, OwnedHandle};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};

use super::framing::{AsyncFrames, Came, Frames, Wire, Wrote};
use super::{MAX_LAST_WORDS_BYTES, Packet};
use crate::error::{Error, HandleRejection};
use crate::framed::{Carried, Frame, HEADER_BYTES, HandlesIn, header as frame_header};
use crate::handle::{BorrowedRaw, OwnedRaw};
use crate::raw;

/// How long a panicking process tries to say why.
const LAST_WORDS_WAIT: Duration = Duration::from_secs(1);

/// This process, for a channel whose both ends are in it.
pub(super) fn this_process() -> io::Result<Option<OwnedRaw>> {
    raw::this_process().map(Some)
}

/// A handle that is in the other process already, and ours to take back until its frame went.
#[derive(Debug)]
struct PeerHandle {
    peer: Arc<OwnedHandle>,
    number: u64,
    delivered: bool,
}

impl Carried for PeerHandle {
    fn delivered(mut self) {
        self.delivered = true;
    }
}

impl Drop for PeerHandle {
    fn drop(&mut self) {
        if !self.delivered {
            raw::take_back(&self.peer, self.number);
        }
    }
}

/// Puts `handles` into the other process. If one does not go, none stays there.
fn give_all(
    peer: Option<&Arc<OwnedHandle>>,
    handles: Vec<OwnedRaw>,
) -> Result<(Vec<PeerHandle>, Vec<u64>), Error> {
    if handles.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let peer = peer.ok_or(Error::NoPeer)?;
    let mut given = Vec::with_capacity(handles.len());
    for handle in handles {
        given.push(PeerHandle {
            peer: Arc::clone(peer),
            number: raw::give(peer, handle)?,
            delivered: false,
        });
    }
    let numbers = given.iter().map(|handle| handle.number).collect();
    Ok((given, numbers))
}

/// Takes the handles a frame names, in the worker. Every one of them is taken before an error is
/// reported, so that none stays open unowned.
fn packet(frame: Frame<OwnedHandle>) -> Result<Packet, Error> {
    let taken: Vec<Result<OwnedHandle, Error>> =
        frame.numbers.into_iter().map(raw::adopt).collect();
    Ok(Packet {
        bytes: frame.payload,
        handles: taken.into_iter().collect::<Result<_, _>>()?,
    })
}

/// Which end of the pipe this is: the runtime has a type for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The main process's.
    Server,
    /// The worker's.
    Client,
}

/// An end that waits for an event.
#[derive(Debug)]
pub(super) struct Raw {
    pipe: OwnedHandle,
    end: End,
    /// One for each direction, as one thread may receive while another sends.
    readable: OwnedHandle,
    writable: OwnedHandle,
    peer: Option<Arc<OwnedHandle>>,
    frames: Frames<OwnedHandle, PeerHandle>,
}

impl Raw {
    fn new(pipe: OwnedHandle, end: End) -> io::Result<Self> {
        Ok(Self {
            pipe,
            end,
            readable: raw::event()?,
            writable: raw::event()?,
            peer: None,
            frames: Frames::new(match end {
                End::Server => HandlesIn::Refused,
                End::Client => HandlesIn::Numbers,
            }),
        })
    }

    pub(super) fn pair() -> io::Result<(Raw, OwnedRaw)> {
        let (main, worker) = raw::pipe_pair()?;
        Ok((Raw::new(main, End::Server)?, worker))
    }

    /// Takes the worker's end, if it is a pipe.
    pub(super) fn worker_end(pipe: OwnedHandle) -> Result<Raw, Error> {
        if !raw::is_pipe(pipe.as_handle()) {
            return Err(HandleRejection::NotAChannel.into());
        }
        Ok(Raw::new(pipe, End::Client)?)
    }

    pub(super) fn bind_peer(&mut self, peer: Option<OwnedRaw>) {
        self.peer = peer.map(Arc::new);
    }

    pub(super) fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.pipe.as_handle()
    }

    pub(super) fn last_words(&self) -> io::Result<LastWords> {
        Ok(LastWords {
            pipe: raw::clone(&self.pipe)?,
            event: raw::event()?,
        })
    }

    pub(super) fn send(
        &self,
        bytes: &[u8],
        handles: Vec<OwnedRaw>,
        by: Instant,
    ) -> Result<(), Error> {
        let (handles, numbers) = give_all(self.peer.as_ref(), handles)?;
        // Nothing else waits here: every send before this one wrote all of it, or broke the writer.
        self.frames.push(bytes, handles, &numbers)?;
        write_out(&self.frames, self.pipe.as_handle(), &self.writable, by)
    }

    pub(super) fn recv(&self, by: Option<Instant>) -> Result<Packet, Error> {
        let frame = self.frames.read(|room| {
            let read = raw::read_by(self.pipe.as_handle(), room, &self.readable, by)?;
            Ok(read.map(|count| (count, Vec::new())))
        })?;
        packet(frame.ok_or(Error::Timeout)?)
    }

    pub(super) fn into_async(self) -> Result<AsyncRaw, Error> {
        let pipe = match self.end {
            End::Server => Pipe::Server(raw::register_server(self.pipe)?),
            End::Client => Pipe::Client(raw::register_client(self.pipe)?),
        };
        Ok(AsyncRaw {
            ends: AsyncFrames::new(pipe, self.frames),
            peer: self.peer,
            last: self.writable,
        })
    }
}

/// Writes everything that waits, by `by`.
fn write_out(
    frames: &Frames<OwnedHandle, PeerHandle>,
    pipe: BorrowedHandle<'_>,
    event: &OwnedHandle,
    by: Instant,
) -> Result<(), Error> {
    frames.flush_all(
        |bytes, _| raw::write_by(pipe, bytes, event, by),
        raw::is_gone,
    )
}

/// A pipe inside Tokio.
#[derive(Debug)]
enum Pipe {
    Server(NamedPipeServer),
    Client(NamedPipeClient),
}

impl AsHandle for Pipe {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        match self {
            Self::Server(pipe) => pipe.as_handle(),
            Self::Client(pipe) => pipe.as_handle(),
        }
    }
}

/// `None` for "not now".
fn or_nothing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

impl Wire for Pipe {
    type In = OwnedHandle;
    type Out = PeerHandle;

    fn try_read(&self, room: &mut [u8]) -> Came<OwnedHandle> {
        let read = match self {
            Self::Server(pipe) => pipe.try_read(room),
            Self::Client(pipe) => pipe.try_read(room),
        };
        match or_nothing(read) {
            // A pipe says its end as an error.
            Err(error) if raw::is_gone(&error) => Ok(Some((0, Vec::new()))),
            other => Ok(other?.map(|count| (count, Vec::new()))),
        }
    }

    fn try_write(&self, bytes: &[u8], _handles: &[PeerHandle]) -> Wrote {
        or_nothing(match self {
            Self::Server(pipe) => pipe.try_write(bytes),
            Self::Client(pipe) => pipe.try_write(bytes),
        })
    }

    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Server(pipe) => pipe.poll_read_ready(cx),
            Self::Client(pipe) => pipe.poll_read_ready(cx),
        }
    }

    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Server(pipe) => pipe.poll_write_ready(cx),
            Self::Client(pipe) => pipe.poll_write_ready(cx),
        }
    }

    async fn writable(&self) -> io::Result<()> {
        match self {
            Self::Server(pipe) => pipe.writable().await,
            Self::Client(pipe) => pipe.writable().await,
        }
    }

    fn is_gone(error: &io::Error) -> bool {
        raw::is_gone(error)
    }
}

/// An end inside Tokio.
#[derive(Debug)]
pub(super) struct AsyncRaw {
    ends: AsyncFrames<Pipe>,
    peer: Option<Arc<OwnedHandle>>,
    /// The event of the last message.
    last: OwnedHandle,
}

impl AsyncRaw {
    pub(super) fn try_send(&self, bytes: &[u8], handles: Vec<OwnedRaw>) -> Result<(), Error> {
        // Asked before anything is put into the other process.
        if !self.ends.make_room(bytes.len(), handles.len())? {
            return Err(Error::PeerBacklogged);
        }
        let (handles, numbers) = give_all(self.peer.as_ref(), handles)?;
        self.ends.try_send(bytes, handles, &numbers)
    }

    pub(super) async fn send(&self, bytes: &[u8]) -> Result<(), Error> {
        self.ends.send(bytes).await
    }

    /// Past the runtime, and holding this thread: see the head of this file.
    pub(super) async fn send_last(&self, bytes: &[u8], by: Instant) -> Result<(), Error> {
        let frames = self.ends.frames();
        let pipe = self.ends.wire().as_handle();
        if !frames.has_room(bytes.len(), 0) {
            write_out(frames, pipe, &self.last, by)?;
        }
        if !frames.push(bytes, Vec::new(), &[])? {
            return Err(Error::PeerBacklogged);
        }
        write_out(frames, pipe, &self.last, by)
    }

    pub(super) async fn recv(&self) -> Result<Packet, Error> {
        packet(self.ends.recv().await?)
    }

    pub(super) fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.ends.wire().as_handle()
    }
}

/// See [`super::LastWords`].
#[derive(Debug)]
pub(super) struct LastWords {
    pipe: OwnedHandle,
    event: OwnedHandle,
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
        let by = Instant::now() + LAST_WORDS_WAIT;
        matches!(
            raw::write_by(self.pipe.as_handle(), frame, &self.event, by),
            Ok(Some(written)) if written == len
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{Channel, PeerProcess, joined, soon};
    use crate::framed::FramingError;
    use crate::memory::SecretPages;

    fn a_handle() -> Result<OwnedHandle, Error> {
        Ok(SecretPages::create(1)?.for_worker()?)
    }

    fn send_raw(from: &Channel, bytes: &[u8]) -> Result<(), Error> {
        let event = raw::event()?;
        let written = raw::write_by(from.raw_handle(), bytes, &event, soon())?;
        assert_eq!(written, Some(bytes.len()));
        Ok(())
    }

    fn frame(numbers: &[u64], payload: &[u8]) -> Vec<u8> {
        let count = u8::try_from(numbers.len()).unwrap_or(u8::MAX);
        let size = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let mut bytes = frame_header(count, size).to_vec();
        for number in numbers {
            bytes.extend_from_slice(&number.to_le_bytes());
        }
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn a_number_from_a_worker_is_never_used() -> Result<(), Error> {
        let (main, worker) = joined()?;
        send_raw(&worker, &frame(&[4], b"x"))?;
        assert!(matches!(
            main.recv(Some(soon())),
            Err(Error::Framing(FramingError::HandlesRefused(1)))
        ));
        assert!(matches!(
            main.recv(Some(soon())),
            Err(Error::Framing(FramingError::Broken))
        ));
        Ok(())
    }

    #[test]
    fn a_number_that_names_nothing_is_refused() -> Result<(), Error> {
        for bad in [u64::MAX - 1, 0x7fff_fff0] {
            let (main, worker) = joined()?;
            send_raw(&main, &frame(&[bad], b"x"))?;
            assert!(matches!(
                worker.recv(Some(soon())),
                Err(Error::HandleRejected(HandleRejection::NotAHandle))
            ));
        }
        for twice in [vec![0], vec![u64::MAX], vec![8, 8]] {
            let (main, worker) = joined()?;
            send_raw(&main, &frame(&twice, b"x"))?;
            assert!(matches!(
                worker.recv(Some(soon())),
                Err(Error::Framing(FramingError::BadHandleNumber))
            ));
        }
        Ok(())
    }

    #[test]
    fn a_handle_needs_a_known_peer() -> Result<(), Error> {
        let (main, _worker) = Channel::pair()?;
        assert!(matches!(
            main.send(b"x", vec![a_handle()?], soon()),
            Err(Error::NoPeer)
        ));
        main.send(b"x", Vec::new(), soon())
    }

    #[test]
    fn a_handle_that_was_not_sent_is_taken_back() -> Result<(), Error> {
        // The "other" process is this one. What is given is one end of a pipe: its other end says
        // whether any handle of it is open, whatever the numbers are used for by other tests.
        let peer = Arc::new(raw::this_process()?);
        let event = raw::event()?;
        let is_open = |end: &OwnedHandle| -> io::Result<bool> {
            let shortly = Instant::now() + Duration::from_millis(20);
            let read = raw::read_by(end.as_handle(), &mut [0], &event, Some(shortly))?;
            assert_ne!(read, Some(1), "nobody writes here");
            Ok(read.is_none())
        };
        let (end, goes) = raw::pipe_pair()?;
        let (given, _) = give_all(Some(&peer), vec![goes])?;
        assert!(is_open(&end)?);
        drop(given);
        assert!(!is_open(&end)?, "it stayed open in the other process");

        let (end, goes) = raw::pipe_pair()?;
        let (given, numbers) = give_all(Some(&peer), vec![goes])?;
        for handle in given {
            handle.delivered();
        }
        assert!(is_open(&end)?, "a delivered handle was closed");
        drop(raw::adopt(numbers.first().copied().unwrap_or_default())?);
        assert!(!is_open(&end)?);
        Ok(())
    }

    #[test]
    fn of_handles_that_do_not_all_go_none_stays_in_the_other_process() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let event = raw::event()?;
        let (end, goes) = raw::pipe_pair()?;
        drop(worker);
        assert!(main.send(b"x", vec![a_handle()?, goes], soon()).is_err());
        assert_eq!(
            raw::read_by(end.as_handle(), &mut [0], &event, Some(soon()))?,
            Some(0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_last_packet_keeps_its_place_behind_what_the_runtime_writes() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let worker = worker.into_async()?;
        let big = vec![6; crate::MAX_PACKET_BYTES];
        worker.send(&big).await?;
        worker.send(&big).await?;
        let reader = tokio::task::spawn_blocking(move || -> Result<Vec<usize>, Error> {
            let mut sizes = Vec::new();
            loop {
                match main.recv(Some(soon())) {
                    Ok(packet) => sizes.push(packet.bytes.len()),
                    Err(Error::Closed) => return Ok(sizes),
                    Err(error) => return Err(error),
                }
            }
        });
        worker.send_last(b"last", soon()).await?;
        drop(worker);
        let sizes = reader.await.map_err(|_| Error::Closed)??;
        assert_eq!(sizes, [crate::MAX_PACKET_BYTES, crate::MAX_PACKET_BYTES, 4]);
        Ok(())
    }

    #[test]
    fn a_peer_is_needed_for_handles_only_once() -> Result<(), Error> {
        let (mut main, worker) = Channel::pair()?;
        main.bind_peer(PeerProcess::current()?)?;
        let worker = worker.into_channel()?;
        main.send(b"x", vec![a_handle()?], soon())?;
        main.send(b"y", vec![a_handle()?], soon())?;
        assert_eq!(worker.recv(Some(soon()))?.handles.len(), 1);
        assert_eq!(worker.recv(Some(soon()))?.handles.len(), 1);
        Ok(())
    }
}
