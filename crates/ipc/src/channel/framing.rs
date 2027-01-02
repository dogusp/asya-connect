//! An end whose system keeps no packets apart (macOS, Windows): the frames of both directions,
//! what waits to be written, and who writes it. The system's own calls come from the two files
//! beside this one. Its tests run on all three systems, over a TCP connection of this computer,
//! which is a stream everywhere; what is the system's own (pipes, descriptors) is tested there.
//!
//! Inside Tokio, what the system does not take at once stays in the bounded queue, and the task
//! that receives writes it as soon as there is room. So an end must be receiving for its sends to
//! go out, which every endpoint of ours always is; a send that leaves something wakes it.

use std::future::{Future, poll_fn};
use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use crate::error::Error;
use crate::framed::{Carried, Frame, HandlesIn, Progress, Reader, Writer};

/// Bytes that were read, and the handles beside them; 0 bytes at the end. `None`: nothing now, or
/// not in time. An [`Error::Framing`] breaks the channel for good.
pub(super) type Came<I> = Result<Option<(usize, Vec<I>)>, Error>;

/// How many bytes were written. `None`: nothing now, or not in time.
pub(super) type Wrote = io::Result<Option<usize>>;

/// Every lock here is held for one step without a wait, and what it guards is whole after each.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Both directions' frames. `I` is a handle that comes beside bytes, `O` one that is sent.
#[derive(Debug)]
pub(super) struct Frames<I, O> {
    reader: Mutex<Reader<I>>,
    writer: Mutex<Writer<O>>,
}

impl<I, O: Carried> Frames<I, O> {
    pub(super) fn new(handles: HandlesIn) -> Self {
        Self {
            reader: Mutex::new(Reader::new(handles)),
            writer: Mutex::new(Writer::default()),
        }
    }

    /// Reads until a frame is whole; `None` as soon as `receive` says so. What came of a frame
    /// until then is kept for the next call.
    pub(super) fn read(
        &self,
        mut receive: impl FnMut(&mut [u8]) -> Came<I>,
    ) -> Result<Option<Frame<I>>, Error> {
        let mut reader = lock(&self.reader);
        loop {
            let received = receive(reader.room()?);
            let (count, came) = match received {
                Ok(Some(came)) => came,
                Ok(None) => return Ok(None),
                Err(error) => {
                    if matches!(error, Error::Framing(_)) {
                        reader.give_up();
                    }
                    return Err(error);
                }
            };
            match reader.took(count, came)? {
                Progress::More => {}
                Progress::End => return Err(Error::Closed),
                Progress::Frame(frame) => return Ok(Some(frame)),
            }
        }
    }

    /// Whether a packet would join the queue now.
    #[cfg(windows)]
    pub(super) fn has_room(&self, bytes: usize, numbers: usize) -> bool {
        lock(&self.writer).has_room(bytes, numbers)
    }

    /// Puts a packet behind those that wait; `false`, and its handles dropped, without room.
    pub(super) fn push(
        &self,
        bytes: &[u8],
        handles: Vec<O>,
        numbers: &[u64],
    ) -> Result<bool, Error> {
        let mut writer = lock(&self.writer);
        if writer.is_dead() {
            return Err(Error::Closed);
        }
        Ok(writer.push(bytes, handles, numbers)?)
    }

    /// Writes what goes; whether nothing is left. After an error nothing is written any more.
    pub(super) fn flush(
        &self,
        write: impl FnMut(&[u8], &[O]) -> Wrote,
        is_gone: impl Fn(&io::Error) -> bool,
    ) -> Result<bool, Error> {
        let mut writer = lock(&self.writer);
        if writer.is_dead() {
            return Err(Error::Closed);
        }
        writer.flush(write).map_err(|error| {
            if is_gone(&error) {
                Error::Closed
            } else {
                Error::Io(error)
            }
        })
    }

    /// Writes everything with a `write` that waits itself and says `None` when its time passed:
    /// then a frame may be half written, and nothing is written any more.
    pub(super) fn flush_all(
        &self,
        write: impl FnMut(&[u8], &[O]) -> Wrote,
        is_gone: impl Fn(&io::Error) -> bool,
    ) -> Result<(), Error> {
        if self.flush(write, is_gone)? {
            return Ok(());
        }
        lock(&self.writer).give_up();
        Err(Error::Timeout)
    }
}

/// A socket or pipe inside Tokio. `try_read` and `try_write` say `None` when it is not ready, and
/// then also that it is not, so that the waiting functions wait for the next time it is.
pub(super) trait Wire {
    /// A handle that comes beside bytes.
    type In;
    /// A handle that is sent.
    type Out: Carried;

    fn try_read(&self, room: &mut [u8]) -> Came<Self::In>;
    fn try_write(&self, bytes: &[u8], handles: &[Self::Out]) -> Wrote;
    /// For one task, the one that receives.
    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    /// For one task, the one that receives.
    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    /// For any number of tasks.
    fn writable(&self) -> impl Future<Output = io::Result<()>> + Send;
    /// Whether an error says that the other end is gone.
    fn is_gone(error: &io::Error) -> bool;
}

/// An end inside Tokio.
#[derive(Debug)]
pub(super) struct AsyncFrames<W: Wire> {
    wire: W,
    frames: Frames<W::In, W::Out>,
    /// The task that waits in [`recv`](Self::recv).
    receiver: Mutex<Option<Waker>>,
}

impl<W: Wire> AsyncFrames<W> {
    pub(super) fn new(wire: W, frames: Frames<W::In, W::Out>) -> Self {
        Self {
            wire,
            frames,
            receiver: Mutex::new(None),
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(super) fn wire(&self) -> &W {
        &self.wire
    }

    #[cfg(windows)]
    pub(super) fn frames(&self) -> &Frames<W::In, W::Out> {
        &self.frames
    }

    fn flush(&self) -> Result<bool, Error> {
        self.frames.flush(
            |bytes, handles| self.wire.try_write(bytes, handles),
            W::is_gone,
        )
    }

    /// [`flush`](Self::flush), and leaves the rest to the task that receives.
    fn flush_or_leave(&self) -> Result<(), Error> {
        if !self.flush()? {
            let receiver = lock(&self.receiver).take();
            if let Some(receiver) = receiver {
                receiver.wake();
            }
        }
        Ok(())
    }

    /// Writes what waits, and says whether a packet has room now.
    #[cfg(windows)]
    pub(super) fn make_room(&self, bytes: usize, numbers: usize) -> Result<bool, Error> {
        self.flush()?;
        Ok(self.frames.has_room(bytes, numbers))
    }

    /// Sends a packet, or says that the other side does not read.
    pub(super) fn try_send(
        &self,
        bytes: &[u8],
        handles: Vec<W::Out>,
        numbers: &[u64],
    ) -> Result<(), Error> {
        // What waits goes first, and makes room.
        self.flush()?;
        if !self.frames.push(bytes, handles, numbers)? {
            return Err(Error::PeerBacklogged);
        }
        self.flush_or_leave()
    }

    /// Sends a packet without handles, waiting for room. Cancel safe: it waits only before the
    /// packet is taken, and it is taken as a whole.
    pub(super) async fn send(&self, bytes: &[u8]) -> Result<(), Error> {
        loop {
            // First, so that a sender goes no faster than the other side reads; `try_write` takes
            // the readiness back when the system takes no more.
            self.wire.writable().await?;
            self.flush()?;
            if self.frames.push(bytes, Vec::new(), &[])? {
                return self.flush_or_leave();
            }
        }
    }

    /// Waits until everything was written. Windows needs it in the tests only: its last packet
    /// goes another way.
    #[cfg(any(not(windows), test))]
    pub(super) async fn drain(&self) -> Result<(), Error> {
        while !self.flush()? {
            self.wire.writable().await?;
        }
        Ok(())
    }

    /// Receives a packet, and writes what waits meanwhile. For one task at a time. Cancel safe:
    /// everything that came is kept in the reader.
    ///
    /// A failed write is not reported here: the reads say that the other side is gone, after
    /// everything it sent.
    pub(super) async fn recv(&self) -> Result<Frame<W::In>, Error> {
        poll_fn(|cx| {
            loop {
                if let Some(frame) = self.frames.read(|room| self.wire.try_read(room))? {
                    return Poll::Ready(Ok(frame));
                }
                // Before the look at the queue, so that what is left there later wakes this task.
                *lock(&self.receiver) = Some(cx.waker().clone());
                let blocked = !self.flush().unwrap_or(true);
                let writable = blocked && self.wire.poll_writable(cx)?.is_ready();
                let readable = self.wire.poll_readable(cx)?.is_ready();
                if !writable && !readable {
                    return Poll::Pending;
                }
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::MAX_PACKET_BYTES;
    use crate::framed::{FramingError, HEADER_BYTES, header};

    /// No handles: those are tested with each system's own way to pass them.
    #[derive(Debug)]
    struct Nothing;

    impl Carried for Nothing {
        fn delivered(self) {}
    }

    #[derive(Debug)]
    struct Plain(tokio::net::TcpStream);

    /// Two ends of a stream. A TCP connection is the one kind all three systems have.
    fn stream_pair() -> io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let one = TcpStream::connect(listener.local_addr()?)?;
        let (other, _) = listener.accept()?;
        for end in [&one, &other] {
            end.set_nodelay(true)?;
        }
        Ok((one, other))
    }

    fn or_nothing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    impl Wire for Plain {
        type In = Nothing;
        type Out = Nothing;

        fn try_read(&self, room: &mut [u8]) -> Came<Nothing> {
            Ok(or_nothing(self.0.try_read(room))?.map(|count| (count, Vec::new())))
        }

        fn try_write(&self, bytes: &[u8], _handles: &[Nothing]) -> Wrote {
            or_nothing(self.0.try_write(bytes))
        }

        fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0.poll_read_ready(cx)
        }

        fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0.poll_write_ready(cx)
        }

        async fn writable(&self) -> io::Result<()> {
            self.0.writable().await
        }

        fn is_gone(error: &io::Error) -> bool {
            matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
            )
        }
    }

    type End = AsyncFrames<Plain>;

    fn end(stream: TcpStream) -> io::Result<End> {
        stream.set_nonblocking(true)?;
        Ok(AsyncFrames::new(
            Plain(tokio::net::TcpStream::from_std(stream)?),
            Frames::new(HandlesIn::Refused),
        ))
    }

    async fn in_time<T>(what: impl Future<Output = T>) -> Result<T, Error> {
        tokio::time::timeout(Duration::from_secs(10), what)
            .await
            .map_err(|_| Error::Timeout)
    }

    #[tokio::test]
    async fn a_receive_that_waits_already_finishes_a_later_send() -> Result<(), Error> {
        let (ours, theirs) = stream_pair()?;
        let ours = Arc::new(end(ours)?);
        let theirs = end(theirs)?;
        let receiving = tokio::spawn({
            let ours = Arc::clone(&ours);
            async move { ours.recv().await }
        });
        // The receive runs, finds nothing to write and waits for something to read.
        tokio::time::sleep(Duration::from_millis(20)).await;
        // More than the system takes at once, so that some of it waits in our own queue: nobody
        // calls anything on this side again.
        let big = vec![3; MAX_PACKET_BYTES];
        let mut sent = 0_usize;
        loop {
            match ours.try_send(&big, Vec::new(), &[]) {
                Ok(()) => sent += 1,
                Err(Error::PeerBacklogged) => break,
                Err(error) => return Err(error),
            }
            assert!(sent < 1000, "the queue never filled");
        }
        for _ in 0..sent {
            assert_eq!(in_time(theirs.recv()).await??.payload, big);
        }
        theirs.send(b"thanks").await?;
        let answer = in_time(receiving).await?.map_err(|_| Error::Closed)??;
        assert_eq!(answer.payload, b"thanks");
        Ok(())
    }

    #[tokio::test]
    async fn two_sides_that_send_at_the_same_time_do_not_lock_up() -> Result<(), Error> {
        let (one, other) = stream_pair()?;
        let (one, other) = (Arc::new(end(one)?), Arc::new(end(other)?));
        let big = vec![4; MAX_PACKET_BYTES];
        let mut tasks = Vec::new();
        for side in [&one, &other] {
            let (sender, receiver) = (Arc::clone(side), Arc::clone(side));
            let big = big.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..20 {
                    sender.send(&big).await?;
                }
                Ok::<_, Error>(())
            }));
            tasks.push(tokio::spawn(async move {
                for _ in 0..20 {
                    receiver.recv().await?;
                }
                // Keeps writing what is left until the other side has had its twenty.
                receiver.drain().await
            }));
        }
        for task in tasks {
            in_time(task).await?.map_err(|_| Error::Closed)??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_frame_that_comes_one_byte_at_a_time_survives_given_up_receives() -> Result<(), Error>
    {
        let (ours, mut theirs) = stream_pair()?;
        let ours = end(ours)?;
        let mut frame = header(0, 5).to_vec();
        frame.extend_from_slice(b"bytes");
        let last = frame.pop();
        for byte in frame {
            theirs.write_all(&[byte])?;
            let early = tokio::time::timeout(Duration::from_millis(5), ours.recv()).await;
            assert!(early.is_err(), "a frame that is not whole was given out");
        }
        theirs.write_all(&[last.unwrap_or_default()])?;
        assert_eq!(in_time(ours.recv()).await??.payload, b"bytes");
        Ok(())
    }

    #[tokio::test]
    async fn a_peer_that_stops_inside_a_frame_is_an_error_and_between_two_the_end()
    -> Result<(), Error> {
        let (ours, mut theirs) = stream_pair()?;
        let ours = end(ours)?;
        theirs.write_all(&header(0, 5))?;
        drop(theirs);
        assert!(matches!(
            in_time(ours.recv()).await?,
            Err(Error::Framing(FramingError::EndInside))
        ));
        assert!(matches!(
            in_time(ours.recv()).await?,
            Err(Error::Framing(FramingError::Broken))
        ));

        let (ours, theirs) = stream_pair()?;
        let ours = end(ours)?;
        drop(theirs);
        assert!(matches!(in_time(ours.recv()).await?, Err(Error::Closed)));
        // The system may take a few more bytes before it hears that nobody is there.
        let refused = in_time(async {
            loop {
                if let Err(error) = ours.try_send(b"x", Vec::new(), &[]) {
                    return error;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await?;
        assert!(matches!(refused, Error::Closed), "{refused:?}");
        Ok(())
    }

    #[test]
    fn a_write_that_runs_out_of_time_breaks_the_channel() -> Result<(), Error> {
        let frames: Frames<Nothing, Nothing> = Frames::new(HandlesIn::Refused);
        assert!(frames.push(b"half", Vec::new(), &[])?);
        let mut first = true;
        let half = |_: &[u8], _: &[Nothing]| Ok(std::mem::take(&mut first).then_some(HEADER_BYTES));
        assert!(matches!(
            frames.flush_all(half, |_| false),
            Err(Error::Timeout)
        ));
        assert!(matches!(
            frames.push(b"more", Vec::new(), &[]),
            Err(Error::Closed)
        ));
        Ok(())
    }
}
