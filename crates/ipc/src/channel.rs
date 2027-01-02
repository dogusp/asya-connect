//! The packet layer: two ends, one message per packet, handles beside it, the same on every
//! system. What a system does in its own way is in `channel/<system>.rs`:
//!
//! | | A packet's end | Handles |
//! | --- | --- | --- |
//! | Linux | the kernel's (`SOCK_SEQPACKET`) | `SCM_RIGHTS` |
//! | macOS | a frame ([`crate::framed`]) on a stream socket | `SCM_RIGHTS` on the frame's first byte |
//! | Windows | a frame on a byte pipe | duplicated into the worker, their numbers in the frame |
//!
//! Rules that hold everywhere:
//!
//! - **Handles go to the worker only.** The main process's end refuses a packet with a handle, and
//!   never makes anything of a number a worker sends.
//! - **The main process never waits on a worker.** [`AsyncChannel::try_send`] sends at once or
//!   says [`Error::PeerBacklogged`]. What a stream does not take at once waits in a bounded buffer,
//!   which receiving empties too.
//! - **Every handle has one owner at any moment**: the caller, then the packet, then the other
//!   process. One that is not sent is closed, also where it was already put into the other process.
//!
//! The packet methods are crate-internal: outside this crate a channel is only made, passed to a
//! worker and turned into an endpoint, which sends and receives typed messages.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::MAX_PACKET_BYTES;
use crate::error::Error;
use crate::handle::{BorrowedRaw, OwnedRaw};
use crate::raw;

// Linux needs it for nothing but its tests.
#[cfg(any(target_os = "macos", windows, test))]
mod framing;
#[cfg_attr(target_os = "linux", path = "channel/linux.rs")]
#[cfg_attr(target_os = "macos", path = "channel/macos.rs")]
#[cfg_attr(windows, path = "channel/windows.rs")]
mod sys;

/// The most handles one packet may carry. The largest message carries three (a vault-client
/// request: a credential, a CA file and the memory for the answer).
pub const MAX_HANDLES_PER_PACKET: usize = 4;

/// The largest message [`LastWords`] can say.
pub const MAX_LAST_WORDS_BYTES: usize = 2048;

/// One received packet.
#[derive(Debug)]
pub(crate) struct Packet {
    /// The packet's bytes, 1 to [`MAX_PACKET_BYTES`] long.
    pub(crate) bytes: Vec<u8>,
    /// The handles, at most [`MAX_HANDLES_PER_PACKET`], owned (and so closed when dropped) and
    /// not inherited by any child process. Always empty in the main process.
    pub(crate) handles: Vec<OwnedRaw>,
}

/// How a worker finds its end of the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelStart {
    /// On descriptor 3 (Linux, macOS).
    Fixed,
    /// By its number, which the command line gave (`--channel=<decimal>`, Windows).
    Named(u64),
}

/// The process the handles of a channel go to. Only Windows needs to know it; the other systems
/// say `None`, and a channel there does without.
#[derive(Debug, Default)]
pub struct PeerProcess(Option<OwnedRaw>);

impl PeerProcess {
    /// What the sandbox's `Worker::peer` gives: on Windows a handle of the worker's process with
    /// `PROCESS_DUP_HANDLE`, elsewhere nothing.
    pub fn from_raw(process: Option<OwnedRaw>) -> Self {
        Self(process)
    }

    /// This process itself, for a channel whose both ends are in it (tests).
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the system refuses a handle.
    pub fn current() -> Result<Self, Error> {
        Ok(Self(sys::this_process()?))
    }
}

/// Refuses a packet that must not be sent.
fn check_send(bytes: &[u8], handles: &[OwnedRaw]) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > MAX_PACKET_BYTES {
        return Err(Error::PacketSize {
            len: bytes.len(),
            max: MAX_PACKET_BYTES,
        });
    }
    if handles.len() > MAX_HANDLES_PER_PACKET {
        return Err(Error::TooManyHandles {
            count: handles.len(),
            max: MAX_HANDLES_PER_PACKET,
        });
    }
    Ok(())
}

/// One end of a channel: made in the main process ([`pair`](Self::pair)), taken by a worker
/// ([`take`](Self::take)), and turned into an endpoint, which does the sending and receiving. Its
/// own crate-internal packet methods wait, and are for the time before there is a runtime.
#[derive(Debug)]
pub struct Channel {
    raw: sys::Raw,
}

/// The worker's end, in the main process: it goes into the command that starts the worker and
/// nowhere else. The main process keeps no copy, or it would not see the worker end.
#[derive(Debug)]
pub struct ChildEnd {
    raw: OwnedRaw,
}

impl ChildEnd {
    /// The handle, for the command that starts the worker.
    pub fn into_raw(self) -> OwnedRaw {
        self.raw
    }

    /// The handle, borrowed.
    pub fn raw_handle(&self) -> BorrowedRaw<'_> {
        raw::borrow(&self.raw)
    }

    /// The worker's side in this same process, for a worker that is a thread (tests). The main
    /// side's peer is then [`PeerProcess::current`].
    ///
    /// # Errors
    ///
    /// As [`Channel::take`].
    pub fn into_channel(self) -> Result<Channel, Error> {
        Ok(Channel {
            raw: sys::Raw::worker_end(self.raw)?,
        })
    }
}

impl Channel {
    /// Creates a connected pair: one end for the main process, one for the worker. Nobody else
    /// can reach either, and neither is inherited: the command that starts the worker passes the
    /// worker's on by name.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the system refuses it.
    pub fn pair() -> Result<(Channel, ChildEnd), Error> {
        let (main, worker) = sys::Raw::pair()?;
        Ok((Channel { raw: main }, ChildEnd { raw: worker }))
    }

    /// The worker's side: takes the end this process was started with, after checking that it
    /// is one, so that a mistake in starting a worker shows here and not at first use.
    ///
    /// # Errors
    ///
    /// [`Error::HandleRejected`] when there is none; [`Error::AlreadyTaken`] the second time: the
    /// end has one owner.
    pub fn take(start: ChannelStart) -> Result<Channel, Error> {
        static TAKEN: AtomicBool = AtomicBool::new(false);
        if TAKEN.swap(true, Ordering::AcqRel) {
            return Err(Error::AlreadyTaken);
        }
        Ok(Channel {
            raw: sys::Raw::worker_end(raw::inherited(start)?)?,
        })
    }

    /// Tells the main process's end whom its handles go to, before the first one is sent. Does
    /// nothing on Linux and macOS, where the channel itself carries them.
    ///
    /// # Errors
    ///
    /// None today.
    pub fn bind_peer(&mut self, peer: PeerProcess) -> Result<(), Error> {
        self.raw.bind_peer(peer.0);
        Ok(())
    }

    /// The end, borrowed: what a worker's lock must leave open.
    pub fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.raw.raw_handle()
    }

    /// A way to send one last message that needs neither memory nor a runtime, for the panic
    /// hook. Made after the lock, which leaves nothing open but the channel.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the system refuses a second handle of this end.
    pub fn last_words(&self) -> Result<LastWords, Error> {
        Ok(LastWords {
            raw: self.raw.last_words()?,
        })
    }

    /// Sends one packet, waiting until `by` for the other side to make room.
    pub(crate) fn send(
        &self,
        bytes: &[u8],
        handles: Vec<OwnedRaw>,
        by: Instant,
    ) -> Result<(), Error> {
        check_send(bytes, &handles)?;
        self.raw.send(bytes, handles, by)
    }

    /// Receives one packet, waiting until `by`, or for as long as it takes. [`Error::Closed`]
    /// once the other side closed its end and everything it sent has been received.
    pub(crate) fn recv(&self, by: Option<Instant>) -> Result<Packet, Error> {
        self.raw.recv(by)
    }

    /// Turns this end into an async one; inside a Tokio runtime.
    ///
    /// # Errors
    ///
    /// [`Error::NoRuntime`] outside a runtime.
    ///
    /// # Panics
    ///
    /// Tokio panics if the runtime was built without I/O (`enable_io`); Asya Connect's runtimes
    /// always enable it.
    pub(crate) fn into_async(self) -> Result<AsyncChannel, Error> {
        Ok(AsyncChannel {
            raw: self.raw.into_async()?,
        })
    }
}

/// One end of a channel inside Tokio. Everything takes `&self`, so one task may receive while
/// others send; packets are never mixed.
#[derive(Debug)]
pub(crate) struct AsyncChannel {
    raw: sys::AsyncRaw,
}

impl AsyncChannel {
    /// Sends one packet without waiting: [`Error::PeerBacklogged`] if the other side does not
    /// read. The handles are closed if it fails.
    pub(crate) fn try_send(&self, bytes: &[u8], handles: Vec<OwnedRaw>) -> Result<(), Error> {
        check_send(bytes, &handles)?;
        self.raw.try_send(bytes, handles)
    }

    /// Sends one packet, waiting for room: a worker's side, which has no handles to give.
    ///
    /// Cancel safe: if the future is dropped before it completes, nothing of the packet was sent.
    pub(crate) async fn send(&self, bytes: &[u8]) -> Result<(), Error> {
        check_send(bytes, &[])?;
        self.raw.send(bytes).await
    }

    /// Sends the last packet of this process, and everything before it, and returns when all of it
    /// will reach the other side although this process ends. Not cancel safe. On Windows it holds
    /// the thread, until `by` at most, as the runtime there says "sent" too early.
    pub(crate) async fn send_last(&self, bytes: &[u8], by: Instant) -> Result<(), Error> {
        check_send(bytes, &[])?;
        self.raw.send_last(bytes, by).await
    }

    /// Receives one packet (as [`Channel::recv`]), and sends what was waiting.
    ///
    /// Cancel safe: if the future is dropped before it completes, nothing is lost.
    ///
    /// It takes part in the runtime's budget for a task, as Tokio's own sockets do: a peer that
    /// never stops sending cannot keep the other tasks of this thread from running. Before anything
    /// is taken, so that a call dropped here lost nothing.
    pub(crate) async fn recv(&self) -> Result<Packet, Error> {
        tokio::task::coop::consume_budget().await;
        self.raw.recv().await
    }

    /// The end, borrowed.
    pub(crate) fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.raw.raw_handle()
    }
}

/// Sends one last message from a process that is about to end, from the panic hook: no memory is
/// allocated and no lock of this crate is taken. It owns a handle of the channel, so the other side
/// sees the end of the channel only when this is gone too.
///
/// How long it takes: on Linux and macOS one system call that never waits, as the message goes at
/// once or not at all. On Windows up to a second until the main process has room, and then as long
/// as the system takes to give back a write that was called off; in that time the process does not
/// end.
#[derive(Debug)]
pub struct LastWords {
    raw: sys::LastWords,
}

impl LastWords {
    /// Sends `message`, an encoded message of 1 to [`MAX_LAST_WORDS_BYTES`] bytes, as one packet,
    /// as well as it goes: `false` when it did not, or not as a whole.
    ///
    /// On macOS and Windows a packet of this process may be half written at that moment, when the
    /// main process does not read fast enough, or this message itself may go only in part. What
    /// comes is no frame then, and the main process gets [`Error::Framing`] instead of the
    /// message. That ends the session just as well; only the reason is not known.
    pub fn say(&self, message: &[u8]) -> bool {
        (1..=MAX_LAST_WORDS_BYTES).contains(&message.len()) && self.raw.say(message)
    }
}

/// A connected pair inside this process, for tests: the main process's end and the worker's.
#[cfg(test)]
pub(crate) fn joined() -> Result<(Channel, Channel), Error> {
    let (mut main, worker) = Channel::pair()?;
    main.bind_peer(PeerProcess::current()?)?;
    Ok((main, worker.into_channel()?))
}

/// The time a test gives the other side.
#[cfg(test)]
pub(crate) fn soon() -> Instant {
    Instant::now() + std::time::Duration::from_secs(10)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::memory::SecretPages;

    /// A handle that can be told from others: memory that holds `mark`.
    fn marked(mark: u8) -> Result<OwnedRaw, Error> {
        let pages = SecretPages::create(1)?;
        pages.write(&[mark])?;
        Ok(pages.for_worker()?)
    }

    fn mark(handle: OwnedRaw) -> Result<u8, Error> {
        let mut byte = [0];
        SecretPages::receive(handle, 1)?.read(&mut byte)?;
        Ok(byte[0])
    }

    #[test]
    fn packets_keep_their_boundaries() -> Result<(), Error> {
        let (main, worker) = joined()?;
        for (from, to) in [(&main, &worker), (&worker, &main)] {
            from.send(b"one", Vec::new(), soon())?;
            from.send(b"two!", Vec::new(), soon())?;
            assert_eq!(to.recv(Some(soon()))?.bytes, b"one");
            assert_eq!(to.recv(Some(soon()))?.bytes, b"two!");
        }
        Ok(())
    }

    #[test]
    fn sizes_are_limited_on_send() -> Result<(), Error> {
        let (main, _worker) = joined()?;
        assert!(matches!(
            main.send(&[], Vec::new(), soon()),
            Err(Error::PacketSize { len: 0, .. })
        ));
        assert!(matches!(
            main.send(&vec![0; MAX_PACKET_BYTES + 1], Vec::new(), soon()),
            Err(Error::PacketSize { .. })
        ));
        let mut many = Vec::new();
        for _ in 0..=MAX_HANDLES_PER_PACKET {
            many.push(marked(0)?);
        }
        assert!(matches!(
            main.send(b"x", many, soon()),
            Err(Error::TooManyHandles { .. })
        ));
        Ok(())
    }

    #[test]
    fn the_largest_packet_passes_and_a_received_one_keeps_only_its_bytes() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let big = vec![0x5a; MAX_PACKET_BYTES];
        let expected = big.clone();
        // A byte pipe takes less at once than this, so the two sides run at the same time.
        let sender = std::thread::spawn(move || {
            main.send(&big, Vec::new(), soon())?;
            main.send(b"tiny", Vec::new(), soon())?;
            Ok::<_, Error>(main)
        });
        assert_eq!(worker.recv(Some(soon()))?.bytes, expected);
        assert!(worker.recv(Some(soon()))?.bytes.capacity() < 64);
        sender.join().map_err(|_| Error::Closed)??;
        Ok(())
    }

    #[test]
    fn handles_arrive_in_their_order() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let handles: Result<Vec<_>, _> = (1..=4).map(marked).collect();
        main.send(b"four", handles?, soon())?;
        main.send(b"none", Vec::new(), soon())?;
        main.send(b"one", vec![marked(9)?], soon())?;
        let four = worker.recv(Some(soon()))?;
        let marks: Result<Vec<_>, _> = four.handles.into_iter().map(mark).collect();
        assert_eq!(marks?, [1, 2, 3, 4]);
        assert!(worker.recv(Some(soon()))?.handles.is_empty());
        assert_eq!(worker.recv(Some(soon()))?.handles.len(), 1);
        Ok(())
    }

    #[test]
    fn a_closed_peer_is_reported_after_everything_it_sent() -> Result<(), Error> {
        let (main, worker) = joined()?;
        main.send(b"never read by the worker", Vec::new(), soon())?;
        worker.send(b"last words", Vec::new(), soon())?;
        drop(worker);
        assert_eq!(main.recv(Some(soon()))?.bytes, b"last words");
        for _ in 0..2 {
            assert!(matches!(main.recv(Some(soon())), Err(Error::Closed)));
        }
        assert!(matches!(
            main.send(b"x", Vec::new(), soon()),
            Err(Error::Closed)
        ));
        Ok(())
    }

    #[test]
    fn a_send_into_a_closed_end_says_so_and_leaves_what_came_to_be_read() -> Result<(), Error> {
        // The worker closes with a packet of ours unread, which Linux reports as a reset, once,
        // to whichever call comes first: here the send.
        let (main, worker) = joined()?;
        main.send(b"unread", Vec::new(), soon())?;
        worker.send(b"why", Vec::new(), soon())?;
        drop(worker);
        assert!(matches!(
            main.send(b"x", vec![marked(1)?], soon()),
            Err(Error::Closed)
        ));
        assert_eq!(main.recv(Some(soon()))?.bytes, b"why");
        assert!(matches!(main.recv(Some(soon())), Err(Error::Closed)));
        Ok(())
    }

    #[test]
    fn waiting_ends_at_its_time() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let shortly = || Instant::now() + Duration::from_millis(20);
        assert!(matches!(main.recv(Some(shortly())), Err(Error::Timeout)));
        // Nobody reads: the send gives up too, however much the system buffers.
        let big = vec![1; MAX_PACKET_BYTES];
        let result = (0..1000).find_map(|_| worker.send(&big, Vec::new(), shortly()).err());
        assert!(matches!(result, Some(Error::Timeout)));
        Ok(())
    }

    #[tokio::test]
    async fn queued_packets_come_before_the_end_async() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let main = main.into_async()?;
        main.try_send(b"unread by the worker", Vec::new())?;
        worker.send(b"last words", Vec::new(), soon())?;
        drop(worker);
        assert_eq!(main.recv().await?.bytes, b"last words");
        assert!(matches!(main.recv().await, Err(Error::Closed)));
        Ok(())
    }

    #[tokio::test]
    async fn a_worker_that_does_not_read_is_noticed_and_loses_no_handle() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let main = main.into_async()?;
        let big = vec![1; MAX_PACKET_BYTES];
        let mut queued = 0_usize;
        loop {
            match main.try_send(&big, vec![marked(7)?]) {
                Ok(()) => queued += 1,
                Err(Error::PeerBacklogged) => break,
                Err(error) => return Err(error),
            }
            assert!(queued < 1000, "the queue never filled");
        }
        assert!(queued >= 2, "room for only {queued} of the largest packets");
        // The worker reads: everything that was accepted comes, whole and with its handle,
        // while the main process only receives.
        let reader = tokio::task::spawn_blocking(move || -> Result<(), Error> {
            for _ in 0..queued {
                let packet = worker.recv(Some(soon()))?;
                assert_eq!(packet.bytes.len(), MAX_PACKET_BYTES);
                for handle in packet.handles {
                    assert_eq!(mark(handle)?, 7);
                }
            }
            worker.send(b"done", Vec::new(), soon())
        });
        assert_eq!(main.recv().await?.bytes, b"done");
        reader.await.map_err(|_| Error::Closed)??;
        Ok(())
    }

    #[tokio::test]
    async fn an_async_send_waits_for_room_and_a_dropped_one_sent_nothing() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let worker = worker.into_async()?;
        let big = vec![1; MAX_PACKET_BYTES];
        let mut sent = 0_usize;
        loop {
            let short = tokio::time::timeout(Duration::from_millis(50), worker.send(&big)).await;
            match short {
                Ok(result) => {
                    result?;
                    sent += 1;
                }
                // Dropped while it waited.
                Err(_) => break,
            }
            assert!(sent < 1000, "the queue never filled");
        }
        let reader = tokio::task::spawn_blocking(move || -> Result<(usize, Channel), Error> {
            let mut seen = 0;
            while main.recv(Some(soon()))?.bytes.len() == MAX_PACKET_BYTES {
                seen += 1;
            }
            Ok((seen, main))
        });
        worker.send_last(b"end", soon()).await?;
        let (seen, _main) = reader.await.map_err(|_| Error::Closed)??;
        assert_eq!(seen, sent, "the dropped send left something");
        Ok(())
    }

    #[tokio::test]
    async fn the_last_packet_arrives_although_its_sender_is_gone() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let worker = worker.into_async()?;
        worker.send(b"before").await?;
        worker.send_last(b"last", soon()).await?;
        drop(worker);
        let main = main.into_async()?;
        assert_eq!(main.recv().await?.bytes, b"before");
        assert_eq!(main.recv().await?.bytes, b"last");
        assert!(matches!(main.recv().await, Err(Error::Closed)));
        Ok(())
    }

    #[tokio::test]
    async fn a_peer_that_never_stops_sending_leaves_room_for_other_tasks() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let main = main.into_async()?;
        // More than one turn of a task may take (128 in Tokio), and all there from the start.
        for _ in 0..300 {
            worker.send(b"x", Vec::new(), soon())?;
        }
        // The first may wait for the system to say that there is something.
        main.recv().await?;
        let ran = std::sync::Arc::new(AtomicBool::new(false));
        let other = tokio::spawn({
            let ran = std::sync::Arc::clone(&ran);
            async move { ran.store(true, Ordering::Release) }
        });
        for _ in 1..300 {
            main.recv().await?;
        }
        assert!(ran.load(Ordering::Acquire), "the other task never ran");
        other.await.map_err(|_| Error::Closed)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_cancelled_receive_takes_no_packet() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let worker = worker.into_async()?;
        let early = tokio::time::timeout(Duration::from_millis(20), worker.recv()).await;
        assert!(early.is_err());
        main.send(b"kept", Vec::new(), soon())?;
        assert_eq!(worker.recv().await?.bytes, b"kept");
        Ok(())
    }

    #[test]
    fn into_async_outside_a_runtime_is_an_error() -> Result<(), Error> {
        let (main, worker) = joined()?;
        assert!(matches!(main.into_async(), Err(Error::NoRuntime)));
        assert!(matches!(worker.into_async(), Err(Error::NoRuntime)));
        Ok(())
    }

    #[tokio::test]
    async fn last_words_are_an_ordinary_packet() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let words = worker.last_words()?;
        assert!(words.say(b"before the runtime"));
        let worker = worker.into_async()?;
        assert!(words.say(b"and inside it"));
        assert!(!words.say(&[]));
        assert!(!words.say(&[0; MAX_LAST_WORDS_BYTES + 1]));
        drop((worker, words));
        assert_eq!(main.recv(Some(soon()))?.bytes, b"before the runtime");
        assert_eq!(main.recv(Some(soon()))?.bytes, b"and inside it");
        assert!(matches!(main.recv(Some(soon())), Err(Error::Closed)));
        Ok(())
    }

    #[test]
    fn what_is_no_channel_is_not_taken_for_one() -> Result<(), Error> {
        let end = ChildEnd { raw: marked(1)? };
        assert!(matches!(
            end.into_channel(),
            Err(Error::HandleRejected(crate::HandleRejection::NotAChannel))
        ));
        Ok(())
    }
}
