//! The client: the one task that owns the stream. It sends what [`Files`] asks, gives each answer to
//! whoever waits for it, and keeps the time.

use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::ops::Range;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, Sleep, sleep_until, timeout};

use crate::error::{FileError, SftpError};
use crate::files::Files;
use crate::frames::{Incoming, Outgoing};
use crate::handle::Closing;
use crate::job::{Answered, Ask, Chore, Job, Reply, Work};
use crate::wire::{
    Answer, Expects, Extensions, MAX_PACKET, Request, ServerLimits, WireError, answer_id, decode,
    encode, set_id,
};

/// The most requests without an answer, whatever they are for: two transfers and as much again for
/// everything else. At this number nothing more is taken until an answer comes.
const MAX_PENDING: usize = 256;
/// The most requests whose answers did not come in time. They are still waited for, as a late answer is
/// no lie; with more than these the server is taken for dead.
const MAX_LATE: usize = 128;
/// No patience is longer, so that no time can lie beyond what a clock has.
const MOST_PATIENCE: Duration = Duration::from_secs(24 * 60 * 60);
/// So many rounds in a row before the other tasks of the thread get their turn.
const ROUNDS: usize = 64;
/// Requests that wait to be sent. What they hold is counted by the transfers they belong to.
const QUEUE: usize = 64;

/// The most requests of one transfer (docs/SSH.md section 9.1).
pub(crate) const MOST_REQUESTS: u16 = 64;
/// The most bytes of one transfer that are asked for and not read, or sent and not answered.
pub(crate) const MOST_BYTES: u32 = 4 * 1024 * 1024;

/// What a server of version 3 takes that does not say it: "all servers SHOULD support packets of at
/// least 34000 bytes", with reads and writes of 32,768 (draft section 3).
const USUAL: Limits = Limits {
    packet: 34_000,
    read: 32 * 1024,
    write: 32 * 1024,
    handles: None,
};
/// What is around the data in a packet, as OpenSSH counts it (`SFTP_MAX_READ_LENGTH`).
const AROUND_DATA: u32 = 1024;
/// The least that is read or written at once, whatever the server says, as in OpenSSH's client.
const LEAST_PIECE: u32 = 64;

/// How patient the client is, and how much it has under way. [`ClientLimits::default`] is what
/// docs/SSH.md sections 7.2 and 9.1 say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientLimits {
    /// How long the answer to a request may take, and how long the server may take nothing of what is
    /// sent. 30 seconds.
    ///
    /// It counts from when the request was sent, and anew with each answer to a request sent before it:
    /// a server that does one thing after the other has not begun with it before that. So reading a
    /// large file over a slow line goes on for as long as answers come.
    pub answer: Duration,
    /// The same for what may have to wait for the server's disk: flushing and closing a written file.
    /// Five minutes.
    pub flush: Duration,
    /// The most requests of one transfer without an answer: 64, which is also the most it can be.
    pub requests: u16,
    /// The most bytes of one transfer that are under way or not read yet: 4 MiB, which is also the most
    /// it can be.
    pub bytes: u32,
}

impl Default for ClientLimits {
    fn default() -> Self {
        ClientLimits {
            answer: Duration::from_secs(30),
            flush: Duration::from_secs(300),
            requests: MOST_REQUESTS,
            bytes: MOST_BYTES,
        }
    }
}

/// What the server said of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerInfo {
    /// The version spoken, which is 3.
    pub version: u32,
    /// What is used of what it takes at once.
    pub limits: Limits,
    /// What it can do beyond version 3.
    pub can: Extensions,
}

/// What is sent and asked for at once. None of the three sizes is 0: where the server says nothing, or
/// that it has no limit of its own, these are the usual ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// A whole packet.
    pub packet: u32,
    /// One read.
    pub read: u32,
    /// One write.
    pub write: u32,
    /// How many handles the server keeps open, if it says.
    pub handles: Option<u32>,
}

impl Limits {
    fn new(said: &ServerLimits) -> Self {
        const LARGEST: u32 = MAX_PACKET as u32;
        let at_most = |said: u64, most: u32| u32::try_from(said).unwrap_or(most).min(most);
        let or = |said: u64, usual: u32| if said == 0 { u64::from(usual) } else { said };
        let packet = at_most(or(said.packet, USUAL.packet), LARGEST);
        let data = packet.saturating_sub(AROUND_DATA);
        let piece = |said, usual| at_most(or(said, usual), data).max(LEAST_PIECE);
        Limits {
            packet: packet.max(LEAST_PIECE),
            read: piece(said.read, USUAL.read),
            write: piece(said.write, USUAL.write),
            handles: (said.handles != 0).then(|| at_most(said.handles, u32::MAX)),
        }
    }
}

/// An SFTP client over `S`.
///
/// [`Client::start`] agrees with the server on the version, [`Client::files`] makes what others use, and
/// [`Client::run`] does the work for as long as it is polled.
pub struct Client<S> {
    stream: S,
    incoming: Incoming,
    outgoing: Outgoing,
    /// Requests without an answer, in the order they were sent in.
    pending: VecDeque<Pending>,
    /// How many of them are late.
    late: usize,
    next_id: u32,
    closing: Arc<Closing>,
    chores: Vec<Chore>,
    limits: ClientLimits,
    info: ServerInfo,
    /// Every [`Files`] is gone.
    unneeded: bool,
}

impl<S> fmt::Debug for Client<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("info", &self.info)
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

/// A request without an answer.
struct Pending {
    id: u32,
    expects: Expects,
    /// Who waits. None when it took too long, and when nobody ever did.
    reply: Option<oneshot::Sender<Answered>>,
    /// Since when its answer could come; none before all of it was sent.
    since: Option<Instant>,
    patience: Duration,
    /// Its time ran out.
    late: bool,
}

impl Pending {
    /// When its time runs out. None if that does not count: not sent, or late already.
    fn due(&self) -> Option<Instant> {
        self.since
            .filter(|_| !self.late)
            .map(|since| since + self.patience)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// Begins: `SSH_FXP_INIT` and the server's version (draft section 4), then `limits@openssh.com`
    /// where the server has it. Nothing else is asked.
    ///
    /// # Errors
    ///
    /// [`SftpError`]: what came is not SFTP, a version before 3, the end of the stream, or silence.
    pub async fn start(stream: S, limits: ClientLimits) -> Result<(Self, ServerInfo), SftpError> {
        let mut client = Client {
            stream,
            incoming: Incoming::new(),
            outgoing: Outgoing::new(),
            pending: VecDeque::new(),
            late: 0,
            next_id: 1,
            closing: Arc::default(),
            chores: Vec::new(),
            limits: ClientLimits {
                requests: limits.requests.clamp(1, MOST_REQUESTS),
                bytes: limits.bytes.clamp(1, MOST_BYTES),
                answer: limits.answer.min(MOST_PATIENCE),
                flush: limits.flush.min(MOST_PATIENCE),
            },
            info: ServerInfo {
                version: crate::wire::VERSION,
                limits: USUAL,
                can: Extensions::default(),
            },
            unneeded: false,
        };
        let packet = client
            .alone(&Request::Init, 0)
            .await
            .map_err(|error| match error {
                SftpError::Broken(_) | SftpError::Ended | SftpError::Io(_)
                    if is_text(client.incoming.waiting()) =>
                {
                    SftpError::NotSftp { text: true }
                }
                SftpError::Broken(_) => SftpError::NotSftp { text: false },
                other => other,
            })?;
        let version = match decode(client.incoming.bytes(packet), Expects::Version) {
            Ok(Answer::Version(version)) => version,
            Err(WireError::Version(version)) if version < crate::wire::VERSION => {
                return Err(SftpError::TooOld { version });
            }
            _ => return Err(SftpError::NotSftp { text: false }),
        };
        client.info.can = version.can;
        if version.limits {
            let id = client.new_id();
            let packet = client.alone(&Request::Limits, id).await?;
            let packet = client.incoming.bytes(packet);
            if answer_id(packet)? != id {
                return Err(WireError::UnknownId.into());
            }
            // A server that announces it and then refuses gets the usual sizes.
            if let Answer::Limits(said) = decode(packet, Expects::Limits)? {
                client.info.limits = Limits::new(&said);
            }
        }
        let info = client.info;
        Ok((client, info))
    }

    /// What others ask with, and the queue of what they ask, for [`Client::run`]. Called once.
    pub fn files(&self) -> (Files, mpsc::Receiver<Job>) {
        let (jobs, requests) = mpsc::channel(QUEUE);
        (Files::new(jobs, &self.info, &self.limits), requests)
    }

    /// Does what is asked until the file service is over, and says why it is. Whoever still waits for
    /// an answer then gets [`FileError::Ended`].
    ///
    /// [`SftpError::Unneeded`] when every [`Files`], [`Listing`](crate::Listing),
    /// [`Download`](crate::Download) and [`Upload`](crate::Upload) was dropped and the last handle is
    /// closed.
    pub async fn run(mut self, mut requests: mpsc::Receiver<Job>) -> SftpError {
        let mut timer = pin!(sleep_until(Instant::now()));
        poll_fn(|context| self.poll_run(context, &mut requests, timer.as_mut())).await
    }

    /// Sends one request and waits for one packet, before there is anything else.
    async fn alone(&mut self, request: &Request<'_>, id: u32) -> Result<Range<usize>, SftpError> {
        self.outgoing.push(id, |out| encode(request, id, out));
        let patience = self.limits.answer;
        let exchange = poll_fn(|context| self.poll_alone(context));
        timeout(patience, exchange)
            .await
            .unwrap_or(Err(SftpError::NoAnswer))
    }

    fn poll_alone(&mut self, context: &mut Context<'_>) -> Poll<Result<Range<usize>, SftpError>> {
        // A shell that printed something and ended takes nothing any more. What it printed says more
        // than that, so it is read first.
        let mut failed = None;
        if let Poll::Ready(Err(error)) =
            self.outgoing
                .poll_send(&mut self.stream, context, |_, _| {})
        {
            failed = Some(error.kind());
        }
        loop {
            if let Some(packet) = self.incoming.packet()? {
                return Poll::Ready(Ok(packet));
            }
            match ready!(self.incoming.poll_fill(&mut self.stream, context)) {
                Ok(0) => {
                    return Poll::Ready(Err(failed.map_or(SftpError::Ended, SftpError::Io)));
                }
                Ok(_) => {}
                Err(error) => return Poll::Ready(Err(SftpError::Io(error.kind()))),
            }
        }
    }

    fn poll_run(
        &mut self,
        context: &mut Context<'_>,
        requests: &mut mpsc::Receiver<Job>,
        mut timer: Pin<&mut Sleep>,
    ) -> Poll<SftpError> {
        for _ in 0..ROUNDS {
            let mut moved = false;
            match self.poll_answers(context) {
                Poll::Ready(Ok(())) => moved = true,
                Poll::Ready(Err(error)) => return Poll::Ready(error),
                Poll::Pending => {}
            }
            let chores = self.chores.len();
            self.chores
                .retain_mut(|chore| chore.as_mut().poll(context).is_pending());
            moved |= self.chores.len() < chores;
            match self.poll_requests(context, requests) {
                Poll::Ready(Ok(())) => moved = true,
                Poll::Ready(Err(error)) => return Poll::Ready(error),
                Poll::Pending => {}
            }
            match self.poll_time(context, timer.as_mut()) {
                Poll::Ready(Ok(())) => moved = true,
                Poll::Ready(Err(error)) => return Poll::Ready(error),
                Poll::Pending => {}
            }
            if !moved {
                return Poll::Pending;
            }
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }

    /// Ready when something came or was given to whoever asked for it.
    fn poll_answers(&mut self, context: &mut Context<'_>) -> Poll<Result<(), SftpError>> {
        let mut any = false;
        while let Some(packet) = self.incoming.packet()? {
            self.answered(packet)?;
            any = true;
        }
        if any {
            return Poll::Ready(Ok(()));
        }
        match ready!(self.incoming.poll_fill(&mut self.stream, context)) {
            Ok(0) => Poll::Ready(Err(SftpError::Ended)),
            Ok(_) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(SftpError::Io(error.kind()))),
        }
    }

    /// Gives a packet to whoever asked for it.
    fn answered(&mut self, packet: Range<usize>) -> Result<(), WireError> {
        let packet = self.incoming.bytes(packet);
        let id = answer_id(packet)?;
        let (place, pending) = self
            .pending
            .iter()
            .position(|pending| pending.id == id && pending.since.is_some())
            .and_then(|place| Some((place, self.pending.remove(place)?)))
            .ok_or(WireError::UnknownId)?;
        let answer = decode(packet, pending.expects)?;
        if pending.late {
            self.late -= 1;
        }
        // Those behind it had to wait for it; from here on it is their turn.
        let now = Instant::now();
        for behind in self.pending.iter_mut().skip(place) {
            if let Some(since) = &mut behind.since {
                *since = now;
            }
        }
        let waits = pending.reply.filter(|reply| !reply.is_closed());
        // A handle nobody waits for any more is made all the same: it closes itself.
        if waits.is_some() || matches!(answer, Answer::Handle(_)) {
            let reply = Reply::new(answer, &self.closing);
            if let Some(waits) = waits {
                // If nobody takes it after all, it is dropped here, with its handle.
                let _ = waits.send(Ok(reply));
            }
        }
        Ok(())
    }

    /// Ready when something was sent or taken to be sent.
    fn poll_requests(
        &mut self,
        context: &mut Context<'_>,
        requests: &mut mpsc::Receiver<Job>,
    ) -> Poll<Result<(), SftpError>> {
        let mut moved = false;
        loop {
            let pending = &mut self.pending;
            let sent = self
                .outgoing
                .poll_send(&mut self.stream, context, |id, now| {
                    if let Some(sent) = pending.iter_mut().rev().find(|sent| sent.id == id) {
                        sent.since = Some(now);
                    }
                });
            match sent {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(SftpError::Io(error.kind())));
                }
                Poll::Pending => break,
            }
            if self.gather(context, requests) {
                moved = true;
            } else if self.unneeded && self.chores.is_empty() && self.closing.is_empty() {
                return Poll::Ready(Err(SftpError::Unneeded));
            } else {
                break;
            }
        }
        if moved {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    /// Takes the next requests. Whether there were any.
    fn gather(&mut self, context: &mut Context<'_>, requests: &mut mpsc::Receiver<Job>) -> bool {
        let mut any = false;
        // Closing comes first, and is not counted: a server that gave a handle can have it back.
        for handle in self.closing.take(context) {
            let id = self.new_id();
            let request = Request::Close { handle: &handle };
            self.outgoing.push(id, |out| encode(&request, id, out));
            self.pending.push_back(Pending {
                id,
                expects: request.expects(),
                reply: None,
                since: None,
                patience: self.limits.flush,
                late: false,
            });
            any = true;
        }
        while !self.outgoing.is_enough() && self.pending.len() < MAX_PENDING {
            match requests.poll_recv(context) {
                Poll::Ready(Some(Job(Work::Ask(ask)))) => {
                    // Nobody waits for it any more: it is never sent.
                    if !ask.reply.is_closed() {
                        self.send(ask);
                        any = true;
                    }
                }
                Poll::Ready(Some(Job(Work::Chore(chore)))) => {
                    self.chores.push(chore);
                    any = true;
                }
                Poll::Ready(None) => {
                    self.unneeded = true;
                    break;
                }
                Poll::Pending => break,
            }
        }
        any
    }

    fn send(&mut self, ask: Ask) {
        let Ask {
            mut packet,
            expects,
            patience,
            handle,
            closes,
            reply,
        } = ask;
        let id = self.new_id();
        set_id(&mut packet, id);
        self.outgoing.push(id, |out| out.append(&mut packet));
        self.pending.push_back(Pending {
            id,
            expects,
            reply: Some(reply),
            since: None,
            patience,
            late: false,
        });
        if let Some(handle) = handle.filter(|_| closes) {
            handle.set_closed();
        }
    }

    /// Ready when a time ran out.
    fn poll_time(
        &mut self,
        context: &mut Context<'_>,
        mut timer: Pin<&mut Sleep>,
    ) -> Poll<Result<(), SftpError>> {
        let now = Instant::now();
        let mut moved = false;
        // Only the first one counts that is not late: what is behind it waits for it, which can take
        // longer than its own patience when it is a flush.
        let first = loop {
            let Some((pending, due)) = self
                .pending
                .iter_mut()
                .find_map(|pending| pending.due().map(|due| (pending, due)))
            else {
                break None;
            };
            if now < due {
                break Some(due);
            }
            pending.late = true;
            if let Some(reply) = pending.reply.take() {
                let _ = reply.send(Err(FileError::Timeout));
            }
            self.late += 1;
            moved = true;
        };
        if self.late > MAX_LATE {
            return Poll::Ready(Err(SftpError::NoAnswer));
        }
        let mut next = first;
        if !self.outgoing.is_done() {
            // A server that is busy with something long may take nothing meanwhile.
            let stuck = self.outgoing.moved + self.limits.answer;
            let stuck = first.map_or(stuck, |due| due.max(stuck));
            if stuck <= now {
                return Poll::Ready(Err(SftpError::NoAnswer));
            }
            next = Some(next.map_or(stuck, |due| due.min(stuck)));
        }
        if let Some(next) = next {
            // One that rings too early only makes another round.
            if timer.is_elapsed() || next < timer.deadline() {
                timer.as_mut().reset(next);
            }
            if timer.as_mut().poll(context).is_ready() {
                moved = true;
            }
        }
        if moved {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    /// An id no request without an answer has, late ones included, however long the session runs.
    fn new_id(&mut self) -> u32 {
        loop {
            let id = self.next_id;
            self.next_id = id.wrapping_add(1);
            if self.pending.iter().all(|pending| pending.id != id) {
                return id;
            }
        }
    }
}

/// Whether what came instead of a packet was written to be read: a greeting of a shell's start file,
/// most likely. A packet cannot begin so, as its length would be over 150 MB. Bytes over 127 can be
/// UTF-8, but nothing else than them is no text.
fn is_text(bytes: &[u8]) -> bool {
    let first = bytes.get(..4).unwrap_or(bytes);
    let readable = |byte: &u8| matches!(byte, b' '..=b'~' | b'\t' | b'\n' | b'\r' | 0x1b);
    first.iter().any(readable) && first.iter().all(|byte| readable(byte) || *byte > 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(packet: u64, read: u64, write: u64, handles: u64) -> Limits {
        Limits::new(&ServerLimits {
            packet,
            read,
            write,
            handles,
        })
    }

    #[test]
    fn the_sizes_of_openssh() {
        assert_eq!(
            said(262_144, 261_120, 261_120, 1019),
            Limits {
                packet: 262_144,
                read: 261_120,
                write: 261_120,
                handles: Some(1019),
            }
        );
    }

    #[test]
    fn no_limit_of_its_own_gives_the_usual_sizes() {
        assert_eq!(said(0, 0, 0, 0), USUAL);
    }

    #[test]
    fn sizes_that_cannot_be_are_bounded() {
        let all = said(u64::MAX, u64::MAX, u64::MAX, u64::MAX);
        assert_eq!(
            (all.packet, all.read, all.write),
            (262_144, 261_120, 261_120)
        );
        assert_eq!(all.handles, Some(u32::MAX));
        let none = said(1, 1, 1, 1);
        assert_eq!((none.packet, none.read, none.write), (64, 64, 64));
        // What fits the packet counts, whatever is said of a write.
        assert_eq!(said(34_000, 261_120, 261_120, 0).write, 34_000 - 1024);
    }

    #[test]
    fn a_greeting_is_text_and_a_length_is_not() {
        for text in [
            "Welcome to web-01",
            "\n\n*** maintenance",
            "hi",
            "\u{1b}[1mHello",
            "İyi günler",
        ] {
            assert!(is_text(text.as_bytes()), "{text:?}");
        }
        for no_text in [&[][..], &[0, 0, 0, 5, 2], &[0], &[1, 2, 3, 4], &[0xff; 4]] {
            assert!(!is_text(no_text), "{no_text:?}");
        }
    }
}
