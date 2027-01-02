//! The typed ends of a channel: [`AsyncMainEndpoint`] in the main process; [`WorkerEndpoint`]
//! (waiting, for the worker's start) and [`AsyncWorkerEndpoint`] in a worker.
//!
//! An endpoint exists only after the version handshake succeeded and sends only its own
//! direction's messages, through one method per message, so a message that needs a handle cannot
//! be sent without it. Every received handle is checked before it is handed out.
//!
//! The handshake: the main process sends [`ToWorker::Hello`] with its version; the worker answers
//! [`FromWorker::HelloAck`] with its own, also when they differ, so both sides can say which
//! versions met; each side then refuses a different version with [`Error::VersionMismatch`].
//!
//! The main process's endpoint also keeps the order of the session: after the handshake only
//! [`FromWorker::Ready`] or [`FromWorker::Fatal`]; then what a running session may send; nothing
//! after `Fatal`. A frame is handed out only after it was checked against its buffer. The main
//! process never waits on a worker: its sends are tried once ([`Error::PeerBacklogged`] if the
//! worker is not reading), and the handshake has a deadline.
//!
//! **An error ends the session, whichever it is.** A worker that broke the protocol once is not
//! listened to again, and on macOS and Windows the channel itself may be out of step. One error
//! says only that the worker is gone: after a *send* gave [`Error::Closed`], go on receiving until
//! a receive says so too, as the worker's last message may say why.
//!
//! **A secret beside a protocol's message** ([`Extra::Secret`]) is kept by the main process's endpoint
//! until the worker's has copied it, which the two arrange between themselves: the worker copies and
//! overwrites it on arrival, before anybody asks for it, and says [`FromWorker::TookSecret`].
//!
//! **Keep a receive waiting.** On macOS and Windows it also writes what a send could not write at
//! once.

use std::collections::{BTreeSet, VecDeque};
use std::fs::File;
use std::time::{Duration, Instant};

use zeroize::{Zeroize as _, Zeroizing};

use crate::PROTOCOL_VERSION;
use crate::channel::{AsyncChannel, Channel, LastWords, Packet};
use crate::error::{Error, HandleRejection};
use crate::folder::{FolderAnswer, FolderRequest, MAX_FOLDER_REQUESTS};
use crate::frames::{BufferOrder, FrameReceiver, FrameSender, FrameTarget, HeldFrame, NewBuffers};
use crate::handle::{BorrowedRaw, OwnedRaw};
use crate::message::{
    BufferId, Carries, DamageRect, FatalReport, FromWorker, MAX_PROTOCOL_SECRET_BYTES,
    ProtocolBytes, SandboxReport, SocketId, StreamEnd, StreamKind, ToWorker, hello_version,
};
use crate::raw;
use crate::secret::{OutgoingSecret, ReceivedSecret};
use crate::shm::BufferGeometry;
use crate::stream::{ServerStream, StreamHandles, UntakenStreams};
use crate::system;

/// How long a worker's waiting send gives the main process to read. It reads all the time, so this
/// only ends a worker whose main process hangs.
pub(crate) const SEND_LIMIT: Duration = Duration::from_secs(30);

/// The most secrets on their way to one worker. A worker copies each as soon as it reads the message,
/// so one that leaves this many is not reading.
pub const MAX_UNREAD_SECRETS: usize = 8;

/// What the main process sends beside a message of the session's protocol.
#[derive(Debug)]
pub enum Extra {
    /// Nothing. Also in place of a secret that is empty.
    Nothing,
    /// One secret of at most [`MAX_PROTOCOL_SECRET_BYTES`]. It is overwritten once the worker has it, or
    /// ended.
    Secret(OutgoingSecret),
    /// One open file, a regular one. The handle's rights must be exactly those the worker may have.
    File(OwnedRaw),
}

/// What came beside a message of the session's protocol, checked to be what it is said to be.
#[derive(Debug)]
pub enum ReceivedExtra {
    /// Nothing.
    Nothing,
    /// A secret, already out of the memory it came in.
    Secret(ReceivedSecret),
    /// An open file.
    File(File),
}

impl ReceivedExtra {
    /// What it is, for the check that the message goes with it.
    pub fn carries(&self) -> Carries {
        match self {
            ReceivedExtra::Nothing => Carries::Nothing,
            ReceivedExtra::Secret(secret) => Carries::Secret {
                // At most MAX_PROTOCOL_SECRET_BYTES.
                len: u32::try_from(secret.size()).unwrap_or(u32::MAX),
            },
            ReceivedExtra::File(_) => Carries::File,
        }
    }

    /// Takes the handles that came with a message that says it carries `carries`.
    fn receive(carries: Carries, mut handles: Vec<OwnedRaw>) -> Result<Self, Error> {
        check_count("Protocol", carries.handle_count(), &handles)?;
        Ok(match (carries, handles.pop()) {
            (Carries::Secret { len }, Some(handle)) => {
                let len = usize::try_from(len).unwrap_or(usize::MAX);
                check_secret(len)?;
                Self::Secret(ReceivedSecret::receive(handle, len)?.copied()?)
            }
            (Carries::File, Some(handle)) => {
                if !raw::is_file(raw::borrow(&handle))? {
                    return Err(HandleRejection::NotAFile.into());
                }
                Self::File(File::from(handle))
            }
            // The count was right, so this is the message that carries nothing.
            (Carries::Nothing | Carries::Secret { .. } | Carries::File, _) => Self::Nothing,
        })
    }
}

/// Refuses a secret that no message of a session's protocol may have beside it.
fn check_secret(len: usize) -> Result<(), Error> {
    if (1..=MAX_PROTOCOL_SECRET_BYTES).contains(&len) {
        Ok(())
    } else {
        Err(Error::SecretSize {
            len,
            max: MAX_PROTOCOL_SECRET_BYTES,
        })
    }
}

/// What the main process receives from a worker, checked: in protocol order, frames checked
/// against their buffers.
#[derive(Debug)]
pub enum WorkerEvent {
    /// The worker confined itself ([`FromWorker::Ready`]); always the first event.
    Ready(SandboxReport),
    /// The answer to the last [`AsyncMainEndpoint::ping`].
    Pong {
        /// The ping's nonce.
        nonce: u64,
    },
    /// The worker stopped ([`FromWorker::Fatal`]); nothing follows but the end of the channel.
    Fatal(FatalReport),
    /// The worker needs two framebuffers, at the start and when the remote screen changed its
    /// size: make them ([`BufferOrder::make`]) and give them back
    /// ([`AsyncMainEndpoint::give_buffers`]).
    NeedBuffers(BufferOrder),
    /// A frame to draw. Copy its rectangles, then hand it back with
    /// [`AsyncMainEndpoint::release`]: until then the worker cannot reuse the buffer.
    Frame(HeldFrame),
    /// The worker needs something from a folder of its session (only on Windows). Check every
    /// name in it, then answer with [`AsyncMainEndpoint::answer_folder`].
    FolderRequest(FolderRequest),
    /// The worker has this connection; what was kept of it is closed.
    Took {
        /// The connection.
        id: SocketId,
    },
    /// A message of the session's own protocol, for that protocol's crate to decode. Nothing but its
    /// size was checked.
    Protocol {
        /// The message.
        message: ProtocolBytes,
    },
}

/// What a worker receives from the main process, checked.
#[derive(Debug)]
pub enum MainCommand {
    /// Answer with [`AsyncWorkerEndpoint::pong`] and the same nonce.
    Ping {
        /// The nonce to echo.
        nonce: u64,
    },
    /// End the session and exit.
    Shutdown,
    /// A connection from the broker, checked and ready to use.
    Stream {
        /// Names the connection.
        id: SocketId,
        /// What is at its other end.
        kind: StreamKind,
        /// The connection.
        stream: ServerStream,
    },
    /// A connection ended, and why. It may be one that was never seen as
    /// [`MainCommand::Stream`]: the server ended it while it was being handed over.
    StreamEnded {
        /// The connection.
        id: SocketId,
        /// Why.
        why: StreamEnd,
    },
    /// The main process handed this buffer back; the endpoint has already taken note, so the
    /// next [`AsyncWorkerEndpoint::present`] may use it.
    BufferReleased {
        /// The buffer.
        buffer: BufferId,
    },
    /// One of the buffers asked for came; the endpoint has it. After the second,
    /// [`AsyncWorkerEndpoint::present`] draws again.
    BufferArrived {
        /// The buffer.
        buffer: BufferId,
    },
    /// The answer to a [`AsyncWorkerEndpoint::request_folder`].
    FolderAnswer {
        /// What came of it, with the request's number.
        answer: FolderAnswer,
        /// The open file, when that is the answer.
        file: Option<OwnedRaw>,
    },
    /// A message of the session's own protocol, for that protocol's crate to decode.
    Protocol {
        /// The message.
        message: ProtocolBytes,
        /// What came beside it.
        extra: ReceivedExtra,
    },
}

/// What the protocol expects after the handshake, for [`Error::Unexpected`].
const AFTER_HANDSHAKE: &str = "a message after the handshake";

/// Refuses a packet whose handle count differs from what `message` carries (closing them).
pub(crate) fn check_count(
    message: &'static str,
    expected: usize,
    handles: &[OwnedRaw],
) -> Result<(), Error> {
    if handles.len() == expected {
        Ok(())
    } else {
        Err(Error::HandleCount {
            message,
            expected,
            actual: handles.len(),
        })
    }
}

/// The name of whatever a packet holds, for an [`Error::Unexpected`].
fn packet_name<M>(
    bytes: &[u8],
    decode: fn(&[u8]) -> Result<M, Error>,
    name: fn(&M) -> &'static str,
) -> &'static str {
    decode(bytes)
        .map(|m| name(&m))
        .unwrap_or("a malformed packet")
}

/// The main process's check of the worker's answer to its hello.
fn check_hello_ack(packet: &Packet) -> Result<(), Error> {
    let Some(theirs) = hello_version(&packet.bytes) else {
        return Err(Error::Unexpected {
            expected: "HelloAck",
            actual: packet_name(&packet.bytes, FromWorker::decode, FromWorker::name),
        });
    };
    if theirs != PROTOCOL_VERSION {
        return Err(Error::VersionMismatch {
            ours: PROTOCOL_VERSION,
            theirs,
        });
    }
    // Same version, so the whole packet must decode as exactly a hello acknowledgement.
    FromWorker::decode(&packet.bytes).map(drop)
}

/// The worker's reading of the main process's hello: the version it carries.
fn read_hello(packet: &Packet) -> Result<u32, Error> {
    hello_version(&packet.bytes).ok_or_else(|| Error::Unexpected {
        expected: "Hello",
        actual: packet_name(&packet.bytes, ToWorker::decode, ToWorker::name),
    })
}

/// The worker's check of the hello, after answering it.
fn check_hello(theirs: u32, packet: &Packet) -> Result<(), Error> {
    if theirs != PROTOCOL_VERSION {
        return Err(Error::VersionMismatch {
            ours: PROTOCOL_VERSION,
            theirs,
        });
    }
    let message = ToWorker::decode(&packet.bytes)?;
    check_count(message.name(), 0, &packet.handles)
}

fn hello_ack_bytes() -> Result<Vec<u8>, Error> {
    FromWorker::HelloAck {
        version: PROTOCOL_VERSION,
    }
    .encode()
}

/// Where the main process's side of a session stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Handshake done; the worker is confining itself.
    AwaitingReady,
    /// The session runs.
    Running,
    /// The worker reported a fatal error.
    Stopped,
}

impl Phase {
    fn expects(self) -> &'static str {
        match self {
            Phase::AwaitingReady => "Ready or Fatal",
            Phase::Running => "a message of a running session",
            Phase::Stopped => "nothing after Fatal",
        }
    }
}

/// The main process's end of a worker's channel.
///
/// Receiving is async and cancel safe; sending never waits (the main process sends only small,
/// rare messages, and a worker that does not read them is ended, not waited for). Use it from one
/// task, `select!`ing [`recv`](Self::recv) against the session's other events.
#[derive(Debug)]
pub struct AsyncMainEndpoint {
    channel: AsyncChannel,
    phase: Phase,
    frames: FrameReceiver,
    streams: UntakenStreams,
    outstanding_ping: Option<u64>,
    folder_requests: BTreeSet<u32>,
    /// What was sent and not taken yet, the oldest first: dropped earlier, the worker would read
    /// zeros. At most [`MAX_UNREAD_SECRETS`]; those left when this ends are overwritten then.
    secrets: VecDeque<OutgoingSecret>,
    /// [`system::ANSWERS_FOLDERS`], apart from tests.
    answers_folders: bool,
}

impl AsyncMainEndpoint {
    /// Does the main process's side of the handshake on `channel`: sends the hello, and waits at
    /// most `deadline` for the worker's answer ([`Error::Timeout`]).
    ///
    /// Give the channel the worker's process first ([`Channel::bind_peer`]).
    ///
    /// # Errors
    ///
    /// [`Error::NoRuntime`] outside a Tokio runtime; the handshake errors of the module docs.
    ///
    /// # Panics
    ///
    /// Tokio panics if the runtime was built without I/O or time; Asya Connect's runtimes enable
    /// both.
    pub async fn handshake(channel: Channel, deadline: Duration) -> Result<Self, Error> {
        let channel = channel.into_async()?;
        let hello = ToWorker::Hello {
            version: PROTOCOL_VERSION,
        }
        .encode()?;
        channel.try_send(&hello, Vec::new())?;
        let answer = tokio::time::timeout(deadline, channel.recv())
            .await
            .map_err(|_| Error::Timeout)??;
        check_hello_ack(&answer)?;
        Ok(Self {
            channel,
            phase: Phase::AwaitingReady,
            frames: FrameReceiver::default(),
            streams: UntakenStreams::default(),
            outstanding_ping: None,
            folder_requests: BTreeSet::new(),
            secrets: VecDeque::new(),
            answers_folders: system::ANSWERS_FOLDERS,
        })
    }

    fn send(&self, message: &ToWorker, handles: Vec<OwnedRaw>) -> Result<(), Error> {
        check_count(message.name(), message.handle_count(), &handles)?;
        // Wiped: a protocol's message can hold what the user types.
        let bytes = Zeroizing::new(message.encode()?);
        self.channel.try_send(&bytes, handles)
    }

    /// Asks the worker whether it is alive; it answers [`WorkerEvent::Pong`] with `nonce`. A new
    /// ping replaces an unanswered one, whose pong is then refused.
    pub fn ping(&mut self, nonce: u64) -> Result<(), Error> {
        self.send(&ToWorker::Ping { nonce }, Vec::new())?;
        self.outstanding_ping = Some(nonce);
        Ok(())
    }

    /// Asks the worker to end the session and exit.
    pub fn shutdown(&mut self) -> Result<(), Error> {
        self.send(&ToWorker::Shutdown, Vec::new())
    }

    /// Hands a connection to the worker (the broker's part), which answers with
    /// [`WorkerEvent::Took`]. Only once the worker reported [`WorkerEvent::Ready`]: before that it
    /// may not have confined itself, and a connection must never reach an unconfined worker
    /// ([`Error::NotRunning`]).
    ///
    /// # Errors
    ///
    /// Also those of [`UntakenStreams::hand_over`]. The connection is closed then.
    pub fn send_stream(
        &mut self,
        id: SocketId,
        kind: StreamKind,
        stream: StreamHandles,
    ) -> Result<(), Error> {
        self.require_running("Stream")?;
        let handles = self.streams.hand_over(id, stream)?;
        self.send(&ToWorker::Stream { id, kind }, handles)
            .inspect_err(|_| {
                self.streams.forget(id);
            })
    }

    /// Tells the worker why a connection is about to end, where this process holds its socket
    /// (Windows). Say it before the pipe is closed.
    pub fn stream_ended(&mut self, id: SocketId, why: StreamEnd) -> Result<(), Error> {
        self.require_running("StreamEnded")?;
        self.send(&ToWorker::StreamEnded { id, why }, Vec::new())
    }

    /// Hands the worker the two buffers made for its [`WorkerEvent::NeedBuffers`]. The screen has
    /// their size from now on.
    ///
    /// # Errors
    ///
    /// [`Error::Frame`] when no request for this size is open; [`Error::NotRunning`].
    pub fn give_buffers(&mut self, buffers: NewBuffers) -> Result<(), Error> {
        self.require_running("Buffer")?;
        for (message, handle) in self.frames.attach(buffers)? {
            self.send(&message, vec![handle])?;
        }
        Ok(())
    }

    /// Hands a frame's buffer back to the worker, once its rectangles are copied. Only while the
    /// session runs ([`Error::NotRunning`]). A frame of a buffer that was replaced meanwhile is
    /// only let go of.
    pub fn release(&mut self, frame: HeldFrame) -> Result<(), Error> {
        self.require_running("BufferReleased")?;
        match self.frames.release(frame)? {
            Some(message) => self.send(&message, Vec::new()),
            None => Ok(()),
        }
    }

    /// Answers a [`WorkerEvent::FolderRequest`], with the open file when that is the answer. The
    /// handle's rights must be exactly those the worker may have.
    ///
    /// # Errors
    ///
    /// [`Error::Unexpected`] when no request with this number waits; [`Error::HandleCount`] for a
    /// file without [`crate::FolderResult::Opened`], or the other way round.
    pub fn answer_folder(
        &mut self,
        answer: FolderAnswer,
        file: Option<OwnedRaw>,
    ) -> Result<(), Error> {
        self.require_running("FolderAnswer")?;
        if !self.folder_requests.contains(&answer.id) {
            return Err(Error::Unexpected {
                expected: "the answer to a folder request that waits",
                actual: "another FolderAnswer",
            });
        }
        let id = answer.id;
        self.send(&ToWorker::FolderAnswer(answer), file.into_iter().collect())?;
        self.folder_requests.remove(&id);
        Ok(())
    }

    /// Sends a message of the session's own protocol, with what goes beside it. Whether the two belong
    /// together is for the protocol's crate to know; this looks only at sizes.
    ///
    /// # Errors
    ///
    /// Nothing was sent then, and a secret is overwritten.
    ///
    /// - [`Error::NotRunning`];
    /// - [`Error::SecretSize`] for a secret over [`MAX_PROTOCOL_SECRET_BYTES`];
    /// - [`Error::PeerBacklogged`] when the worker is not reading, or has [`MAX_UNREAD_SECRETS`]
    ///   secrets that it did not take;
    /// - [`Error::Io`]; [`Error::Closed`].
    pub fn send_protocol(&mut self, message: ProtocolBytes, extra: Extra) -> Result<(), Error> {
        self.require_running("Protocol")?;
        let (carries, handles, secret) = match extra {
            Extra::Nothing => (Carries::Nothing, Vec::new(), None),
            Extra::File(file) => (Carries::File, vec![file], None),
            Extra::Secret(secret) => {
                check_secret(secret.size())?;
                if self.secrets.len() >= MAX_UNREAD_SECRETS {
                    return Err(Error::PeerBacklogged);
                }
                let carries = Carries::Secret {
                    // At most MAX_PROTOCOL_SECRET_BYTES.
                    len: u32::try_from(secret.size()).unwrap_or(u32::MAX),
                };
                (carries, vec![secret.handle()?], Some(secret))
            }
        };
        self.send(&ToWorker::Protocol { carries, message }, handles)?;
        self.secrets.extend(secret);
        Ok(())
    }

    fn require_running(&self, message: &'static str) -> Result<(), Error> {
        if self.phase == Phase::Running {
            Ok(())
        } else {
            Err(Error::NotRunning { message })
        }
    }

    /// Receives the next event from the worker, checked. Cancel safe: a dropped call has taken
    /// nothing from the channel.
    pub async fn recv(&mut self) -> Result<WorkerEvent, Error> {
        loop {
            let mut packet = self.channel.recv().await?;
            let accepted = self.accept(&packet);
            packet.bytes.zeroize();
            // Without an event it was one for this endpoint alone. The worker can send no more of
            // those than it got secrets.
            if let Some(event) = accepted? {
                return Ok(event);
            }
        }
    }

    /// Checks a packet against the message types and the session's order. A refused packet
    /// changes no state.
    fn accept(&mut self, packet: &Packet) -> Result<Option<WorkerEvent>, Error> {
        // The channel lets no handle in; said once more where the message is looked at.
        if !packet.handles.is_empty() {
            return Err(Error::HandleFromWorker);
        }
        let message = FromWorker::decode(&packet.bytes)?;
        let unexpected = |phase: Phase, actual: &'static str| Error::Unexpected {
            expected: phase.expects(),
            actual,
        };
        match (self.phase, message) {
            (_, FromWorker::HelloAck { .. }) => Err(Error::Unexpected {
                expected: AFTER_HANDSHAKE,
                actual: "HelloAck",
            }),
            (Phase::Stopped, other) => Err(unexpected(Phase::Stopped, other.name())),
            (_, FromWorker::Fatal { report }) => {
                self.phase = Phase::Stopped;
                Ok(Some(WorkerEvent::Fatal(report)))
            }
            (Phase::AwaitingReady, FromWorker::Ready { sandbox }) => {
                if !system::is_own_report(&sandbox) {
                    return Err(Error::Unexpected {
                        expected: "the report of this system's sandbox",
                        actual: "another system's",
                    });
                }
                self.phase = Phase::Running;
                Ok(Some(WorkerEvent::Ready(sandbox)))
            }
            (Phase::AwaitingReady, other) => Err(unexpected(Phase::AwaitingReady, other.name())),
            (Phase::Running, FromWorker::Ready { .. }) => {
                Err(unexpected(Phase::Running, "a second Ready"))
            }
            (Phase::Running, FromWorker::Pong { nonce }) => {
                if self.outstanding_ping != Some(nonce) {
                    return Err(Error::Unexpected {
                        expected: "a Pong answering the last Ping",
                        actual: "another Pong",
                    });
                }
                self.outstanding_ping = None;
                Ok(Some(WorkerEvent::Pong { nonce }))
            }
            (Phase::Running, FromWorker::NeedBuffers { geometry }) => {
                let order = self.frames.asked(geometry)?;
                Ok(Some(WorkerEvent::NeedBuffers(order)))
            }
            (Phase::Running, FromWorker::Damage { buffer, rects }) => {
                let frame = self.frames.damage(buffer, rects)?;
                Ok(Some(WorkerEvent::Frame(frame)))
            }
            (Phase::Running, FromWorker::FolderRequest(request)) => {
                if !self.answers_folders {
                    return Err(unexpected(Phase::Running, "FolderRequest"));
                }
                if self.folder_requests.len() >= MAX_FOLDER_REQUESTS {
                    return Err(Error::Unexpected {
                        expected: "no more folder requests than may wait",
                        actual: "FolderRequest",
                    });
                }
                if !self.folder_requests.insert(request.id) {
                    return Err(Error::Unexpected {
                        expected: "a folder request with a number of its own",
                        actual: "FolderRequest",
                    });
                }
                Ok(Some(WorkerEvent::FolderRequest(request)))
            }
            (Phase::Running, FromWorker::Took { id }) => {
                self.streams.took(id)?;
                Ok(Some(WorkerEvent::Took { id }))
            }
            (Phase::Running, FromWorker::Protocol { message }) => {
                Ok(Some(WorkerEvent::Protocol { message }))
            }
            (Phase::Running, FromWorker::TookSecret) => {
                // Dropped here, which overwrites it once more.
                self.secrets.pop_front().ok_or(Error::Unexpected {
                    expected: "TookSecret for a secret that was sent",
                    actual: "another TookSecret",
                })?;
                Ok(None)
            }
        }
    }
}

/// A worker's end of its channel, waiting: for the start of the worker, before it confines itself
/// and starts a runtime. Everything else goes through the async endpoint
/// ([`into_async`](Self::into_async)).
#[derive(Debug)]
pub struct WorkerEndpoint {
    channel: Channel,
}

impl WorkerEndpoint {
    /// Does the worker's side of the handshake on `channel`: reads the hello, answers with this
    /// worker's version (whatever the main process's), then refuses a mismatch.
    pub fn handshake(channel: Channel) -> Result<Self, Error> {
        let packet = channel.recv(None)?;
        let theirs = read_hello(&packet)?;
        let this = Self { channel };
        this.send_bytes(&hello_ack_bytes()?)?;
        check_hello(theirs, &packet)?;
        Ok(this)
    }

    fn send_bytes(&self, bytes: &[u8]) -> Result<(), Error> {
        self.channel
            .send(bytes, Vec::new(), Instant::now() + SEND_LIMIT)
    }

    /// The channel's handle: what the worker's lock must leave open.
    pub fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.channel.raw_handle()
    }

    /// As [`Channel::last_words`]. For after the lock, which leaves nothing open but the channel itself.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the system refuses a second handle of this end.
    pub fn last_words(&self) -> Result<LastWords, Error> {
        self.channel.last_words()
    }

    /// Reports the confinement achieved; the first message after the handshake.
    pub fn ready(&self, sandbox: SandboxReport) -> Result<(), Error> {
        self.send_bytes(&FromWorker::Ready { sandbox }.encode()?)
    }

    /// Reports a fatal error; the worker exits after it.
    pub fn fatal(&self, report: FatalReport) -> Result<(), Error> {
        self.send_bytes(&FromWorker::Fatal { report }.encode()?)
    }

    /// Turns this endpoint into an async one. Must be called inside a Tokio runtime with I/O
    /// enabled ([`Error::NoRuntime`] otherwise).
    pub fn into_async(self) -> Result<AsyncWorkerEndpoint, Error> {
        Ok(AsyncWorkerEndpoint {
            channel: self.channel.into_async()?,
            frames: FrameSender::default(),
            owed: VecDeque::new(),
        })
    }
}

/// A worker's end of its channel, async. It owns the session's framebuffers: the worker sets the
/// screen size ([`resize`](Self::resize)), reports what changed
/// ([`add_damage`](Self::add_damage)) and draws when a buffer is free
/// ([`present`](Self::present)); intermediate frames are dropped, never queued.
///
/// Every method may be dropped while it waits. What it had to say is then kept and goes, in its
/// order, before whatever is sent next.
#[derive(Debug)]
pub struct AsyncWorkerEndpoint {
    channel: AsyncChannel,
    frames: FrameSender,
    /// Encoded messages that must still be sent, in this order. At most a few: each is the answer
    /// to one received message, or one call whose future was dropped.
    owed: VecDeque<Zeroizing<Vec<u8>>>,
}

impl AsyncWorkerEndpoint {
    /// Does the worker's side of the handshake (as [`WorkerEndpoint::handshake`]).
    pub async fn handshake(channel: Channel) -> Result<Self, Error> {
        let channel = channel.into_async()?;
        let packet = channel.recv().await?;
        let theirs = read_hello(&packet)?;
        channel.send(&hello_ack_bytes()?).await?;
        check_hello(theirs, &packet)?;
        Ok(Self {
            channel,
            frames: FrameSender::default(),
            owed: VecDeque::new(),
        })
    }

    fn owe(&mut self, message: &FromWorker) -> Result<(), Error> {
        self.owed.push_back(Zeroizing::new(message.encode()?));
        Ok(())
    }

    /// Sends everything owed, waiting for room. A message leaves the queue only once it was sent,
    /// and a send that is dropped sent nothing: so none is lost and none goes twice.
    async fn pay(&mut self) -> Result<(), Error> {
        while let Some(next) = self.owed.front() {
            self.channel.send(next).await?;
            self.owed.pop_front();
        }
        Ok(())
    }

    /// Sends what goes at once, for a caller that has something else to hand out.
    fn pay_without_waiting(&mut self) {
        while let Some(next) = self.owed.front() {
            // No room, or an end that the next receive reports: either way it stays owed.
            if self.channel.try_send(next, Vec::new()).is_err() {
                return;
            }
            self.owed.pop_front();
        }
    }

    async fn send(&mut self, message: &FromWorker) -> Result<(), Error> {
        self.owe(message)?;
        self.pay().await
    }

    /// The channel's handle.
    pub fn raw_handle(&self) -> BorrowedRaw<'_> {
        self.channel.raw_handle()
    }

    /// Reports the confinement achieved; the first message after the handshake.
    pub async fn ready(&mut self, sandbox: SandboxReport) -> Result<(), Error> {
        self.send(&FromWorker::Ready { sandbox }).await
    }

    /// Answers a ping.
    pub async fn pong(&mut self, nonce: u64) -> Result<(), Error> {
        self.send(&FromWorker::Pong { nonce }).await
    }

    /// Asks for something in a folder of this session. Its answer is a
    /// [`MainCommand::FolderAnswer`] with the request's number, which no other request that
    /// waits may have; at most [`MAX_FOLDER_REQUESTS`] may wait.
    ///
    /// # Errors
    ///
    /// [`Error::PacketSize`] for a rename whose two paths together are too long; the channel's.
    pub async fn request_folder(&mut self, request: FolderRequest) -> Result<(), Error> {
        self.send(&FromWorker::FolderRequest(request)).await
    }

    /// Sends a message of the session's own protocol.
    ///
    /// # Errors
    ///
    /// The channel's.
    pub async fn protocol(&mut self, message: ProtocolBytes) -> Result<(), Error> {
        self.send(&FromWorker::Protocol { message }).await
    }

    /// Reports a fatal error, the last message: when this returns, it reaches the main process
    /// although the worker exits. On Windows this holds the thread, for a few seconds at most.
    pub async fn fatal(&mut self, report: FatalReport) -> Result<(), Error> {
        let last = FromWorker::Fatal { report }.encode()?;
        let by = Instant::now() + LAST_MESSAGE_LIMIT;
        // What is owed may matter to nobody any more, but the order is the protocol's.
        for message in self.owed.drain(..) {
            self.channel.send_last(&message, by).await?;
        }
        self.channel.send_last(&last, by).await
    }

    /// Receives the next command from the main process, checked. Cancel safe.
    pub async fn recv(&mut self) -> Result<MainCommand, Error> {
        // A queue that is full must not keep a worker from reading, so only what goes now.
        self.pay_without_waiting();
        let packet = self.channel.recv().await?;
        let command = self.accept(packet)?;
        self.pay_without_waiting();
        Ok(command)
    }

    /// Takes a packet apart. No wait from here to the end of `recv`, so nothing is lost when that
    /// is dropped.
    fn accept(&mut self, packet: Packet) -> Result<MainCommand, Error> {
        let Packet { bytes, mut handles } = packet;
        // Wiped: a protocol's message can hold what the user types.
        let bytes = Zeroizing::new(bytes);
        let message = ToWorker::decode(&bytes)?;
        check_count(message.name(), message.handle_count(), &handles)?;
        match message {
            ToWorker::Hello { .. } => Err(Error::Unexpected {
                expected: AFTER_HANDSHAKE,
                actual: "Hello",
            }),
            ToWorker::Ping { nonce } => Ok(MainCommand::Ping { nonce }),
            ToWorker::Shutdown => Ok(MainCommand::Shutdown),
            ToWorker::Stream { id, kind } => {
                // It is here, whatever it turns out to be: the other side may let go of it.
                self.owe(&FromWorker::Took { id })?;
                match StreamHandles::from_received(handles)?.into_stream_of(kind) {
                    Ok(stream) => Ok(MainCommand::Stream { id, kind, stream }),
                    Err(Error::ConnectionLost(reason)) => Ok(MainCommand::StreamEnded {
                        id,
                        why: StreamEnd::of(&reason),
                    }),
                    Err(error) => Err(error),
                }
            }
            ToWorker::StreamEnded { id, why } => Ok(MainCommand::StreamEnded { id, why }),
            ToWorker::BufferReleased { buffer } => {
                self.frames.released(buffer)?;
                Ok(MainCommand::BufferReleased { buffer })
            }
            ToWorker::Buffer { id, geometry } => {
                let handle = handles.pop().ok_or(Error::HandleCount {
                    message: "Buffer",
                    expected: 1,
                    actual: 0,
                })?;
                if let Some(request) = self.frames.arrived(id, geometry, handle)? {
                    self.owe(&request)?;
                }
                Ok(MainCommand::BufferArrived { buffer: id })
            }
            ToWorker::FolderAnswer(answer) => Ok(MainCommand::FolderAnswer {
                answer,
                file: handles.pop(),
            }),
            ToWorker::Protocol { carries, message } => {
                let extra = ReceivedExtra::receive(carries, handles)?;
                if matches!(extra, ReceivedExtra::Secret(_)) {
                    // Copied and overwritten: the other side may let go of it.
                    self.owe(&FromWorker::TookSecret)?;
                }
                Ok(MainCommand::Protocol { message, extra })
            }
        }
    }

    /// Sets the screen size and asks for buffers of it, unless the ones here have it. Until they
    /// came ([`MainCommand::BufferArrived`], twice) [`present`](Self::present) sends nothing. The
    /// whole screen becomes damage.
    pub async fn resize(&mut self, geometry: BufferGeometry) -> Result<(), Error> {
        if let Some(request) = self.frames.resize(geometry) {
            self.owe(&request)?;
        }
        self.pay().await
    }

    /// Records that `rect` of the screen changed. It is sent with the next frame.
    pub fn add_damage(&mut self, rect: DamageRect) -> Result<(), Error> {
        self.frames.add_damage(rect)
    }

    /// If something changed and a buffer is free: calls `draw` to write the changed rectangles
    /// into it and hands it to the main process; returns whether a frame was drawn. Without a
    /// free buffer the changes wait for the next call (call it again after
    /// [`MainCommand::BufferReleased`] and [`MainCommand::BufferArrived`]).
    ///
    /// If this is dropped while it waits to send, the frame is not lost: it goes before the next
    /// message.
    pub async fn present(&mut self, draw: impl FnOnce(FrameTarget<'_>)) -> Result<bool, Error> {
        self.pay().await?;
        let Some(message) = self.frames.present(draw)? else {
            return Ok(false);
        };
        self.send(&message).await?;
        Ok(true)
    }
}

/// How long a worker that ends waits for its last message to be taken.
pub(crate) const LAST_MESSAGE_LIMIT: Duration = Duration::from_secs(5);

impl StreamEnd {
    /// What an error of a connection's socket means.
    pub fn of(error: &std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe => Self::Reset,
            std::io::ErrorKind::TimedOut => Self::TimedOut,
            _ => Self::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use proptest::prelude::*;
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::BoundedString;
    use crate::bounded::BoundedVec;
    use crate::channel::{joined, soon};
    use crate::error::FrameError;
    use crate::folder::{FolderOp, FolderPath, FolderResult};
    use crate::memory::SecretPages;
    use crate::message::FatalKind;
    use crate::secret::SecretMemory;
    use crate::shm::PixelFormat;
    use crate::stream::connected_for_test;
    use crate::system::{FOREIGN_REPORT, REPORT};

    const DEADLINE: Duration = Duration::from_secs(10);

    /// A main endpoint after the handshake, and the worker's raw channel.
    async fn main_with_raw_worker() -> Result<(AsyncMainEndpoint, Channel), Error> {
        let (main, worker) = joined()?;
        let worker = tokio::task::spawn_blocking(move || -> Result<Channel, Error> {
            let hello = worker.recv(Some(soon()))?;
            check_hello(read_hello(&hello)?, &hello)?;
            worker.send(&hello_ack_bytes()?, Vec::new(), soon())?;
            Ok(worker)
        });
        let main = AsyncMainEndpoint::handshake(main, DEADLINE).await?;
        let worker = worker.await.map_err(|_| Error::Closed)??;
        Ok((main, worker))
    }

    /// A raw worker whose session runs.
    async fn running_with_raw_worker() -> Result<(AsyncMainEndpoint, Channel), Error> {
        let (mut main, worker) = main_with_raw_worker().await?;
        raw(&worker, &FromWorker::Ready { sandbox: REPORT })?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(_)));
        Ok((main, worker))
    }

    /// A worker endpoint after the handshake, and the main process's raw channel.
    async fn worker_with_raw_main() -> Result<(Channel, AsyncWorkerEndpoint), Error> {
        let (main, worker) = joined()?;
        let worker = tokio::spawn(AsyncWorkerEndpoint::handshake(worker));
        let main = tokio::task::spawn_blocking(move || -> Result<Channel, Error> {
            let hello = ToWorker::Hello {
                version: PROTOCOL_VERSION,
            };
            main.send(&hello.encode()?, Vec::new(), soon())?;
            check_hello_ack(&main.recv(Some(soon()))?)?;
            Ok(main)
        });
        let main = main.await.map_err(|_| Error::Closed)??;
        let worker = worker.await.map_err(|_| Error::Closed)??;
        Ok((main, worker))
    }

    /// A main endpoint and a worker endpoint, both async, after the handshake.
    async fn both() -> Result<(AsyncMainEndpoint, AsyncWorkerEndpoint), Error> {
        let (main, worker) = joined()?;
        let worker = tokio::spawn(AsyncWorkerEndpoint::handshake(worker));
        let main = AsyncMainEndpoint::handshake(main, DEADLINE).await?;
        let worker = worker.await.map_err(|_| Error::Closed)??;
        Ok((main, worker))
    }

    /// Both, with the session running.
    async fn running() -> Result<(AsyncMainEndpoint, AsyncWorkerEndpoint), Error> {
        let (mut main, mut worker) = both().await?;
        worker.ready(REPORT).await?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(r) if r == REPORT));
        Ok((main, worker))
    }

    /// Receives on both sides at the same time, as two processes do: on macOS and Windows a
    /// message may leave only while its sender receives.
    async fn command(
        main: &mut AsyncMainEndpoint,
        worker: &mut AsyncWorkerEndpoint,
    ) -> Result<MainCommand, Error> {
        tokio::select! {
            command = worker.recv() => command,
            event = main.recv() => {
                event?;
                Err(Error::Unexpected { expected: "no event", actual: "an event" })
            }
        }
    }

    fn raw(worker: &Channel, message: &FromWorker) -> Result<(), Error> {
        worker.send(&message.encode()?, Vec::new(), soon())
    }

    fn id(index: u8) -> Result<BufferId, Error> {
        BufferId::new(index).ok_or(Error::Closed)
    }

    fn rect(x: u32, y: u32, w: u32, h: u32) -> Result<DamageRect, Error> {
        DamageRect::new(x, y, w, h).ok_or(Error::Closed)
    }

    fn geometry(width: u32, height: u32) -> Result<BufferGeometry, Error> {
        Ok(BufferGeometry::new(width, height, PixelFormat::Xrgb8888)?)
    }

    fn fatal(detail: &str) -> FatalReport {
        FatalReport {
            kind: FatalKind::Internal,
            detail: BoundedString::truncating(detail),
        }
    }

    /// Something that is no connection: memory, which every system can hand over.
    fn no_connection() -> Result<StreamHandles, Error> {
        let handles: std::io::Result<Vec<OwnedRaw>> = (0..StreamHandles::COUNT)
            .map(|_| SecretPages::create(1)?.for_worker())
            .collect();
        StreamHandles::from_received(handles?)
    }

    #[tokio::test]
    async fn a_session_both_ways() -> Result<(), Error> {
        let (mut main, mut worker) = running().await?;
        main.ping(42)?;
        assert!(matches!(
            command(&mut main, &mut worker).await?,
            MainCommand::Ping { nonce: 42 }
        ));
        worker.pong(42).await?;
        assert!(matches!(
            main.recv().await?,
            WorkerEvent::Pong { nonce: 42 }
        ));

        let screen = geometry(4, 2)?;
        worker.resize(screen).await?;
        // Nothing is drawn before the buffers are there.
        assert!(!worker.present(|_| {}).await?);
        let WorkerEvent::NeedBuffers(order) = main.recv().await? else {
            return Err(Error::Closed);
        };
        assert_eq!(order.geometry(), screen);
        main.give_buffers(order.make()?)?;
        for expected in [id(0)?, id(1)?] {
            assert!(matches!(
                command(&mut main, &mut worker).await?,
                MainCommand::BufferArrived { buffer } if buffer == expected
            ));
        }
        assert!(worker.present(|mut t| t.pixels_mut().fill(7)).await?);
        let WorkerEvent::Frame(frame) = main.recv().await? else {
            return Err(Error::Closed);
        };
        assert_eq!(frame.rects(), &[screen.full_rect()]);
        let mut pixels = vec![0u8; screen.byte_len()];
        frame.buffer().copy_rect(&frame.rects()[0], &mut pixels)?;
        assert!(pixels.iter().all(|&b| b == 7));
        let held = frame.id();
        main.release(frame)?;
        assert!(matches!(
            command(&mut main, &mut worker).await?,
            MainCommand::BufferReleased { buffer } if buffer == held
        ));

        worker.fatal(fatal("stopped")).await?;
        assert!(
            matches!(main.recv().await?, WorkerEvent::Fatal(r) if r.detail.as_str() == "stopped")
        );
        main.shutdown()?;
        drop(worker);
        assert!(matches!(main.recv().await, Err(Error::Closed)));
        Ok(())
    }

    #[tokio::test]
    async fn a_connection_reaches_the_worker_and_is_let_go_of() -> Result<(), Error> {
        let (mut main, mut worker) = running().await?;
        let (handles, mut server) = connected_for_test()?;
        main.send_stream(SocketId(3), StreamKind::Server, handles)?;
        // The number is in use until the worker has it.
        let (again, _server) = connected_for_test()?;
        assert!(matches!(
            main.send_stream(SocketId(3), StreamKind::Server, again),
            Err(Error::StreamInUse { id: 3 })
        ));
        let (mut stream, event) = {
            let (command, event) = tokio::join!(worker.recv(), main.recv());
            let MainCommand::Stream {
                id: SocketId(3),
                kind: StreamKind::Server,
                stream,
            } = command?
            else {
                return Err(Error::Closed);
            };
            (stream, event?)
        };
        assert!(matches!(event, WorkerEvent::Took { id: SocketId(3) }));
        server.write(b"banner")?;
        drop(server);
        let mut read = String::new();
        stream.read_to_string(&mut read).await?;
        assert_eq!(read, "banner");
        // The number is free again, and why a connection ended can be said.
        let (next, _server) = connected_for_test()?;
        main.send_stream(SocketId(3), StreamKind::Server, next)?;
        main.stream_ended(SocketId(3), StreamEnd::TimedOut)?;
        let (next, _) = tokio::join!(worker.recv(), main.recv());
        assert!(matches!(next?, MainCommand::Stream { .. }));
        assert!(matches!(
            command(&mut main, &mut worker).await?,
            MainCommand::StreamEnded {
                id: SocketId(3),
                why: StreamEnd::TimedOut
            }
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_connection_that_was_reset_on_its_way_is_its_end_and_no_violation()
    -> Result<(), Error> {
        let (mut main, mut worker) = running().await?;
        let (handles, server) = connected_for_test()?;
        server.reset()?;
        main.send_stream(SocketId(1), StreamKind::Server, handles)?;
        let (command, event) = tokio::join!(worker.recv(), main.recv());
        assert!(matches!(
            command?,
            MainCommand::StreamEnded {
                id: SocketId(1),
                why: StreamEnd::Reset
            }
        ));
        assert!(matches!(event?, WorkerEvent::Took { id: SocketId(1) }));
        Ok(())
    }

    #[tokio::test]
    async fn a_connection_the_worker_never_got_is_not_taken() -> Result<(), Error> {
        let (mut main, worker) = running_with_raw_worker().await?;
        raw(&worker, &FromWorker::Took { id: SocketId(1) })?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                actual: "another Took",
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn a_worker_that_dies_without_reading_still_delivers_its_last_message()
    -> Result<(), Error> {
        let (mut main, mut worker) = running().await?;
        // The worker never reads this ping: its end closes with it unread.
        main.ping(1)?;
        worker.fatal(fatal("last words")).await?;
        drop(worker);
        assert!(matches!(main.recv().await?, WorkerEvent::Fatal(_)));
        assert!(matches!(main.recv().await, Err(Error::Closed)));
        Ok(())
    }

    #[test]
    fn a_waiting_worker_that_dies_without_reading_still_delivers_its_last_message()
    -> Result<(), Error> {
        let (main, worker) = joined()?;
        let (pinged, wait_for_ping) = std::sync::mpsc::channel();
        let (closed, wait_for_close) = std::sync::mpsc::channel();
        let main_thread = thread::spawn(move || -> Result<(), Error> {
            let hello = ToWorker::Hello {
                version: PROTOCOL_VERSION,
            };
            main.send(&hello.encode()?, Vec::new(), soon())?;
            check_hello_ack(&main.recv(Some(soon()))?)?;
            let ping = ToWorker::Ping { nonce: 1 }.encode()?;
            main.send(&ping, Vec::new(), soon())?;
            pinged.send(()).map_err(|_| Error::Closed)?;
            // The worker closes with the ping unread before this side reads.
            wait_for_close.recv().map_err(|_| Error::Closed)?;
            let last = main.recv(Some(soon()))?;
            assert_eq!(FromWorker::decode(&last.bytes)?.name(), "Fatal");
            assert!(matches!(main.recv(Some(soon())), Err(Error::Closed)));
            Ok(())
        });
        let worker = WorkerEndpoint::handshake(worker)?;
        wait_for_ping.recv().map_err(|_| Error::Closed)?;
        worker.fatal(fatal("bye"))?;
        drop(worker);
        closed.send(()).map_err(|_| Error::Closed)?;
        main_thread.join().map_err(|_| Error::Closed)?
    }

    #[tokio::test]
    async fn the_main_side_never_waits_on_a_worker_that_does_not_read() -> Result<(), Error> {
        let (mut main, _worker) = main_with_raw_worker().await?;
        let mut sent = 0u32;
        let result = loop {
            match main.ping(u64::from(sent)) {
                Ok(()) => sent += 1,
                Err(e) => break e,
            }
            assert!(sent < 1_000_000, "the queue never filled");
        };
        assert!(matches!(result, Error::PeerBacklogged));
        Ok(())
    }

    #[tokio::test]
    async fn a_silent_worker_misses_the_handshake_deadline() -> Result<(), Error> {
        let (main, _worker) = joined()?;
        assert!(matches!(
            AsyncMainEndpoint::handshake(main, Duration::from_millis(20)).await,
            Err(Error::Timeout)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn order_is_enforced() -> Result<(), Error> {
        let (mut main, worker) = main_with_raw_worker().await?;
        // Before Ready: no request for buffers, no pong.
        let need = FromWorker::NeedBuffers {
            geometry: geometry(1, 1)?,
        };
        raw(&worker, &need)?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                expected: "Ready or Fatal",
                actual: "NeedBuffers"
            })
        ));
        raw(&worker, &FromWorker::Pong { nonce: 0 })?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected { actual: "Pong", .. })
        ));
        // Another system's report does not start the session.
        let foreign = FromWorker::Ready {
            sandbox: FOREIGN_REPORT,
        };
        raw(&worker, &foreign)?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                actual: "another system's",
                ..
            })
        ));
        raw(&worker, &FromWorker::Ready { sandbox: REPORT })?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(_)));
        raw(&worker, &FromWorker::Ready { sandbox: REPORT })?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                actual: "a second Ready",
                ..
            })
        ));
        // A pong nobody asked for, and one with the wrong nonce.
        raw(&worker, &FromWorker::Pong { nonce: 5 })?;
        assert!(matches!(main.recv().await, Err(Error::Unexpected { .. })));
        main.ping(6)?;
        raw(&worker, &FromWorker::Pong { nonce: 5 })?;
        assert!(matches!(main.recv().await, Err(Error::Unexpected { .. })));
        raw(&worker, &FromWorker::Pong { nonce: 6 })?;
        assert!(matches!(main.recv().await?, WorkerEvent::Pong { nonce: 6 }));
        // A frame for a buffer that was never made.
        let rects = BoundedVec::new(vec![rect(0, 0, 1, 1)?])?;
        let damage = FromWorker::Damage {
            buffer: id(0)?,
            rects,
        };
        raw(&worker, &damage)?;
        assert!(matches!(main.recv().await, Err(Error::Frame(_))));
        // Two requests for buffers at once.
        raw(&worker, &need)?;
        assert!(matches!(main.recv().await?, WorkerEvent::NeedBuffers(_)));
        raw(&worker, &need)?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Frame(FrameError::AlreadyAsked))
        ));
        let ack = FromWorker::HelloAck {
            version: PROTOCOL_VERSION,
        };
        raw(&worker, &ack)?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                actual: "HelloAck",
                ..
            })
        ));
        // After Fatal, nothing.
        raw(&worker, &FromWorker::Fatal { report: fatal("") })?;
        assert!(matches!(main.recv().await?, WorkerEvent::Fatal(_)));
        raw(&worker, &FromWorker::Pong { nonce: 0 })?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                expected: "nothing after Fatal",
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn the_worker_counts_the_handles_of_each_message() -> Result<(), Error> {
        let (main, mut worker) = worker_with_raw_main().await?;
        let stray = || SecretPages::create(1)?.for_worker();
        let shutdown = ToWorker::Shutdown.encode()?;
        main.send(&shutdown, vec![stray()?], soon())?;
        assert!(matches!(
            worker.recv().await,
            Err(Error::HandleCount {
                message: "Shutdown",
                expected: 0,
                actual: 1
            })
        ));
        let stream = ToWorker::Stream {
            id: SocketId(1),
            kind: StreamKind::Server,
        }
        .encode()?;
        main.send(&stream, Vec::new(), soon())?;
        assert!(matches!(
            worker.recv().await,
            Err(Error::HandleCount {
                message: "Stream",
                expected: StreamHandles::COUNT,
                actual: 0
            })
        ));
        // A buffer nobody asked for.
        let buffer = ToWorker::Buffer {
            id: id(0)?,
            geometry: geometry(1, 1)?,
        };
        main.send(&buffer.encode()?, vec![stray()?], soon())?;
        assert!(matches!(
            worker.recv().await,
            Err(Error::Frame(FrameError::NotAsked))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn the_worker_refuses_what_is_no_connection() -> Result<(), Error> {
        let (main, mut worker) = worker_with_raw_main().await?;
        let stream = ToWorker::Stream {
            id: SocketId(1),
            kind: StreamKind::Server,
        }
        .encode()?;
        main.send(&stream, no_connection()?.into_handles(), soon())?;
        assert!(matches!(
            worker.recv().await,
            Err(Error::HandleRejected(
                HandleRejection::NotASocket | HandleRejection::NotAPipe
            ))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn nothing_of_a_session_reaches_a_worker_that_is_not_running() -> Result<(), Error> {
        let (mut main, mut worker) = both().await?;
        assert!(matches!(
            main.send_stream(SocketId(1), StreamKind::Server, no_connection()?),
            Err(Error::NotRunning { message: "Stream" })
        ));
        assert!(matches!(
            main.stream_ended(SocketId(1), StreamEnd::Closed),
            Err(Error::NotRunning { .. })
        ));
        // Nothing was sent: the worker's next message is the shutdown.
        main.shutdown()?;
        assert!(matches!(
            command(&mut main, &mut worker).await?,
            MainCommand::Shutdown
        ));
        // After a fatal report the session no longer runs either.
        worker.fatal(fatal("stop")).await?;
        assert!(matches!(main.recv().await?, WorkerEvent::Fatal(_)));
        assert!(matches!(
            main.send_stream(SocketId(1), StreamKind::Server, no_connection()?),
            Err(Error::NotRunning { .. })
        ));
        Ok(())
    }

    fn protocol_bytes(bytes: &[u8]) -> Result<ProtocolBytes, Error> {
        Ok(ProtocolBytes::copy_from(bytes)?)
    }

    /// A file there always is: this test program.
    fn a_file() -> Result<OwnedRaw, Error> {
        Ok(File::open(std::env::current_exe()?)?.into())
    }

    /// One handle of a connection: a socket or a pipe.
    fn end_of_a_connection() -> Result<OwnedRaw, Error> {
        let (handles, _server) = connected_for_test()?;
        handles.into_handles().pop().ok_or(Error::Closed)
    }

    #[tokio::test]
    async fn a_protocol_message_goes_both_ways_with_nothing_beside_it() -> Result<(), Error> {
        let (mut main, mut worker) = running().await?;
        let most = vec![0xa5; crate::MAX_PROTOCOL_BYTES];
        for bytes in [&b""[..], b"down", most.as_slice()] {
            main.send_protocol(protocol_bytes(bytes)?, Extra::Nothing)?;
            let MainCommand::Protocol { message, extra } = command(&mut main, &mut worker).await?
            else {
                return Err(Error::Closed);
            };
            assert!(message.as_slice() == bytes);
            assert_eq!(extra.carries(), Carries::Nothing);
            let (sent, event) = tokio::join!(worker.protocol(message), main.recv());
            sent?;
            assert!(matches!(
                event?,
                WorkerEvent::Protocol { message } if message.as_slice() == bytes
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_secret_beside_a_message_is_kept_until_the_worker_has_it() -> Result<(), Error> {
        let (mut main, mut worker) = running().await?;
        for secret in [&b"correct horse"[..], b"battery staple"] {
            let secret = Extra::Secret(SecretMemory::holding(secret)?);
            main.send_protocol(protocol_bytes(b"sign in")?, secret)?;
        }
        assert_eq!(main.secrets.len(), 2);
        for expected in [&b"correct horse"[..], b"battery staple"] {
            let MainCommand::Protocol {
                extra: extra @ ReceivedExtra::Secret(_),
                ..
            } = command(&mut main, &mut worker).await?
            else {
                return Err(Error::Closed);
            };
            let len = u32::try_from(expected.len()).unwrap_or(u32::MAX);
            assert_eq!(extra.carries(), Carries::Secret { len });
            assert!(!format!("{extra:?}").contains("horse"));
            let ReceivedExtra::Secret(secret) = extra else {
                return Err(Error::Closed);
            };
            assert_eq!(secret.read_and_wipe()?.as_slice(), expected);
        }
        // What the worker says of them never shows as an event: the next one is its own message.
        let (sent, event) = tokio::join!(worker.protocol(protocol_bytes(b"up")?), main.recv());
        sent?;
        assert!(matches!(event?, WorkerEvent::Protocol { .. }));
        assert!(main.secrets.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_secret_was_copied_before_the_main_process_lets_go_of_it() -> Result<(), Error> {
        let (main, mut worker) = worker_with_raw_main().await?;
        let secret = SecretMemory::holding(b"hunter2")?;
        let message = ToWorker::Protocol {
            carries: Carries::Secret { len: 7 },
            message: ProtocolBytes::default(),
        };
        main.send(&message.encode()?, vec![secret.handle()?], soon())?;
        let received = worker.recv().await?;
        let answer = main.recv(Some(soon()))?;
        assert_eq!(FromWorker::decode(&answer.bytes)?, FromWorker::TookSecret);
        drop(secret);
        let MainCommand::Protocol {
            extra: ReceivedExtra::Secret(secret),
            ..
        } = received
        else {
            return Err(Error::Closed);
        };
        assert_eq!(secret.read_and_wipe()?.as_slice(), b"hunter2");
        Ok(())
    }

    #[tokio::test]
    async fn a_worker_that_takes_no_secret_gets_no_more() -> Result<(), Error> {
        let (mut main, worker) = running_with_raw_worker().await?;
        let secret = || Ok::<_, Error>(Extra::Secret(SecretMemory::holding(b"x")?));
        for _ in 0..MAX_UNREAD_SECRETS {
            main.send_protocol(ProtocolBytes::default(), secret()?)?;
        }
        assert!(matches!(
            main.send_protocol(ProtocolBytes::default(), secret()?),
            Err(Error::PeerBacklogged)
        ));
        raw(&worker, &FromWorker::TookSecret)?;
        raw(
            &worker,
            &FromWorker::Protocol {
                message: ProtocolBytes::default(),
            },
        )?;
        assert!(matches!(main.recv().await?, WorkerEvent::Protocol { .. }));
        main.send_protocol(ProtocolBytes::default(), secret()?)?;
        // One more than there were.
        for _ in 0..=MAX_UNREAD_SECRETS {
            raw(&worker, &FromWorker::TookSecret)?;
        }
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                actual: "another TookSecret",
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn the_size_of_a_secret_beside_a_message_is_bounded() -> Result<(), Error> {
        let (mut main, _worker) = running_with_raw_worker().await?;
        let most = vec![1; MAX_PROTOCOL_SECRET_BYTES];
        let secret = SecretMemory::holding(&most)?;
        main.send_protocol(ProtocolBytes::default(), Extra::Secret(secret))?;
        let secret = SecretMemory::holding(&vec![1; MAX_PROTOCOL_SECRET_BYTES + 1])?;
        assert!(matches!(
            main.send_protocol(ProtocolBytes::default(), Extra::Secret(secret)),
            Err(Error::SecretSize { .. })
        ));
        assert_eq!(main.secrets.len(), 1);

        // What says so without being so is refused on arrival.
        let (main, mut worker) = worker_with_raw_main().await?;
        let over = u32::try_from(MAX_PROTOCOL_SECRET_BYTES + 1).unwrap_or(u32::MAX);
        for len in [0, over, u32::MAX] {
            let message = ToWorker::Protocol {
                carries: Carries::Secret { len },
                message: ProtocolBytes::default(),
            };
            let memory = SecretMemory::holding(b"x")?;
            main.send(&message.encode()?, vec![memory.handle()?], soon())?;
            assert!(matches!(worker.recv().await, Err(Error::SecretSize { .. })));
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_file_beside_a_message_arrives_open() -> Result<(), Error> {
        let (mut main, mut worker) = running().await?;
        main.send_protocol(protocol_bytes(b"put")?, Extra::File(a_file()?))?;
        let MainCommand::Protocol {
            extra: ReceivedExtra::File(mut file),
            ..
        } = command(&mut main, &mut worker).await?
        else {
            return Err(Error::Closed);
        };
        assert!(std::io::Read::read(&mut file, &mut [0; 16])? > 0);
        // Nobody waits for it to be taken.
        assert!(main.secrets.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn what_comes_beside_a_message_must_be_what_it_says() -> Result<(), Error> {
        let (main, mut worker) = worker_with_raw_main().await?;
        let secret = Carries::Secret { len: 1 };
        // Missing, and too many.
        for (carries, count) in [
            (Carries::Nothing, 1),
            (secret, 0),
            (secret, 2),
            (Carries::File, 0),
            (Carries::File, 2),
        ] {
            let message = ToWorker::Protocol {
                carries,
                message: ProtocolBytes::default(),
            };
            let handles: Result<Vec<OwnedRaw>, Error> = (0..count).map(|_| a_file()).collect();
            main.send(&message.encode()?, handles?, soon())?;
            let refused = worker.recv().await;
            assert!(
                matches!(
                    refused,
                    Err(Error::HandleCount { message: "Protocol", expected, actual })
                        if expected == carries.handle_count() && actual == count
                ),
                "{carries:?} with {count} handles gave {refused:?}"
            );
        }
        // Of the wrong kind.
        let as_file = ToWorker::Protocol {
            carries: Carries::File,
            message: ProtocolBytes::default(),
        };
        main.send(&as_file.encode()?, vec![end_of_a_connection()?], soon())?;
        assert!(matches!(
            worker.recv().await,
            Err(Error::HandleRejected(HandleRejection::NotAFile))
        ));
        let as_secret = ToWorker::Protocol {
            carries: secret,
            message: ProtocolBytes::default(),
        };
        for stray in [end_of_a_connection()?, a_file()?] {
            main.send(&as_secret.encode()?, vec![stray], soon())?;
            assert!(matches!(
                worker.recv().await,
                Err(Error::HandleRejected(_) | Error::Io(_))
            ));
        }
        // Nothing of all that was answered: a pong is the first thing that comes back.
        worker.pong(1).await?;
        let first = main.recv(Some(soon()))?;
        assert_eq!(FromWorker::decode(&first.bytes)?.name(), "Pong");
        Ok(())
    }

    #[tokio::test]
    async fn nothing_of_a_protocol_goes_while_no_session_runs() -> Result<(), Error> {
        let (mut main, worker) = main_with_raw_worker().await?;
        let empty = ProtocolBytes::default;
        assert!(matches!(
            main.send_protocol(empty(), Extra::Nothing),
            Err(Error::NotRunning {
                message: "Protocol"
            })
        ));
        for message in [
            FromWorker::Protocol { message: empty() },
            FromWorker::TookSecret,
        ] {
            raw(&worker, &message)?;
            assert!(matches!(
                main.recv().await,
                Err(Error::Unexpected {
                    expected: "Ready or Fatal",
                    ..
                })
            ));
        }
        raw(&worker, &FromWorker::Ready { sandbox: REPORT })?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(_)));
        raw(&worker, &FromWorker::Fatal { report: fatal("") })?;
        assert!(matches!(main.recv().await?, WorkerEvent::Fatal(_)));
        let secret = SecretMemory::holding(b"x")?;
        assert!(matches!(
            main.send_protocol(empty(), Extra::Secret(secret)),
            Err(Error::NotRunning { .. })
        ));
        assert!(main.secrets.is_empty());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_connection_must_be_of_the_kind_its_message_says() -> Result<(), Error> {
        use tokio::io::AsyncWriteExt as _;

        let (mut main, mut worker) = running().await?;
        let (ours, mut theirs) = std::os::unix::net::UnixStream::pair()?;
        let relayed = StreamHandles::from_socket(ours.into());
        main.send_stream(SocketId(1), StreamKind::Relayed, relayed)?;
        let (command, event) = tokio::join!(worker.recv(), main.recv());
        assert!(matches!(event?, WorkerEvent::Took { id: SocketId(1) }));
        let MainCommand::Stream {
            kind: StreamKind::Relayed,
            mut stream,
            ..
        } = command?
        else {
            return Err(Error::Closed);
        };
        stream.write_all(b"x").await?;
        std::io::Read::read_exact(&mut theirs, &mut [0; 1])?;

        // Either one under the other's name.
        let (main, mut worker) = worker_with_raw_main().await?;
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair()?;
        for (kind, socket) in [
            (StreamKind::Server, OwnedRaw::from(ours)),
            (StreamKind::Relayed, end_of_a_connection()?),
        ] {
            let id = SocketId(1);
            let message = ToWorker::Stream { id, kind };
            main.send(&message.encode()?, vec![socket], soon())?;
            assert!(matches!(
                worker.recv().await,
                Err(Error::HandleRejected(HandleRejection::WrongSocketFamily))
            ));
        }
        Ok(())
    }

    fn folder_request(id: u32) -> FolderRequest {
        FolderRequest {
            id,
            folder: 0,
            path: FolderPath::default(),
            what: FolderOp::Look,
        }
    }

    #[tokio::test]
    async fn folder_requests_are_answered_once_each() -> Result<(), Error> {
        let (mut main, mut worker) = running().await?;
        main.answers_folders = true;
        worker.request_folder(folder_request(7)).await?;
        assert!(matches!(
            main.recv().await?,
            WorkerEvent::FolderRequest(request) if request == folder_request(7)
        ));
        let opened = |id| FolderAnswer {
            id,
            result: FolderResult::Opened,
        };
        let file = || SecretPages::create(1)?.for_worker();
        // For another request, or without the file it speaks of.
        assert!(matches!(
            main.answer_folder(opened(8), Some(file()?)),
            Err(Error::Unexpected { .. })
        ));
        assert!(matches!(
            main.answer_folder(opened(7), None),
            Err(Error::HandleCount { .. })
        ));
        main.answer_folder(opened(7), Some(file()?))?;
        assert!(main.answer_folder(opened(7), Some(file()?)).is_err());
        assert!(matches!(
            command(&mut main, &mut worker).await?,
            MainCommand::FolderAnswer { answer, file: Some(_) } if answer == opened(7)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn folder_requests_are_bounded_and_numbered() -> Result<(), Error> {
        let (mut main, worker) = running_with_raw_worker().await?;
        main.answers_folders = true;
        let most = u32::try_from(MAX_FOLDER_REQUESTS).unwrap_or(u32::MAX);
        for id in 0..most {
            raw(&worker, &FromWorker::FolderRequest(folder_request(id)))?;
            assert!(matches!(main.recv().await?, WorkerEvent::FolderRequest(_)));
        }
        raw(&worker, &FromWorker::FolderRequest(folder_request(most)))?;
        assert!(matches!(main.recv().await, Err(Error::Unexpected { .. })));
        let answer = FolderAnswer {
            id: 0,
            result: FolderResult::Done,
        };
        main.answer_folder(answer, None)?;
        // A number that still waits.
        raw(&worker, &FromWorker::FolderRequest(folder_request(1)))?;
        assert!(matches!(main.recv().await, Err(Error::Unexpected { .. })));
        raw(&worker, &FromWorker::FolderRequest(folder_request(0)))?;
        assert!(matches!(main.recv().await?, WorkerEvent::FolderRequest(_)));
        Ok(())
    }

    #[tokio::test]
    async fn a_folder_request_where_nobody_answers_is_a_violation() -> Result<(), Error> {
        let (mut main, worker) = running_with_raw_worker().await?;
        main.answers_folders = false;
        raw(&worker, &FromWorker::FolderRequest(folder_request(1)))?;
        assert!(matches!(
            main.recv().await,
            Err(Error::Unexpected {
                actual: "FolderRequest",
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn version_mismatch_is_reported_on_both_sides() -> Result<(), Error> {
        let (main, worker) = joined()?;
        let worker = tokio::task::spawn_blocking(move || WorkerEndpoint::handshake(worker));
        // A main process of a future version, whose hello also carries a field this one lacks.
        let mut hello = ToWorker::Hello {
            version: PROTOCOL_VERSION + 1,
        }
        .encode()?;
        hello.extend_from_slice(&[7, 7, 7]);
        main.send(&hello, Vec::new(), soon())?;
        let answer = main.recv(Some(soon()))?;
        assert_eq!(hello_version(&answer.bytes), Some(PROTOCOL_VERSION));
        assert!(matches!(
            worker.await.map_err(|_| Error::Closed)?,
            Err(Error::VersionMismatch { ours: PROTOCOL_VERSION, theirs }) if theirs == PROTOCOL_VERSION + 1
        ));
        // And the main side refuses a worker of another version.
        let (main, worker) = joined()?;
        let fake = tokio::task::spawn_blocking(move || -> Result<Channel, Error> {
            worker.recv(Some(soon()))?;
            raw(&worker, &FromWorker::HelloAck { version: 0 })?;
            Ok(worker)
        });
        assert!(matches!(
            AsyncMainEndpoint::handshake(main, DEADLINE).await,
            Err(Error::VersionMismatch { theirs: 0, .. })
        ));
        fake.await.map_err(|_| Error::Closed)??;
        Ok(())
    }

    #[tokio::test]
    async fn anything_but_a_hello_first_is_refused() -> Result<(), Error> {
        let (main, worker) = joined()?;
        main.send(&ToWorker::Shutdown.encode()?, Vec::new(), soon())?;
        assert!(matches!(
            AsyncWorkerEndpoint::handshake(worker).await,
            Err(Error::Unexpected {
                expected: "Hello",
                actual: "Shutdown"
            })
        ));
        let (main, worker) = joined()?;
        let fake = tokio::task::spawn_blocking(move || -> Result<Channel, Error> {
            worker.recv(Some(soon()))?;
            raw(&worker, &FromWorker::Pong { nonce: 1 })?;
            Ok(worker)
        });
        assert!(matches!(
            AsyncMainEndpoint::handshake(main, DEADLINE).await,
            Err(Error::Unexpected {
                expected: "HelloAck",
                actual: "Pong"
            })
        ));
        fake.await.map_err(|_| Error::Closed)??;
        Ok(())
    }

    #[tokio::test]
    async fn a_cancelled_receive_loses_nothing() -> Result<(), Error> {
        let (mut main, mut worker) = both().await?;
        let early = tokio::time::timeout(Duration::from_millis(20), main.recv()).await;
        assert!(early.is_err());
        worker.ready(REPORT).await?;
        assert!(matches!(main.recv().await?, WorkerEvent::Ready(_)));
        Ok(())
    }

    #[tokio::test]
    async fn a_frame_whose_sending_was_given_up_still_goes_once_and_in_order() -> Result<(), Error>
    {
        let (main, mut worker) = worker_with_raw_main().await?;
        let screen = geometry(4, 2)?;
        worker.resize(screen).await?;
        let need = main.recv(Some(soon()))?;
        assert_eq!(FromWorker::decode(&need.bytes)?.name(), "NeedBuffers");
        for id in BufferId::all() {
            let (_ours, handle) = crate::ReadOnlyBuffer::create(screen)?;
            let message = ToWorker::Buffer {
                id,
                geometry: screen,
            };
            main.send(&message.encode()?, vec![handle], soon())?;
            assert!(matches!(
                worker.recv().await?,
                MainCommand::BufferArrived { .. }
            ));
        }
        // Fill the way to the main process, which does not read.
        let mut pongs = 0_u32;
        while tokio::time::timeout(Duration::from_millis(50), worker.pong(1))
            .await
            .is_ok()
        {
            pongs += 1;
            assert!(pongs < 1_000_000, "the queue never filled");
        }
        // That one is owed now; it is forgotten here, so that the frame is the one that waits. It
        // is drawn, there is no room for it, and its future is dropped.
        worker.owed.clear();
        let mut drawn = 0;
        let given_up =
            tokio::time::timeout(Duration::from_millis(50), worker.present(|_| drawn += 1)).await;
        assert!(given_up.is_err());
        assert_eq!(drawn, 1);
        // The main process reads again, and everything comes, once.
        let reader = tokio::task::spawn_blocking(move || -> Result<(u32, u32), Error> {
            let (mut pongs, mut frames) = (0, 0);
            loop {
                match FromWorker::decode(&main.recv(Some(soon()))?.bytes)? {
                    FromWorker::Pong { .. } => pongs += 1,
                    FromWorker::Damage { .. } => frames += 1,
                    _ => return Ok((pongs, frames)),
                }
            }
        });
        // Nothing new to draw; the frame from before goes.
        assert!(!worker.present(|_| drawn += 1).await?);
        worker.fatal(fatal("")).await?;
        let (seen_pongs, seen_frames) = reader.await.map_err(|_| Error::Closed)??;
        assert_eq!(seen_pongs, pongs);
        assert_eq!((drawn, seen_frames), (1, 1));
        Ok(())
    }

    /// What a worker does, in the state-machine test.
    #[derive(Debug, Clone)]
    enum Step {
        Ready,
        Pong(u64),
        Fatal,
        Need,
        Damage(u8, bool),
        MainPing(u64),
        MainGive,
        MainRelease(u8),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            Just(Step::Ready),
            (0u64..3).prop_map(Step::Pong),
            Just(Step::Fatal),
            Just(Step::Need),
            (0u8..2, any::<bool>()).prop_map(|(b, inside)| Step::Damage(b, inside)),
            (0u64..3).prop_map(Step::MainPing),
            Just(Step::MainGive),
            (0u8..2).prop_map(Step::MainRelease),
        ]
    }

    /// The protocol as a model: what the main side must accept.
    #[derive(Debug, Default)]
    struct Model {
        ready: bool,
        stopped: bool,
        ping: Option<u64>,
        /// The worker has buffers.
        buffers: bool,
        held: [bool; 2],
    }

    async fn run_steps(steps: Vec<Step>) -> Result<(), TestCaseError> {
        let fail = |e: Error| TestCaseError::fail(e.to_string());
        let (mut main, worker) = main_with_raw_worker().await.map_err(fail)?;
        let screen = geometry(4, 4).map_err(fail)?;
        let mut model = Model::default();
        let mut order: Option<BufferOrder> = None;
        let mut frames: [Option<HeldFrame>; 2] = [None, None];
        for step in steps {
            let message = match step {
                Step::MainPing(nonce) => {
                    main.ping(nonce).map_err(fail)?;
                    model.ping = Some(nonce);
                    continue;
                }
                Step::MainGive => {
                    let Some(open) = order.take() else { continue };
                    // At most two frames are held and two buffers are the session's: there is
                    // always room here, once the frames of the buffers before were dropped.
                    for frame in &mut frames {
                        if let Some(frame) = frame.take()
                            && !model.stopped
                        {
                            main.release(frame).map_err(fail)?;
                        }
                    }
                    model.held = [false; 2];
                    let given = main.give_buffers(open.make().map_err(fail)?);
                    prop_assert_eq!(given.is_ok(), !model.stopped);
                    model.buffers |= given.is_ok();
                    continue;
                }
                Step::MainRelease(b) => {
                    if let Some(frame) = frames[usize::from(b)].take() {
                        let released = main.release(frame);
                        if model.stopped {
                            // A worker that stopped gets nothing more; the frame is dropped.
                            prop_assert!(
                                matches!(released, Err(Error::NotRunning { .. })),
                                "a release after the worker stopped gave {:?}",
                                released
                            );
                        } else {
                            released.map_err(fail)?;
                        }
                        model.held[usize::from(b)] = false;
                    }
                    continue;
                }
                Step::Ready => FromWorker::Ready { sandbox: REPORT },
                Step::Pong(nonce) => FromWorker::Pong { nonce },
                Step::Fatal => FromWorker::Fatal { report: fatal("") },
                Step::Need => FromWorker::NeedBuffers { geometry: screen },
                Step::Damage(b, inside) => {
                    let r = if inside {
                        rect(1, 1, 3, 3)
                    } else {
                        rect(2, 2, 3, 3)
                    }
                    .map_err(fail)?;
                    FromWorker::Damage {
                        buffer: id(b).map_err(fail)?,
                        rects: BoundedVec::new(vec![r]).map_err(|e| fail(e.into()))?,
                    }
                }
            };
            let expect_ok = match &step {
                _ if model.stopped => false,
                Step::Fatal => true,
                Step::Ready => !model.ready,
                _ if !model.ready => false,
                Step::Pong(nonce) => model.ping == Some(*nonce),
                Step::Need => order.is_none(),
                Step::Damage(b, inside) => {
                    model.buffers && order.is_none() && !model.held[usize::from(*b)] && *inside
                }
                Step::MainPing(_) | Step::MainGive | Step::MainRelease(_) => true,
            };
            raw(&worker, &message).map_err(fail)?;
            let result = main.recv().await;
            prop_assert_eq!(result.is_ok(), expect_ok, "{:?} gave {:?}", step, result);
            if let Ok(event) = result {
                match (step, event) {
                    (Step::Fatal, _) => model.stopped = true,
                    (Step::Ready, _) => model.ready = true,
                    (Step::Pong(_), _) => model.ping = None,
                    (Step::Need, WorkerEvent::NeedBuffers(asked)) => order = Some(asked),
                    (Step::Damage(b, _), WorkerEvent::Frame(frame)) => {
                        model.held[usize::from(b)] = true;
                        frames[usize::from(b)] = Some(frame);
                    }
                    (step, event) => {
                        return Err(TestCaseError::fail(format!("{step:?} gave {event:?}")));
                    }
                }
            }
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

        #[test]
        fn the_main_side_follows_the_protocol_model(steps in proptest::collection::vec(step(), 1..24)) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            runtime.block_on(run_steps(steps))?;
        }
    }
}
