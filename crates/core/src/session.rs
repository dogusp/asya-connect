//! The session manager: starting, supervising and ending session workers, the same on every system
//! (docs/PORT.md 2).
//!
//! # Lifecycle
//!
//! [`SessionManager::start`]:
//!
//! 1. opens the folders the session may use, so that one that cannot be used ends the start before
//!    anything runs: for the worker itself on Linux and macOS, for [`SessionFolders`] on Windows;
//! 2. starts the worker with its command line ([`asya_connect_worker::Invocation`]), its channel and
//!    its folders, and nothing else ([`crate::process`]);
//! 3. does the version handshake within [`Timeouts::handshake`];
//! 4. waits within [`Timeouts::ready`] for the worker's report of its lock and reads it into the
//!    session's [`Isolation`]; a reduced one (Linux only) is accepted only if the user allowed it;
//! 5. asks the system whether the worker is locked in, which must agree with the report, or the
//!    start ends with [`ProcessError::NotConfined`](crate::ProcessError::NotConfined);
//! 6. hands the session to a supervisor task and returns its [`Session`], to ask things of it, and its
//!    [`SessionEvents`], to hear from it. They are two, so that neither waits for the other.
//!
//! Any failure ends and collects the worker before the error is returned; a start future that
//! is dropped half-way ends it too. Every timeout is at most [`Timeouts::MAX`], an hour, so no
//! deadline computed from one can overflow.
//!
//! # The supervisor
//!
//! One task per session owns everything of it: the channel, the process, its connections' relays
//! ([`Relays`], where this process keeps the sockets), its folders and its screen. All of it ends
//! with the session, in this order: the worker, then the relays, then the folders, as both may still
//! have something of the worker's to finish.
//!
//! - It checks liveness every [`Timeouts::ping_interval`] and ends a session whose worker does not
//!   answer within [`Timeouts::ping_timeout`].
//! - A close asks the worker to shut down and gives it [`Timeouts::shutdown_grace`] before it is
//!   ended.
//! - A worker that breaks the protocol is ended at once: it may be under a server's control.
//! - Why a connection ended is told to the worker before its pipe is closed (Windows).
//! - While the interface does not take its events ([`SessionEvents::next`]), nothing more is read from
//!   the worker, so nothing piles up, and the worker is not blamed for that time. What is asked of the
//!   session is done all the same: whoever gives a connection or ends the session never waits for
//!   whoever takes the events, which a worker could otherwise use to hold the interface up.
//!
//! However it ends, the worker is collected and the end is reported once, as
//! [`SessionEvent::Ended`].

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use asya_connect_broker::{
    BrokeredSocket, FolderError, Handover, MAX_RELAYS, Relays, SessionFolders, SharedFolder, Way,
    hand_over,
};
use asya_connect_ipc::{
    AsyncMainEndpoint, Error, Extra, FatalKind, FatalReport, HeldFrame, MAX_UNTAKEN_STREAMS,
    ProtocolBytes, SocketId, StreamEnd, WorkerEvent,
};
use asya_connect_sandbox::{MAX_FOLDERS, ReducedIsolation, WorkerProgram};
use asya_connect_worker::{Invocation, Role};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::error::{ConfigError, StartError};
use crate::exit::WorkerExit;
use crate::isolation::Isolation;
use crate::process::{Process, Start, access, granted};

#[cfg_attr(target_os = "linux", path = "session/resolver_linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "session/resolver_other.rs")]
mod resolver;
mod screen;

use screen::Screen;

/// How long what a worker wrote into its connections before it ended may take to reach the servers,
/// where this process sends it. Long enough for an orderly goodbye, short enough for nobody to wait.
const LAST_BYTES: Duration = Duration::from_secs(2);

/// How many events wait for the interface before nothing more is read from the worker.
const EVENTS: usize = 4;

/// The timeouts of a session's lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// From the start of the worker to its answer to the handshake. Default 5 s.
    pub handshake: Duration,
    /// From the handshake to the worker's confinement report. Default 5 s.
    pub ready: Duration,
    /// Between liveness checks of a running session. Default 10 s.
    pub ping_interval: Duration,
    /// How long a liveness check may go unanswered before the session is ended. Default 10 s.
    pub ping_timeout: Duration,
    /// How long a worker asked to shut down (or that closed its channel or reported a fatal
    /// error) has to exit before it is killed. Default 2 s.
    pub shutdown_grace: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(5),
            ready: Duration::from_secs(5),
            ping_interval: Duration::from_secs(10),
            ping_timeout: Duration::from_secs(10),
            shutdown_grace: Duration::from_secs(2),
        }
    }
}

impl Timeouts {
    /// The longest any of them may be: an hour. Bounded so that adding one to an instant can
    /// never overflow, and because a session that waits longer for its worker is broken anyway.
    pub const MAX: Duration = Duration::from_secs(3600);

    fn check(&self) -> Result<(), ConfigError> {
        for (which, duration) in [
            ("handshake", self.handshake),
            ("ready", self.ready),
            ("ping_interval", self.ping_interval),
            ("ping_timeout", self.ping_timeout),
            ("shutdown_grace", self.shutdown_grace),
        ] {
            if duration.is_zero() {
                return Err(ConfigError::ZeroDuration { which });
            }
            if duration > Self::MAX {
                return Err(ConfigError::TooLong { which });
            }
        }
        Ok(())
    }
}

/// How sessions are started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionConfig {
    /// The lifecycle's timeouts.
    pub timeouts: Timeouts,
    /// Whether sessions may run with reduced isolation (Settings → Security; refused by default,
    /// ARCHITECTURE 2.2).
    pub reduced_isolation: ReducedIsolation,
}

/// Names a session for the life of the manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

/// Starts session workers. One per application; share it behind an `Arc`.
#[derive(Debug)]
pub struct SessionManager {
    worker: WorkerProgram,
    config: SessionConfig,
    next_id: AtomicU64,
}

impl SessionManager {
    /// A manager that starts `worker`: the program [`crate::locate_worker`] found, opened and
    /// checked once with [`WorkerProgram::open`] at start-up. Every worker runs that very file, so an
    /// update installed while Asya Connect runs takes effect when Asya Connect restarts.
    pub fn new(worker: WorkerProgram, config: SessionConfig) -> Result<Self, ConfigError> {
        config.timeouts.check()?;
        Ok(Self {
            worker,
            config,
            next_id: AtomicU64::new(1),
        })
    }

    /// The worker program this manager starts.
    pub fn worker_program(&self) -> &Path {
        self.worker.path()
    }

    /// The configuration sessions start with.
    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Starts a session worker for a remote screen that may use `folders`, and returns once it is locked
    /// in and ready. Must run inside a Tokio runtime with I/O and time enabled.
    ///
    /// The session ends when its last [`Session`] or its [`SessionEvents`] is dropped.
    pub async fn start(
        &self,
        folders: Vec<SharedFolder>,
    ) -> Result<(Session, SessionEvents), StartError> {
        self.start_role(Role::Session, folders).await
    }

    /// The same for SSH with one server: the one at the end of the way, or a jump host (`hop`). Neither
    /// has folders; the files of a transfer come to the worker open.
    pub(crate) async fn start_ssh(
        &self,
        hop: bool,
    ) -> Result<(Session, SessionEvents), StartError> {
        let role = if hop { Role::SshHop } else { Role::Ssh };
        self.start_role(role, Vec::new()).await
    }

    async fn start_role(
        &self,
        role: Role,
        folders: Vec<SharedFolder>,
    ) -> Result<(Session, SessionEvents), StartError> {
        let id = SessionId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let timeouts = self.config.timeouts;
        let reduced = self.config.reduced_isolation;

        if folders.len() > MAX_FOLDERS {
            return Err(StartError::TooManyFolders {
                count: folders.len(),
            });
        }
        let invocation = Invocation {
            role,
            allow_reduced_isolation: reduced == ReducedIsolation::Allow,
            folders: folders.iter().map(access).collect(),
        };
        let granted = granted(&folders).await?;
        let paths: Vec<_> = folders.iter().map(|folder| folder.path.clone()).collect();
        let shared = SessionFolders::open(folders)
            .await
            .map_err(|error| match error {
                FolderError::Folder { index, problem } => StartError::Folder {
                    path: paths.into_iter().nth(index).unwrap_or_default(),
                    source: std::io::Error::other(problem),
                },
                FolderError::Thread(source) => StartError::FolderThread(source),
            })?;

        let start = Start {
            invocation,
            reduced,
            folders: granted,
        };
        let (mut process, channel) = Process::start(&self.worker, start).await?;
        debug!(session = id.0, pid = process.id(), "worker started");

        let mut endpoint = match AsyncMainEndpoint::handshake(channel, timeouts.handshake).await {
            Ok(endpoint) => endpoint,
            Err(Error::Closed) => {
                let exit = process.end(Some(timeouts.shutdown_grace)).await;
                return Err(StartError::WorkerEnded { exit });
            }
            Err(error) => {
                process.end(None).await;
                return Err(match error {
                    Error::Timeout => StartError::HandshakeTimeout,
                    Error::VersionMismatch { ours, theirs } => {
                        StartError::VersionMismatch { ours, theirs }
                    }
                    other => StartError::Handshake(other),
                });
            }
        };

        let report = match tokio::time::timeout(timeouts.ready, endpoint.recv()).await {
            Ok(Ok(WorkerEvent::Ready(report))) => report,
            Ok(Ok(WorkerEvent::Fatal(report))) => {
                let exit = process.end(Some(timeouts.shutdown_grace)).await;
                return Err(if report.kind == FatalKind::SandboxSetup {
                    StartError::SandboxSetup { report, exit }
                } else {
                    StartError::WorkerFailed { report, exit }
                });
            }
            // The endpoint hands out nothing but Ready or Fatal first; refused all the same.
            Ok(Ok(other)) => {
                process.end(None).await;
                return Err(StartError::Protocol(Error::Unexpected {
                    expected: "Ready or Fatal",
                    actual: event_name(&other),
                }));
            }
            Ok(Err(Error::Closed)) => {
                let exit = process.end(Some(timeouts.shutdown_grace)).await;
                return Err(StartError::WorkerEnded { exit });
            }
            Ok(Err(error)) => {
                process.end(None).await;
                return Err(StartError::Protocol(error));
            }
            Err(_elapsed) => {
                process.end(None).await;
                return Err(StartError::ReadyTimeout);
            }
        };

        // The report is the worker's word; what the system says of the process must agree with it.
        let (process, isolation) = process.confirm(&report, reduced).await?;
        let pid = process.id();
        debug!(session = id.0, pid, isolation = ?isolation.level(), "worker locked in");

        let (close, closing) = mpsc::channel(1);
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (event_tx, events) = mpsc::channel(EVENTS);
        let (ends, ended_streams) = mpsc::channel(1);
        let supervisor = Supervisor {
            id,
            endpoint,
            process,
            timeouts,
            closing,
            events: event_tx,
            next_stream: 0,
            untaken: 0,
            relays: Relays::default(),
            ends,
            ended_streams,
            folders: shared,
            screen: Screen::default(),
        };
        tokio::spawn(supervisor.run(command_rx));
        let session = Session {
            id,
            pid,
            isolation,
            close,
            commands,
        };
        Ok((session, SessionEvents { events }))
    }
}

fn event_name(event: &WorkerEvent) -> &'static str {
    match event {
        WorkerEvent::Ready(_) => "Ready",
        WorkerEvent::Pong { .. } => "Pong",
        WorkerEvent::Fatal(_) => "Fatal",
        WorkerEvent::NeedBuffers(_) => "NeedBuffers",
        WorkerEvent::Frame(_) => "Damage",
        WorkerEvent::FolderRequest(_) => "FolderRequest",
        WorkerEvent::Took { .. } => "Took",
        WorkerEvent::Protocol { .. } => "Protocol",
    }
}

/// What the interface hears from a session.
#[derive(Debug)]
#[non_exhaustive]
pub enum SessionEvent {
    /// A frame of the remote screen. Copy its rectangles and give it back with [`Session::release`]:
    /// until then the worker cannot draw into it.
    Frame(HeldFrame),
    /// What the worker says in its session's own protocol (`asya_connect_ssh_wire` for SSH). Checked for
    /// its size alone: who takes it decodes it, and ends the session if it is none.
    Protocol(ProtocolBytes),
    /// The session ended and its worker was collected. The last event.
    Ended(SessionEnded),
}

/// Why a session ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum EndCause {
    /// Asya Connect ended it: [`Session::close`], or the last [`Session`] was dropped.
    Closed,
    /// The worker closed its channel on its own (it exited or was killed; [`SessionEnded::exit`]
    /// says how).
    WorkerEnded,
    /// The worker reported a fatal error ([`SessionEnded::fatal`]).
    WorkerFatal,
    /// The worker did not answer a liveness check in time, or stopped reading its channel or taking
    /// its connections. It was ended.
    Unresponsive,
    /// The worker sent something the protocol does not allow. It was ended at once.
    ProtocolViolation(Error),
    /// This computer could not give the session what it needs: no memory for its screen, no handle
    /// or thread for a connection. The worker was ended.
    OutOfResources(Error),
}

/// How a session ended.
#[derive(Debug)]
pub struct SessionEnded {
    /// Why it ended.
    pub cause: EndCause,
    /// How its worker ended.
    pub exit: WorkerExit,
    /// The worker's fatal report, if it sent one. Written by the worker: show it as plain text.
    pub fatal: Option<FatalReport>,
}

impl SessionEnded {
    /// Whether the sandbox stopped the session ("the session was stopped by its sandbox").
    pub fn stopped_by_sandbox(&self) -> bool {
        self.exit.stopped_by_sandbox()
    }
}

/// Why a connection was not given to a session. It is closed then.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectionRefused {
    /// The session is over, or about to end.
    #[error("the session has ended")]
    Ended,
    /// It has as many as it may have at once, or as many are on their way to its worker, which has
    /// not taken them yet. The session goes on, and a later one may be taken.
    #[error("the session cannot take another connection now")]
    TooMany,
    /// The system could not prepare it for the worker. The session goes on.
    #[error("the connection could not be handed to the session")]
    HandOver(#[source] std::io::Error),
}

/// What is asked of a running session, besides its end.
#[derive(Debug)]
enum Command {
    Connection {
        socket: BrokeredSocket,
        given: oneshot::Sender<Result<SocketId, ConnectionRefused>>,
    },
    /// One whose other end is in this process or behind a program, with the way that carries it.
    Relayed {
        handover: Handover,
        way: Option<Way>,
        given: oneshot::Sender<Result<SocketId, ConnectionRefused>>,
    },
    Release(HeldFrame),
    /// A message of the session's own protocol.
    Protocol(ProtocolBytes, Extra),
    /// Whoever reads the protocol's messages found one that may not be.
    Broken {
        expected: &'static str,
        actual: &'static str,
    },
}

/// A running session, to ask things of it. Clone it for everyone who does; dropping the last one ends
/// the session as [`close`](Self::close) does.
#[derive(Debug, Clone)]
pub struct Session {
    id: SessionId,
    pid: u32,
    isolation: Isolation,
    close: mpsc::Sender<()>,
    commands: mpsc::UnboundedSender<Command>,
}

/// What a running session says. Dropping it ends the session too, as nobody would hear of it any more.
#[derive(Debug)]
pub struct SessionEvents {
    events: mpsc::Receiver<SessionEvent>,
}

impl SessionEvents {
    /// The next event. [`SessionEvent::Ended`] is the last one.
    ///
    /// `None` is an end too, and comes without [`SessionEvent::Ended`] if the task that runs the
    /// session is gone, because the runtime is going down or because it failed: treat it as an end
    /// whose cause is not known. The worker does not outlive that task.
    ///
    /// Cancel safe: no event is lost if this is dropped while it waits.
    pub async fn next(&mut self) -> Option<SessionEvent> {
        self.events.recv().await
    }
}

impl Session {
    /// The session's id.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// The worker's process id, for logs (nothing is ever done to the worker by it).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The isolation the worker achieved, for the session header.
    pub fn isolation(&self) -> &Isolation {
        &self.isolation
    }

    /// Gives the session a connection the broker made, and says under which number the worker has it.
    /// The session owns it from here on: it ends with the session at the latest.
    ///
    /// Answered whether or not anybody takes the session's events. If this is dropped while it waits,
    /// the session may have the connection all the same.
    ///
    /// # Errors
    ///
    /// [`ConnectionRefused`]; the connection is closed then.
    pub async fn give_connection(
        &self,
        socket: BrokeredSocket,
    ) -> Result<SocketId, ConnectionRefused> {
        let (given, answer) = oneshot::channel();
        self.commands
            .send(Command::Connection { socket, given })
            .map_err(|_| ConnectionRefused::Ended)?;
        answer.await.unwrap_or(Err(ConnectionRefused::Ended))
    }

    /// Gives the session a connection that leads through another session, or through a program
    /// (docs/SSH.md 6): `handover` is the worker's end, and `way` what carries the bytes, where this
    /// process does. Both end with the session at the latest.
    ///
    /// # Errors
    ///
    /// As [`give_connection`](Self::give_connection).
    pub(crate) async fn give_relayed(
        &self,
        handover: Handover,
        way: Option<Way>,
    ) -> Result<SocketId, ConnectionRefused> {
        let (given, answer) = oneshot::channel();
        self.commands
            .send(Command::Relayed {
                handover,
                way,
                given,
            })
            .map_err(|_| ConnectionRefused::Ended)?;
        answer.await.unwrap_or(Err(ConnectionRefused::Ended))
    }

    /// Sends a message of the session's own protocol, with the secret or the file it speaks of. In the
    /// order of the calls, also with the connections that were given. Does not wait. `false` once the
    /// session has ended; the secret is wiped then.
    pub(crate) fn send(&self, message: ProtocolBytes, extra: Extra) -> bool {
        self.commands
            .send(Command::Protocol(message, extra))
            .is_ok()
    }

    /// Ends the session at once, as its worker said something that its protocol does not allow
    /// ([`EndCause::ProtocolViolation`]).
    pub(crate) fn broke_protocol(&self, expected: &'static str, actual: &'static str) {
        // Fails when it has ended already.
        let _ = self.commands.send(Command::Broken { expected, actual });
    }

    /// Gives a frame back once its rectangles are copied. Does not wait, so that it can be called
    /// where the picture is drawn.
    pub fn release(&self, frame: HeldFrame) {
        // Fails when the session has ended, and then nobody waits for the frame.
        let _ = self.commands.send(Command::Release(frame));
    }

    /// Asks the session to end: the worker is asked to shut down and ended if it has not exited
    /// within the grace period. [`SessionEvent::Ended`] follows. Asking again changes nothing. From
    /// then on the session is given no connection any more.
    pub fn close(&self) {
        // Full: a close is already queued. Closed: the session already ended.
        let _ = self.close.try_send(());
    }
}

/// A server ended a connection, or it broke: what its relay says before it closes the worker's pipe.
#[derive(Debug)]
struct EndedStream {
    id: SocketId,
    why: StreamEnd,
    /// Dropped once the worker was told.
    told: oneshot::Sender<()>,
}

/// The task that owns a running session.
struct Supervisor {
    id: SessionId,
    endpoint: AsyncMainEndpoint,
    process: Process,
    timeouts: Timeouts,
    closing: mpsc::Receiver<()>,
    events: mpsc::Sender<SessionEvent>,
    /// The number of the next connection. None is used twice.
    next_stream: u32,
    /// How many connections are on their way to the worker, which has not said yet that it has them.
    untaken: usize,
    relays: Relays,
    /// For each relay, a way to say how its connection ended.
    ends: mpsc::Sender<EndedStream>,
    ended_streams: mpsc::Receiver<EndedStream>,
    folders: SessionFolders,
    screen: Screen,
}

/// What a failed send means for the session. `None` when the channel is closed: the next receive
/// says so too, and then how the worker ended is known.
fn cause_of_send(error: Error) -> Option<EndCause> {
    match error {
        Error::Closed => None,
        Error::PeerBacklogged => Some(EndCause::Unresponsive),
        Error::Io(_) => Some(EndCause::OutOfResources(error)),
        other => Some(EndCause::ProtocolViolation(other)),
    }
}

/// Goes on, or ends the session.
type Served = Result<(), EndCause>;

fn sent(result: Result<(), Error>) -> Served {
    match result.map_err(cause_of_send) {
        Err(Some(cause)) => Err(cause),
        Ok(()) | Err(None) => Ok(()),
    }
}

/// Why a session is over, before its worker was collected.
enum Ending {
    /// It is asked to end.
    Close,
    /// The worker ended it: a fatal report, or its channel closed.
    ByWorker(EndCause, Option<FatalReport>),
    /// The worker must not go on.
    Kill(EndCause),
}

impl Supervisor {
    async fn run(mut self, mut commands: mpsc::UnboundedReceiver<Command>) {
        let ending = self.supervise(&mut commands).await;
        // Whoever waits for an answer, or asks now, hears at once that the session has ended, and not
        // only when the worker is collected and somebody takes the last event.
        drop(commands);
        let ended = match ending {
            Ending::Close => self.close().await,
            Ending::ByWorker(cause, fatal) => self.ended_by_worker(cause, fatal).await,
            Ending::Kill(cause) => self.kill(cause).await,
        };
        if ended.stopped_by_sandbox() {
            warn!(
                session = self.id.0,
                "the session was stopped by its sandbox"
            );
        } else {
            debug!(session = self.id.0, cause = ?ended.cause, exit = %ended.exit, "session ended");
        }
        let Self {
            events,
            relays,
            folders,
            endpoint,
            ended_streams,
            ..
        } = self;
        // Nobody has to be told any more how a connection ended.
        drop((endpoint, ended_streams));
        relays.end(LAST_BYTES).await;
        // Its thread lets go of the worker's files by itself.
        drop(folders);
        // The receiver may be gone (the session was dropped); the end is logged either way.
        let _ = events.send(SessionEvent::Ended(ended)).await;
    }

    /// Serves the session until it is over.
    async fn supervise(&mut self, commands: &mut mpsc::UnboundedReceiver<Command>) -> Ending {
        let mut nonce: u64 = 0;
        let mut unanswered_since: Option<Instant> = None;
        let mut next_ping = Instant::now() + self.timeouts.ping_interval;
        loop {
            if self.events.capacity() == 0 {
                // Nothing that could be an event is read until there is room for it. What is asked of
                // the session is still done: whoever asks may be the one who takes the events, and has
                // to be answered first.
                let (events, closing) = (&self.events, &mut self.closing);
                let served = tokio::select! {
                    biased;
                    _ = closing.recv() => return Ending::Close,
                    Some(command) = commands.recv() => self.obey(command),
                    // Only whether there is some: what is reserved is given back at once.
                    room = async { events.reserve().await.is_ok() } => {
                        if !room {
                            return Ending::Close;
                        }
                        Ok(())
                    }
                };
                if let Err(cause) = served {
                    return Ending::Kill(cause);
                }
                // The worker's answer may have been waiting all the while.
                unanswered_since = unanswered_since.map(|_| Instant::now());
                continue;
            }
            let deadline = match unanswered_since {
                Some(asked) => asked + self.timeouts.ping_timeout,
                None => next_ping,
            };
            let served = tokio::select! {
                biased;
                // A close, or the last handle dropped; or nobody listens any more.
                _ = self.closing.recv() => return Ending::Close,
                () = self.events.closed() => return Ending::Close,
                event = self.endpoint.recv() => match event {
                    Ok(WorkerEvent::Pong { .. }) => {
                        unanswered_since = None;
                        next_ping = Instant::now() + self.timeouts.ping_interval;
                        Ok(())
                    }
                    Ok(WorkerEvent::Fatal(report)) => {
                        return Ending::ByWorker(EndCause::WorkerFatal, Some(report));
                    }
                    Ok(event) => self.serve(event),
                    Err(Error::Closed) => {
                        return Ending::ByWorker(EndCause::WorkerEnded, None);
                    }
                    Err(error) => Err(EndCause::ProtocolViolation(error)),
                },
                Some(ended) = self.ended_streams.recv() => self.stream_ended(ended),
                Some(command) = commands.recv() => self.obey(command),
                reply = self.folders.next() => {
                    sent(self.endpoint.answer_folder(reply.answer, reply.file))
                }
                buffers = self.screen.made() => match buffers {
                    Ok(buffers) => sent(self.endpoint.give_buffers(buffers)),
                    Err(error) => Err(EndCause::OutOfResources(error)),
                },
                () = tokio::time::sleep_until(deadline) => {
                    if unanswered_since.is_some() {
                        Err(EndCause::Unresponsive)
                    } else {
                        nonce = nonce.wrapping_add(1);
                        unanswered_since = Some(Instant::now());
                        // Closed: the next receive reports the end; the ping timeout bounds it.
                        sent(self.endpoint.ping(nonce))
                    }
                }
            };
            if let Err(cause) = served {
                return Ending::Kill(cause);
            }
        }
    }

    /// Does what the worker asks for.
    fn serve(&mut self, event: WorkerEvent) -> Served {
        match event {
            WorkerEvent::NeedBuffers(order) => {
                self.screen.ordered(order);
                Ok(())
            }
            WorkerEvent::Frame(frame) => {
                // There is room, and if nobody listens any more the session is about to be closed.
                let _ = self.events.try_send(SessionEvent::Frame(frame));
                Ok(())
            }
            WorkerEvent::Protocol { message } => {
                // As with a frame.
                let _ = self.events.try_send(SessionEvent::Protocol(message));
                Ok(())
            }
            WorkerEvent::FolderRequest(request) => self.folders.ask(request).map_err(|_| {
                EndCause::ProtocolViolation(Error::Unexpected {
                    expected: "no more folder requests than may wait",
                    actual: "FolderRequest",
                })
            }),
            // The endpoint lets through only what was on its way.
            WorkerEvent::Took { .. } => {
                self.untaken = self.untaken.saturating_sub(1);
                Ok(())
            }
            // Looked at before, and `Ready` comes only once.
            other @ (WorkerEvent::Ready(_) | WorkerEvent::Pong { .. } | WorkerEvent::Fatal(_)) => {
                Err(EndCause::ProtocolViolation(Error::Unexpected {
                    expected: "an event of a running session",
                    actual: event_name(&other),
                }))
            }
        }
    }

    fn obey(&mut self, command: Command) -> Served {
        match command {
            Command::Release(frame) => sent(self.endpoint.release(frame)),
            Command::Protocol(message, extra) => sent(self.endpoint.send_protocol(message, extra)),
            Command::Broken { expected, actual } => {
                Err(EndCause::ProtocolViolation(Error::Unexpected {
                    expected,
                    actual,
                }))
            }
            Command::Connection { socket, given } => {
                let connected = self.room().and_then(|()| {
                    let handover = hand_over(socket)
                        .map_err(|error| NotGiven::Refused(ConnectionRefused::HandOver(error)))?;
                    self.connect(handover, None)
                });
                answer(given, connected)
            }
            Command::Relayed {
                handover,
                way,
                given,
            } => {
                let connected = self.room().and_then(|()| self.connect(handover, way));
                answer(given, connected)
            }
        }
    }

    /// Whether another connection may be given. Asked before anything is made for it.
    fn room(&self) -> Result<(), NotGiven> {
        // Asked before the worker hears of it. Without relays there are none to count, and the
        // system's limit for the worker holds. That many can be on their way without any fault of the
        // worker's, as when a program opens them all at once through a tunnel; one that never takes
        // them does not answer its liveness check either.
        if self.untaken >= MAX_UNTAKEN_STREAMS || self.relays.living() >= MAX_RELAYS {
            return Err(NotGiven::Refused(ConnectionRefused::TooMany));
        }
        Ok(())
    }

    /// Hands a connection to the worker, and starts its relay and its way where there are any.
    fn connect(&mut self, handover: Handover, way: Option<Way>) -> Result<SocketId, NotGiven> {
        // First, as it can still be refused: once the worker has its end, the other must be served.
        if let Some(way) = way {
            self.relays
                .start_way(way)
                .map_err(|_| NotGiven::Refused(ConnectionRefused::TooMany))?;
        }
        let id = SocketId(self.next_stream);
        self.next_stream = self.next_stream.wrapping_add(1);
        self.endpoint
            .send_stream(id, handover.kind, handover.handles)
            .map_err(|error| match error {
                // Too many that the worker took already wait to be closed here.
                Error::Io(busy) if busy.kind() == std::io::ErrorKind::ResourceBusy => {
                    NotGiven::Refused(ConnectionRefused::TooMany)
                }
                error => match cause_of_send(error) {
                    Some(cause) => NotGiven::Ends(cause),
                    None => NotGiven::Refused(ConnectionRefused::Ended),
                },
            })?;
        self.untaken += 1;
        if let Some(relay) = handover.relay {
            let ends = self.ends.clone();
            self.relays
                .start(relay, move |why| async move {
                    let (told, was_told) = oneshot::channel();
                    if ends.send(EndedStream { id, why, told }).await.is_ok() {
                        // An error is the sign: the other half was dropped.
                        let _ = was_told.await;
                    }
                })
                .map_err(|_| NotGiven::Refused(ConnectionRefused::TooMany))?;
        }
        Ok(id)
    }

    /// Tells the worker how a connection ended; the relay closes the pipe after this.
    fn stream_ended(&mut self, ended: EndedStream) -> Served {
        let EndedStream { id, why, told } = ended;
        let served = sent(self.endpoint.stream_ended(id, why));
        drop(told);
        served
    }

    /// The worker ended the session itself (a fatal report, or its channel closed): it has the
    /// grace period to exit.
    async fn ended_by_worker(
        &mut self,
        cause: EndCause,
        fatal: Option<FatalReport>,
    ) -> SessionEnded {
        let exit = self.process.end(Some(self.timeouts.shutdown_grace)).await;
        SessionEnded { cause, exit, fatal }
    }

    /// Ends the worker at once.
    async fn kill(&mut self, cause: EndCause) -> SessionEnded {
        warn!(session = self.id.0, ?cause, "ending the session's worker");
        let exit = self.process.end(None).await;
        SessionEnded {
            cause,
            exit,
            fatal: None,
        }
    }

    /// Asks the worker to end, and serves what it still needs for that (a fatal report counts) until
    /// its channel closes, then collects it; all within the grace period.
    async fn close(&mut self) -> SessionEnded {
        // A failed send (closed, or not reading) leaves it to the grace period.
        let _ = self.endpoint.shutdown();
        let deadline = Instant::now() + self.timeouts.shutdown_grace;
        let mut fatal = None;
        loop {
            let served = tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => break,
                event = self.endpoint.recv() => match event {
                    Ok(WorkerEvent::Fatal(report)) => {
                        fatal = Some(report);
                        Ok(())
                    }
                    Ok(WorkerEvent::FolderRequest(request)) => {
                        self.serve(WorkerEvent::FolderRequest(request))
                    }
                    // Nobody looks at its screen any more.
                    Ok(_) => Ok(()),
                    Err(_) => break,
                },
                Some(ended) = self.ended_streams.recv() => self.stream_ended(ended),
                reply = self.folders.next() => {
                    sent(self.endpoint.answer_folder(reply.answer, reply.file))
                }
            };
            if served.is_err() {
                break;
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let exit = self.process.end(Some(remaining)).await;
        SessionEnded {
            cause: EndCause::Closed,
            exit,
            fatal,
        }
    }
}

/// Tells whoever asked for a connection what became of it.
fn answer(
    given: oneshot::Sender<Result<SocketId, ConnectionRefused>>,
    connected: Result<SocketId, NotGiven>,
) -> Served {
    let (answer, served) = match connected {
        Ok(id) => (Ok(id), Ok(())),
        Err(NotGiven::Refused(refused)) => (Err(refused), Ok(())),
        Err(NotGiven::Ends(cause)) => (Err(ConnectionRefused::Ended), Err(cause)),
    };
    // Whoever asked may have gone; the worker has the connection all the same.
    let _ = given.send(answer);
    served
}

/// Why [`Supervisor::connect`] gave nothing.
enum NotGiven {
    /// The session goes on without this connection.
    Refused(ConnectionRefused),
    /// The session cannot go on.
    Ends(EndCause),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program of the system's to build managers with.
    const PROGRAM: &str = if cfg!(windows) {
        r"C:\Windows\System32\whoami.exe"
    } else {
        "/usr/bin/true"
    };

    pub(super) fn program() -> WorkerProgram {
        WorkerProgram::open(PROGRAM).expect("the program opens")
    }

    #[test]
    fn the_configuration_is_checked() {
        let config = SessionConfig::default();
        let mut zero = config;
        zero.timeouts.ping_timeout = Duration::ZERO;
        assert!(matches!(
            SessionManager::new(program(), zero),
            Err(ConfigError::ZeroDuration {
                which: "ping_timeout"
            })
        ));
        let manager = SessionManager::new(program(), config);
        assert!(manager.is_ok_and(|m| m.worker_program() == Path::new(PROGRAM)));
    }

    #[test]
    fn timeouts_are_bounded_above() {
        let mut long = SessionConfig::default();
        long.timeouts.shutdown_grace = Timeouts::MAX + Duration::from_nanos(1);
        assert!(matches!(
            SessionManager::new(program(), long),
            Err(ConfigError::TooLong {
                which: "shutdown_grace"
            })
        ));
        let longest = SessionConfig {
            timeouts: Timeouts {
                handshake: Timeouts::MAX,
                ready: Timeouts::MAX,
                ping_interval: Timeouts::MAX,
                ping_timeout: Timeouts::MAX,
                shutdown_grace: Timeouts::MAX,
            },
            ..SessionConfig::default()
        };
        assert!(SessionManager::new(program(), longest).is_ok());
        // An instant plus the longest timeout, twice over, does not overflow.
        let _ = tokio::time::Instant::now() + Timeouts::MAX + Timeouts::MAX;
    }

    #[test]
    fn reduced_isolation_is_refused_by_default() {
        assert_eq!(
            SessionConfig::default().reduced_isolation,
            ReducedIsolation::Refuse
        );
    }

    #[test]
    fn a_failed_send_ends_the_session_unless_the_channel_is_closed() {
        assert!(cause_of_send(Error::Closed).is_none());
        assert!(matches!(
            cause_of_send(Error::PeerBacklogged),
            Some(EndCause::Unresponsive)
        ));
        assert!(matches!(
            cause_of_send(Error::Io(std::io::ErrorKind::OutOfMemory.into())),
            Some(EndCause::OutOfResources(_))
        ));
        assert!(matches!(
            cause_of_send(Error::EmptyPacket),
            Some(EndCause::ProtocolViolation(_))
        ));
    }

    fn manager() -> SessionManager {
        SessionManager::new(
            program(),
            SessionConfig {
                reduced_isolation: ReducedIsolation::Allow,
                ..SessionConfig::default()
            },
        )
        .expect("the configuration is valid")
    }

    #[tokio::test]
    async fn a_program_that_is_no_worker_ends_the_start() {
        // It looks at neither its channel nor what it does not know, and ends: the handshake finds
        // the channel closed.
        let result = manager().start(Vec::new()).await;
        assert!(
            matches!(result, Err(StartError::WorkerEnded { .. })),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn a_folder_that_cannot_be_used_starts_nothing() {
        let root = tempfile::tempdir().expect("a folder");
        let folder = |name: &str| SharedFolder {
            path: root.path().join(name),
            read_only: true,
        };
        std::fs::create_dir(root.path().join("there")).expect("a folder");
        let missing = folder("missing");
        let path = missing.path.clone();
        let result = manager().start(vec![folder("there"), missing]).await;
        assert!(
            matches!(&result, Err(StartError::Folder { path: named, .. }) if *named == path),
            "{result:?}"
        );
        let result = manager()
            .start(vec![folder("there"); MAX_FOLDERS + 1])
            .await;
        assert!(
            matches!(result, Err(StartError::TooManyFolders { count }) if count == MAX_FOLDERS + 1),
            "{result:?}"
        );
    }
}
