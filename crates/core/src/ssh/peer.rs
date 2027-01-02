//! What a worker may say, and when (docs/SSH.md 3.2).
//!
//! The worker talks to the server, so a server may have taken it over. Whatever it says is checked in two
//! steps: `asya-connect-ssh-wire` decodes it and makes a server's text plain, and [`Peer`] looks at whether
//! it may come **now**, by what was sent to the worker before. Something that may not ends the session as a
//! broken protocol; nobody asks why.
//!
//! - An answer needs a question: a step that runs, a signature that is still to come, a terminal, a way, a
//!   tunnel, a job that was asked for.
//! - What belongs to an earlier connection of the same worker is dropped, as it was on its way.
//! - What may come at any time may not come as often as it likes: it is dropped when it comes too often.
//!
//! It is a plain state machine without a clock of its own and without a channel. Both sides of a worker's
//! connection use the same one: whoever sends a command tells it ([`Peer::sent`]) before the worker can have
//! it, and whoever reads asks it ([`Peer::came`]).
//!
//! It knows the rules for **every** message, those of tunnels, files, the agent and X11 too. As nothing of
//! these is asked for yet, each of their events ends the session today.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use asya_connect_ipc::SocketId;
use asya_connect_ssh_wire::{
    AgentAsk, Attempt, FileCommand, FileEvent, JobId, KeyBlob, MAX_KEYS_LEFT, MAX_TERMINALS,
    Method, SshCommand, SshEvent, Step, TerminalId, Tried, TunnelKey, Wanted,
};
use tokio::time::Instant;

/// The most banners of one connection. The worker itself passes on no more.
const MAX_BANNERS: u8 = 4;
/// The most requests of a worker that wait for our answer at the same time.
const MAX_WAITING: usize = 64;
/// Notes that may come at once, and how long until one more may.
const NOTES: u32 = 32;
const A_NOTE: Duration = Duration::from_secs(1);
/// The same for [`SshEvent::Quiet`], which an honest worker says every 5 s and when it is over.
const QUIETS: u32 = 8;
const A_QUIET: Duration = Duration::from_secs(1);
/// What a tunnel says of itself comes at most once a second.
const A_TUNNEL: Duration = Duration::from_secs(1);

/// The worker said something that it may not say. Its session has to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Broken {
    pub(crate) expected: &'static str,
    pub(crate) actual: &'static str,
}

/// So many at once, and then one in each `every`.
#[derive(Debug)]
struct Bucket {
    most: u32,
    every: Duration,
    left: u32,
    since: Option<Instant>,
}

impl Bucket {
    fn new(most: u32, every: Duration) -> Self {
        Self {
            most,
            every,
            left: most,
            since: None,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let since = *self.since.get_or_insert(now);
        let waited = now.saturating_duration_since(since);
        let more =
            u32::try_from(waited.as_millis() / self.every.as_millis().max(1)).unwrap_or(u32::MAX);
        if more > 0 {
            self.left = self.left.saturating_add(more).min(self.most);
            self.since = Some(now);
        }
        match self.left.checked_sub(1) {
            Some(left) => {
                self.left = left;
                true
            }
            None => false,
        }
    }
}

/// How far the connection of now is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Its stream was given; the host key is to come.
    Connecting,
    /// The host key came, and is looked at.
    KeyShown,
    /// It was accepted.
    KeyAccepted,
    /// The keys are agreed on; the sign-in.
    Secured,
    /// Signed in.
    SignedIn,
}

/// The sign-in step that runs.
#[derive(Debug, Clone, Copy)]
struct Running {
    step: Step,
    kind: StepKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepKind {
    /// Nothing but its end may come.
    Plain,
    /// A key; whether its signature was wanted already.
    Key { wanted: bool },
    /// Questions; whether some are open.
    Questions { open: bool },
}

#[derive(Debug)]
struct Connection {
    attempt: Attempt,
    phase: Phase,
    said_server: bool,
    banners: u8,
    step: Option<Running>,
    /// Whether the kind of RSA signature was asked for and not told yet.
    rsa_asked: bool,
    /// The announcement of host keys, of which the worker passes on one, key by key.
    offered: Offered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Offered {
    NotYet,
    /// So many are still to come.
    Left(u8),
    All,
}

/// A terminal of the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    /// Asked for. `reused` when its number had another before, of which something may still be on its way.
    Opening { reused: bool },
    /// A shell runs in it, or did when the connection was lost.
    Open,
    /// Its shell ended, and what is on it stays.
    Ended,
    /// It was told to close, which it may not have heard yet.
    Closing,
    /// It is closed. The number is free.
    Gone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Job {
    List,
    Look,
    Real,
    Change,
    Transfer,
}

/// The rules for one worker.
#[derive(Debug)]
pub(crate) struct Peer {
    /// The newest attempt, also after it ended.
    newest: Option<Attempt>,
    connection: Option<Connection>,
    screens: [Option<Screen>; MAX_TERMINALS as usize],
    /// How many times each terminal was told to write its output to a file, and has not answered.
    saves: [u32; MAX_TERMINALS as usize],
    /// Keys whose proof was asked for. A key's answer may be late, so they outlive their connection.
    proofs: Vec<KeyBlob>,
    ways: HashSet<SocketId>,
    tunnels: HashMap<TunnelKey, Tunnel>,
    files: bool,
    jobs: HashMap<JobId, Job>,
    agent: bool,
    display: bool,
    /// Requests of the worker's that wait for an answer.
    waiting: HashSet<u32>,
    notes: Bucket,
    quiets: Bucket,
    quiet: bool,
}

#[derive(Debug)]
struct Tunnel {
    /// Whether the server was asked to listen for it. Its connections come as [`Wanted`].
    remote: bool,
    failures: Bucket,
    traffic: Bucket,
}

impl Tunnel {
    fn new() -> Self {
        Self {
            remote: false,
            failures: Bucket::new(1, A_TUNNEL),
            traffic: Bucket::new(2, A_TUNNEL),
        }
    }
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            newest: None,
            connection: None,
            screens: [None; MAX_TERMINALS as usize],
            saves: [0; MAX_TERMINALS as usize],
            proofs: Vec::new(),
            ways: HashSet::new(),
            tunnels: HashMap::new(),
            files: false,
            jobs: HashMap::new(),
            agent: false,
            display: false,
            waiting: HashSet::new(),
            notes: Bucket::new(NOTES, A_NOTE),
            quiets: Bucket::new(QUIETS, A_QUIET),
            quiet: false,
        }
    }
}

impl Peer {
    /// A command is on its way. To be told before the worker can have it, as its answer may come at once.
    pub(crate) fn sent(&mut self, command: &SshCommand) {
        match command {
            SshCommand::Connect(connect) => {
                self.newest = Some(connect.attempt);
                self.connection = Some(Connection {
                    attempt: connect.attempt,
                    phase: Phase::Connecting,
                    said_server: false,
                    banners: 0,
                    step: None,
                    rsa_asked: false,
                    offered: Offered::NotYet,
                });
            }
            SshCommand::HostKey { attempt, accepted } => {
                if let Some(connection) = self.of(*attempt)
                    && *accepted
                    && connection.phase == Phase::KeyShown
                {
                    connection.phase = Phase::KeyAccepted;
                }
            }
            SshCommand::SignIn {
                attempt,
                step,
                method,
                ..
            } => {
                if let Some(connection) = self.of(*attempt)
                    && connection.phase == Phase::Secured
                {
                    connection.step = Some(Running {
                        step: *step,
                        kind: match method {
                            Method::None | Method::Password => StepKind::Plain,
                            Method::PublicKey { .. } => StepKind::Key { wanted: false },
                            Method::KeyboardInteractive => StepKind::Questions { open: false },
                        },
                    });
                }
            }
            SshCommand::Answers { attempt, step, .. } => {
                if let Some(Running {
                    step: running,
                    kind: StepKind::Questions { open },
                }) = self.of(*attempt).and_then(|of| of.step.as_mut())
                    && running == step
                {
                    *open = false;
                }
            }
            SshCommand::AskRsaHash { attempt } => {
                if let Some(connection) = self.of(*attempt) {
                    connection.rsa_asked = true;
                }
            }
            SshCommand::ProveHostKey { key } => self.proofs.push(key.clone()),
            SshCommand::OpenTerminal { terminal, options } => {
                let reused = self.screen(*terminal).is_some();
                self.set_screen(*terminal, Screen::Opening { reused });
                self.agent |= options.forward_agent;
                self.display |= options.forward_x11.is_some();
            }
            SshCommand::CloseTerminal { terminal } => {
                let now = match self.screen(*terminal) {
                    // It said its end already, and says nothing more.
                    Some(Screen::Gone | Screen::Ended) | None => Screen::Gone,
                    Some(_) => Screen::Closing,
                };
                self.set_screen(*terminal, now);
            }
            SshCommand::SaveOutput { terminal } => {
                if let Some(saves) = self.saves.get_mut(usize::from(terminal.0)) {
                    *saves = saves.saturating_add(1);
                }
            }
            SshCommand::OpenWay { stream, .. } => {
                self.ways.insert(*stream);
            }
            SshCommand::TunnelConnection { tunnel, .. } => {
                self.tunnels.entry(*tunnel).or_insert_with(Tunnel::new);
            }
            SshCommand::OpenRemote { tunnel, .. } => {
                let tunnel = self.tunnels.entry(*tunnel).or_insert_with(Tunnel::new);
                tunnel.remote = true;
            }
            SshCommand::Given { request, .. } | SshCommand::AgentAnswer { request, .. } => {
                self.waiting.remove(request);
            }
            SshCommand::Files(command) => self.sent_files(command),
            SshCommand::Signed { .. }
            | SshCommand::Probe { .. }
            | SshCommand::Disconnect
            | SshCommand::Terminal { .. }
            // A connection for it may be on its way still, and is refused by who knows the tunnel.
            | SshCommand::CloseRemote { .. } => {}
        }
    }

    fn sent_files(&mut self, command: &FileCommand) {
        let (job, kind) = match command {
            FileCommand::Open => {
                self.files = true;
                return;
            }
            // Of a job that is there, which goes on until it says its end.
            FileCommand::More { .. } | FileCommand::Stop { .. } => return,
            FileCommand::List { job, .. } => (job, Job::List),
            FileCommand::Look { job, .. } => (job, Job::Look),
            FileCommand::Real { job, .. } => (job, Job::Real),
            FileCommand::MakeFolder { job, .. }
            | FileCommand::Rename { job, .. }
            | FileCommand::Remove { job, .. }
            | FileCommand::Set { job, .. } => (job, Job::Change),
            FileCommand::Get { job, .. } | FileCommand::Put { job, .. } => (job, Job::Transfer),
        };
        self.jobs.insert(*job, kind);
    }

    /// `event` if it may come now; nothing if it is of no interest any more, or comes too often.
    ///
    /// # Errors
    /// [`Broken`]: end the session.
    pub(crate) fn came(
        &mut self,
        event: SshEvent,
        now: Instant,
    ) -> Result<Option<SshEvent>, Broken> {
        let take = match event.attempt() {
            Some(attempt) => self.of_connection(attempt, &event)?,
            None => self.of_session(&event, now)?,
        };
        Ok(take.then_some(event))
    }

    /// The number of a terminal that can be opened, if there is one.
    pub(crate) fn free_terminal(&self) -> Option<TerminalId> {
        (0..MAX_TERMINALS)
            .map(TerminalId)
            .find(|id| matches!(self.screen(*id), None | Some(Screen::Gone)))
    }

    fn of(&mut self, attempt: Attempt) -> Option<&mut Connection> {
        self.connection
            .as_mut()
            .filter(|connection| connection.attempt == attempt)
    }

    fn screen(&self, id: TerminalId) -> Option<Screen> {
        self.screens.get(usize::from(id.0)).copied().flatten()
    }

    fn set_screen(&mut self, id: TerminalId, now: Screen) {
        if let Some(screen) = self.screens.get_mut(usize::from(id.0)) {
            *screen = Some(now);
        }
    }

    /// An event of one connection.
    fn of_connection(&mut self, attempt: Attempt, event: &SshEvent) -> Result<bool, Broken> {
        let broken = |expected| {
            Err(Broken {
                expected,
                actual: event.name(),
            })
        };
        if self.newest.is_none_or(|newest| attempt > newest) {
            return broken("an event of a connection that was asked for");
        }
        // Of an earlier one, or of one whose end was told.
        let Some(connection) = self.of(attempt) else {
            return Ok(false);
        };
        match event {
            SshEvent::Server { .. } => {
                if connection.phase != Phase::Connecting || connection.said_server {
                    return broken("one first line of the server, before its host key");
                }
                connection.said_server = true;
            }
            SshEvent::HostKey { .. } => {
                if connection.phase != Phase::Connecting {
                    return broken("one host key for each connection");
                }
                connection.phase = Phase::KeyShown;
            }
            SshEvent::Secured { .. } => {
                if connection.phase != Phase::KeyAccepted {
                    return broken("a connection only with a host key that was accepted");
                }
                connection.phase = Phase::Secured;
            }
            SshEvent::Banner { .. } => {
                if !matches!(connection.phase, Phase::Secured | Phase::SignedIn)
                    || connection.banners >= MAX_BANNERS
                {
                    return broken("at most four banners, and only in the sign-in");
                }
                connection.banners += 1;
            }
            SshEvent::Tried { step, outcome, .. } => {
                if connection.phase != Phase::Secured
                    || connection.step.is_none_or(|running| running.step != *step)
                {
                    return broken("the outcome of the step that runs");
                }
                connection.step = None;
                if *outcome == Tried::SignedIn {
                    connection.phase = Phase::SignedIn;
                }
            }
            SshEvent::SignatureWanted { step, .. } => match &mut connection.step {
                Some(Running {
                    step: running,
                    kind: StepKind::Key { wanted },
                }) if running == step && !*wanted => *wanted = true,
                _ => return broken("one signature, for the key that is tried"),
            },
            SshEvent::Asked { step, .. } => match &mut connection.step {
                Some(Running {
                    step: running,
                    kind: StepKind::Questions { open },
                }) if running == step && !*open => *open = true,
                _ => {
                    return broken(
                        "questions in a step that has them, after the last were answered",
                    );
                }
            },
            SshEvent::RsaHash { .. } => {
                if !std::mem::take(&mut connection.rsa_asked) {
                    return broken("an answer about RSA that was asked for");
                }
            }
            SshEvent::Lost { .. } => self.connection = None,
            _ => return broken("an event of a connection"),
        }
        Ok(true)
    }

    /// An event that names no connection.
    fn of_session(&mut self, event: &SshEvent, now: Instant) -> Result<bool, Broken> {
        let broken = |expected| {
            Err(Broken {
                expected,
                actual: event.name(),
            })
        };
        match event {
            SshEvent::HostKeysOffered { keys_left, .. } => {
                let Some(connection) = &mut self.connection else {
                    return Ok(false);
                };
                if connection.phase != Phase::SignedIn {
                    return broken("host keys announced only after the sign-in");
                }
                let follows = match connection.offered {
                    Offered::NotYet => *keys_left <= MAX_KEYS_LEFT,
                    Offered::Left(left) => left.checked_sub(1) == Some(*keys_left),
                    // A server may announce them anew. Once is enough for us.
                    Offered::All => return Ok(false),
                };
                if !follows {
                    return broken("the announced host keys, one after the other");
                }
                connection.offered = match keys_left {
                    0 => Offered::All,
                    left => Offered::Left(*left),
                };
                Ok(true)
            }
            SshEvent::HostKeyProof { key, .. } => {
                match self.proofs.iter().position(|asked| asked == key) {
                    Some(index) => {
                        self.proofs.swap_remove(index);
                        Ok(true)
                    }
                    None => broken("the proof for a host key that was asked for"),
                }
            }
            SshEvent::Quiet { seconds } => {
                // The end of a silence is always heard, or the header would go on counting.
                let over = *seconds == 0 && self.quiet;
                let take = over || (*seconds > 0 && self.quiets.take(now));
                if take {
                    self.quiet = *seconds > 0;
                }
                Ok(take)
            }
            SshEvent::Note { .. } => Ok(self.notes.take(now)),

            SshEvent::TerminalOpened { terminal }
            | SshEvent::TerminalFailed { terminal, .. }
            | SshEvent::Terminal { terminal, .. }
            | SshEvent::TerminalClosed { terminal, .. } => self.of_terminal(*terminal, event),
            SshEvent::OutputSaved { terminal, .. } => {
                match self.saves.get_mut(usize::from(terminal.0)) {
                    Some(saves) if *saves > 0 => {
                        *saves -= 1;
                        Ok(true)
                    }
                    _ => broken("output written to a file only when it was asked for"),
                }
            }

            SshEvent::WayOpen { stream } | SshEvent::WayFailed { stream, .. } => {
                if self.ways.remove(stream) {
                    Ok(true)
                } else {
                    broken("an answer to a way that was asked for")
                }
            }
            SshEvent::TunnelFailed { tunnel, .. } => match self.tunnels.get_mut(tunnel) {
                Some(tunnel) => Ok(tunnel.failures.take(now)),
                None => broken("a tunnel that is there"),
            },
            SshEvent::Traffic { tunnel, .. } => match self.tunnels.get_mut(tunnel) {
                Some(tunnel) => Ok(tunnel.traffic.take(now)),
                None => broken("a tunnel that is there"),
            },
            SshEvent::Remote { tunnel, .. } => match self.tunnels.get(tunnel) {
                Some(tunnel) if tunnel.remote => Ok(true),
                _ => broken("a tunnel for which the server was asked to listen"),
            },
            SshEvent::Wants { request, what } => {
                let allowed = match what {
                    Wanted::RemoteTarget { tunnel } => {
                        self.tunnels.get(tunnel).is_some_and(|tunnel| tunnel.remote)
                    }
                    Wanted::Display { .. } => self.display,
                };
                if !allowed {
                    return broken("a connection only for a tunnel or a display that was given");
                }
                self.wants(*request, event)
            }
            SshEvent::AgentAsked { request, ask, .. } => {
                if !self.agent {
                    return broken("no agent, as none was given");
                }
                // The end of a channel is told, and not asked.
                if matches!(ask, AgentAsk::Closed) {
                    return Ok(true);
                }
                self.wants(*request, event)
            }
            SshEvent::Files(files) => self.of_files(files, event),
            _ => broken("an event of a session"),
        }
    }

    /// A request that is to be answered.
    fn wants(&mut self, request: u32, event: &SshEvent) -> Result<bool, Broken> {
        if self.waiting.len() >= MAX_WAITING || !self.waiting.insert(request) {
            return Err(Broken {
                expected: "no more requests than may wait, each with a number of its own",
                actual: event.name(),
            });
        }
        Ok(true)
    }

    fn of_terminal(&mut self, id: TerminalId, event: &SshEvent) -> Result<bool, Broken> {
        let broken = |expected| {
            Err(Broken {
                expected,
                actual: event.name(),
            })
        };
        let Some(screen) = self.screen(id) else {
            return broken("a terminal that was opened");
        };
        let (next, take) = match (screen, event) {
            // What was on its way while it was closed.
            (Screen::Gone, _) => (Screen::Gone, false),
            (
                Screen::Closing,
                SshEvent::TerminalClosed { .. } | SshEvent::TerminalFailed { .. },
            ) => (Screen::Gone, true),
            (Screen::Closing, _) => (Screen::Closing, false),
            // A new shell after a reconnect comes without being asked for.
            (_, SshEvent::TerminalOpened { .. }) => (Screen::Open, true),
            (Screen::Opening { .. }, SshEvent::TerminalFailed { .. }) => (Screen::Gone, true),
            (Screen::Open | Screen::Ended, SshEvent::TerminalFailed { .. }) => {
                (Screen::Ended, true)
            }
            (Screen::Opening { reused: true }, _) => (screen, false),
            (Screen::Opening { reused: false }, _) => {
                return broken("nothing of a terminal before it is open");
            }
            (Screen::Ended, SshEvent::TerminalClosed { .. }) => {
                return broken("one end for each shell");
            }
            (Screen::Open, SshEvent::TerminalClosed { .. }) => (Screen::Ended, true),
            (Screen::Open | Screen::Ended, _) => (screen, true),
        };
        self.set_screen(id, next);
        Ok(take)
    }

    fn of_files(&mut self, files: &FileEvent, event: &SshEvent) -> Result<bool, Broken> {
        let broken = |expected| {
            Err(Broken {
                expected,
                actual: event.name(),
            })
        };
        let Some(id) = files.job() else {
            return if self.files {
                Ok(true)
            } else {
                broken("no file service, as none was asked for")
            };
        };
        let Some(job) = self.jobs.get(&id) else {
            return broken("a job that runs");
        };
        let over = match (job, files) {
            (_, FileEvent::Trouble { .. })
            | (Job::Look, FileEvent::Found { .. })
            | (Job::Real, FileEvent::RealPath { .. })
            | (Job::Change | Job::Transfer, FileEvent::Done { .. }) => true,
            (Job::List, FileEvent::Page { last, .. }) => *last,
            (Job::Transfer, FileEvent::Progress { .. }) => false,
            _ => return broken("an answer of the kind that the job gives"),
        };
        if over {
            self.jobs.remove(&id);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_ipc::{BoundedBytes, BoundedString, BoundedVec};
    use asya_connect_ssh_wire::{
        AgentAnswer, Agreed, Binding, ChannelRefused, Connect, Exit, FileFailure, Lost, MethodSet,
        NoteCode, Plain, Questions, RsaBest, TerminalOptions,
    };
    use asya_connect_terminal_wire::{Palette, TerminalOutput, TerminalSize};
    use proptest::prelude::*;

    use super::*;

    const T: TerminalId = TerminalId(0);

    fn blob(byte: u8) -> KeyBlob {
        BoundedBytes::copy_from(&[byte]).expect("one byte fits")
    }

    fn text<const N: usize>(text: &str) -> BoundedString<N> {
        BoundedString::new(text).expect("it fits")
    }

    fn connect(attempt: Attempt) -> SshCommand {
        SshCommand::Connect(Connect {
            attempt,
            stream: SocketId(attempt),
            host_keys: BoundedVec::default(),
            certificates: BoundedVec::default(),
            keep_alive: None,
            handshake_seconds: 15,
        })
    }

    fn sign_in(attempt: Attempt, step: Step, method: Method) -> SshCommand {
        SshCommand::SignIn {
            attempt,
            step,
            user: text("deploy"),
            method,
        }
    }

    fn key_method() -> Method {
        Method::PublicKey {
            algorithm: text("ssh-ed25519"),
            key: blob(7),
        }
    }

    fn options(forward_agent: bool, x11: bool) -> TerminalOptions {
        TerminalOptions {
            size: TerminalSize {
                columns: 80,
                rows: 24,
                cell_width: 8,
                cell_height: 16,
            },
            scrollback_lines: 100,
            palette: Palette::DARK,
            terminal_type: text("xterm-256color"),
            environment: BoundedVec::default(),
            command: None,
            forward_agent,
            forward_x11: x11.then_some([0; 16]),
        }
    }

    fn open(terminal: TerminalId) -> SshCommand {
        SshCommand::OpenTerminal {
            terminal,
            options: options(false, false),
        }
    }

    fn server(attempt: Attempt) -> SshEvent {
        SshEvent::Server {
            attempt,
            version: Plain::new("SSH-2.0-made_up"),
        }
    }

    fn host_key(attempt: Attempt) -> SshEvent {
        SshEvent::HostKey {
            attempt,
            presented: blob(1),
        }
    }

    fn secured(attempt: Attempt) -> SshEvent {
        SshEvent::Secured {
            attempt,
            algorithms: Agreed {
                kex: text("a"),
                host_key: text("b"),
                cipher: text("c"),
                mac: text(""),
            },
            binding: Binding {
                host_key: blob(1),
                session_id: BoundedBytes::copy_from(&[0; 32]).expect("32 bytes fit"),
                signature: BoundedBytes::copy_from(&[1]).expect("one byte fits"),
            },
        }
    }

    fn banner(attempt: Attempt) -> SshEvent {
        SshEvent::Banner {
            attempt,
            text: Plain::new("hello"),
        }
    }

    fn tried(attempt: Attempt, step: Step, outcome: Tried) -> SshEvent {
        SshEvent::Tried {
            attempt,
            step,
            outcome,
        }
    }

    fn asked(attempt: Attempt, step: Step) -> SshEvent {
        SshEvent::Asked {
            attempt,
            step,
            questions: Questions {
                name: Plain::new(""),
                text: Plain::new(""),
                prompts: BoundedVec::default(),
                more: false,
            },
        }
    }

    const REFUSED: Tried = Tried::Refused {
        partial: false,
        left: MethodSet::PASSWORD,
    };

    fn bell(terminal: TerminalId) -> SshEvent {
        SshEvent::Terminal {
            terminal,
            output: TerminalOutput::Bell,
        }
    }

    fn closed(terminal: TerminalId) -> SshEvent {
        SshEvent::TerminalClosed {
            terminal,
            exit: Exit::Status(0),
        }
    }

    /// Takes each, in order.
    fn taken(peer: &mut Peer, events: impl IntoIterator<Item = SshEvent>) {
        for event in events {
            let name = event.name();
            assert!(
                matches!(peer.came(event, Instant::now()), Ok(Some(_))),
                "{name}"
            );
        }
    }

    fn dropped(peer: &mut Peer, event: SshEvent) {
        assert_eq!(peer.came(event, Instant::now()), Ok(None));
    }

    fn broken(peer: &mut Peer, event: SshEvent) {
        let name = event.name();
        assert!(
            matches!(peer.came(event, Instant::now()), Err(broken) if broken.actual == name),
            "{name}"
        );
    }

    /// As far as the keys are agreed on.
    fn secure() -> Peer {
        let mut peer = Peer::default();
        peer.sent(&connect(1));
        taken(&mut peer, [server(1), host_key(1)]);
        peer.sent(&SshCommand::HostKey {
            attempt: 1,
            accepted: true,
        });
        taken(&mut peer, [secured(1)]);
        peer
    }

    fn signed_in() -> Peer {
        let mut peer = secure();
        peer.sent(&sign_in(1, 1, Method::None));
        taken(&mut peer, [tried(1, 1, Tried::SignedIn)]);
        peer
    }

    #[test]
    fn nothing_comes_before_a_connection() {
        for event in [
            server(1),
            host_key(1),
            secured(1),
            tried(1, 1, Tried::SignedIn),
            bell(T),
            closed(T),
            SshEvent::WayOpen {
                stream: SocketId(1),
            },
            SshEvent::HostKeyProof {
                key: blob(1),
                signature: None,
            },
        ] {
            broken(&mut Peer::default(), event);
        }
    }

    #[test]
    fn a_connection_is_secured_only_with_an_accepted_key() {
        let mut peer = Peer::default();
        peer.sent(&connect(1));
        broken(&mut peer, secured(1));
        taken(&mut peer, [host_key(1)]);
        broken(&mut peer, secured(1));
        broken(&mut peer, host_key(1));
        peer.sent(&SshCommand::HostKey {
            attempt: 1,
            accepted: false,
        });
        broken(&mut peer, secured(1));
        peer.sent(&SshCommand::HostKey {
            attempt: 1,
            accepted: true,
        });
        taken(&mut peer, [secured(1)]);
        broken(&mut peer, secured(1));
        broken(&mut peer, host_key(1));
        broken(&mut peer, server(1));
    }

    #[test]
    fn a_step_has_one_outcome_and_a_key_one_signature() {
        let wanted = |step| SshEvent::SignatureWanted { attempt: 1, step };
        let mut peer = secure();
        broken(&mut peer, tried(1, 0, Tried::SignedIn));
        broken(&mut peer, wanted(0));
        peer.sent(&sign_in(1, 3, key_method()));
        broken(&mut peer, wanted(2));
        broken(&mut peer, asked(1, 3));
        broken(&mut peer, tried(1, 2, REFUSED));
        taken(&mut peer, [wanted(3)]);
        broken(&mut peer, wanted(3));
        taken(&mut peer, [tried(1, 3, REFUSED)]);
        broken(&mut peer, tried(1, 3, REFUSED));
        peer.sent(&sign_in(1, 4, Method::Password));
        broken(&mut peer, wanted(4));
        taken(&mut peer, [tried(1, 4, Tried::SignedIn)]);
        peer.sent(&sign_in(1, 5, Method::None));
        broken(&mut peer, tried(1, 5, Tried::SignedIn));
    }

    #[test]
    fn questions_come_one_round_after_the_other() {
        let mut peer = secure();
        peer.sent(&sign_in(1, 1, Method::KeyboardInteractive));
        for _ in 0..3 {
            taken(&mut peer, [asked(1, 1)]);
            broken(&mut peer, asked(1, 1));
            peer.sent(&SshCommand::Answers {
                attempt: 1,
                step: 1,
                lengths: BoundedVec::default(),
            });
        }
        taken(&mut peer, [tried(1, 1, REFUSED)]);
        broken(&mut peer, asked(1, 1));
    }

    #[test]
    fn what_rsa_it_takes_is_told_when_asked() {
        let hash = || SshEvent::RsaHash {
            attempt: 1,
            best: RsaBest::Sha512,
        };
        let mut peer = secure();
        broken(&mut peer, hash());
        peer.sent(&SshCommand::AskRsaHash { attempt: 1 });
        taken(&mut peer, [hash()]);
        broken(&mut peer, hash());
    }

    #[test]
    fn what_belongs_to_an_earlier_connection_is_dropped() {
        let mut peer = signed_in();
        taken(
            &mut peer,
            [SshEvent::Lost {
                attempt: 1,
                why: Lost::Closed,
            }],
        );
        dropped(&mut peer, banner(1));
        peer.sent(&connect(2));
        for event in [server(1), host_key(1), secured(1), tried(1, 9, REFUSED)] {
            dropped(&mut peer, event);
        }
        broken(&mut peer, server(3));
        // What was accepted once is not for the next.
        taken(&mut peer, [host_key(2)]);
        peer.sent(&SshCommand::HostKey {
            attempt: 1,
            accepted: true,
        });
        broken(&mut peer, secured(2));
    }

    #[test]
    fn four_banners_and_no_more() {
        let mut peer = Peer::default();
        peer.sent(&connect(1));
        broken(&mut peer, banner(1));
        let mut peer = secure();
        taken(&mut peer, (0..MAX_BANNERS).map(|_| banner(1)));
        broken(&mut peer, banner(1));
    }

    #[test]
    fn host_keys_are_announced_once_and_in_order() {
        let offered = |keys_left| SshEvent::HostKeysOffered {
            keys_left,
            key: blob(keys_left),
        };
        broken(&mut secure(), offered(0));
        let mut peer = signed_in();
        taken(&mut peer, [offered(2), offered(1)]);
        broken(&mut peer, offered(1));
        taken(&mut peer, [offered(0)]);
        dropped(&mut peer, offered(5));
        dropped(&mut peer, offered(0));
        broken(&mut signed_in(), offered(MAX_KEYS_LEFT + 1));
    }

    #[test]
    fn a_proof_is_for_a_key_that_was_asked_for() {
        let proof = |byte| SshEvent::HostKeyProof {
            key: blob(byte),
            signature: None,
        };
        let mut peer = signed_in();
        peer.sent(&SshCommand::ProveHostKey { key: blob(3) });
        broken(&mut peer, proof(4));
        taken(&mut peer, [proof(3)]);
        broken(&mut peer, proof(3));
    }

    #[test]
    fn a_terminal_says_nothing_before_it_is_open() {
        let mut peer = signed_in();
        broken(&mut peer, bell(T));
        peer.sent(&open(T));
        broken(&mut peer, bell(T));
        broken(&mut peer, closed(T));
        taken(
            &mut peer,
            [SshEvent::TerminalOpened { terminal: T }, bell(T), closed(T)],
        );
        // What is on it stays, and can be searched.
        taken(&mut peer, [bell(T)]);
        broken(&mut peer, closed(T));
        broken(&mut peer, bell(TerminalId(1)));
        // A reconnect gives it a new shell, or none.
        taken(
            &mut peer,
            [
                SshEvent::TerminalOpened { terminal: T },
                SshEvent::TerminalFailed {
                    terminal: T,
                    why: ChannelRefused::Prohibited,
                },
                bell(T),
            ],
        );
    }

    #[test]
    fn the_number_of_a_closed_terminal_is_used_again() {
        let mut peer = signed_in();
        for id in 0..MAX_TERMINALS {
            assert_eq!(peer.free_terminal(), Some(TerminalId(id)));
            peer.sent(&open(TerminalId(id)));
        }
        assert_eq!(peer.free_terminal(), None);
        taken(&mut peer, [SshEvent::TerminalOpened { terminal: T }]);
        peer.sent(&SshCommand::CloseTerminal { terminal: T });
        dropped(&mut peer, bell(T));
        // Not before the worker closed it.
        assert_eq!(peer.free_terminal(), None);
        taken(&mut peer, [closed(T)]);
        assert_eq!(peer.free_terminal(), Some(T));
        dropped(&mut peer, bell(T));
        peer.sent(&open(T));
        // The last of the one before.
        dropped(&mut peer, bell(T));
        dropped(&mut peer, closed(T));
        taken(
            &mut peer,
            [SshEvent::TerminalOpened { terminal: T }, bell(T)],
        );
    }

    #[test]
    fn output_is_saved_when_it_was_asked_for() {
        let saved = || SshEvent::OutputSaved {
            terminal: T,
            result: Err(FileFailure::Lost),
        };
        let mut peer = signed_in();
        broken(&mut peer, saved());
        peer.sent(&SshCommand::SaveOutput { terminal: T });
        taken(&mut peer, [saved()]);
        broken(&mut peer, saved());
    }

    #[test]
    fn a_way_is_answered_once() {
        let stream = SocketId(9);
        let mut peer = signed_in();
        peer.sent(&SshCommand::OpenWay {
            stream,
            host: text("db-primary"),
            port: 22,
        });
        taken(&mut peer, [SshEvent::WayOpen { stream }]);
        broken(
            &mut peer,
            SshEvent::WayFailed {
                stream,
                why: ChannelRefused::Prohibited,
            },
        );
    }

    #[test]
    fn nothing_is_wanted_that_was_not_given() {
        let wants = |request, what| SshEvent::Wants { request, what };
        let display = Wanted::Display {
            big_endian: false,
            major: 11,
            minor: 0,
        };
        let tunnel = TunnelKey(4);
        let target = Wanted::RemoteTarget { tunnel };
        let list = |request| SshEvent::AgentAsked {
            request,
            channel: 0,
            ask: AgentAsk::List,
        };
        let mut peer = signed_in();
        peer.sent(&open(T));
        for event in [
            wants(1, display),
            wants(1, target),
            list(1),
            SshEvent::Remote { tunnel, open: true },
            SshEvent::TunnelFailed {
                tunnel,
                why: ChannelRefused::Other,
            },
            SshEvent::Traffic {
                tunnel,
                connections: 1,
                bytes: 1,
            },
        ] {
            broken(&mut peer, event);
        }
        peer.sent(&SshCommand::OpenTerminal {
            terminal: TerminalId(1),
            options: options(true, true),
        });
        peer.sent(&SshCommand::OpenRemote {
            tunnel,
            host: text("localhost"),
            port: 8080,
        });
        taken(&mut peer, [wants(1, display), wants(2, target), list(3)]);
        broken(&mut peer, list(3));
        peer.sent(&SshCommand::AgentAnswer {
            request: 3,
            answer: AgentAnswer::Failed,
        });
        taken(&mut peer, [list(3)]);
        // Three wait already.
        taken(
            &mut peer,
            (10..).take(MAX_WAITING - 3).map(|n| wants(n, target)),
        );
        broken(&mut peer, wants(999, target));
    }

    #[test]
    fn a_job_answers_in_its_kind_and_ends_once() {
        let job = JobId(1);
        let done = || {
            SshEvent::Files(FileEvent::Done {
                job,
                bytes: 0,
                mode_refused: false,
                modified_refused: false,
                left_behind: None,
            })
        };
        let page = |last| {
            SshEvent::Files(FileEvent::Page {
                job,
                entries: BoundedVec::default(),
                last,
            })
        };
        let mut peer = signed_in();
        broken(&mut peer, page(false));
        peer.sent(&SshCommand::Files(FileCommand::List {
            job,
            path: BoundedBytes::copy_from(b"/srv").expect("it fits"),
        }));
        broken(&mut peer, done());
        taken(&mut peer, [page(false), page(true)]);
        broken(&mut peer, page(true));
    }

    #[test]
    fn what_comes_at_any_time_may_not_come_all_the_time() {
        let note = || SshEvent::Note {
            code: NoteCode::WindowsFull,
        };
        let mut peer = signed_in();
        let now = Instant::now();
        let passed = (0..1000)
            .filter(|_| peer.came(note(), now) == Ok(Some(note())))
            .count();
        assert_eq!(passed, NOTES as usize);
        assert_eq!(peer.came(note(), now + A_NOTE), Ok(Some(note())));
        assert_eq!(peer.came(note(), now + A_NOTE), Ok(None));

        let quiet = |seconds| SshEvent::Quiet { seconds };
        // One that is over though it never was says nothing.
        assert_eq!(peer.came(quiet(0), now), Ok(None));
        let passed = (0..1000)
            .filter(|_| peer.came(quiet(10), now) == Ok(Some(quiet(10))))
            .count();
        assert_eq!(passed, QUIETS as usize);
        assert_eq!(peer.came(quiet(0), now), Ok(Some(quiet(0))));
        assert_eq!(peer.came(quiet(0), now), Ok(None));
    }

    /// Commands as the main process can send them, in any order.
    fn commands() -> impl Strategy<Value = SshCommand> {
        let attempt = 0u32..4;
        let step = 0u32..4;
        prop_oneof![
            attempt.clone().prop_map(connect),
            (attempt.clone(), any::<bool>())
                .prop_map(|(attempt, accepted)| SshCommand::HostKey { attempt, accepted }),
            (attempt.clone(), step.clone()).prop_map(|(a, s)| sign_in(a, s, Method::None)),
            (attempt.clone(), step.clone()).prop_map(|(a, s)| sign_in(a, s, key_method())),
            (attempt.clone(), step.clone()).prop_map(|(a, s)| sign_in(
                a,
                s,
                Method::KeyboardInteractive
            )),
            (attempt, step).prop_map(|(attempt, step)| SshCommand::Answers {
                attempt,
                step,
                lengths: BoundedVec::default()
            }),
            (0u8..4).prop_map(|id| open(TerminalId(id))),
            (0u8..4).prop_map(|id| SshCommand::CloseTerminal {
                terminal: TerminalId(id)
            }),
        ]
    }

    fn events() -> impl Strategy<Value = SshEvent> {
        let attempt = 0u32..5;
        let step = 0u32..4;
        prop_oneof![
            attempt.clone().prop_map(server),
            attempt.clone().prop_map(host_key),
            attempt.clone().prop_map(secured),
            attempt.clone().prop_map(banner),
            (attempt.clone(), step.clone()).prop_map(|(a, s)| tried(a, s, Tried::SignedIn)),
            (attempt.clone(), step.clone()).prop_map(|(a, s)| tried(a, s, REFUSED)),
            (attempt.clone(), step.clone())
                .prop_map(|(attempt, step)| SshEvent::SignatureWanted { attempt, step }),
            (attempt.clone(), step).prop_map(|(a, s)| asked(a, s)),
            attempt.prop_map(|attempt| SshEvent::Lost {
                attempt,
                why: Lost::Reset
            }),
            (0u8..4).prop_map(|id| bell(TerminalId(id))),
            (0u8..4).prop_map(|id| closed(TerminalId(id))),
            (0u8..4).prop_map(|id| SshEvent::TerminalOpened {
                terminal: TerminalId(id)
            }),
        ]
    }

    #[derive(Debug, Clone)]
    enum Message {
        Sent(SshCommand),
        Came(SshEvent),
    }

    proptest! {
        /// Whatever the order: a signature is wanted, questions are heard and a sign-in is over only for a
        /// step that was sent after the keys were agreed on, and those only after the key was accepted.
        #[test]
        fn no_order_of_messages_gets_around_the_host_key(
            messages in proptest::collection::vec(
                prop_oneof![
                    commands().prop_map(Message::Sent),
                    events().prop_map(Message::Came),
                ],
                0..200,
            )
        ) {
            let mut peer = Peer::default();
            let mut newest = None;
            let (mut shown, mut accepted, mut secured) = (false, false, false);
            let mut running = None;
            for message in messages {
                match message {
                    Message::Sent(command) => {
                        peer.sent(&command);
                        match command {
                            SshCommand::Connect(connect) => {
                                newest = Some(connect.attempt);
                                (shown, accepted, secured) = (false, false, false);
                                running = None;
                            }
                            SshCommand::HostKey { attempt, accepted: true }
                                if newest == Some(attempt) && shown =>
                            {
                                accepted = true;
                            }
                            SshCommand::SignIn { attempt, step, .. }
                                if newest == Some(attempt) && secured =>
                            {
                                running = Some(step);
                            }
                            _ => {}
                        }
                    }
                    Message::Came(event) => {
                        // Ends here, as the session does.
                        let Ok(event) = peer.came(event, Instant::now()) else {
                            return Ok(());
                        };
                        match event {
                            Some(SshEvent::HostKey { attempt, .. }) => {
                                prop_assert_eq!(newest, Some(attempt));
                                shown = true;
                            }
                            Some(SshEvent::Secured { .. }) => {
                                prop_assert!(accepted);
                                secured = true;
                            }
                            Some(SshEvent::Tried { attempt, step, .. }) => {
                                prop_assert!(secured);
                                prop_assert_eq!(newest, Some(attempt));
                                prop_assert_eq!(running.take(), Some(step));
                            }
                            Some(
                                SshEvent::SignatureWanted { step, .. }
                                | SshEvent::Asked { step, .. },
                            ) => prop_assert_eq!(running, Some(step)),
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}
