//! What the worker says. All of it may be written by a worker that a server has taken over.

use std::fmt;

use asya_connect_ipc::{BoundedBytes, BoundedVec, ProtocolBytes, SocketId};
use asya_connect_terminal_wire::TerminalOutput;
use serde::{Deserialize, Serialize};

use crate::agent::AgentAsk;
use crate::codec::{self, Check, require};
use crate::error::WireError;
use crate::files::{FileEvent, FileFailure};
use crate::text::Plain;
use crate::types::{
    Algorithm, Attempt, KeyBlob, MAX_PROMPTS, SESSION_ID, SignatureBlob, Step, TerminalId,
    TunnelKey, check_algorithm, check_blob,
};

/// The most keys that can still come after the first one of [`SshEvent::HostKeysOffered`]: a server
/// may announce 16.
pub const MAX_KEYS_LEFT: u8 = 15;

/// A message from the worker that runs an SSH session. New variants come last.
///
/// `Debug` gives the name and the numbers, never what a server wrote.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SshEvent {
    /// The server's first line, for the log.
    Server {
        /// The attempt.
        attempt: Attempt,
        /// The line.
        version: Plain<255>,
    },
    /// The server's host key or certificate. Nothing of a sign-in goes to the server before it was
    /// accepted.
    HostKey {
        /// The attempt.
        attempt: Attempt,
        /// The key or certificate as it came.
        presented: KeyBlob,
    },
    /// The keys are agreed on.
    Secured {
        /// The attempt.
        attempt: Attempt,
        /// With which algorithms.
        algorithms: Agreed,
        /// What proves that this session is the host key's.
        binding: Binding,
    },
    /// A text the server wants shown before the sign-in. At most four; later ones are dropped.
    Banner {
        /// The attempt.
        attempt: Attempt,
        /// The text.
        text: Plain<8192>,
    },
    /// What became of a try to sign in.
    Tried {
        /// The attempt.
        attempt: Attempt,
        /// The try.
        step: Step,
        /// What became of it.
        outcome: Tried,
    },
    /// The server takes the key of this try.
    SignatureWanted {
        /// The attempt.
        attempt: Attempt,
        /// The try.
        step: Step,
    },
    /// The server asks.
    Asked {
        /// The attempt.
        attempt: Attempt,
        /// The try.
        step: Step,
        /// What.
        questions: Questions,
    },
    /// The answer to [`SshCommand::AskRsaHash`](crate::SshCommand::AskRsaHash), from the server's
    /// `server-sig-algs` (RFC 8308 section 3.1).
    RsaHash {
        /// The attempt.
        attempt: Attempt,
        /// The best one it takes.
        best: RsaBest,
    },
    /// A key the server announced after the sign-in. One each.
    HostKeysOffered {
        /// How many come after it, at most [`MAX_KEYS_LEFT`].
        keys_left: u8,
        /// The key.
        key: KeyBlob,
    },
    /// The answer to [`SshCommand::ProveHostKey`](crate::SshCommand::ProveHostKey).
    HostKeyProof {
        /// The key.
        key: KeyBlob,
        /// What the server signed with it; `None` if it refused.
        signature: Option<SignatureBlob>,
    },
    /// Nothing came from the server for this long; 0 when something came again.
    Quiet {
        /// How long.
        seconds: u16,
    },
    /// The connection is over. The worker lives on, with its terminals.
    Lost {
        /// The attempt.
        attempt: Attempt,
        /// Why.
        why: Lost,
    },

    /// A terminal is open.
    TerminalOpened {
        /// The terminal.
        terminal: TerminalId,
    },
    /// A terminal could not be opened.
    TerminalFailed {
        /// The terminal.
        terminal: TerminalId,
        /// Why.
        why: ChannelRefused,
    },
    /// What a terminal shows.
    Terminal {
        /// The terminal.
        terminal: TerminalId,
        /// What.
        output: TerminalOutput,
    },
    /// The answer to [`SshCommand::SaveOutput`](crate::SshCommand::SaveOutput).
    OutputSaved {
        /// The terminal.
        terminal: TerminalId,
        /// How many bytes were written, or why not.
        result: Result<u64, FileFailure>,
    },
    /// The program in a terminal ended.
    TerminalClosed {
        /// The terminal.
        terminal: TerminalId,
        /// How.
        exit: Exit,
    },

    /// The server connected to the next hop.
    WayOpen {
        /// The connection that was given for it.
        stream: SocketId,
    },
    /// The server did not connect to the next hop.
    WayFailed {
        /// The connection that was given for it.
        stream: SocketId,
        /// Why.
        why: ChannelRefused,
    },
    /// The server refused one connection of a tunnel. At most one a second for each tunnel.
    TunnelFailed {
        /// The tunnel.
        tunnel: TunnelKey,
        /// Why.
        why: ChannelRefused,
    },
    /// Whether the server listens for a tunnel.
    Remote {
        /// The tunnel.
        tunnel: TunnelKey,
        /// It does.
        open: bool,
    },
    /// What goes through a tunnel, when it changed, once a second at most.
    Traffic {
        /// The tunnel.
        tunnel: TunnelKey,
        /// Its connections now.
        connections: u16,
        /// All bytes until now, both ways.
        bytes: u64,
    },
    /// The worker needs a connection to something on this side.
    Wants {
        /// Names the request.
        request: u32,
        /// To what. Never a name or an address: those are the main process's own.
        what: Wanted,
    },
    /// The server asks the user's agent.
    AgentAsked {
        /// Names the request.
        request: u32,
        /// The server's channel to the agent; each has its own connection to it.
        channel: u16,
        /// What.
        ask: AgentAsk,
    },

    /// The server's files.
    Files(FileEvent),
    /// A line for the log, of what we know how to say.
    Note {
        /// Which.
        code: NoteCode,
    },
}

/// The algorithms of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agreed {
    /// The key exchange.
    pub kex: Algorithm,
    /// The host key's signature.
    pub host_key: Algorithm,
    /// The cipher.
    pub cipher: Algorithm,
    /// The code that guards each packet. Empty where the cipher does that itself, as nothing is agreed
    /// on then.
    pub mac: Algorithm,
}

/// Which RSA signatures a server takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RsaBest {
    /// The server sent no list, or one without any RSA.
    Unknown,
    /// `rsa-sha2-512`.
    Sha512,
    /// `rsa-sha2-256`, and not the one above.
    Sha256,
    /// Nothing better than `ssh-rsa`.
    Sha1Only,
}

/// The proof that a session belongs to a host key (`session-bind@openssh.com`): the key signed the
/// session's identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    /// The plain key, also where a certificate was shown.
    pub host_key: KeyBlob,
    /// The session's identifier, [`SESSION_ID`] bytes: another length is refused.
    pub session_id: BoundedBytes<64>,
    /// The signature.
    pub signature: SignatureBlob,
}

/// What became of a try to sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tried {
    /// Signed in.
    SignedIn,
    /// Not signed in (RFC 4252 section 5.1).
    Refused {
        /// This try was right, and more is needed.
        partial: bool,
        /// The ways that can go on.
        left: MethodSet,
    },
    /// The server did not answer.
    NoAnswer,
}

/// Ways to sign in, as a server names them. Decoding refuses bits that stand for nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct MethodSet(u8);

impl MethodSet {
    /// None at all.
    pub const EMPTY: Self = Self(0);
    /// `publickey`.
    pub const PUBLIC_KEY: Self = Self(1);
    /// `password`.
    pub const PASSWORD: Self = Self(1 << 1);
    /// `keyboard-interactive`.
    pub const KEYBOARD_INTERACTIVE: Self = Self(1 << 2);
    /// `hostbased`, which we never use.
    pub const HOST_BASED: Self = Self(1 << 3);
    /// `gssapi-with-mic`, which we do not have.
    pub const GSSAPI: Self = Self(1 << 4);
    /// A name we do not know. Which, is not said.
    pub const OTHER: Self = Self(1 << 5);

    const ALL: u8 = (1 << 6) - 1;

    /// The way with this name on the wire.
    pub fn named(name: &str) -> Self {
        match name {
            "publickey" => Self::PUBLIC_KEY,
            "password" => Self::PASSWORD,
            "keyboard-interactive" => Self::KEYBOARD_INTERACTIVE,
            "hostbased" => Self::HOST_BASED,
            "gssapi-with-mic" => Self::GSSAPI,
            _ => Self::OTHER,
        }
    }

    /// These and those.
    #[must_use]
    pub const fn with(self, others: Self) -> Self {
        Self(self.0 | others.0)
    }

    /// Whether all of `others` are among them.
    pub const fn contains(self, others: Self) -> bool {
        self.0 & others.0 == others.0
    }

    /// Whether there is none.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl FromIterator<MethodSet> for MethodSet {
    fn from_iter<I: IntoIterator<Item = MethodSet>>(sets: I) -> Self {
        sets.into_iter().fold(Self::EMPTY, Self::with)
    }
}

impl TryFrom<u8> for MethodSet {
    type Error = &'static str;

    fn try_from(bits: u8) -> Result<Self, &'static str> {
        if bits & !Self::ALL == 0 {
            Ok(Self(bits))
        } else {
            Err("a way to sign in that there is not")
        }
    }
}

impl From<MethodSet> for u8 {
    fn from(set: MethodSet) -> u8 {
        set.0
    }
}

/// What a server asks (`keyboard-interactive`, RFC 4256). The words are the server's: they are shown as
/// such, and never as ours.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Questions {
    /// A heading.
    pub name: Plain<256>,
    /// A text above the questions.
    pub text: Plain<4096>,
    /// The questions; there can be none.
    pub prompts: BoundedVec<Prompt, MAX_PROMPTS>,
    /// The server had more questions, or longer texts, than fit here.
    pub more: bool,
}

/// One question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    /// Its words.
    pub text: Plain<512>,
    /// The answer may be seen while it is typed.
    pub shown: bool,
}

/// Why a connection is over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lost {
    /// The server closed it without a word.
    Closed,
    /// It was reset.
    Reset,
    /// The network gave it up.
    TimedOut,
    /// The server answered no keep-alive.
    Silent,
    /// It never came to be.
    Handshake(HandshakeProblem),
    /// The server said that it ends it.
    ByServer {
        /// Its number (RFC 4253 section 11.1).
        code: u32,
        /// Its words.
        text: Plain<512>,
    },
    /// What the server sent is not allowed by the protocol.
    Protocol,
}

/// Why no keys were agreed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HandshakeProblem {
    /// What answered does not speak SSH.
    NotSsh,
    /// There is nothing both sides take.
    NoCommonAlgorithm(AlgorithmKind),
    /// It took too long.
    TooSlow,
    /// The main process did not accept the host key.
    HostKeyRefused,
    /// The host key did not sign this exchange.
    BadSignature,
}

/// What both sides must agree on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlgorithmKind {
    /// The key exchange.
    KeyExchange,
    /// The host key.
    HostKey,
    /// The cipher.
    Cipher,
    /// The code that guards each packet.
    Mac,
    /// Compression.
    Compression,
}

/// Why a server did not open a channel (RFC 4254 section 5.1), or we did not wait for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChannelRefused {
    /// It does not allow it.
    Prohibited,
    /// It could not connect.
    ConnectFailed,
    /// It does not know this kind.
    UnknownType,
    /// It has not enough of something.
    Shortage,
    /// It did not answer in time.
    TooSlow,
    /// There is no connection to the server.
    NoConnection,
    /// Another reason.
    Other,
}

/// How a program on the server ended.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Exit {
    /// By itself, with this status.
    Status(u32),
    /// By this signal.
    Signal(Plain<32>),
    /// The server did not say.
    Unknown,
}

/// What a worker needs a connection to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Wanted {
    /// What the user set for a tunnel the server listens for.
    RemoteTarget {
        /// The tunnel.
        tunnel: TunnelKey,
    },
    /// The user's X server. The three are how the program on the server began, as the answer must be
    /// in the same order of bytes.
    Display {
        /// The most significant byte comes first.
        big_endian: bool,
        /// The version of the X protocol.
        major: u16,
        /// Its second part.
        minor: u16,
    },
}

/// What the log can say of a session beyond its events. A number, never a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NoteCode {
    /// The key exchange does not hold against a quantum computer.
    NoPostQuantum,
    /// The stricter key exchange of OpenSSH is in use.
    StrictKex,
    /// The keys were exchanged anew.
    KeysExchangedAnew,
    /// A keep-alive was sent.
    KeepAliveSent,
    /// A keep-alive was answered.
    KeepAliveAnswered,
    /// A banner too many was dropped.
    BannerDropped,
    /// The server gave no terminal.
    PtyRefused,
    /// The server did not take a variable.
    EnvironmentRefused,
    /// The server started no shell.
    ShellRefused,
    /// The server did not take the agent.
    AgentRefused,
    /// The server did not take the X display.
    X11Refused,
    /// The server wanted a channel it may not have.
    ChannelRefusedByUs(ChannelKind),
    /// The server sent a connection for a tunnel that there is not.
    ForwardWithoutTunnel,
    /// The version of the file service.
    SftpVersion(u32),
    /// Some links were not looked at.
    LinksNotRead,
    /// A folder has more entries than are listed.
    ListingCut,
    /// A message was longer than is allowed.
    MessageTooLong,
    /// The server sent more than it was given room for.
    WindowsFull,
}

/// The kinds of channel a server can want to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChannelKind {
    /// `session`, which only a client opens.
    Session,
    /// `direct-tcpip`, which only a client opens.
    DirectTcpIp,
    /// `forwarded-tcpip`.
    ForwardedTcpIp,
    /// `x11`.
    X11,
    /// `auth-agent@openssh.com`.
    Agent,
    /// A name we do not know.
    Other,
}

impl SshEvent {
    /// Encodes the message for [`protocol`](asya_connect_ipc::AsyncWorkerEndpoint::protocol).
    ///
    /// # Errors
    ///
    /// [`WireError::Value`] for what the other side would refuse; [`WireError::TooLarge`];
    /// [`WireError::Encode`].
    pub fn encode(&self) -> Result<ProtocolBytes, WireError> {
        codec::encode(self)
    }

    /// Decodes a whole message.
    ///
    /// # Errors
    ///
    /// Every kind of [`WireError`] but [`WireError::Companion`]: the worker broke the protocol, and its
    /// session ends.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        codec::decode(bytes)
    }

    /// The variant's name, for errors and logs.
    pub fn name(&self) -> &'static str {
        match self {
            SshEvent::Server { .. } => "Server",
            SshEvent::HostKey { .. } => "HostKey",
            SshEvent::Secured { .. } => "Secured",
            SshEvent::Banner { .. } => "Banner",
            SshEvent::Tried { .. } => "Tried",
            SshEvent::SignatureWanted { .. } => "SignatureWanted",
            SshEvent::Asked { .. } => "Asked",
            SshEvent::RsaHash { .. } => "RsaHash",
            SshEvent::HostKeysOffered { .. } => "HostKeysOffered",
            SshEvent::HostKeyProof { .. } => "HostKeyProof",
            SshEvent::Quiet { .. } => "Quiet",
            SshEvent::Lost { .. } => "Lost",
            SshEvent::TerminalOpened { .. } => "TerminalOpened",
            SshEvent::TerminalFailed { .. } => "TerminalFailed",
            SshEvent::Terminal { .. } => "Terminal",
            SshEvent::OutputSaved { .. } => "OutputSaved",
            SshEvent::TerminalClosed { .. } => "TerminalClosed",
            SshEvent::WayOpen { .. } => "WayOpen",
            SshEvent::WayFailed { .. } => "WayFailed",
            SshEvent::TunnelFailed { .. } => "TunnelFailed",
            SshEvent::Remote { .. } => "Remote",
            SshEvent::Traffic { .. } => "Traffic",
            SshEvent::Wants { .. } => "Wants",
            SshEvent::AgentAsked { .. } => "AgentAsked",
            SshEvent::Files(_) => "Files",
            SshEvent::Note { .. } => "Note",
        }
    }

    /// The attempt it belongs to, for those that do: one of an older attempt is dropped.
    pub fn attempt(&self) -> Option<Attempt> {
        match self {
            SshEvent::Server { attempt, .. }
            | SshEvent::HostKey { attempt, .. }
            | SshEvent::Secured { attempt, .. }
            | SshEvent::Banner { attempt, .. }
            | SshEvent::Tried { attempt, .. }
            | SshEvent::SignatureWanted { attempt, .. }
            | SshEvent::Asked { attempt, .. }
            | SshEvent::RsaHash { attempt, .. }
            | SshEvent::Lost { attempt, .. } => Some(*attempt),
            SshEvent::HostKeysOffered { .. }
            | SshEvent::HostKeyProof { .. }
            | SshEvent::Quiet { .. }
            | SshEvent::TerminalOpened { .. }
            | SshEvent::TerminalFailed { .. }
            | SshEvent::Terminal { .. }
            | SshEvent::OutputSaved { .. }
            | SshEvent::TerminalClosed { .. }
            | SshEvent::WayOpen { .. }
            | SshEvent::WayFailed { .. }
            | SshEvent::TunnelFailed { .. }
            | SshEvent::Remote { .. }
            | SshEvent::Traffic { .. }
            | SshEvent::Wants { .. }
            | SshEvent::AgentAsked { .. }
            | SshEvent::Files(_)
            | SshEvent::Note { .. } => None,
        }
    }
}

impl fmt::Debug for SshEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct(self.name());
        if let Some(attempt) = self.attempt() {
            shown.field("attempt", &attempt);
        }
        match self {
            SshEvent::Tried { step, outcome, .. } => {
                shown.field("step", step).field("outcome", outcome);
            }
            SshEvent::SignatureWanted { step, .. } | SshEvent::Asked { step, .. } => {
                shown.field("step", step);
            }
            SshEvent::RsaHash { best, .. } => {
                shown.field("best", best);
            }
            SshEvent::HostKeysOffered { keys_left, .. } => {
                shown.field("keys_left", keys_left);
            }
            SshEvent::Quiet { seconds } => {
                shown.field("seconds", seconds);
            }
            // Its text says only how long it is.
            SshEvent::Lost { why, .. } => {
                shown.field("why", why);
            }
            SshEvent::TerminalOpened { terminal }
            | SshEvent::Terminal { terminal, .. }
            | SshEvent::OutputSaved { terminal, .. }
            | SshEvent::TerminalClosed { terminal, .. } => {
                shown.field("terminal", &terminal.0);
            }
            SshEvent::TerminalFailed { terminal, why } => {
                shown.field("terminal", &terminal.0).field("why", why);
            }
            SshEvent::WayOpen { stream } => {
                shown.field("stream", &stream.0);
            }
            SshEvent::WayFailed { stream, why } => {
                shown.field("stream", &stream.0).field("why", why);
            }
            SshEvent::TunnelFailed { tunnel, why } => {
                shown.field("tunnel", &tunnel.0).field("why", why);
            }
            SshEvent::Remote { tunnel, open } => {
                shown.field("tunnel", &tunnel.0).field("open", open);
            }
            SshEvent::Traffic { tunnel, .. } => {
                shown.field("tunnel", &tunnel.0);
            }
            SshEvent::Wants { request, what } => {
                shown.field("request", request).field("what", what);
            }
            SshEvent::AgentAsked {
                request, channel, ..
            } => {
                shown.field("request", request).field("channel", channel);
            }
            SshEvent::Files(event) => {
                shown.field("what", &event.name());
                shown.field("job", &event.job().map(|job| job.0));
            }
            SshEvent::Note { code } => {
                shown.field("code", code);
            }
            SshEvent::Server { .. }
            | SshEvent::HostKey { .. }
            | SshEvent::Secured { .. }
            | SshEvent::Banner { .. }
            | SshEvent::HostKeyProof { .. } => {}
        }
        shown.finish_non_exhaustive()
    }
}

impl Check for SshEvent {
    fn check(&self) -> Result<(), WireError> {
        match self {
            SshEvent::Secured {
                algorithms,
                binding,
                ..
            } => {
                algorithms.check()?;
                binding.check()
            }
            SshEvent::AgentAsked { ask, .. } => ask.check(),
            SshEvent::HostKey { presented, .. } => check_blob(presented),
            SshEvent::HostKeysOffered { keys_left, key } => {
                require(*keys_left <= MAX_KEYS_LEFT, "more host keys than may come")?;
                check_blob(key)
            }
            SshEvent::HostKeyProof { key, signature } => {
                check_blob(key)?;
                signature.as_ref().map_or(Ok(()), check_blob)
            }
            SshEvent::OutputSaved { terminal, result } => {
                terminal.check()?;
                result.as_ref().map_or_else(FileFailure::check, |_| Ok(()))
            }
            SshEvent::TerminalOpened { terminal }
            | SshEvent::TerminalFailed { terminal, .. }
            | SshEvent::Terminal { terminal, .. }
            | SshEvent::TerminalClosed { terminal, .. } => terminal.check(),
            SshEvent::TunnelFailed { tunnel, .. }
            | SshEvent::Remote { tunnel, .. }
            | SshEvent::Traffic { tunnel, .. }
            | SshEvent::Wants {
                what: Wanted::RemoteTarget { tunnel },
                ..
            } => tunnel.check(),
            SshEvent::Files(event) => event.check(),
            SshEvent::Server { .. }
            | SshEvent::Banner { .. }
            | SshEvent::Tried { .. }
            | SshEvent::SignatureWanted { .. }
            | SshEvent::Asked { .. }
            | SshEvent::RsaHash { .. }
            | SshEvent::Quiet { .. }
            | SshEvent::Lost { .. }
            | SshEvent::WayOpen { .. }
            | SshEvent::WayFailed { .. }
            | SshEvent::Wants { .. }
            | SshEvent::Note { .. } => Ok(()),
        }
    }
}

impl Check for Binding {
    fn check(&self) -> Result<(), WireError> {
        check_blob(&self.host_key)?;
        check_blob(&self.signature)?;
        require(
            SESSION_ID.contains(&self.session_id.len()),
            "a session's identifier of a length that none has",
        )
    }
}

impl Agreed {
    fn check(&self) -> Result<(), WireError> {
        [&self.kex, &self.host_key, &self.cipher]
            .into_iter()
            .try_for_each(check_algorithm)?;
        if self.mac.is_empty() {
            return Ok(());
        }
        check_algorithm(&self.mac)
    }
}
