//! What the main process tells the worker.

use std::fmt;

use asya_connect_ipc::{BoundedString, BoundedVec, Carries, ProtocolBytes, SocketId};
use asya_connect_terminal_wire::{Palette, TerminalCommand, TerminalSize};
use serde::{Deserialize, Serialize};

use crate::agent::AgentAnswer;
use crate::codec::{self, Check, require};
use crate::error::WireError;
use crate::files::FileCommand;
use crate::types::{
    Algorithm, Attempt, KeyBlob, MAX_PROMPTS, SignatureBlob, Step, TerminalId, TunnelKey,
    check_algorithm, check_blob, check_host,
};

/// The most algorithms for host keys in a [`Connect`], plain ones and certificates each.
pub const MAX_HOST_KEY_ALGORITHMS: usize = 32;

/// The most variables for a terminal's environment.
pub const MAX_ENVIRONMENT: usize = 16;

/// A message to the worker that runs an SSH session. New variants come last.
///
/// `Debug` gives the name and the numbers, never what the user typed, a name or a key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SshCommand {
    /// Run SSH on the connection that was given just before. Whom to sign in as comes only after the
    /// host key was accepted.
    Connect(Connect),
    /// The answer to [`SshEvent::HostKey`](crate::SshEvent::HostKey).
    HostKey {
        /// The attempt.
        attempt: Attempt,
        /// The key is this server's.
        accepted: bool,
    },
    /// Try one way to sign in. [`Method::Password`] carries the password.
    SignIn {
        /// The attempt.
        attempt: Attempt,
        /// Names this try.
        step: Step,
        /// The user; the same one for a whole attempt.
        user: BoundedString<256>,
        /// The way.
        method: Method,
    },
    /// The answer to [`SshEvent::SignatureWanted`](crate::SshEvent::SignatureWanted).
    Signed {
        /// The attempt.
        attempt: Attempt,
        /// The try.
        step: Step,
        /// The signature; `None` if there is none to be had.
        signature: Option<SignatureBlob>,
    },
    /// The answers to [`SshEvent::Asked`](crate::SshEvent::Asked), all in one secret beside it, one
    /// after the other. Nothing is beside it when all are empty: a round without questions, or Enter
    /// at one that only waits.
    Answers {
        /// The attempt.
        attempt: Attempt,
        /// The try.
        step: Step,
        /// How long each answer is, in the order of the questions.
        lengths: BoundedVec<u16, MAX_PROMPTS>,
    },
    /// Which RSA signatures the server takes; answered by
    /// [`SshEvent::RsaHash`](crate::SshEvent::RsaHash). Asked before the first RSA key only, as it can
    /// take a second.
    AskRsaHash {
        /// The attempt.
        attempt: Attempt,
    },
    /// Have the server prove that it holds a key it announced. One at a time, so that it fits.
    ProveHostKey {
        /// The key.
        key: KeyBlob,
    },
    /// Send a keep-alive now. If nothing at all came after `seconds`, the connection is
    /// [`Lost::Silent`](crate::Lost::Silent). For after the computer slept.
    Probe {
        /// How long to wait, at least 1.
        seconds: u8,
    },
    /// End the connection.
    Disconnect,

    /// Open a terminal.
    OpenTerminal {
        /// Its number.
        terminal: TerminalId,
        /// What it is like.
        options: TerminalOptions,
    },
    /// Input, size, search and the like for a terminal.
    Terminal {
        /// The terminal.
        terminal: TerminalId,
        /// What.
        command: TerminalCommand,
    },
    /// Write everything the terminal still has into the file beside it.
    SaveOutput {
        /// The terminal.
        terminal: TerminalId,
    },
    /// Close a terminal.
    CloseTerminal {
        /// The terminal.
        terminal: TerminalId,
    },

    /// Have the server connect to the next hop (`direct-tcpip`), and copy between that and `stream`.
    OpenWay {
        /// The connection that was given for it.
        stream: SocketId,
        /// The next hop, as the server is to look it up.
        host: BoundedString<255>,
        /// Its port.
        port: u16,
    },
    /// A program connected to a listener of ours.
    TunnelConnection {
        /// The tunnel.
        tunnel: TunnelKey,
        /// The program's connection.
        stream: SocketId,
        /// The program's address.
        from: BoundedString<64>,
        /// The program's port.
        from_port: u16,
        /// Where it goes.
        to: TunnelTo,
    },
    /// Have the server listen for a tunnel.
    OpenRemote {
        /// The tunnel.
        tunnel: TunnelKey,
        /// The server's address to listen on.
        host: BoundedString<255>,
        /// The port.
        port: u16,
    },
    /// Have the server listen no more.
    CloseRemote {
        /// The tunnel.
        tunnel: TunnelKey,
    },
    /// The answer to [`SshEvent::Wants`](crate::SshEvent::Wants).
    Given {
        /// The request.
        request: u32,
        /// The connection; `None` if it is not allowed, or there is nobody there.
        stream: Option<SocketId>,
    },
    /// The answer to [`SshEvent::AgentAsked`](crate::SshEvent::AgentAsked).
    AgentAnswer {
        /// The request.
        request: u32,
        /// The answer.
        answer: AgentAnswer,
    },

    /// The server's files.
    Files(FileCommand),
}

/// How to speak with the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connect {
    /// Names this connection.
    pub attempt: Attempt,
    /// The connection it runs on.
    pub stream: SocketId,
    /// Which kinds of plain host key to take, the one that is wanted most first.
    pub host_keys: BoundedVec<Algorithm, MAX_HOST_KEY_ALGORITHMS>,
    /// The same for certificates; empty without an authority for this host.
    pub certificates: BoundedVec<Algorithm, MAX_HOST_KEY_ALGORITHMS>,
    /// How to see that the server is still there.
    pub keep_alive: Option<KeepAlive>,
    /// How long everything up to the agreed keys may take, at least 1.
    pub handshake_seconds: u16,
}

/// How to see that the server is still there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeepAlive {
    /// After how long without a byte to ask, at least 1.
    pub every_seconds: u16,
    /// After how many questions without an answer the connection is lost, at least 1.
    pub missed: u8,
}

/// A way to sign in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Method {
    /// None, which tells the ways the server takes.
    None,
    /// A key. The worker asks the server whether it takes it, and wants a signature only then.
    PublicKey {
        /// The name of the signature's algorithm.
        algorithm: Algorithm,
        /// The public key, or the certificate where it is one.
        key: KeyBlob,
    },
    /// The password beside the message. There is no empty one: where nothing was typed or saved, this
    /// way is not tried (docs/SSH.md section 5.5).
    Password,
    /// The server asks.
    KeyboardInteractive,
}

/// What a terminal is like.
///
/// `Debug` shows its size and nothing of the command, the environment or the cookie.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalOptions {
    /// Its size.
    pub size: TerminalSize,
    /// How many lines stay after they left the screen; the terminal keeps it within its own limit.
    pub scrollback_lines: u32,
    /// Its colours.
    pub palette: Palette,
    /// What the server is told it is (`TERM`).
    pub terminal_type: BoundedString<64>,
    /// Variables for the server. Only from the user's `~/.ssh/config`.
    pub environment: BoundedVec<Variable, MAX_ENVIRONMENT>,
    /// A command in place of the shell. Only from the user's `~/.ssh/config`.
    pub command: Option<BoundedString<4096>>,
    /// The server may ask the user's agent.
    pub forward_agent: bool,
    /// Programs on the server may open windows here. This is the made-up cookie they show; the real
    /// one never leaves the main process.
    pub forward_x11: Option<[u8; 16]>,
}

/// A variable of the environment.
///
/// `Debug` shows its name and not its value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Variable {
    /// Its name.
    pub name: BoundedString<64>,
    /// Its value.
    pub value: BoundedString<1024>,
}

/// Where a program's connection to a tunnel goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelTo {
    /// Always to the same place.
    Fixed {
        /// The host, as the server is to look it up.
        host: BoundedString<255>,
        /// The port.
        port: u16,
    },
    /// Where the program says (SOCKS).
    Socks,
}

/// What must travel beside a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Companion {
    /// Nothing.
    Nothing,
    /// A secret of at least one byte. That there is none is a mistake, never an empty secret: the
    /// message itself does not say that the user typed nothing.
    Secret,
    /// A secret of exactly this many bytes. Nothing in its place if that is 0: the message says so
    /// itself.
    SecretOf(u32),
    /// An open file.
    File,
}

impl Companion {
    /// Whether `carries` is that.
    pub fn is(self, carries: Carries) -> bool {
        match self {
            Companion::Nothing | Companion::SecretOf(0) => carries == Carries::Nothing,
            Companion::Secret => matches!(carries, Carries::Secret { len: 1.. }),
            Companion::SecretOf(len) => carries == Carries::Secret { len },
            Companion::File => carries == Carries::File,
        }
    }
}

impl SshCommand {
    /// Encodes the message for [`send_protocol`](asya_connect_ipc::AsyncMainEndpoint::send_protocol).
    ///
    /// # Errors
    ///
    /// [`WireError::Value`] for what the other side would refuse; [`WireError::TooLarge`];
    /// [`WireError::Encode`].
    pub fn encode(&self) -> Result<ProtocolBytes, WireError> {
        codec::encode(self)
    }

    /// Decodes a whole message. What came beside it is checked with
    /// [`check_companion`](Self::check_companion).
    ///
    /// # Errors
    ///
    /// Every other kind of [`WireError`]: none of them is recovered from.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        codec::decode(bytes)
    }

    /// What must travel beside it.
    pub fn companion(&self) -> Companion {
        match self {
            SshCommand::SignIn {
                method: Method::Password,
                ..
            } => Companion::Secret,
            // At most MAX_PROMPTS of at most 65,535, so the sum fits.
            SshCommand::Answers { lengths, .. } => {
                Companion::SecretOf(lengths.iter().map(|len| u32::from(*len)).sum())
            }
            SshCommand::SaveOutput { .. }
            | SshCommand::Files(FileCommand::Get { .. } | FileCommand::Put { .. }) => {
                Companion::File
            }
            SshCommand::Connect(_)
            | SshCommand::HostKey { .. }
            | SshCommand::SignIn { .. }
            | SshCommand::Signed { .. }
            | SshCommand::AskRsaHash { .. }
            | SshCommand::ProveHostKey { .. }
            | SshCommand::Probe { .. }
            | SshCommand::Disconnect
            | SshCommand::OpenTerminal { .. }
            | SshCommand::Terminal { .. }
            | SshCommand::CloseTerminal { .. }
            | SshCommand::OpenWay { .. }
            | SshCommand::TunnelConnection { .. }
            | SshCommand::OpenRemote { .. }
            | SshCommand::CloseRemote { .. }
            | SshCommand::Given { .. }
            | SshCommand::AgentAnswer { .. }
            | SshCommand::Files(_) => Companion::Nothing,
        }
    }

    /// Checks that what travels beside it is what belongs to it: before it is sent, and once more where
    /// it arrived ([`ReceivedExtra::carries`](asya_connect_ipc::ReceivedExtra::carries)).
    ///
    /// # Errors
    ///
    /// [`WireError::Companion`].
    pub fn check_companion(&self, carries: Carries) -> Result<(), WireError> {
        if self.companion().is(carries) {
            Ok(())
        } else {
            Err(WireError::Companion {
                message: self.name(),
            })
        }
    }

    /// The variant's name, for errors and logs.
    pub fn name(&self) -> &'static str {
        match self {
            SshCommand::Connect(_) => "Connect",
            SshCommand::HostKey { .. } => "HostKey",
            SshCommand::SignIn { .. } => "SignIn",
            SshCommand::Signed { .. } => "Signed",
            SshCommand::Answers { .. } => "Answers",
            SshCommand::AskRsaHash { .. } => "AskRsaHash",
            SshCommand::ProveHostKey { .. } => "ProveHostKey",
            SshCommand::Probe { .. } => "Probe",
            SshCommand::Disconnect => "Disconnect",
            SshCommand::OpenTerminal { .. } => "OpenTerminal",
            SshCommand::Terminal { .. } => "Terminal",
            SshCommand::SaveOutput { .. } => "SaveOutput",
            SshCommand::CloseTerminal { .. } => "CloseTerminal",
            SshCommand::OpenWay { .. } => "OpenWay",
            SshCommand::TunnelConnection { .. } => "TunnelConnection",
            SshCommand::OpenRemote { .. } => "OpenRemote",
            SshCommand::CloseRemote { .. } => "CloseRemote",
            SshCommand::Given { .. } => "Given",
            SshCommand::AgentAnswer { .. } => "AgentAnswer",
            SshCommand::Files(_) => "Files",
        }
    }
}

impl fmt::Debug for SshCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct(self.name());
        match self {
            SshCommand::Connect(connect) => {
                shown.field("attempt", &connect.attempt);
                shown.field("stream", &connect.stream.0);
            }
            SshCommand::HostKey { attempt, accepted } => {
                shown.field("attempt", attempt).field("accepted", accepted);
            }
            SshCommand::SignIn { attempt, step, .. }
            | SshCommand::Signed { attempt, step, .. }
            | SshCommand::Answers { attempt, step, .. } => {
                shown.field("attempt", attempt).field("step", step);
            }
            SshCommand::AskRsaHash { attempt } => {
                shown.field("attempt", attempt);
            }
            SshCommand::Probe { seconds } => {
                shown.field("seconds", seconds);
            }
            SshCommand::OpenTerminal { terminal, .. }
            | SshCommand::Terminal { terminal, .. }
            | SshCommand::SaveOutput { terminal }
            | SshCommand::CloseTerminal { terminal } => {
                shown.field("terminal", &terminal.0);
            }
            SshCommand::OpenWay { stream, .. } => {
                shown.field("stream", &stream.0);
            }
            SshCommand::TunnelConnection { tunnel, stream, .. } => {
                shown.field("tunnel", &tunnel.0).field("stream", &stream.0);
            }
            SshCommand::OpenRemote { tunnel, .. } | SshCommand::CloseRemote { tunnel } => {
                shown.field("tunnel", &tunnel.0);
            }
            SshCommand::Given { request, .. } | SshCommand::AgentAnswer { request, .. } => {
                shown.field("request", request);
            }
            SshCommand::Files(command) => {
                shown.field("what", &command.name());
                shown.field("job", &command.job().map(|job| job.0));
            }
            SshCommand::ProveHostKey { .. } | SshCommand::Disconnect => {}
        }
        shown.finish_non_exhaustive()
    }
}

impl fmt::Debug for TerminalOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalOptions")
            .field("size", &self.size)
            .field("scrollback_lines", &self.scrollback_lines)
            .field("forward_agent", &self.forward_agent)
            .field("forward_x11", &self.forward_x11.is_some())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Variable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Variable")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Check for SshCommand {
    fn check(&self) -> Result<(), WireError> {
        match self {
            SshCommand::Connect(connect) => connect.check(),
            SshCommand::SignIn {
                method: Method::PublicKey { algorithm, key },
                ..
            } => {
                check_algorithm(algorithm)?;
                check_blob(key)
            }
            SshCommand::Signed { signature, .. } => signature.as_ref().map_or(Ok(()), check_blob),
            SshCommand::ProveHostKey { key } => check_blob(key),
            SshCommand::AgentAnswer { answer, .. } => answer.check(),
            SshCommand::Probe { seconds } => require(*seconds > 0, "a wait of no time"),
            SshCommand::OpenTerminal { terminal, options } => {
                terminal.check()?;
                options.check()
            }
            SshCommand::Terminal { terminal, .. }
            | SshCommand::SaveOutput { terminal }
            | SshCommand::CloseTerminal { terminal } => terminal.check(),
            SshCommand::OpenWay { host, .. } => check_host(host),
            SshCommand::TunnelConnection {
                tunnel, from, to, ..
            } => {
                tunnel.check()?;
                check_host(from)?;
                match to {
                    TunnelTo::Fixed { host, .. } => check_host(host),
                    TunnelTo::Socks => Ok(()),
                }
            }
            // An empty address is one of the protocol's own: all there are (RFC 4254 section 7.1).
            SshCommand::OpenRemote { tunnel, host, .. } => {
                tunnel.check()?;
                require(!host.contains('\0'), "an address that holds a NUL")
            }
            SshCommand::CloseRemote { tunnel } => tunnel.check(),
            SshCommand::Files(command) => command.check(),
            SshCommand::HostKey { .. }
            | SshCommand::SignIn { .. }
            | SshCommand::Answers { .. }
            | SshCommand::AskRsaHash { .. }
            | SshCommand::Disconnect
            | SshCommand::Given { .. } => Ok(()),
        }
    }
}

impl Connect {
    fn check(&self) -> Result<(), WireError> {
        let mut names = self.host_keys.iter().chain(self.certificates.iter());
        names.try_for_each(check_algorithm)?;
        require(self.handshake_seconds > 0, "a handshake of no time")?;
        let keeps = |keep: KeepAlive| keep.every_seconds > 0 && keep.missed > 0;
        require(self.keep_alive.is_none_or(keeps), "a keep-alive of 0")
    }
}

impl TerminalOptions {
    fn check(&self) -> Result<(), WireError> {
        require(
            !self.terminal_type.is_empty() && !self.terminal_type.contains('\0'),
            "a terminal's type that is empty or holds a NUL",
        )?;
        let fits = |variable: &Variable| {
            !variable.name.is_empty()
                && !variable.name.contains(['=', '\0'])
                && !variable.value.contains('\0')
        };
        require(
            self.environment.iter().all(fits),
            "a variable that no environment can hold",
        )?;
        let command = self.command.as_ref();
        require(
            command.is_none_or(|command| !command.is_empty() && !command.contains('\0')),
            "a command that is empty or holds a NUL",
        )
    }
}
