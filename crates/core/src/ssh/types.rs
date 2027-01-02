//! What an SSH session tells the window and asks of it (docs/SSH.md 7.6).
//!
//! Everything is a value, never a sentence: [`words`](super::words()) makes the sentences. Text that a server
//! wrote is [`Plain`] and is shown only where the window says whose text it is. A secret is in an
//! [`Answer`] alone, whose `Debug` leaves it out.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use asya_connect_broker::{ConnectError, ProgramExit, ProxyCommandError, Target};
use asya_connect_credentials::{AgentProblem, CredentialError, KeepAs, KeyLabel, Typed};
use asya_connect_fido::{FidoError, Pin, PinPrompt, Step as TouchStep};
use asya_connect_hostkeys::{
    CertificateOutcome, KnownHostsError, PublicKey, RevokedKey, SavedKey, SkippedLine,
};
use asya_connect_model::{
    AllowedCredential, ConnectionRef, CredentialName, NotReady, Powers, PowersChange, VaultRole,
};
use asya_connect_settings::{DownloadFolder, NameClash};
use asya_connect_ssh_config::Power;
use asya_connect_ssh_wire::{
    Agreed, ChannelRefused, Exit, FileFailure, HandshakeProblem, Lost, MethodSet, Plain, Questions,
    TerminalId,
};
use asya_connect_state::StateError;
use asya_connect_terminal_wire::{Palette, SessionEvent};
use asya_connect_vault::SecretBytes;

use super::resolved::CannotResolve;
use crate::error::StartError;
use crate::session::SessionEnded;

/// Names a question of a session, for as long as the session lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct QuestionId(pub u64);

/// What a session asks. Each has [`Answer::Cancel`] as its safe answer.
///
/// `hop` is always the name of the user's own connection, never what a server says of itself.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Question {
    /// What the connection and its way do on this computer, and the credentials they send.
    Approve(ApproveAsk),
    /// The first connection to a server, or a key that does not count for another reason.
    HostKeyNew(HostKeyAsk),
    /// Another key than the saved one, which the server announced while its old key was verified.
    HostKeyAnnounced {
        /// The key.
        ask: HostKeyAsk,
        /// When it announced it.
        announced: SystemTime,
    },
    /// Another key than the saved one. The connection is stopped; only [`Answer::Replace`] with the
    /// host's name goes on, on a new connection.
    HostKeyChanged {
        /// The key that it showed.
        ask: HostKeyAsk,
        /// The keys that are saved.
        saved: Vec<SavedKey>,
    },
    /// A password.
    Password {
        /// For which connection.
        hop: String,
        /// The user it is for; `None` when that is asked for too.
        user: Option<String>,
        /// The one before was refused.
        again: bool,
        /// Whether it can be kept in the user's vault.
        can_keep: bool,
    },
    /// Questions of the server's own, in its own words.
    Server {
        /// For which connection.
        hop: String,
        /// What it asks. Shown as the server's text.
        questions: Questions,
        /// It refused the answers before.
        again: bool,
    },
    /// The passphrase of a key.
    Passphrase {
        /// For which connection.
        hop: String,
        /// Of which key.
        key: KeyLabel,
        /// The one before was wrong.
        again: bool,
    },
    /// The user's vault is to be unlocked, which the window does. [`Answer::Yes`] when it is.
    Unlock {
        /// For which connection.
        hop: String,
        /// For which credential; `None` for a passphrase that may be in it.
        name: Option<CredentialName>,
    },
    /// The name of a credential means nothing on this computer yet. [`Answer::Yes`] when it does.
    SetUp {
        /// The name.
        name: CredentialName,
    },
    /// The user is to sign in to HashiCorp Vault. [`Answer::Yes`] when they are.
    VaultSignIn {
        /// The server's address, if one is set up.
        server: Option<String>,
    },
    /// A certificate that holds only under conditions, which the server will apply.
    CertificateLimits {
        /// For which connection.
        hop: String,
        /// The conditions, by their name (`force-command`, `source-address`).
        limits: BTreeMap<String, String>,
    },
    /// What to do with the security key. It is changed by the next one, and ends by itself.
    Touch(TouchStep),
    /// The PIN of the security key.
    Pin(PinPrompt),
}

/// What [`Question::Approve`] asks about: one question for the whole way.
#[derive(Debug, Clone)]
pub struct ApproveAsk {
    /// The connection that is opened.
    pub name: String,
    /// The connections whose powers are new or changed, the outermost jump host first.
    pub connections: Vec<ConnectionAsk>,
    /// The credentials that are sent, and were not allowed for where they are sent.
    pub credentials: Vec<CredentialAsk>,
    /// What `~/.ssh/config` does on this computer, in quick connect.
    pub config: Vec<Power>,
    /// Whether it also works without what is new: [`Answer::ConnectWithout`].
    pub optional: bool,
}

/// The powers of one connection, to be approved.
#[derive(Debug, Clone)]
pub struct ConnectionAsk {
    /// Its name.
    pub name: String,
    /// It is on the way, and not the one that is opened.
    pub on_the_way: bool,
    /// What it does on this computer.
    pub powers: Powers,
    /// What is different from what was approved before.
    pub change: PowersChange,
    /// Something was approved before, or taken back.
    pub known: bool,
}

/// A credential to be allowed.
#[derive(Debug, Clone)]
pub struct CredentialAsk {
    /// The connection that sends it.
    pub hop: String,
    /// What is sent, to where, and from which place: exactly what is kept on a yes.
    pub allow: AllowedCredential,
    /// It was allowed for another server, port or place before.
    pub moved: bool,
}

/// A host key that the user looks at.
#[derive(Debug, Clone)]
pub struct HostKeyAsk {
    /// The connection whose server it is.
    pub hop: String,
    /// The connection that is opened through it.
    pub on_the_way_to: Option<String>,
    /// Host and port.
    pub target: Target,
    /// The name that its key is looked up by, where that is another.
    pub alias: Option<String>,
    /// The key.
    pub key: PublicKey,
    /// What came of the certificate it showed.
    pub certificate: Option<CertificateOutcome>,
    /// It proves itself with SHA-1 (`ssh-rsa`), which this connection accepts.
    pub older: bool,
}

/// What the user says. One that does not fit its question does nothing.
#[non_exhaustive]
pub enum Answer {
    /// Fits every question.
    Cancel,
    /// For [`Question::HostKeyAnnounced`], [`Question::CertificateLimits`], [`Question::Unlock`],
    /// [`Question::SetUp`] and [`Question::VaultSignIn`]: go on.
    Yes,
    /// All of [`Question::Approve`].
    Approve,
    /// None of what is new in [`Question::Approve`], and the connection is opened without it.
    ConnectWithout,
    /// Trust the host key, and save it.
    Trust,
    /// Trust it in this tab.
    TrustOnce,
    /// Replace the saved host key.
    Replace {
        /// The host's name as the user typed it. It is compared here.
        typed: String,
    },
    /// For [`Question::Password`].
    Password {
        /// The user, if it was asked for.
        user: Option<String>,
        /// The password. An empty one is none.
        password: SecretBytes,
        /// Keep it in the user's vault, once it turned out right.
        keep: Option<KeepAs>,
    },
    /// For [`Question::Server`]: one for each question, in order.
    Server(Vec<SecretBytes>),
    /// For [`Question::Passphrase`].
    Passphrase(Typed),
    /// For [`Question::Pin`].
    Pin(Pin),
}

impl Answer {
    /// Its name, for the log.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Cancel => "Cancel",
            Self::Yes => "Yes",
            Self::Approve => "Approve",
            Self::ConnectWithout => "ConnectWithout",
            Self::Trust => "Trust",
            Self::TrustOnce => "TrustOnce",
            Self::Replace { .. } => "Replace",
            Self::Password { .. } => "Password",
            Self::Server(_) => "Server",
            Self::Passphrase(_) => "Passphrase",
            Self::Pin(_) => "Pin",
        }
    }
}

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What changed in a session.
#[derive(Debug)]
#[non_exhaustive]
pub enum SshChange {
    /// For the connecting card.
    Step(ConnectStep),
    /// It asks something, and waits for [`super::SshSession::answer`].
    Question(QuestionId, Question),
    /// A question is over: it was answered, or nobody waits for it any more.
    QuestionGone(QuestionId),
    /// It is signed in. Again when one of the header's warnings changes.
    Connected(Identity),
    /// Something of a terminal. For [`SessionEvent::Frame`] take [`super::SshSession::frame`].
    Terminal(TerminalId, SessionEvent),
    /// There is no shell in this terminal: it was refused. What is on it stays.
    TerminalRefused(TerminalId, ChannelRefused),
    /// The shell in a terminal ended. What is on it stays until it is closed.
    TerminalEnded(TerminalId, Exit),
    /// A terminal's output was written to a file, or was not.
    OutputSaved(TerminalId, Result<u64, SaveProblem>),
    /// The connection is lost, and what happens next. Again when that changes.
    Lost(LostState),
    /// The server has not answered for so long since the user typed. `None`: it did.
    Quiet(Option<Duration>),
    /// Something the user should know and that stops nothing: a card that goes by itself.
    Notice(SshProblem),
    /// So many entries of the log were written in all.
    Log(u64),
    /// It is over. The last one.
    Ended(SshEnd),
}

/// Why a terminal's output is not in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SaveProblem {
    /// The file could not be made or finished.
    File(std::io::ErrorKind),
    /// The worker could not write it.
    Worker(FileFailure),
    /// Something else was made of the file while it was written. It was thrown away.
    Replaced,
}

/// One step of connecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectStep {
    /// Which server of the way, from 0.
    pub hop: u8,
    /// How many there are, the last one counted.
    pub hops: u8,
    /// Its connection's name.
    pub name: String,
    /// What is done.
    pub what: StepKind,
    /// How far it is.
    pub state: StepState,
}

/// What a [`ConnectStep`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StepKind {
    /// Everything before the first packet: what is allowed, the vault, a certificate.
    Resolve,
    /// The connection to the server.
    Connect,
    /// Its host key.
    HostKey,
    /// The sign-in.
    SignIn,
    /// The shell.
    Terminal,
}

/// How far a [`ConnectStep`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StepState {
    /// It runs.
    Running,
    /// It is done.
    Done,
    /// It waits for the user.
    Waiting,
    /// It failed.
    Failed,
}

/// Who is at the other end, for the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The user that was signed in.
    pub user: String,
    /// What the server calls its program: its own text.
    pub server: Plain<255>,
    /// How its host key was checked.
    pub host_key: HowChecked,
    /// How the sign-in was made.
    pub signed_in: HowSignedIn,
    /// The algorithms.
    pub algorithms: Agreed,
    /// What the header warns of for as long as it is true.
    pub warnings: Vec<HeaderWarning>,
}

/// How a host key was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HowChecked {
    /// The key.
    pub key: PublicKey,
    /// Why it is trusted.
    pub by: TrustedBecause,
}

/// Why a host key is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedBecause {
    /// It is saved in Asya Connect's own file.
    Saved,
    /// It is in another file of known hosts.
    KnownHosts,
    /// An authority that the user trusts for this server signed its certificate.
    Authority,
    /// The user trusted it just now.
    JustNow,
    /// The user trusted it in this tab.
    Once,
}

/// How a sign-in was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HowSignedIn {
    /// The server asked for nothing.
    Nothing,
    /// With a password.
    Password,
    /// With answers to the server's questions.
    Questions,
    /// With a key.
    Key(Box<KeyLabel>),
    /// With a key and its certificate.
    Certificate(Box<KeyLabel>),
}

/// What the header warns of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeaderWarning {
    /// The server let the user in and never asked for what the connection signs in with.
    SignedInWithout(Named),
    /// The server proves who it is with SHA-1.
    OlderHostKey,
    /// Programs on the server can read everything the user types.
    FullX11,
    /// A wall of the session's lock is missing, which the user allowed.
    WeakerIsolation,
}

/// What a connection signs in with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Named {
    /// A key.
    Key,
    /// A password.
    Password,
    /// A certificate.
    Certificate,
}

/// A connection that is lost.
#[derive(Debug, Clone)]
pub struct LostState {
    /// Why.
    pub why: SshProblem,
    /// Since when.
    pub since: SystemTime,
    /// How many tries there were to connect again.
    pub tries: u8,
    /// When the next one is. `None` when there is none by itself.
    pub next: Option<Instant>,
    /// A try got so far that it needs the user, and waits for [`super::SshSession::reconnect`].
    pub waits_for_user: bool,
    /// It connects again only in a new tab, as what is in this one is not to meet a server any more.
    pub new_tab: bool,
}

/// How a session ended.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SshEnd {
    /// The user closed it, or cancelled it while it connected.
    ByUser,
    /// The shell ended, and with it the last terminal.
    ShellEnded(Exit),
    /// There was no connection.
    NotConnected(SshProblem),
    /// Its process is gone.
    Stopped(SshProblem),
}

/// What went wrong, with its values. Everything that a card or a banner can say.
///
/// Errors that cannot be copied are shared, so that the same problem can be in the log and on the screen.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SshProblem {
    /// What the user opened cannot be connected to.
    Resolve(Arc<CannotResolve>),
    /// What was approved could not be looked up or kept.
    State(Arc<StateError>),
    /// The user did not allow what the connection does.
    NotApproved,
    /// The user cancelled, or a question was closed.
    Cancelled,
    /// There was no connection to the server.
    Broker(ConnectError),
    /// The two did not agree on how to speak.
    Handshake(HandshakeProblem),
    /// What answers is no SSH server.
    NotSsh,
    /// The server closed the connection before it said anything.
    ClosedAtOnce,
    /// The server has only host keys that can be forged.
    OnlyOlderHostKeys {
        /// The connection could accept them (`ssh-rsa`). Not one that is weaker still.
        can_allow: bool,
    },
    /// There are only RSA keys to sign in with, and the server takes those only with SHA-1.
    OnlyOlderRsa,
    /// The host key.
    HostKey(HostKeyProblem),
    /// Something on the way: the jump host of that name.
    Hop {
        /// Its name.
        name: String,
        /// What went wrong there.
        what: Box<SshProblem>,
    },
    /// A jump host does not let the user through.
    WayRefused {
        /// Its name.
        hop: String,
        /// Where to.
        to: Target,
        /// Why.
        why: ChannelRefused,
    },
    /// The proxy command was not started.
    Proxy(ProxyCommandError),
    /// The proxy command ended before the connection did.
    ProxyEnded {
        /// How.
        exit: ProgramExit,
        /// The last line it wrote.
        last: Option<String>,
    },
    /// The server refused the sign-in.
    Refused {
        /// What was tried last.
        how: HowSignedIn,
        /// What it takes.
        left: MethodSet,
    },
    /// The server had enough of the keys before the right one came.
    TooManyKeys {
        /// How many the agent holds.
        held: usize,
    },
    /// The server takes nothing that the connection signs in with.
    OtherMethod {
        /// What it takes.
        left: MethodSet,
    },
    /// The server did not say what it makes of the sign-in.
    NoAnswer,
    /// The server asked more than anybody would answer.
    AsksTooMuch,
    /// The server closed the connection while a question was open, twice.
    ClosedWhileAsking,
    /// The credential could not be had.
    Credential(Arc<CredentialError>),
    /// A credential's place is not known, and asking for it did not help.
    NotReady(NotReady),
    /// The certificate of this role does not let this user in, or is over.
    Certificate {
        /// The role.
        role: VaultRole,
    },
    /// The security key.
    SecurityKey(FidoError),
    /// The agent.
    Agent(Arc<AgentProblem>),
    /// A key did not sign.
    KeyDamaged,
    /// The connection ended.
    Lost(Lost),
    /// A password or passphrase was right, and is not in the user's vault.
    NotKept,
    /// The worker could not be started.
    Start(Arc<StartError>),
    /// The worker ended. What breaks the protocol ends here too.
    Worker(Arc<SessionEnded>),
    /// The worker is gone, and nobody knows how.
    WorkerGone,
    /// The worker has as many connections as it may have.
    TooManyConnections,
    /// The system gives no more: a handle, memory.
    System(std::io::ErrorKind),
}

/// What is wrong with a host key.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum HostKeyProblem {
    /// The user did not trust it.
    Cancelled,
    /// It is another than the saved one.
    Changed,
    /// It was withdrawn.
    Revoked {
        /// The key, or the authority behind it.
        what: RevokedKey,
        /// In which file.
        file: std::path::PathBuf,
    },
    /// The list of withdrawn keys cannot be read.
    RevocationUnreadable(Arc<KnownHostsError>),
    /// The known hosts cannot be read.
    Unreadable(Arc<KnownHostsError>),
    /// Asya Connect's own file has lines that nobody can read, and the host could be in one.
    OwnFileDamaged {
        /// The lines.
        lines: Vec<SkippedLine>,
    },
    /// The path of one of the connection's own files means nothing on this computer.
    BadPath,
    /// It is trusted now, and could not be saved.
    NotSaved(Arc<KnownHostsError>),
    /// It is saved, and may be gone again if the power fails in the next moments.
    Unconfirmed,
    /// What the server showed is no key, or one of a kind or size that is not accepted.
    NotAKey,
    /// The server could not prove that it holds it.
    NotProven,
    /// It was another one when the keys were made anew.
    ChangedDuring,
}

/// How sessions behave, from the settings and the user's own overrides.
#[derive(Debug, Clone)]
pub struct SshPreferences {
    /// How long a connection may take.
    pub connect: Duration,
    /// Whether a lost connection is made again by itself.
    pub reconnect: bool,
    /// Whether tabs share their jump hosts.
    pub share_hops: bool,
    /// Where downloads go.
    pub downloads: DownloadFolder,
    /// What happens with a name that is there already.
    pub name_clash: NameClash,
    /// How many lines a terminal keeps.
    pub scrollback: u32,
    /// Its colours.
    pub palette: Palette,
    /// Whether the user is asked each time a server uses their agent.
    pub ask_agent_use: bool,
}
