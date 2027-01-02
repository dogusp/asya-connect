//! OpenSSH `ssh_config` resolution for Asya Connect (ARCHITECTURE section 4.1): what the connection
//! editor, quick connect (`ssh db` reads `~/.ssh/config`) and the import need to know about a
//! host. The files are read and evaluated by this crate's own reader, written after OpenSSH
//! 10.6p1's `readconf.c` and `ssh.c` and compared with `ssh -G` by its tests.
//!
//! - **The files `ssh` reads**: the user's (`~/.ssh/config`) and then the system's
//!   (`/etc/ssh/ssh_config`, on Windows `%ProgramData%\ssh\ssh_config`), each with its
//!   `Include`s; the first value found wins ([`SshConfig::load_openssh`]). `Host` and every `Match` criterion of 10.6 are evaluated
//!   line by line as `ssh` evaluates them, an included file's blocks end with it, and the
//!   final pass (`Match final`, `CanonicalizeHostname`) is run when asked for.
//! - **As the `ssh` of each system**: on Windows `\` divides a path as `/` does, paths may start with
//!   a drive, `~\` or `__PROGRAMDATA__`, and a path of another computer is never looked at in an
//!   `Include`, which would sign in there. Everything else is the same everywhere.
//! - **Each file read once** ([`SystemFiles`]); OpenSSH's rule about who could have written it
//!   ([`Access`]: its owner and mode, on Windows its access list) for the user's file and every
//!   included one (on Windows the system's too), checked before the file's content is looked at.
//!   A [`FileProvider`] can serve the files from elsewhere ([`MemoryFiles`]).
//! - **The user's own files, or someone else's.** [`SshConfig::load_openssh`] and the other
//!   `load` constructors read the user's own configuration from this computer, with the
//!   process environment for `${VAR}`. An imported text or a shared source is read with
//!   [`SshConfig::from_text`] or [`SshConfig::from_bundle`]: its `Include`s reach only the
//!   files that came with it (one that matches nothing is reported in
//!   [`ResolvedHost::unevaluated`]), `${VAR}` sees no environment, and its errors quote none
//!   of its text ([`ConfigError::redacted`]). It is read the same on every system, whichever its
//!   writer used: in its paths both `/` and `\` divide.
//! - **No agent of another computer.** On Windows a pipe's name can lead to a server, and opening it
//!   signs in there with the user's account. An `IdentityAgent` or `ForwardAgent` path that could is
//!   left out on every system and reported ([`ResolvedHost::refused_agents`]).
//! - **Bounded work** for any input: file size, total size, include depth and count, `Include`
//!   path length and directory entries, host names listed, jump-host resolutions, and a step
//!   budget for pattern matching ([`MAX_FILE_SIZE`], [`MAX_CONFIG_BYTES`],
//!   [`MAX_INCLUDE_DEPTH`], [`MAX_FILES`], [`MAX_INCLUDE_PATH`], [`MAX_GLOB_ENTRIES`],
//!   [`MAX_HOST_NAMES`], [`MAX_RESOLUTIONS`]); past one, a typed error.
//! - **Nothing runs.** `ProxyCommand` is reported ([`Proxy::Command`]) and never run, as an
//!   imported connection carries it switched off; `Match exec`, `localnetwork` and `version`
//!   are not evaluated: when one would decide a block, the block does not apply and the
//!   criterion is reported in [`ResolvedHost::unevaluated`] so the interface can say so. A jump
//!   host, a `ProxyCommand` or a `RevokedHostKeys` in such a block is reported too
//!   ([`ResolvedHost::undecided`]): without it the host might be reached another way than
//!   `ssh` reaches it.
//! - **Tokens** (`%h`, `%r`, `%C`…, `${VAR}`) and `~` are expanded where OpenSSH expands them
//!   ([`ssh_config(5)` "TOKENS"]); host names are normalised as `ssh` does.
//! - **ProxyJump** is resolved into the full chain of hops as `ssh` runs it: the first hop
//!   through its own configuration (its own jump hosts come before it), each later hop as
//!   `ssh -J <earlier hops> <hop>`, so its own `ProxyJump` and `ProxyCommand` do not apply;
//!   of `ProxyJump` and `ProxyCommand`, the first one set applies, as in OpenSSH.
//! - `StrictHostKeyChecking` is reported but changes nothing: Asya Connect always checks host keys.
//! - **Powers** ([`ResolvedHost::powers`]): what a configuration written by someone else could
//!   make act on the user's computer (commands, local files read, which known-hosts files and
//!   which name decide the host key, expanded tokens and variables), for local approval
//!   (ARCHITECTURE section 10.3). [`ResolvedHost::approval_digest`] is what such an approval is given
//!   for.
//! - **What is not followed is told of** ([`ResolvedHost::not_used`], docs/SSH.md section 7.6), for a
//!   connection made straight from the user's own file. What a *saved* connection does not hold is in
//!   [`ResolvedHost::unsupported`], for the import.
//! - **Lenient where OpenSSH's answer depends on how it was built**: a keyword OpenSSH 10.6
//!   does not know is reported in [`ResolvedHost::unsupported`] rather than refused
//!   (distributions add their own, such as Fedora's `GSSAPIKexAlgorithms`); algorithm names
//!   are checked as lists, not against a client's algorithm table; a forwarding that cannot be read
//!   is left out and told of.
//!
//! [`ssh_config(5)` "TOKENS"]: https://man.openbsd.org/ssh_config#TOKENS
//!
//! # Example
//!
//! ```
//! use asya_connect_ssh_config::{LocalContext, Query, SshConfig};
//!
//! let local = LocalContext::new("alice", 1000, "/home/alice", "desk.example.org");
//! let config = SshConfig::from_text(
//!     "Host db\n  HostName db1.example.org\n  User deploy\n  ProxyJump bastion.example.org\n",
//!     local,
//! )?;
//! let host = config.resolve(&Query::new("db"))?;
//! assert_eq!(host.host_name, "db1.example.org");
//! assert_eq!(host.user, "deploy");
//! assert_eq!(host.jump().len(), 1);
//! # Ok::<(), asya_connect_ssh_config::ConfigError>(())
//! ```

mod agent;
mod algorithms;
mod expand;
mod files;
mod jump;
mod keywords;
mod lexer;
mod paths;
mod pattern;
mod raw;
mod reader;
mod session;
mod sys;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use asya_connect_model::{AgentPath, ConfigDigest, Forward};
use sha1::{Digest, Sha1};

pub use agent::{IdentityAgent, RefusedAgent};
pub use algorithms::AlgorithmList;
pub use files::{
    Access, FileContent, FileData, FileProvider, MAX_FILE_SIZE, MAX_FILES, MAX_GLOB_ENTRIES,
    MAX_GLOB_PATHS, MAX_INCLUDE_DEPTH, MAX_INCLUDE_PATH, MAX_NAME, MemoryFiles, SystemFiles,
};
pub use jump::HopSpec;
pub use reader::{MAX_CONFIG_BYTES, MAX_PASS_BYTES};
pub use session::{Forwarding, MAX_ENVIRONMENT, MAX_VARIABLE_NAME, MAX_VARIABLE_VALUE, NotUsed};

use expand::{TokenSet, Tokens, expand, tilde};
use paths::Paths;
use pattern::{Budget, MATCH_STEPS};
use reader::{Files, JumpHost, Resolution, TopFile};

/// The SSH port.
const DEFAULT_PORT: u16 = 22;
/// OpenSSH's system configuration (`_PATH_HOST_CONFIG_FILE`), in the system's folder.
const SYSTEM_CONFIG: &str = "ssh_config";
/// OpenSSH's known hosts of the whole computer (`_PATH_SSH_SYSTEM_HOSTFILE`,
/// `_PATH_SSH_SYSTEM_HOSTFILE2`), in the system's folder.
const SYSTEM_KNOWN_HOSTS: [&str; 2] = ["ssh_known_hosts", "ssh_known_hosts2"];
/// How deep a chain of jump hosts may nest through their own `ProxyJump`.
const MAX_JUMP_DEPTH: usize = 8;
/// How many hops a resolved chain may have.
const MAX_JUMP_HOPS: usize = 16;
/// How many hosts one [`SshConfig::resolve`] may resolve: the host and its jump hosts, each
/// first hop through its own chain.
pub const MAX_RESOLUTIONS: usize = 64;
/// How many host names [`SshConfig::host_names`] lists.
pub const MAX_HOST_NAMES: usize = 10_000;
/// How many pattern-matching steps all the resolutions of one configuration may take
/// together (each at most 2^24): resolving every host of a configuration of 10,000 takes
/// about a billion.
pub const TOTAL_STEPS: u64 = 1 << 32;
/// How much configuration all the resolutions of one configuration may walk together, in
/// lines plus one per 16 bytes (a file counted each time a pass reads it): resolving every
/// host of a 700 KB configuration of 10,000 hosts takes about 740 million.
pub const TOTAL_WALK: u64 = 1 << 31;
/// The longest host name resolved (`NI_MAXHOST` less its terminating NUL); no name a
/// resolver answers is longer.
pub const MAX_HOST_LEN: usize = 1024;
/// The name an imported text is kept under (not a path, so no `Include` reaches it).
const TEXT_NAME: &str = "<text>";

/// A configuration could not be read or resolved.
///
/// Values quoted from a configuration (`Option<String>` fields) hold at most [`MAX_QUOTED`]
/// characters (a longer one is cut and marked), are shown with control characters escaped,
/// and are `None` in an error from a configuration the user did not write
/// ([`ConfigError::redacted`]).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// Reading a file failed.
    #[error("could not read {}", plain(path))]
    Read {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: io::Error,
    },
    /// A file is larger than [`MAX_FILE_SIZE`].
    #[error("{} is larger than {MAX_FILE_SIZE} bytes", plain(.0))]
    TooLarge(PathBuf),
    /// A path names something that is neither a regular file nor a directory (a FIFO, a
    /// device…), which is never waited on.
    #[error("{} is not a regular file", plain(.0))]
    NotAFile(PathBuf),
    /// A line that says something is not UTF-8 text.
    #[error("{} line {line} is not text", plain(path))]
    NotUtf8 {
        /// The file.
        path: PathBuf,
        /// The line, from 1.
        line: usize,
    },
    /// A line `ssh` refuses (OpenSSH stops with "bad configuration options").
    #[error("{} line {line}: {reason}{}", plain(path), quoted(value))]
    Syntax {
        /// The file.
        path: PathBuf,
        /// The line, from 1.
        line: usize,
        /// What is wrong, in OpenSSH's words where it has them; it quotes nothing from the
        /// line.
        reason: String,
        /// The value it is about, as written.
        value: Option<String>,
    },
    /// `Include` nests deeper than [`MAX_INCLUDE_DEPTH`] (or includes itself).
    #[error("Include nests more than {MAX_INCLUDE_DEPTH} levels deep")]
    IncludeTooDeep,
    /// More than [`MAX_FILES`] files, more than [`MAX_FILES`] inclusions in one pass, or an
    /// `Include` pattern that looks at more than [`MAX_GLOB_ENTRIES`] directory entries or
    /// holds more than [`MAX_GLOB_PATHS`] paths at once.
    #[error("the configuration includes too many files")]
    TooManyFiles,
    /// The files hold more than [`MAX_CONFIG_BYTES`] together, one pass walks more than
    /// [`MAX_PASS_BYTES`] (a file included many times), or the resolutions of one
    /// configuration have walked more than [`TOTAL_WALK`] together (lines, and their bytes
    /// by sixteen); from then on every resolution of it gives this error.
    #[error("the configuration is too large")]
    TooMuchInput,
    /// Evaluating the configuration takes more work than allowed: its patterns are too long
    /// for the names they are matched against (more than 2^24 steps in one resolution, or
    /// [`TOTAL_STEPS`] in all of them); from then on every resolution of it gives this error.
    #[error("the configuration's patterns take too long to evaluate")]
    TooComplex,
    /// The `Host` lines name more than [`MAX_HOST_NAMES`] hosts.
    #[error("the configuration names more than {MAX_HOST_NAMES} hosts")]
    TooManyHosts,
    /// An `Include` pattern cannot be used: `~user` (another user's home folder), a path
    /// longer than [`MAX_INCLUDE_PATH`] or with a component longer than [`MAX_NAME`]; on Windows
    /// also one of another computer or a device (`\\server\share`), or `C:name`, which has no
    /// fixed folder.
    #[error("an Include path cannot be used{}", quoted(.0))]
    BadInclude(Option<String>),
    /// The user's configuration, or an included file, is owned by someone other than the user
    /// or root, or may be written by others: `ssh` refuses it ("Bad owner or permissions"). On
    /// Windows: somebody other than the user and the administrators owns or can change it or its
    /// folder, which there is asked of the system's configuration too.
    #[error("{} has a bad owner or permissions", plain(.0))]
    BadOwnerOrMode(PathBuf),
    /// A token or variable cannot be expanded.
    #[error("cannot expand a value{}: {reason}", quoted(text))]
    Expansion {
        /// The text as written.
        text: Option<String>,
        /// Why; it quotes nothing from the text.
        reason: String,
    },
    /// A `ProxyJump` value cannot be read.
    #[error("a ProxyJump value cannot be read{}", quoted(.0))]
    BadProxyJump(Option<String>),
    /// The configuration refuses this host (`RefuseConnection`), with its message.
    #[error("the configuration refuses this connection{}", quoted(.0))]
    RefuseConnection(Option<String>),
    /// The host as given has characters `ssh` refuses in a host name (quotes, `$`, `;`,
    /// spaces, control characters…, or a leading `-`), or is longer than [`MAX_HOST_LEN`].
    #[error("a host name cannot be used{}", quoted(.0))]
    BadHost(Option<String>),
    /// The user as given, or as expanded from `User` (quoted as it is written there), has characters
    /// `ssh` refuses.
    #[error("a user name has characters that are not allowed{}", quoted(.0))]
    BadUser(Option<String>),
    /// The last jump host is the host itself, with the same port and user.
    #[error("the jump host is the host itself{}", quoted(.0))]
    JumpLoop(Option<String>),
    /// Jump hosts nest deeper than 8 levels, the chain has more than 16 hops, or one
    /// resolution needs more than [`MAX_RESOLUTIONS`] hosts resolved.
    #[error("the chain of jump hosts is too long")]
    JumpChainTooLong,
    /// An algorithm list leaves nothing, or holds a negated item.
    #[error("an algorithm list cannot be used{}", quoted(.0))]
    BadAlgorithms(Option<String>),
    /// The port is not a valid port.
    #[error("the port is not valid")]
    BadPort,
    /// The password database has no entry for this process's user id, or its entry has no
    /// name or no absolute home folder (`ssh` stops too: "No user exists for uid"); on Windows, the
    /// user has no profile folder.
    #[error("the local user or home folder is not known")]
    NoLocalUser,
    /// The password database could not be read (or this user's entry is larger than 1 MiB); on
    /// Windows, the user's or the computer's name could not be asked for.
    #[error("the local user could not be looked up")]
    LocalUserLookup(#[source] io::Error),
    /// The local user's name or home folder is not UTF-8 (on Windows not Unicode): `%u`,
    /// `%d`, `~` and the default remote user are text, and a stand-in would name another
    /// user or folder.
    #[error("the local user's name or home folder is not UTF-8")]
    LocalUserNotUtf8,
}

/// A path with control characters escaped.
fn plain(path: &Path) -> String {
    escape_controls(&path.to_string_lossy())
}

/// `: "value"` with control characters, quotes and backslashes escaped, or nothing.
fn quoted(value: &Option<String>) -> String {
    match value {
        Some(value) => format!(": {value:?}"),
        None => String::new(),
    }
}

/// How many characters of a value an error quotes.
pub const MAX_QUOTED: usize = 256;

/// A value as an error quotes it: at most [`MAX_QUOTED`] characters, marked when cut.
pub(crate) fn excerpt(value: &str) -> String {
    match value.char_indices().nth(MAX_QUOTED) {
        Some((end, _)) => format!("{}… ({} bytes in all)", &value[..end], value.len()),
        None => value.to_owned(),
    }
}

fn escape_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

impl ConfigError {
    /// The same error without any text taken from the configuration (the paths stay: they
    /// are this computer's or the bundle's). Errors from [`SshConfig::from_text`] and
    /// [`SshConfig::from_bundle`] come this way; use it for [`AlgorithmList::apply`]'s errors
    /// when the list came from such a configuration.
    #[must_use]
    pub fn redacted(self) -> Self {
        match self {
            Self::Syntax {
                path, line, reason, ..
            } => Self::Syntax {
                path,
                line,
                reason,
                value: None,
            },
            Self::BadInclude(_) => Self::BadInclude(None),
            Self::Expansion { reason, .. } => Self::Expansion { text: None, reason },
            Self::BadProxyJump(_) => Self::BadProxyJump(None),
            Self::RefuseConnection(_) => Self::RefuseConnection(None),
            Self::BadHost(_) => Self::BadHost(None),
            Self::BadUser(_) => Self::BadUser(None),
            Self::JumpLoop(_) => Self::JumpLoop(None),
            Self::BadAlgorithms(_) => Self::BadAlgorithms(None),
            other => other,
        }
    }

    /// The same error again, for a file whose failure is remembered (an I/O error keeps its
    /// kind and message).
    fn duplicate(&self) -> Self {
        match self {
            Self::Read { path, source } => Self::Read {
                path: path.clone(),
                source: io::Error::new(source.kind(), source.to_string()),
            },
            Self::TooLarge(path) => Self::TooLarge(path.clone()),
            Self::NotAFile(path) => Self::NotAFile(path.clone()),
            Self::NotUtf8 { path, line } => Self::NotUtf8 {
                path: path.clone(),
                line: *line,
            },
            Self::Syntax {
                path,
                line,
                reason,
                value,
            } => Self::Syntax {
                path: path.clone(),
                line: *line,
                reason: reason.clone(),
                value: value.clone(),
            },
            Self::IncludeTooDeep => Self::IncludeTooDeep,
            Self::TooManyFiles => Self::TooManyFiles,
            Self::TooMuchInput => Self::TooMuchInput,
            Self::TooComplex => Self::TooComplex,
            Self::TooManyHosts => Self::TooManyHosts,
            Self::BadInclude(text) => Self::BadInclude(text.clone()),
            Self::BadOwnerOrMode(path) => Self::BadOwnerOrMode(path.clone()),
            Self::Expansion { text, reason } => Self::Expansion {
                text: text.clone(),
                reason: reason.clone(),
            },
            Self::BadProxyJump(text) => Self::BadProxyJump(text.clone()),
            Self::RefuseConnection(text) => Self::RefuseConnection(text.clone()),
            Self::BadHost(text) => Self::BadHost(text.clone()),
            Self::BadUser(text) => Self::BadUser(text.clone()),
            Self::JumpLoop(text) => Self::JumpLoop(text.clone()),
            Self::JumpChainTooLong => Self::JumpChainTooLong,
            Self::BadAlgorithms(text) => Self::BadAlgorithms(text.clone()),
            Self::BadPort => Self::BadPort,
            Self::NoLocalUser => Self::NoLocalUser,
            Self::LocalUserLookup(source) => {
                Self::LocalUserLookup(io::Error::new(source.kind(), source.to_string()))
            }
            Self::LocalUserNotUtf8 => Self::LocalUserNotUtf8,
        }
    }
}

/// Where `${VAR}` takes its values from.
#[derive(Clone)]
enum Environment {
    /// The process environment, read at the time of expansion.
    Process,
    /// A fixed set (tests; a confined helper given only what it needs).
    Fixed(BTreeMap<String, String>),
}

impl fmt::Debug for Environment {
    // Names only: a value may be a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process => f.write_str("Process"),
            Self::Fixed(variables) => f
                .debug_tuple("Fixed")
                .field(&variables.keys().collect::<Vec<_>>())
                .finish(),
        }
    }
}

/// What the tokens about this computer stand for. Its `Debug` shows variable names, never
/// their values.
#[derive(Debug, Clone)]
pub struct LocalContext {
    user: String,
    uid: u32,
    home: PathBuf,
    include_home: PathBuf,
    host_name: String,
    environment: Environment,
    /// How the paths of a configuration are written.
    paths: Paths,
    /// The system's configuration, and the files of its known hosts (`GlobalKnownHostsFile` when
    /// unset), where their folder is known.
    system_config: Option<PathBuf>,
    system_known_hosts: Vec<String>,
}

impl LocalContext {
    /// Given values, with an empty environment for `${VAR}` (a `${VAR}` then cannot be
    /// expanded) and `home` also standing for `~` in `Include` (see
    /// [`LocalContext::with_include_home`]). Paths are those of Linux and macOS, on every system:
    /// this is for tests and for reading what somebody else wrote, and the user's own computer is
    /// [`LocalContext::from_system`].
    #[must_use]
    pub fn new(
        user: impl Into<String>,
        uid: u32,
        home: impl Into<PathBuf>,
        host_name: impl Into<String>,
    ) -> Self {
        let home = home.into();
        Self {
            user: user.into(),
            uid,
            include_home: home.clone(),
            home,
            host_name: host_name.into(),
            environment: Environment::Fixed(BTreeMap::new()),
            paths: Paths::Unix,
            system_config: None,
            system_known_hosts: Vec::new(),
        }
        .with_paths(Paths::Unix)
    }

    /// Sets how paths are written, and with it where the system's files are.
    fn with_paths(mut self, paths: Paths) -> Self {
        self.system_config = paths.system_file(SYSTEM_CONFIG).map(PathBuf::from);
        self.system_known_hosts = SYSTEM_KNOWN_HOSTS
            .iter()
            .filter_map(|name| paths.system_file(name))
            .collect();
        self.paths = paths;
        self
    }

    /// Sets the folder `~` stands for in an `Include` path, where `ssh` follows `$HOME`
    /// rather than the password database ([`LocalContext::from_system`]).
    #[must_use]
    pub fn with_include_home(mut self, include_home: impl Into<PathBuf>) -> Self {
        self.include_home = include_home.into();
        self
    }

    /// The local user's name: `%u`, `Match localuser` and the remote user when none is set.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The local user id: `%i`. On Windows, which has none, it is 1, as in the `ssh` there, so that a
    /// path with `%i` names the same file.
    #[must_use]
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// The local home folder: `%d`, `~` in options, and where `~/.ssh/config` is.
    #[must_use]
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// The folder `~` stands for in an `Include` path.
    #[must_use]
    pub fn include_home(&self) -> &Path {
        &self.include_home
    }

    /// This computer's host name: `%L` and, up to its first dot, `%l`.
    #[must_use]
    pub fn host_name(&self) -> &str {
        &self.host_name
    }

    /// Sets an environment variable for `${VAR}` (only for contexts made with
    /// [`LocalContext::new`]; a configuration the user did not write sees none).
    #[must_use]
    pub fn with_variable(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        if let Environment::Fixed(variables) = &mut self.environment {
            variables.insert(name.into(), value.into());
        }
        self
    }

    /// This computer as `ssh` sees it: the process's user id, the user name and home folder
    /// from the password database entry of that id, the host name (`uname`), and the
    /// process environment for `${VAR}`.
    ///
    /// The name and home come from the password database, never from `$USER`, `$LOGNAME`
    /// or `$HOME`, exactly as `ssh.c` takes them (`getpwuid(getuid())`) for the default
    /// user, `%u`, `%d`, `Match localuser`, `~` in options (`tilde_expand_filename`) and
    /// `~/.ssh/config`. The one place `ssh` follows `$HOME` is `~` in an `Include` path,
    /// which OpenSSH's own `glob(3)` (built in on glibc) expands from `$HOME` when it is set
    /// and the process is not set-user-id; that becomes [`LocalContext::include_home`]. A
    /// `$HOME` that is not an absolute path, which `ssh` would resolve against its working
    /// folder, is not used: the password database's home is.
    ///
    /// On Windows as OpenSSH for Windows takes them (`get_passwd`): the account's name in small
    /// letters, with its domain before it (`domain\user`) unless it is an account of this computer;
    /// the profile folder; 1 for the user id; `gethostname`.
    ///
    /// Looks the user up through NSS, which may ask a directory service over the network:
    /// call it where blocking is allowed (`tokio::task::spawn_blocking`).
    ///
    /// # Errors
    /// [`ConfigError::NoLocalUser`] when the password database has no usable entry for this
    /// user id, [`ConfigError::LocalUserLookup`] when it cannot be read and
    /// [`ConfigError::LocalUserNotUtf8`] when the name or home folder is not UTF-8.
    pub fn from_system() -> Result<Self, ConfigError> {
        let computer = sys::computer()?;
        let include_home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| home.is_absolute() && computer.follows_home)
            .unwrap_or_else(|| computer.home.clone());
        let mut context = Self::new(
            computer.user,
            computer.uid,
            computer.home,
            computer.host_name,
        )
        .with_include_home(include_home)
        .with_paths(computer.paths);
        context.environment = Environment::Process;
        Ok(context)
    }

    /// The tokens about this computer, with `host_arg` as `%n` (and `%h` until known).
    fn tokens(&self, host_arg: &str) -> Tokens {
        Tokens {
            short_host: self
                .host_name
                .split('.')
                .next()
                .unwrap_or_default()
                .to_owned(),
            this_host: self.host_name.clone(),
            uid: self.uid.to_string(),
            host_arg: host_arg.to_owned(),
            home: self.home.display().to_string(),
            local_user: self.user.clone(),
            remote_host: host_arg.to_owned(),
            ..Tokens::default()
        }
    }

    /// A path of an option as it is written, with `~`, tokens and variables expanded (and
    /// `__PROGRAMDATA__` on Windows).
    fn file(&self, written: &str, tokens: &Tokens) -> Result<String, ConfigError> {
        let environment = |name: &str| self.variable(name);
        let tilded = tilde(written, &tokens.home, &self.paths)?;
        let path = expand(&tilded, TokenSet::Files, tokens, &environment)?;
        Ok(self.paths.with_program_data(&path).into_owned())
    }

    /// The value of `${name}`. A name no environment can hold (empty, with `=` or NUL) has
    /// none, as `getenv` finds none.
    fn variable(&self, name: &str) -> Option<String> {
        if name.is_empty() || name.contains(['=', '\0']) {
            return None;
        }
        match &self.environment {
            Environment::Process => std::env::var(name).ok(),
            Environment::Fixed(variables) => variables.get(name).cloned(),
        }
    }

    /// This context for a configuration the user did not write: no environment, and paths as any
    /// system may write them. The system's own files stay those of this computer.
    fn for_someone_elses(mut self) -> Self {
        self.environment = Environment::Fixed(BTreeMap::new());
        self.paths = Paths::AnySystem;
        self
    }
}

/// What to resolve: the host as typed, and the user and port given with it (as `-l` and `-p`
/// would, overriding the configuration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The host as typed (`ssh <host>`).
    pub host: String,
    /// The user given with it (`user@host`), if any.
    pub user: Option<String>,
    /// The port given with it, if any.
    pub port: Option<u16>,
}

impl Query {
    /// A host alone.
    #[must_use]
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            user: None,
            port: None,
        }
    }
}

/// `StrictHostKeyChecking` as configured. Reported only: Asya Connect checks every host key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictHostKeyChecking {
    /// `yes`.
    Yes,
    /// `no` (ignored: Asya Connect never accepts a key silently).
    No,
    /// `ask`.
    Ask,
    /// `accept-new` (ignored: Asya Connect never accepts a key silently).
    AcceptNew,
}

/// How the connection reaches the host. Its `Debug` shows no command: one can hold a password.
#[derive(Clone, PartialEq, Eq)]
pub enum Proxy {
    /// Directly.
    Direct,
    /// Through these jump hosts, first hop first, each resolved through the configuration.
    Jump(Vec<ResolvedHost>),
    /// Through a command. Never run by Asya Connect without the user's approval in that connection;
    /// tokens are left as written.
    Command(String),
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => f.write_str("Direct"),
            Self::Jump(hops) => f.debug_tuple("Jump").field(hops).finish(),
            Self::Command(_) => f.debug_tuple("Command").finish_non_exhaustive(),
        }
    }
}

/// Something that was not evaluated: a `Match` criterion that needs a command run, the
/// network or the client's version (`exec`, `localnetwork`, `version`), whose block was taken
/// as not applying; an `Include` skipped because a `${VAR}` in it is not set, as `ssh` skips
/// it, or because it matched none of the files an imported configuration came with
/// (criterion `include`); or `CanonicalizeHostname` (criterion `canonicalizehostname`),
/// which needs name lookups: the final pass ran with the name not canonicalised.
///
/// Its `Debug` shows no argument: a command can hold a password.
#[derive(Clone, PartialEq, Eq)]
pub struct Unevaluated {
    /// The criterion's keyword, such as `exec`.
    pub criterion: String,
    /// Its argument as written (a command for `exec`: show as plain text, never run).
    pub argument: String,
}

impl fmt::Debug for Unevaluated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unevaluated")
            .field("criterion", &self.criterion)
            .finish_non_exhaustive()
    }
}

/// A setting of a block that `ssh` may or may not apply ([`ResolvedHost::undecided`]), at a
/// place where it would take it: no line before it set another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Undecided {
    /// The setting, in lower case: `proxyjump`, `proxycommand` (neither when it says `none`),
    /// `revokedhostkeys`, or `canonicalizehostname` and `canonicaldomains`, whose name decides
    /// which other blocks apply.
    pub keyword: &'static str,
    /// What the block hangs on: a criterion as in [`Unevaluated`].
    pub criterion: &'static str,
}

/// Everything resolved for one host.
///
/// Its `Debug` shows where it leads and which settings act here, and none of what may hold a secret:
/// commands, variables' values, and everything a `${VAR}` can have been replaced in (the user, files,
/// the agent).
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedHost {
    /// The host as queried (`%n`).
    pub original_host: String,
    /// `HostName` with `%h` expanded, lower-cased; an IP address in canonical form.
    pub host_name: String,
    /// The port (22 unless set).
    pub port: u16,
    /// The remote user: given, else `User` (expanded), else the local user.
    pub user: String,
    /// How the host is reached.
    pub proxy: Proxy,
    /// `IdentityFile`s, expanded. Empty when none is set (OpenSSH then tries its defaults). `none` is
    /// kept as it is written, as the path `none`: no file is meant, and the defaults are not tried.
    pub identity_files: Vec<PathBuf>,
    /// `CertificateFile`s, expanded.
    pub certificate_files: Vec<PathBuf>,
    /// `UserKnownHostsFile`s, expanded (OpenSSH's defaults when unset; empty for `none`).
    pub user_known_hosts_files: Vec<PathBuf>,
    /// `GlobalKnownHostsFile`s (OpenSSH's defaults when unset; empty for `none`).
    pub global_known_hosts_files: Vec<PathBuf>,
    /// `HostKeyAlias`, if set.
    pub host_key_alias: Option<String>,
    /// `HostKeyAlgorithms`, if set: apply it to the worker's own lists.
    pub host_key_algorithms: Option<AlgorithmList>,
    /// `CASignatureAlgorithms`, if set.
    pub ca_signature_algorithms: Option<AlgorithmList>,
    /// `StrictHostKeyChecking`, if set (reported only).
    pub strict_host_key_checking: Option<StrictHostKeyChecking>,
    /// `RevokedHostKeys` files, expanded (empty when unset or `none`). Key revocation lists or
    /// key lists, as `asya_connect_hostkeys::KnownHosts::with_revoked_host_keys` reads them; a file
    /// that is set but cannot be read stops the connection, as in OpenSSH.
    pub revoked_host_keys: Vec<PathBuf>,
    /// `ServerAliveInterval` in seconds, if set: how long the server may be quiet before it is
    /// asked for a sign of life. 0 (also for `none`) never asks, which is `ssh`'s default.
    pub server_alive_interval: Option<u32>,
    /// `ServerAliveCountMax`, if set: how many of those may go unanswered (`ssh`'s default is 3).
    pub server_alive_count_max: Option<u32>,
    /// `IdentityAgent`, if set and not refused: which ssh-agent signs for this host.
    pub identity_agent: Option<IdentityAgent>,
    /// The paths of an `IdentityAgent` or a `ForwardAgent` that were left out, since they could lead
    /// to another computer or are no full path. With an `IdentityAgent` among them no agent is
    /// named, which must not be taken for the user's own.
    pub refused_agents: Vec<RefusedAgent>,
    /// `Match` criteria that were not evaluated for this host.
    pub unevaluated: Vec<Unevaluated>,
    /// Settings that must not be lost and that `ssh` may use for this host: they stand in a block
    /// that hangs on a criterion that was not evaluated, and are not taken. With one of them,
    /// [`ResolvedHost::proxy`] and [`ResolvedHost::revoked_host_keys`] are not the whole truth.
    /// What an `Include` that was not read would say is not known: that it was not read is in
    /// [`ResolvedHost::unevaluated`].
    pub undecided: Vec<Undecided>,
    /// Every value in which a `%` token, a `${VAR}` or `~` was expanded, in the order resolved
    /// (`HostName`, `User`, then the files).
    pub expansions: Vec<Expansion>,
    /// `IdentitiesOnly`: sign in with the keys and certificates of the files alone, the agent asked
    /// only for one of those.
    pub identities_only: bool,
    /// `ForwardAgent yes`: the server may use the user's own agent. Off for a path or a variable, which
    /// name another one. Like everything else of the session, it is never set for a jump host, which
    /// has none (`ssh -W`).
    pub forward_agent: bool,
    /// `ForwardX11 yes`: windows, untrusted whatever `ForwardX11Trusted` says.
    pub forward_x11: bool,
    /// The forwardings between ports, 32 at most.
    pub forwardings: Vec<Forwarding>,
    /// `SetEnv`: names and values, [`MAX_ENVIRONMENT`] at most. A value may be a secret: it is in no
    /// log and no `Debug`.
    pub set_env: Environ,
    /// `SendEnv`: patterns of names. Ask [`ResolvedHost::sends`].
    pub send_env: Vec<String>,
    /// `RemoteCommand` with its tokens replaced: what runs on the server in place of a shell.
    pub remote_command: Option<String>,
    /// What is not followed when a connection is made from this, as [`NotUsed`] has it. Without the
    /// `Match` criteria, which are in [`ResolvedHost::unevaluated`].
    pub not_used: Vec<NotUsed>,
    /// Keywords set for this host that a saved connection does not hold: ones OpenSSH 10.6 does
    /// not know or does not support, and every known one listed in [`NOT_CARRIED`]
    /// (`SendEnv`, `ForwardAgent`, forwardings, `Ciphers`…). Reported for the import, in
    /// lower case (aliases under OpenSSH's main name), sorted.
    pub unsupported: Vec<String>,
    /// The settings that act on the user's computer, in a fixed order ([`Power`]).
    powers: Vec<Power>,
}

impl fmt::Debug for ResolvedHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedHost")
            .field("original_host", &self.original_host)
            .field("host_name", &self.host_name)
            .field("port", &self.port)
            .field("proxy", &self.proxy)
            .field("set_env", &self.set_env)
            .field("unevaluated", &self.unevaluated)
            .field("undecided", &self.undecided)
            .field("not_used", &self.not_used)
            .field("powers", &self.powers)
            .finish_non_exhaustive()
    }
}

/// A value as written and as expanded. Its `Debug` shows the keyword alone: the value of a `${VAR}`
/// may be a secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Expansion {
    /// The keyword, in lower case (`hostname`, `user`, `identityfile`…).
    pub keyword: &'static str,
    /// The value as written.
    pub written: String,
    /// The value it became.
    pub result: String,
}

impl fmt::Debug for Expansion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Expansion")
            .field("keyword", &self.keyword)
            .finish_non_exhaustive()
    }
}

/// A setting that acts on the user's computer rather than only on the server (ARCHITECTURE
/// section 10.3). A configuration the user did not write (an import, a shared source) uses
/// these only after the user approved them on this computer, keyed by a digest of them; the
/// interface shows them as plain text.
///
/// Its `Debug` shows no command, no path and no expanded value: each can hold a secret.
#[derive(Clone, PartialEq, Eq)]
pub enum Power {
    /// `ProxyCommand`: a command run on this computer (never run here; tokens as written).
    ProxyCommand(String),
    /// `Match exec`: a command run on this computer to decide a block (never run here).
    MatchExec(String),
    /// `IdentityFile`: a file of the user's read to sign in.
    IdentityFile(PathBuf),
    /// `CertificateFile`: a file of the user's read to sign in.
    CertificateFile(PathBuf),
    /// `HostKeyAlias`: the name the host key is checked and saved under, so another host's
    /// saved key can vouch for this server. Host-key screens show it.
    HostKeyAlias(String),
    /// `UserKnownHostsFile`, set: which files decide whether a host key is trusted, all of them and in
    /// their order. None for `none`: then no key saved there counts, and no `@revoked` line.
    UserKnownHostsFile(Vec<PathBuf>),
    /// `GlobalKnownHostsFile`, set: the same.
    GlobalKnownHostsFile(Vec<PathBuf>),
    /// `RevokedHostKeys`, set: files read; one that cannot be read stops the connection. None for
    /// `none`, which keeps a later line, one of the whole computer's too, from naming any.
    RevokedHostKeys(Vec<PathBuf>),
    /// `IdentityAgent` at a path of its own: the program there is asked to sign, and learns which
    /// keys and servers the user has.
    IdentityAgent(AgentPath),
    /// A `%` token, `${VAR}` or `~` expanded into a value: it says something of this computer
    /// (its user, home, host name or environment) and decides the value.
    Expansion(Expansion),
    /// `HostKeyAlgorithms` that may add to the defaults (`+`, `^` or a replacement list):
    /// which host key types are accepted, weaker ones included.
    HostKeyAlgorithms(AlgorithmList),
    /// `CASignatureAlgorithms` that may add to the defaults: which signatures a host
    /// certificate's authority may use.
    CaSignatureAlgorithms(AlgorithmList),
    /// `ForwardAgent yes`: the server may have the user's agent sign.
    ForwardAgent,
    /// `ForwardX11 yes`: a window of the server's on the user's display.
    ForwardX11,
    /// A forwarding: a port opened here, or one of the server's that reaches something here.
    Forwarding(Forwarding),
}

impl fmt::Debug for Power {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut files = |name: &str, files: &[PathBuf]| {
            f.debug_struct(name)
                .field("files", &files.len())
                .finish_non_exhaustive()
        };
        let hidden = match self {
            Self::UserKnownHostsFile(list) => return files("UserKnownHostsFile", list),
            Self::GlobalKnownHostsFile(list) => return files("GlobalKnownHostsFile", list),
            Self::RevokedHostKeys(list) => return files("RevokedHostKeys", list),
            Self::HostKeyAlias(alias) => {
                return f.debug_tuple("HostKeyAlias").field(alias).finish();
            }
            Self::Expansion(expansion) => return fmt::Debug::fmt(expansion, f),
            Self::HostKeyAlgorithms(list) => {
                return f.debug_tuple("HostKeyAlgorithms").field(list).finish();
            }
            Self::CaSignatureAlgorithms(list) => {
                return f.debug_tuple("CaSignatureAlgorithms").field(list).finish();
            }
            Self::ForwardAgent => return f.write_str("ForwardAgent"),
            Self::ForwardX11 => return f.write_str("ForwardX11"),
            Self::Forwarding(forwarding) => {
                return f.debug_tuple("Forwarding").field(forwarding).finish();
            }
            Self::ProxyCommand(_) => "ProxyCommand",
            Self::MatchExec(_) => "MatchExec",
            Self::IdentityFile(_) => "IdentityFile",
            Self::CertificateFile(_) => "CertificateFile",
            Self::IdentityAgent(_) => "IdentityAgent",
        };
        f.debug_tuple(hidden).finish_non_exhaustive()
    }
}

impl Power {
    /// Its bytes in [`ResolvedHost::approval_digest`]: a byte that says which it is, and its values.
    fn encode(&self, typed: &str, out: &mut Vec<u8>) {
        let path = |out: &mut Vec<u8>, tag: u8, path: &Path| {
            out.push(tag);
            push_bytes(out, path.as_os_str().as_encoded_bytes());
        };
        let paths = |out: &mut Vec<u8>, tag: u8, paths: &[PathBuf]| {
            out.push(tag);
            push_count(out, paths.len());
            for path in paths {
                push_bytes(out, path.as_os_str().as_encoded_bytes());
            }
        };
        let text = |out: &mut Vec<u8>, tag: u8, text: &str| {
            out.push(tag);
            push_bytes(out, text.as_bytes());
        };
        match self {
            Self::ProxyCommand(command) => {
                text(out, 1, command);
                // `%n` in it, and `%k`, are what the user typed.
                push_bytes(out, typed.as_bytes());
            }
            Self::MatchExec(command) => text(out, 2, command),
            Self::IdentityFile(file) => path(out, 3, file),
            Self::CertificateFile(file) => path(out, 4, file),
            Self::HostKeyAlias(alias) => text(out, 5, alias),
            Self::UserKnownHostsFile(files) => paths(out, 6, files),
            Self::GlobalKnownHostsFile(files) => paths(out, 7, files),
            Self::RevokedHostKeys(files) => paths(out, 8, files),
            Self::IdentityAgent(agent) => text(out, 9, agent.as_str()),
            Self::Expansion(expansion) => {
                text(out, 10, expansion.keyword);
                push_bytes(out, expansion.written.as_bytes());
                push_bytes(out, expansion.result.as_bytes());
            }
            Self::HostKeyAlgorithms(list) => encode_list(out, 11, list),
            Self::CaSignatureAlgorithms(list) => encode_list(out, 12, list),
            Self::ForwardAgent => out.push(13),
            Self::ForwardX11 => out.push(14),
            Self::Forwarding(forwarding) => {
                let (tag, to) = match &forwarding.forward {
                    Forward::Local { to } => (15, Some(to)),
                    Forward::Remote { to } => (16, Some(to)),
                    Forward::Socks => (17, None),
                };
                out.push(tag);
                for end in std::iter::once(&forwarding.listen).chain(to) {
                    push_bytes(out, end.host.to_string().as_bytes());
                    out.extend_from_slice(&end.port.get().to_be_bytes());
                }
            }
        }
    }
}

fn encode_list(out: &mut Vec<u8>, tag: u8, list: &AlgorithmList) {
    let (how, names) = match list {
        AlgorithmList::Append(names) => (b'+', names),
        AlgorithmList::Remove(names) => (b'-', names),
        AlgorithmList::Prepend(names) => (b'^', names),
        AlgorithmList::Replace(names) => (b'=', names),
    };
    out.extend_from_slice(&[tag, how]);
    push_bytes(out, names.as_bytes());
}

/// A length, 8 bytes big-endian, and the bytes.
fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    push_count(out, bytes.len());
    out.extend_from_slice(bytes);
}

fn push_count(out: &mut Vec<u8>, count: usize) {
    // No supported system has a `usize` of more than 64 bits.
    out.extend_from_slice(&u64::try_from(count).unwrap_or(u64::MAX).to_be_bytes());
}

/// The variables of a `SetEnv`, whose `Debug` shows their names alone: a value may be a secret.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Environ(Vec<(String, String)>);

impl Environ {
    /// Names and values, in the order of the file.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        let all = self.0.iter();
        all.map(|(name, value)| (name.as_str(), value.as_str()))
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Environ {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(name, _)| name))
            .finish()
    }
}

/// The keywords OpenSSH 10.6 knows that no *saved* connection is given (every one but `Host`, `Match`,
/// `Include`, `Tag` and `IgnoreUnknown`, which only steer the reading, `RefuseConnection`, which is an
/// error, and those an import carries); each one set for a host is listed in
/// [`ResolvedHost::unsupported`]. Some of them are in [`ResolvedHost`] all the same, for a connection
/// made straight from the file: `IdentityAgent`, `IdentitiesOnly`, `SetEnv`, `SendEnv`,
/// `RemoteCommand`, `ForwardAgent`, `ForwardX11` and the forwardings.
///
/// The settings that say how a host key is looked up (`HostKeyAlias`, `UserKnownHostsFile`,
/// `GlobalKnownHostsFile`, `RevokedHostKeys`) are carried, by [`ResolvedHost`] and by a saved
/// connection. Of the others about host keys, these are not: `CheckHostIP`, `HashKnownHosts`,
/// `KnownHostsCommand`, `NoHostAuthenticationForLocalhost`, `UpdateHostKeys`, `VerifyHostKeyDNS`
/// and `VisualHostKey`.
pub const NOT_CARRIED: &[&str] = &[
    "addkeystoagent",
    "addressfamily",
    "batchmode",
    "bindaddress",
    "bindinterface",
    "canonicaldomains",
    "canonicalizefallbacklocal",
    "canonicalizehostname",
    "canonicalizemaxdots",
    "canonicalizepermittedcnames",
    "channeltimeout",
    "checkhostip",
    "ciphers",
    "clearallforwardings",
    "compression",
    "connectionattempts",
    "connecttimeout",
    "controlmaster",
    "controlpath",
    "controlpersist",
    "dynamicforward",
    "enableescapecommandline",
    "enablesshkeysign",
    "escapechar",
    "exitonforwardfailure",
    "fingerprinthash",
    "forkafterauthentication",
    "forwardagent",
    "forwardx11",
    "forwardx11timeout",
    "forwardx11trusted",
    "gatewayports",
    "gssapiauthentication",
    "gssapidelegatecredentials",
    "hashknownhosts",
    "hostbasedacceptedalgorithms",
    "hostbasedauthentication",
    "identitiesonly",
    "identityagent",
    "ipqos",
    "kbdinteractiveauthentication",
    "kbdinteractivedevices",
    "kexalgorithms",
    "knownhostscommand",
    "localcommand",
    "localforward",
    "loglevel",
    "logverbose",
    "macs",
    "nohostauthenticationforlocalhost",
    "numberofpasswordprompts",
    "obscurekeystroketiming",
    "passwordauthentication",
    "permitlocalcommand",
    "permitremoteopen",
    "pkcs11provider",
    "preferredauthentications",
    "proxyusefdpass",
    "pubkeyacceptedalgorithms",
    "pubkeyauthentication",
    "rekeylimit",
    "remotecommand",
    "remoteforward",
    "requesttty",
    "requiredrsasize",
    "securitykeyprovider",
    "sendenv",
    "sessiontype",
    "setenv",
    "stdinnull",
    "streamlocalbindmask",
    "streamlocalbindunlink",
    "syslogfacility",
    "tcpkeepalive",
    "tunnel",
    "tunneldevice",
    "updatehostkeys",
    "verifyhostkeydns",
    "versionaddendum",
    "visualhostkey",
    "warnweakcrypto",
    "xauthlocation",
];

impl ResolvedHost {
    /// The jump hosts, first hop first (empty when the connection is direct or uses a command).
    #[must_use]
    pub fn jump(&self) -> &[ResolvedHost] {
        match &self.proxy {
            Proxy::Jump(hops) => hops,
            Proxy::Direct | Proxy::Command(_) => &[],
        }
    }

    /// This host's powers and then those of each jump host, first hop first: everything the
    /// connection would do on this computer. Empty when it needs no approval.
    ///
    /// This list alone is not what an approval is keyed by: the same powers can serve another
    /// host. [`ResolvedHost::approval_digest`] covers them together with the host they
    /// connect to (name, port, user), every hop, and the values tokens were replaced with.
    #[must_use]
    pub fn powers(&self) -> Vec<&Power> {
        let mut all: Vec<&Power> = self.powers.iter().collect();
        for hop in self.jump() {
            all.extend(hop.powers());
        }
        all
    }

    /// The jump hosts, first hop first, and then this host: everything a connection goes through.
    /// Each has its own [`ResolvedHost::undecided`] and [`ResolvedHost::not_used`] to look at.
    pub fn way(&self) -> impl Iterator<Item = &Self> {
        self.jump().iter().chain(std::iter::once(self))
    }

    /// Whether the variable `name` of this computer is sent: the language alone is (`LANG`, `LC_*`),
    /// and only if a `SendEnv` names it.
    #[must_use]
    pub fn sends(&self, name: &str) -> bool {
        session::sends(&self.send_env, name)
    }

    /// What the user's word on [`ResolvedHost::powers`] is given for, to keep in local state: the
    /// host, port and user of the whole way, with the powers of each. Any change of those asks again.
    /// With no powers there is nothing to ask, and no need of it.
    ///
    /// BLAKE2b-256 over `asya-connect-ssh-config-v2`, the number of hosts on the way, and for each its
    /// host name, port and user, the number of its powers and each of them: a byte that says which it
    /// is, and its values. Every text has its length before it, every list of files its count (0 for
    /// `none`), and every number is big-endian, so no two ways are written alike.
    #[must_use]
    pub fn approval_digest(&self) -> ConfigDigest {
        let mut out = b"asya-connect-ssh-config-v2".to_vec();
        push_count(&mut out, self.way().count());
        for host in self.way() {
            push_bytes(&mut out, host.host_name.as_bytes());
            out.extend_from_slice(&host.port.to_be_bytes());
            push_bytes(&mut out, host.user.as_bytes());
            push_count(&mut out, host.powers.len());
            for power in &host.powers {
                power.encode(&host.original_host, &mut out);
            }
        }
        ConfigDigest::of(&out)
    }
}

/// A configuration, read.
#[derive(Debug, Clone)]
pub struct SshConfig {
    files: Arc<Files>,
    allowance: Arc<Allowance>,
    tops: Vec<TopFile>,
    host_names: Vec<String>,
    includes_not_read: usize,
    local: LocalContext,
}

/// The files an imported configuration came with, and the system's services for `Port ssh`.
struct Bundle(MemoryFiles);

impl FileProvider for Bundle {
    fn read(&self, path: &Path) -> Result<Option<FileData>, ConfigError> {
        self.0.read(path)
    }

    fn list(
        &self,
        path: &Path,
        limit: usize,
    ) -> Result<Option<Vec<std::ffi::OsString>>, ConfigError> {
        self.0.list(path, limit)
    }

    fn exists(&self, path: &Path) -> bool {
        self.0.exists(path)
    }

    fn service_port(&self, name: &str) -> Option<u16> {
        SystemFiles.service_port(name)
    }
}

/// What all the resolutions of one configuration may still spend together, and whether it
/// ran out (then every later resolution fails at once with the same error).
#[derive(Debug)]
struct Allowance {
    steps: AtomicU64,
    bytes: AtomicU64,
    /// 0 while it lasts; then [`EXHAUSTED_STEPS`] or [`EXHAUSTED_BYTES`].
    exhausted: AtomicU8,
}

const EXHAUSTED_STEPS: u8 = 1;
const EXHAUSTED_BYTES: u8 = 2;

impl Allowance {
    fn new(steps: u64, bytes: u64) -> Self {
        Self {
            steps: AtomicU64::new(steps),
            bytes: AtomicU64::new(bytes),
            exhausted: AtomicU8::new(0),
        }
    }

    /// The error a configuration that ran out gives.
    fn exhausted(&self) -> Option<ConfigError> {
        match self.exhausted.load(Ordering::Acquire) {
            EXHAUSTED_STEPS => Some(ConfigError::TooComplex),
            EXHAUSTED_BYTES => Some(ConfigError::TooMuchInput),
            _ => None,
        }
    }

    /// A resolution's budget: its own allowance, within what is left.
    fn budget(&self) -> Budget {
        Budget::granted(
            self.steps.load(Ordering::Acquire).min(MATCH_STEPS),
            self.bytes.load(Ordering::Acquire),
        )
    }

    /// Takes what a resolution spent, and remembers its running out.
    fn settle(&self, budget: &Budget, result: &Result<ResolvedHost, ConfigError>) {
        let (steps, bytes) = budget.spent();
        let take = |left: &AtomicU64, spent: u64| {
            // A closure that always answers: this cannot fail.
            let _ = left.try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                Some(left.saturating_sub(spent))
            });
        };
        take(&self.steps, steps);
        take(&self.bytes, bytes);
        let kind = match result {
            Err(ConfigError::TooComplex) => EXHAUSTED_STEPS,
            Err(ConfigError::TooMuchInput) => EXHAUSTED_BYTES,
            _ => return,
        };
        let _ = self
            .exhausted
            .compare_exchange(0, kind, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// What one [`SshConfig::resolve`] may still spend.
struct Spending {
    budget: Budget,
    resolutions: usize,
}

impl SshConfig {
    /// What `ssh` reads: the user's `~/.ssh/config` (under the context's home), then the
    /// system's `/etc/ssh/ssh_config` (on Windows `%ProgramData%\ssh\ssh_config`).
    ///
    /// # Errors
    /// As [`SshConfig::load_with_system`].
    pub fn load_openssh(local: LocalContext) -> Result<Self, ConfigError> {
        let user = local.home.join(".ssh").join("config");
        let system = local.system_config.clone();
        Self::load_with_system(&user, system.as_deref(), local)
    }

    /// Reads a user configuration file and, if given, a system one, as `ssh` reads them
    /// (`ssh.c` `process_config_files`): the user's first, then the system's, the first value
    /// found winning; each file starts with every line applying. A file that is missing, or
    /// that cannot be opened, is left out, as `ssh` leaves it out. The user's file and every
    /// included file must pass OpenSSH's rule about who could have written them
    /// ([`ConfigError::BadOwnerOrMode`]), on Windows the system's too; the system file's relative
    /// `Include`s are under `/etc/ssh` (`%ProgramData%\ssh`).
    ///
    /// For the user's own files only: they are read from this computer, `${VAR}` reads the
    /// context's environment, and errors quote them.
    ///
    /// # Errors
    /// [`ConfigError`] when a bound or the owner and mode rule is not met, an included file
    /// cannot be read, or a line is refused.
    pub fn load_with_system(
        user: &Path,
        system: Option<&Path>,
        local: LocalContext,
    ) -> Result<Self, ConfigError> {
        Self::load_with_system_from(Arc::new(SystemFiles), user, system, local)
    }

    /// [`SshConfig::load_with_system`] with the files from `files`, taken as the user's own.
    /// Not public: an import must not reach it (tests and fuzzing use [`fuzzing`]).
    fn load_with_system_from(
        files: Arc<dyn FileProvider>,
        user: &Path,
        system: Option<&Path>,
        local: LocalContext,
    ) -> Result<Self, ConfigError> {
        let files = Files::new(files, true);
        let mut tops = vec![TopFile {
            path: user.to_path_buf(),
            user: true,
            check: true,
        }];
        if let Some(system) = system {
            tops.push(TopFile {
                path: system.to_path_buf(),
                user: false,
                check: local.paths.system_file_is_checked(),
            });
        }
        // `read_config_file`'s answer is ignored for these two: one that cannot be opened is
        // left out. The bounds and the owner and mode rule still apply.
        let mut kept = Vec::new();
        for top in tops {
            let check = top.check.then_some(local.uid);
            match files.get(&top.path, check) {
                Ok(Some(_)) => kept.push(top),
                Ok(None) | Err(ConfigError::Read { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        Self::finish(files, kept, local)
    }

    /// Reads one configuration file of the user's and everything it includes, as
    /// `ssh -F <path>` does: no system file, and the owner and mode rule only for included
    /// files. A missing file is an empty configuration. A file the user did not write is
    /// read by the caller and given to [`SshConfig::from_text`].
    ///
    /// # Errors
    /// As [`SshConfig::load_with_system`], and when the file cannot be read.
    pub fn load(path: &Path, local: LocalContext) -> Result<Self, ConfigError> {
        Self::load_from(Arc::new(SystemFiles), path, local)
    }

    /// [`SshConfig::load`] with the files from `files`, taken as the user's own. Not public,
    /// as [`SshConfig::load_with_system_from`].
    fn load_from(
        files: Arc<dyn FileProvider>,
        path: &Path,
        local: LocalContext,
    ) -> Result<Self, ConfigError> {
        let files = Files::new(files, true);
        let tops = match files.get(path, None)? {
            Some(_) => vec![TopFile {
                path: path.to_path_buf(),
                user: true,
                check: false,
            }],
            None => Vec::new(),
        };
        Self::finish(files, tops, local)
    }

    /// Reads configuration text the user did not write (an imported file, a shared source),
    /// as the user's configuration without the system file. Nothing on this computer is read
    /// for it: each `Include` is reported in [`ResolvedHost::unevaluated`] instead. `${VAR}`
    /// sees no environment, whatever `local` holds, and errors quote none of the text.
    ///
    /// # Errors
    /// As [`SshConfig::load_with_system`], [redacted](ConfigError::redacted).
    pub fn from_text(text: &str, local: LocalContext) -> Result<Self, ConfigError> {
        Self::from_bundle(text, MemoryFiles::new(), local)
    }

    /// [`SshConfig::from_text`] with the files it came with (an imported folder): its
    /// `Include`s read those, at the paths they would have on this computer, and nothing
    /// else. Their owner and mode are not checked: they are not this computer's files.
    ///
    /// Which system wrote it is not known, so an `Include` is read the same on all of them: `/` and
    /// `\` both divide its parts, nothing in it is quoted, a drive may come first, and names count as
    /// they are written. One that names nothing that way is reported like any other.
    ///
    /// # Errors
    /// As [`SshConfig::from_text`].
    pub fn from_bundle(
        text: &str,
        bundle: MemoryFiles,
        local: LocalContext,
    ) -> Result<Self, ConfigError> {
        let local = local.for_someone_elses();
        let files = Files::new(Arc::new(Bundle(bundle)), false);
        let read = files
            .insert_text(Path::new(TEXT_NAME), text.as_bytes())
            .and_then(|()| {
                let tops = vec![TopFile {
                    path: PathBuf::from(TEXT_NAME),
                    user: true,
                    check: false,
                }];
                Self::finish(files, tops, local)
            });
        read.map_err(ConfigError::redacted)
    }

    /// Whether this is the user's own configuration (a `load` constructor) rather than one
    /// someone else wrote ([`SshConfig::from_text`], [`SshConfig::from_bundle`]).
    #[must_use]
    pub fn is_users_own(&self) -> bool {
        self.files.trusted()
    }

    /// Reads every file that does not depend on the host, so their errors show now, and
    /// collects the host names.
    fn finish(files: Files, tops: Vec<TopFile>, local: LocalContext) -> Result<Self, ConfigError> {
        let mut host_names: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut walk = reader::StaticWalk {
            files: &files,
            local: &local,
            count: 0,
            bytes: 0,
            not_read: 0,
        };
        for top in &tops {
            walk.walk(top, &mut |file| {
                for line in &file.lines {
                    let keywords::Directive::Host(patterns) = &line.directive else {
                        continue;
                    };
                    for name in patterns.iter() {
                        if name.starts_with('!') || name.contains(['*', '?']) || name.is_empty() {
                            continue;
                        }
                        if seen.insert(name.to_owned()) {
                            if host_names.len() >= MAX_HOST_NAMES {
                                return Err(ConfigError::TooManyHosts);
                            }
                            host_names.push(name.to_owned());
                        }
                    }
                }
                Ok(())
            })?;
        }
        let includes_not_read = walk.not_read;
        Ok(Self {
            files: Arc::new(files),
            allowance: Arc::new(Allowance::new(TOTAL_STEPS, TOTAL_WALK)),
            tops,
            host_names,
            includes_not_read,
            local,
        })
    }

    /// How many `Include` paths of a configuration the user did not write name none of the files
    /// it came with ([`SshConfig::from_text`], [`SshConfig::from_bundle`]), whether or not a host
    /// needs them: the hosts they would name are not in [`SshConfig::host_names`]. Paths with
    /// `%` tokens depend on the host and are not counted.
    #[must_use]
    pub fn includes_not_read(&self) -> usize {
        self.includes_not_read
    }

    /// The concrete host names of the `Host` lines (no patterns, no negations), in order, for
    /// the import list: those of the files read when loading (`Include`s with tokens or
    /// variables depend on the host and are not followed here). At most
    /// [`MAX_HOST_NAMES`].
    #[must_use]
    pub fn host_names(&self) -> Vec<String> {
        self.host_names.clone()
    }

    /// Resolves a host as `ssh` would before connecting.
    ///
    /// # Errors
    /// [`ConfigError`] for a line refused, a file that cannot be read, a token that cannot be
    /// expanded, a `ProxyJump` that cannot be read, a jump loop or a chain that is too long,
    /// `RefuseConnection`, a host or user name `ssh` refuses, or a bound passed. Redacted
    /// ([`ConfigError::redacted`]) when the configuration is not the user's own.
    pub fn resolve(&self, query: &Query) -> Result<ResolvedHost, ConfigError> {
        if let Some(error) = self.allowance.exhausted() {
            return Err(error);
        }
        let mut spending = Spending {
            budget: self.allowance.budget(),
            resolutions: 0,
        };
        let resolved = self.resolve_at(query, 0, None, &mut spending);
        self.allowance.settle(&spending.budget, &resolved);
        if self.files.trusted() {
            resolved
        } else {
            resolved.map_err(ConfigError::redacted)
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the steps of ssh.c after reading the configuration, in its order"
    )]
    /// One host: `query` as `ssh` is run for it, with `given` the hop before it when it is a
    /// later hop of a chain (`ssh -J <…,given> <host>`).
    fn resolve_at(
        &self,
        query: &Query,
        depth: usize,
        given: Option<&HopSpec>,
        spending: &mut Spending,
    ) -> Result<ResolvedHost, ConfigError> {
        spending.resolutions += 1;
        if depth > MAX_JUMP_DEPTH || spending.resolutions > MAX_RESOLUTIONS {
            return Err(ConfigError::JumpChainTooLong);
        }
        if query.host.len() > MAX_HOST_LEN || !jump::valid_hostname(&query.host) {
            return Err(ConfigError::BadHost(Some(excerpt(&query.host))));
        }
        if let Some(user) = &query.user
            && !jump::valid_ruser(user)
        {
            return Err(ConfigError::BadUser(Some(excerpt(user))));
        }
        if query.port == Some(0) {
            return Err(ConfigError::BadPort);
        }

        let mut resolution = Resolution::new(
            &self.files,
            &self.local,
            &mut spending.budget,
            &query.host,
            query.user.as_deref(),
            query.port,
            given.map(|hop| hop.host.as_str()),
        );
        resolution.pass(&self.tops)?;

        let environment = |name: &str| self.local.variable(name);
        let mut tokens = self.local.tokens(&query.host);
        tokens.remote_host = query.host.clone();
        let mut expansions = Vec::new();
        // `ssh.c`: `HostName` with `%h` expanded, lower-cased unless an address, an address
        // in canonical form.
        let host_name = match &resolution.options.host_name {
            Some(name) => {
                let result = expand(name, TokenSet::HostName, &tokens, &environment)?;
                record(&mut expansions, "hostname", name, &result);
                result
            }
            None => query.host.clone(),
        };
        let host_name = normalise_host(&host_name);
        let canonicalize = resolution
            .options
            .canonicalize_host_name
            .as_deref()
            .is_some_and(|value| !matches!(value, "no" | "false"));
        if resolution.want_final_pass || canonicalize {
            resolution.final_pass(&self.tops, &host_name, canonicalize)?;
        }
        let mut options = resolution.options;
        if canonicalize && let Some(value) = options.canonicalize_host_name.clone() {
            // `CanonicalizeHostname` looks names up in DNS, which is not done here.
            options.unevaluated("canonicalizehostname", &value);
        } else {
            // Nothing is looked up, so the domains decide nothing.
            options
                .undecided
                .retain(|item| item.keyword != "canonicaldomains");
        }

        let port = options.port.unwrap_or(DEFAULT_PORT);
        tokens.port = port.to_string();
        tokens.remote_host.clone_from(&host_name);
        let host_key_alias = options
            .host_key_alias
            .as_ref()
            .map(|alias| alias.to_ascii_lowercase());
        // `%k`: the alias (lower-cased, as `ssh.c` lower-cases it first) or the host as typed.
        tokens.key_alias = host_key_alias.clone().unwrap_or_else(|| query.host.clone());

        // A later hop of a chain has its jump given (`-J`); its own does not apply.
        let hops = match (&options.jump_host, given) {
            (_, Some(_)) => None,
            (Some(JumpHost::Hops { value, .. }), None) => {
                jump::parse_jump(value, self.files.provider())?
            }
            (Some(JumpHost::None) | None, None) => None,
        };
        let last_hop = given.or_else(|| hops.as_ref().and_then(|hops| hops.last()));
        tokens.jump_host = last_hop.map(|hop| hop.host.clone()).unwrap_or_default();
        let command = options
            .proxy_command
            .clone()
            .filter(|command| !command.eq_ignore_ascii_case("none"));

        // `ssh.c` refuses a last hop that is the host itself, with the same port and user
        // (the user as configured, before expansion).
        let configured_user = options
            .user
            .clone()
            .unwrap_or_else(|| self.local.user.clone());
        if let Some(last) = last_hop
            && last.host == host_name
            && last.port.unwrap_or(DEFAULT_PORT) == port
            && last.user.as_deref().unwrap_or(&configured_user) == configured_user
        {
            return Err(ConfigError::JumpLoop(Some(excerpt(&last.host))));
        }

        let user = match (&query.user, &options.user) {
            (Some(user), _) => user.clone(),
            (None, Some(user)) => {
                let result = expand(user, TokenSet::User, &tokens, &environment)?;
                record(&mut expansions, "user", user, &result);
                // A user changed by expansion is checked as one typed would be. Quoted as it is
                // written: the value of a variable may be a secret.
                if result != *user && !jump::valid_ruser(&result) {
                    return Err(ConfigError::BadUser(Some(excerpt(user))));
                }
                result
            }
            (None, None) => self.local.user.clone(),
        };
        tokens.remote_user.clone_from(&user);
        tokens.hash = connection_hash(&tokens);

        // `keyword` is `None` for OpenSSH's defaults, which no configuration wrote.
        let mut files = |keyword: Option<&'static str>,
                         paths: &[String]|
         -> Result<Vec<PathBuf>, ConfigError> {
            paths
                .iter()
                .map(|path| {
                    let result = self.local.file(path, &tokens)?;
                    if let Some(keyword) = keyword {
                        record(&mut expansions, keyword, path, &result);
                    }
                    Ok(PathBuf::from(result))
                })
                .collect()
        };
        let written = |list: &[(String, bool)]| -> Vec<String> {
            list.iter().map(|(path, _)| path.clone()).collect()
        };
        let identity_files = files(Some("identityfile"), &written(&options.identity_files))?;
        let certificate_files = files(
            Some("certificatefile"),
            &written(&options.certificate_files),
        )?;
        let user_known = known_hosts_list(
            options.user_known_hosts_files.as_ref(),
            &["~/.ssh/known_hosts", "~/.ssh/known_hosts2"],
        );
        let user_known_hosts_files = files(
            options
                .user_known_hosts_files
                .is_some()
                .then_some("userknownhostsfile"),
            &user_known,
        )?;
        // `ssh.c` expands each `RevokedHostKeys` file with `~` and the connection tokens.
        let revoked = known_hosts_list(options.revoked_host_keys.as_ref(), &[]);
        let revoked_host_keys = files(Some("revokedhostkeys"), &revoked)?;
        // `GlobalKnownHostsFile` is used as written.
        let system_known_hosts: Vec<&str> = self
            .local
            .system_known_hosts
            .iter()
            .map(String::as_str)
            .collect();
        let global_known_hosts_files: Vec<PathBuf> = known_hosts_list(
            options.global_known_hosts_files.as_ref(),
            &system_known_hosts,
        )
        .iter()
        .map(|path| PathBuf::from(self.local.paths.with_program_data(path).into_owned()))
        .collect();

        let mut refused_agents = Vec::new();
        let mut agent = |keyword, written: Option<&String>| match written {
            Some(written) => agent::read(
                keyword,
                written,
                &tokens,
                &self.local,
                self.files.trusted(),
                &mut refused_agents,
            ),
            None => Ok(None),
        };
        let identity_agent = agent("identityagent", options.identity_agent.as_ref())?;
        // Of a path to forward only whether it may be named is told: no connection carries it.
        agent("forwardagent", options.forward_agent.as_ref())?;

        // A hop has no session of its own: `ssh -W` runs nothing there and forwards nothing else.
        let end = depth == 0;
        let (session, not_used) =
            session::read(&options, &refused_agents, end, &mut spending.budget)?;
        let identities_only = session::is_on(&options, "identitiesonly");
        let remote_command = match options.text("remotecommand") {
            Some(command)
                if end
                    && session::runs_a_command(&options)
                    && !command.eq_ignore_ascii_case("none") =>
            {
                match expand(command, TokenSet::Command, &tokens, &environment) {
                    Ok(command) => Some(command),
                    // `ssh` stops here. No import carries it, so there it costs nobody the host.
                    Err(error) if self.files.trusted() => return Err(error),
                    Err(_) => None,
                }
            }
            _ => None,
        };

        let proxy = match (hops, command) {
            (Some(hops), _) => Proxy::Jump(self.resolve_chain(&hops, depth, spending)?),
            (None, Some(command)) => Proxy::Command(command),
            (None, None) => Proxy::Direct,
        };

        let mut unsupported: Vec<String> = options
            .unknown
            .iter()
            .cloned()
            .chain(
                options
                    .set
                    .iter()
                    .filter(|keyword| NOT_CARRIED.contains(keyword))
                    .map(|keyword| (*keyword).to_owned()),
            )
            .collect();
        unsupported.sort();
        unsupported.dedup();

        let unevaluated = options.unevaluated;
        let mut powers = Vec::new();
        if let Proxy::Command(command) = &proxy {
            powers.push(Power::ProxyCommand(command.clone()));
        }
        powers.extend(
            unevaluated
                .iter()
                .filter(|item| item.criterion == "exec")
                .map(|item| Power::MatchExec(item.argument.clone())),
        );
        powers.extend(identity_files.iter().cloned().map(Power::IdentityFile));
        powers.extend(
            certificate_files
                .iter()
                .cloned()
                .map(Power::CertificateFile),
        );
        powers.extend(host_key_alias.iter().cloned().map(Power::HostKeyAlias));
        // Each whole, and with no file in it for `none`: that changes whom is trusted as well.
        for (is_set, power) in [
            (
                options.user_known_hosts_files.is_some(),
                Power::UserKnownHostsFile(user_known_hosts_files.clone()),
            ),
            (
                options.global_known_hosts_files.is_some(),
                Power::GlobalKnownHostsFile(global_known_hosts_files.clone()),
            ),
            (
                options.revoked_host_keys.is_some(),
                Power::RevokedHostKeys(revoked_host_keys.clone()),
            ),
        ] {
            powers.extend(is_set.then_some(power));
        }
        if let Some(IdentityAgent::At(agent)) = &identity_agent {
            powers.push(Power::IdentityAgent(agent.clone()));
        }
        powers.extend(expansions.iter().cloned().map(Power::Expansion));
        let host_key_algorithms = options
            .host_key_algorithms
            .as_deref()
            .map(AlgorithmList::parse);
        let ca_signature_algorithms = options
            .ca_signature_algorithms
            .as_deref()
            .map(AlgorithmList::parse);
        // Removing (`-`) only narrows the defaults; every other form can widen them.
        let widens = |list: &&AlgorithmList| !matches!(list, AlgorithmList::Remove(_));
        powers.extend(
            host_key_algorithms
                .iter()
                .filter(widens)
                .cloned()
                .map(Power::HostKeyAlgorithms),
        );
        powers.extend(
            ca_signature_algorithms
                .iter()
                .filter(widens)
                .cloned()
                .map(Power::CaSignatureAlgorithms),
        );
        powers.extend(session.forward_agent.then_some(Power::ForwardAgent));
        powers.extend(session.forward_x11.then_some(Power::ForwardX11));
        powers.extend(session.forwardings.iter().cloned().map(Power::Forwarding));

        let strict_host_key_checking =
            options
                .strict_host_key_checking
                .as_deref()
                .map(|value| match value {
                    "true" | "yes" => StrictHostKeyChecking::Yes,
                    "ask" => StrictHostKeyChecking::Ask,
                    "accept-new" => StrictHostKeyChecking::AcceptNew,
                    // "false", "no", "off".
                    _ => StrictHostKeyChecking::No,
                });

        Ok(ResolvedHost {
            original_host: query.host.clone(),
            host_name,
            port,
            user,
            proxy,
            identity_files,
            certificate_files,
            user_known_hosts_files,
            global_known_hosts_files,
            host_key_alias,
            host_key_algorithms,
            ca_signature_algorithms,
            strict_host_key_checking,
            revoked_host_keys,
            server_alive_interval: options
                .server_alive_interval
                .or(options.server_alive_none.then_some(0)),
            server_alive_count_max: options.server_alive_count_max,
            identity_agent,
            refused_agents,
            unevaluated,
            undecided: options.undecided,
            expansions,
            identities_only,
            forward_agent: session.forward_agent,
            forward_x11: session.forward_x11,
            forwardings: session.forwardings,
            set_env: Environ(session.set_env),
            send_env: session.send_env,
            remote_command,
            not_used,
            unsupported,
            powers,
        })
    }

    /// The hops of a `ProxyJump` list, each resolved: the first through its own configuration
    /// (its own jump hosts come before it), the others with the jump given to them by `ssh -J`
    /// (`ssh.c` builds `ssh -J <earlier hops> <hop>`), so their own `ProxyJump` and
    /// `ProxyCommand` do not apply.
    fn resolve_chain(
        &self,
        hops: &[HopSpec],
        depth: usize,
        spending: &mut Spending,
    ) -> Result<Vec<ResolvedHost>, ConfigError> {
        let mut chain = Vec::new();
        for (index, hop) in hops.iter().enumerate() {
            let query = Query {
                host: hop.host.clone(),
                user: hop.user.clone(),
                port: hop.port,
            };
            let given = index.checked_sub(1).and_then(|before| hops.get(before));
            let mut resolved = self.resolve_at(&query, depth + 1, given, spending)?;
            let own = std::mem::replace(&mut resolved.proxy, Proxy::Direct);
            if index == 0 {
                match own {
                    Proxy::Jump(before) => chain.extend(before),
                    Proxy::Command(command) => resolved.proxy = Proxy::Command(command),
                    Proxy::Direct => {}
                }
            }
            chain.push(resolved);
            if chain.len() > MAX_JUMP_HOPS {
                return Err(ConfigError::JumpChainTooLong);
            }
        }
        Ok(chain)
    }
}

/// The user's own configuration read from any [`FileProvider`], for this crate's tests and
/// the cargo-fuzz targets (feature `fuzzing`, never enabled by the application, which reads
/// the user's files with [`SshConfig::load_openssh`] and the others with
/// [`SshConfig::from_text`] or [`SshConfig::from_bundle`]).
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use std::path::Path;
    use std::sync::Arc;

    use crate::{ConfigError, FileProvider, LocalContext, SshConfig};

    /// [`SshConfig::load_with_system`] with the files from `files`.
    ///
    /// # Errors
    /// As [`SshConfig::load_with_system`].
    pub fn load_with_system_from(
        files: Arc<dyn FileProvider>,
        user: &Path,
        system: Option<&Path>,
        local: LocalContext,
    ) -> Result<SshConfig, ConfigError> {
        SshConfig::load_with_system_from(files, user, system, local)
    }

    /// [`SshConfig::load`] with the files from `files`.
    ///
    /// # Errors
    /// As [`SshConfig::load`].
    pub fn load_from(
        files: Arc<dyn FileProvider>,
        path: &Path,
        local: LocalContext,
    ) -> Result<SshConfig, ConfigError> {
        SshConfig::load_from(files, path, local)
    }
}

/// `ssh` lower-cases host names and writes addresses in canonical form, exactly as the
/// known-hosts check names the host.
fn normalise_host(name: &str) -> String {
    asya_connect_hostkeys::canonical_host_name(name)
}

/// `%C`: SHA-1 of `%l%h%p%r%j`, in lower-case hex (`ssh_connection_hash`).
fn connection_hash(tokens: &Tokens) -> String {
    let mut hasher = Sha1::new();
    for part in [
        &tokens.this_host,
        &tokens.remote_host,
        &tokens.port,
        &tokens.remote_user,
        &tokens.jump_host,
    ] {
        hasher.update(part.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Records an expansion when it changed the value.
fn record(expansions: &mut Vec<Expansion>, keyword: &'static str, written: &str, result: &str) {
    if written != result {
        expansions.push(Expansion {
            keyword,
            written: written.to_owned(),
            result: result.to_owned(),
        });
    }
}

/// A file list: the defaults when unset, nothing for `none`.
fn known_hosts_list(value: Option<&Vec<String>>, defaults: &[&str]) -> Vec<String> {
    match value {
        None => defaults.iter().map(|&path| path.to_owned()).collect(),
        Some(list)
            if list
                .first()
                .is_some_and(|first| first.eq_ignore_ascii_case("none")) =>
        {
            Vec::new()
        }
        Some(list) => list.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local() -> LocalContext {
        LocalContext::new("alice", 1000, "/h", "desk.example.org")
    }

    fn with_allowance(config: SshConfig, steps: u64, bytes: u64) -> SshConfig {
        SshConfig {
            allowance: Arc::new(Allowance::new(steps, bytes)),
            ..config
        }
    }

    fn left(config: &SshConfig) -> (u64, u64) {
        (
            config.allowance.steps.load(Ordering::Acquire),
            config.allowance.bytes.load(Ordering::Acquire),
        )
    }

    fn as_u64(value: usize) -> u64 {
        u64::try_from(value).unwrap()
    }

    #[test]
    fn the_approval_digest_is_stable() {
        let text = "Host db\n  HostName db.example.org\n  User ops\n  ProxyJump gw.example.org:2222\n  \
                    ForwardAgent yes\n  LocalForward 8080 web.example.org:80\n  \
                    HostKeyAlgorithms +ssh-rsa\n  HostKeyAlias alias\n  \
                    UserKnownHostsFile /h/hosts\nHost gw*\n  User jump\n  \
                    ProxyCommand nc %h %p\n  UserKnownHostsFile none\n  \
                    GlobalKnownHostsFile /etc/a /etc/b\n  RevokedHostKeys none\n";
        let config = SshConfig::from_text(text, local()).unwrap();
        let host = config.resolve(&Query::new("db")).unwrap();
        // Written out by hand from the documentation of `approval_digest`, without the code above.
        let number = |value: u64| value.to_be_bytes().to_vec();
        let text = |text: &str| [number(as_u64(text.len())), text.into()].concat();
        let expected = [
            b"asya-connect-ssh-config-v2".to_vec(),
            number(2),
            // gw
            text("gw.example.org"),
            vec![0x08, 0xae],
            text("jump"),
            number(4),
            vec![1],
            text("nc %h %p"),
            text("gw.example.org"),
            vec![6],
            number(0),
            vec![7],
            number(2),
            text("/etc/a"),
            text("/etc/b"),
            vec![8],
            number(0),
            // db
            text("db.example.org"),
            vec![0, 22],
            text("ops"),
            number(5),
            vec![5],
            text("alias"),
            vec![6],
            number(1),
            text("/h/hosts"),
            vec![11, b'+'],
            text("ssh-rsa"),
            vec![13],
            vec![15],
            text("localhost"),
            vec![0x1f, 0x90],
            text("web.example.org"),
            vec![0, 80],
        ]
        .concat();
        assert_eq!(host.approval_digest(), ConfigDigest::of(&expected));
    }

    #[test]
    fn a_list_of_files_that_is_set_is_a_power_and_none_is_an_empty_one() {
        let powers = |text: &str| -> Vec<Power> {
            let config = SshConfig::from_text(text, local()).unwrap();
            let host = config.resolve(&Query::new("a")).unwrap();
            host.powers().into_iter().cloned().collect()
        };
        let files = |files: &[&str]| files.iter().map(PathBuf::from).collect::<Vec<_>>();
        let lists: [(&str, fn(Vec<PathBuf>) -> Power); 3] = [
            ("UserKnownHostsFile", Power::UserKnownHostsFile),
            ("GlobalKnownHostsFile", Power::GlobalKnownHostsFile),
            ("RevokedHostKeys", Power::RevokedHostKeys),
        ];
        for (keyword, power) in lists {
            for none in ["none", "NONE"] {
                assert_eq!(
                    powers(&format!("Host a\n  {keyword} {none}\n")),
                    [power(Vec::new())],
                    "{keyword} {none}"
                );
                // On a jump host it is asked about as well.
                assert_eq!(
                    powers(&format!(
                        "Host a\n  ProxyJump gw\nHost gw\n  {keyword} {none}\n"
                    )),
                    [power(Vec::new())],
                    "{keyword} {none} on a jump host"
                );
            }
            assert_eq!(
                powers(&format!("Host a\n  {keyword} /k/1 /k/2\n")),
                [power(files(&["/k/1", "/k/2"]))],
                "{keyword}"
            );
            // The first line decides, so `none` there shuts a later one out.
            assert_eq!(
                powers(&format!(
                    "Host a\n  {keyword} none\nHost *\n  {keyword} /k/1\n"
                )),
                [power(Vec::new())],
                "{keyword}"
            );
        }
        assert!(powers("Host a\n  Port 22\n").is_empty());
    }

    #[test]
    fn the_approval_digest_tells_every_list_of_files_from_every_other() {
        let digest = |lines: &str, hop: &str| {
            let text = format!("Host a\n  ProxyJump gw\n{lines}Host gw\n  Port 22\n{hop}");
            let config = SshConfig::from_text(&text, local()).unwrap();
            config.resolve(&Query::new("a")).unwrap().approval_digest()
        };
        let mut seen = vec![digest("", "")];
        for keyword in [
            "UserKnownHostsFile",
            "GlobalKnownHostsFile",
            "RevokedHostKeys",
        ] {
            for value in ["none", "/k/1", "/k/2", "/k/1 /k/2", "/k/2 /k/1"] {
                let line = format!("  {keyword} {value}\n");
                seen.push(digest(&line, ""));
                seen.push(digest("", &line));
            }
        }
        for (index, one) in seen.iter().enumerate() {
            assert!(!seen[..index].contains(one), "{index}");
        }
    }

    #[test]
    fn the_approval_digest_covers_the_whole_way() {
        let digest = |text: &str, query: &str| {
            let config = SshConfig::from_text(text, local()).unwrap();
            config
                .resolve(&Query::new(query))
                .unwrap()
                .approval_digest()
        };
        let base = "Host a b\n  HostName db.example.org\n  ProxyJump gw\n  IdentityFile /k/a\n\
                    Host gw\n  HostName gw.example.org\n  IdentityFile /k/gw\n";
        let was = digest(base, "a");
        assert_eq!(was, digest(base, "a"));
        // Another name for the same way, with nothing that hangs on the name.
        assert_eq!(was, digest(base, "b"));
        for (from, to) in [
            ("db.example.org", "other.example.org"),
            ("gw.example.org", "other.example.org"),
            ("/k/a", "/k/b"),
            ("/k/gw", "/k/b"),
            ("ProxyJump gw", "ProxyJump root@gw"),
            ("ProxyJump gw", "ProxyJump gw:2222"),
            ("ProxyJump gw", "ProxyJump none"),
            ("ProxyJump gw", "ProxyJump gw\n  User root"),
            ("ProxyJump gw", "ProxyJump gw\n  Port 2222"),
            ("ProxyJump gw", "ProxyJump gw\n  ForwardAgent yes"),
            ("ProxyJump gw", "ProxyJump gw\n  ForwardX11 yes"),
            ("ProxyJump gw", "ProxyJump gw\n  DynamicForward 1080"),
        ] {
            assert_ne!(was, digest(&base.replace(from, to), "a"), "{to}");
        }
        // What a setting does to the server alone changes nothing.
        let quiet = base.replace(
            "ProxyJump gw",
            "ProxyJump gw\n  SetEnv A=b\n  Compression yes",
        );
        assert_eq!(was, digest(&quiet, "a"));
        // `%n` in a command is what was typed.
        let command = "Host a b\n  HostName db.example.org\n  ProxyCommand nc %n 22\n";
        assert_ne!(digest(command, "a"), digest(command, "b"));
    }

    #[test]
    fn walked_bytes_are_shared_by_every_resolution() {
        // P18: a megabyte included fifteen times in a block that never applies, walked again
        // for every host.
        let names: Vec<String> = (0..9_999).map(|index| format!("h{index}")).collect();
        let text = format!(
            "Host {}\n  User u\nHost zzz\n  Include {}\n",
            names.join(" "),
            "f ".repeat(15)
        );
        let filler = "Port 22\n".repeat(131_000);
        let walked_once = as_u64(4 + text.len() / 16 + 15 * (131_000 + filler.len() / 16));
        let bundle = MemoryFiles::new().with_file("/h/.ssh/f", filler, 0, 0o644);
        let config = SshConfig::from_bundle(&text, bundle, local()).unwrap();
        let config = with_allowance(config, TOTAL_STEPS, 3 * walked_once + 1);
        for host in names.iter().take(3) {
            config.resolve(&Query::new(host.clone())).unwrap();
        }
        assert_eq!(left(&config).1, 1);
        let error = config.resolve(&Query::new("h3")).unwrap_err();
        assert!(matches!(error, ConfigError::TooMuchInput), "{error:?}");
        // From then on, at once: nothing more is walked.
        let before = left(&config);
        for host in names.iter().skip(4).take(100) {
            let error = config.resolve(&Query::new(host.clone())).unwrap_err();
            assert!(matches!(error, ConfigError::TooMuchInput), "{error:?}");
        }
        assert_eq!(left(&config), before);
        // At the real allowance, every host of this configuration would be walked ten times
        // over what is allowed: it fails after a few hundred, not after all of them.
        assert!(walked_once * 9_999 > 10 * TOTAL_WALK);
    }

    #[test]
    fn matching_steps_are_shared_by_every_resolution() {
        // P20: backtracking patterns before long host names, each resolution within its own
        // allowance.
        let mut text = format!("Host {}b\n", "*a".repeat(50)).repeat(20);
        for index in 0..200 {
            text.push_str(&format!("Host {}{index:03}\n  Port 2\n", "a".repeat(100)));
        }
        let config = SshConfig::from_bundle(&text, MemoryFiles::new(), local()).unwrap();
        let hosts = config.host_names();
        let before = left(&config).0;
        config.resolve(&Query::new(hosts[0].clone())).unwrap();
        let once = before - left(&config).0;
        assert!(once > 20 * 100 * 100 && once < MATCH_STEPS, "{once}");
        let config = with_allowance(config, 2 * once + once / 2, TOTAL_WALK);
        config.resolve(&Query::new(hosts[1].clone())).unwrap();
        config.resolve(&Query::new(hosts[2].clone())).unwrap();
        let error = config.resolve(&Query::new(hosts[3].clone())).unwrap_err();
        assert!(matches!(error, ConfigError::TooComplex), "{error:?}");
        let stuck = left(&config);
        for host in hosts.iter().skip(4) {
            let error = config.resolve(&Query::new(host.clone())).unwrap_err();
            assert!(matches!(error, ConfigError::TooComplex), "{error:?}");
        }
        assert_eq!(left(&config), stuck);
    }

    #[test]
    fn a_large_real_configuration_fits_the_allowance() {
        // 10,000 hosts (the most listed), each with its own block, and a pattern for all:
        // resolving every one of them stays within what all resolutions may spend.
        let mut text = String::from("Host *.example.org\n  IdentityFile ~/.ssh/id_ed25519\n");
        for index in 0..10_000 {
            text.push_str(&format!(
                "Host web{index:05}.example.org\n  HostName 192.0.2.{}\n  User deploy\n",
                index % 250 + 1
            ));
        }
        let config = SshConfig::from_bundle(&text, MemoryFiles::new(), local()).unwrap();
        let mut most = (0, 0);
        for host in [
            "web00000.example.org",
            "web05000.example.org",
            "web09999.example.org",
        ] {
            let before = left(&config);
            config.resolve(&Query::new(host)).unwrap();
            let after = left(&config);
            most.0 = most.0.max(before.0 - after.0);
            most.1 = most.1.max(before.1 - after.1);
        }
        assert!(most.0 * 10_000 < TOTAL_STEPS / 2, "{most:?}");
        assert!(most.1 * 10_000 < TOTAL_WALK / 2, "{most:?}");
    }

    /// A computer with Windows, as [`LocalContext::from_system`] would say it is.
    fn windows() -> LocalContext {
        LocalContext::new("alice", 1, r"C:\Users\alice", "desk").with_paths(Paths::Windows {
            program_data: Some(r"C:\ProgramData".to_owned()),
        })
    }

    #[test]
    fn windows_has_its_own_folders_and_paths() {
        let user = r"C:\Users\alice\.ssh\config";
        let system = windows().system_config.unwrap();
        assert_eq!(system, Path::new(r"C:\ProgramData\ssh\ssh_config"));
        let files = MemoryFiles::new()
            .with_file(
                user,
                "Include conf.d\\*.conf ~\\more __PROGRAMDATA__/team/x\r\n\
                 IdentityFile ~\\.ssh\\id_%i\r\nIdentityFile D:\\keys\\id\r\n\
                 UserKnownHostsFile __PROGRAMDATA__\\ssh\\team\r\n",
                0,
                0o644,
            )
            .with_file(
                r"C:\Users\alice\.ssh\conf.d\a.conf",
                "Port 2201\r\n",
                0,
                0o644,
            )
            .with_file(r"C:\Users\alice\more", "User from-more\r\n", 0, 0o644)
            .with_file(r"C:\ProgramData\team\x", "HostKeyAlias team\r\n", 0, 0o644)
            .with_file(&system, "Include site\r\n", 0, 0o644)
            .with_file(
                r"C:\ProgramData\ssh\site",
                "HostName site.example.org\r\n",
                0,
                0o644,
            );
        let load = |files: MemoryFiles| {
            SshConfig::load_with_system_from(
                Arc::new(files),
                Path::new(user),
                Some(&system),
                windows(),
            )
        };
        let host = load(files).unwrap().resolve(&Query::new("a")).unwrap();
        assert_eq!((host.user.as_str(), host.port), ("from-more", 2201));
        assert_eq!(host.host_name, "site.example.org");
        assert_eq!(host.host_key_alias.as_deref(), Some("team"));
        assert_eq!(
            host.identity_files,
            [
                PathBuf::from(r"C:\Users\alice/.ssh\id_1"),
                PathBuf::from(r"D:\keys\id")
            ]
        );
        assert_eq!(
            host.user_known_hosts_files,
            [PathBuf::from(r"C:\ProgramData\ssh\team")]
        );
        assert_eq!(
            host.global_known_hosts_files,
            [
                PathBuf::from(r"C:\ProgramData\ssh\ssh_known_hosts"),
                PathBuf::from(r"C:\ProgramData\ssh\ssh_known_hosts2")
            ]
        );
        // Every user may make a folder in `%ProgramData%`, so there the system's file is checked too.
        let error =
            load(MemoryFiles::new().with_file(&system, "Port 2\n", 1001, 0o666)).unwrap_err();
        assert!(matches!(error, ConfigError::BadOwnerOrMode(_)), "{error:?}");
        // No file of another computer is looked for.
        for path in [
            "//server.example.com/share/x",
            r"\\\\server.example.com\share\x",
        ] {
            let text = format!("Include {path}\n");
            let error = load(MemoryFiles::new().with_file(user, text, 0, 0o644)).unwrap_err();
            assert!(
                matches!(error, ConfigError::BadInclude(_)),
                "{path}: {error:?}"
            );
        }
    }

    #[test]
    fn what_somebody_else_wrote_is_read_the_same_on_every_system() {
        let text = "Include conf.d\\a //server.example.com/x\nHost *\n  \
                    IdentityFile ~\\.ssh\\id\n  IdentityFile C:\\keys\\id\n";
        for (local, home) in [(local(), "/h"), (windows(), r"C:\Users\alice")] {
            let bundle = MemoryFiles::new().with_file(
                format!("{home}/.ssh/conf.d/a"),
                "Host a\n  Port 2201\n",
                0,
                0o644,
            );
            let config = SshConfig::from_bundle(text, bundle, local).unwrap();
            assert_eq!(config.host_names(), ["a"], "{home}");
            assert_eq!(config.includes_not_read(), 1, "{home}");
            let host = config.resolve(&Query::new("a")).unwrap();
            assert_eq!(host.port, 2201, "{home}");
            assert_eq!(
                host.identity_files,
                [
                    PathBuf::from(format!("{home}/.ssh/id")),
                    PathBuf::from(r"C:\keys\id")
                ],
                "{home}"
            );
        }
    }

    #[test]
    fn include_home_is_only_for_include() {
        // `ssh`: `~` in an `Include` (and the `~/.ssh` of a relative one) from `$HOME`, `~`
        // and `%d` in options from the password database.
        let files = MemoryFiles::new()
            .with_file(
                "/h/.ssh/config",
                "Include relative ~/tilde\nUserKnownHostsFile ~/kh %d/kh2\n",
                1000,
                0o600,
            )
            .with_file("/env/.ssh/relative", "Port 2201\n", 1000, 0o600)
            .with_file("/env/tilde", "User from-env-home\n", 1000, 0o600)
            .with_file("/h/.ssh/relative", "Port 2299\n", 1000, 0o600)
            .with_file("/h/tilde", "User from-database-home\n", 1000, 0o600);
        let context = local().with_include_home("/env");
        assert_eq!(context.home(), Path::new("/h"));
        assert_eq!(context.include_home(), Path::new("/env"));
        let host = SshConfig::load_from(Arc::new(files), Path::new("/h/.ssh/config"), context)
            .unwrap()
            .resolve(&Query::new("a"))
            .unwrap();
        assert_eq!(host.port, 2201);
        assert_eq!(host.user, "from-env-home");
        assert_eq!(
            host.user_known_hosts_files,
            vec![PathBuf::from("/h/kh"), PathBuf::from("/h/kh2")]
        );
        // Without one, `~` in an `Include` is the home.
        assert_eq!(local().include_home(), Path::new("/h"));
    }
}
