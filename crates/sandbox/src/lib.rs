//! Confinement of Asya Connect's workers and helpers: the same interface on every system, one
//! folder per system behind it (docs/PORT.md sections 2, 3.2, 5 and 7, ARCHITECTURE 2.2 and 2.3).
//!
//! # The order
//!
//! The order of these calls is the contract. Nothing a server wrote, no credential and no shared
//! memory reaches a worker before both checks of the main process agreed.
//!
//! | Main process | Worker |
//! | --- | --- |
//! | [`WorkerProgram::open`], once | |
//! | [`WorkerCommand::spawn`] | [`hygiene`], before anything else |
//! | the handshake | the handshake |
//! | | warming up: what a library asks the system for once and remembers |
//! | | [`lock`], before the async runtime and before anything untrusted is read |
//! | [`Worker::inspect`] and [`walls`] | `Ready`, with the [`LockFacts`] |
//! | the stream, the credential, the memory | |
//!
//! An error at any of these points ends the worker: dropping [`Worker`] does. There is no path on
//! which a worker goes on unlocked, and no switch that allows one. Only Linux knows a reduced lock
//! ([`Lockdown::allow_reduced`]), which the user has to allow.
//!
//! **Warming up** belongs to the worker crate. It must come before [`lock`] because some questions
//! cannot be asked afterwards: one random number from each library that makes them, the
//! processor's features (AWS-LC reads them at its first use), and
//! `std::thread::available_parallelism`, whose first answer has to be kept and handed on, since
//! Rust asks the system again each time.
//!
//! # The systems
//!
//! - **Linux**: Landlock, seccomp, namespaces. Its helpers need more than the interface offers
//!   (name resolution, the portals); that is in the module `linux`, which only Linux has.
//! - **macOS**: a Seatbelt profile that denies everything, and the folders of the session.
//! - **Windows**: a container without capabilities, a token that is allowed nothing, a job and
//!   mitigation policies. The main process starts the worker in all of it, and [`lock`] finds out
//!   whether it is there and gives up the better token that the worker's first thread started with.
//!   No other thread may be started before [`lock`].
//!
//! Each system's folder is chosen once, below, and provides what this file calls in `sys`. On any
//! other system this crate does not compile. That is on purpose: a worker without a lock must not
//! exist.

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
compile_error!(
    "asya-connect-sandbox has no lock for this system yet, and a worker must never run without \
     one: write its folder in crates/sandbox/src first (docs/PORT.md section 7)"
);

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[cfg_attr(target_os = "linux", path = "linux/mod.rs")]
#[cfg_attr(target_os = "macos", path = "macos/mod.rs")]
#[cfg_attr(windows, path = "windows/mod.rs")]
mod sys;

mod error;
mod facts;
mod handle;
mod memory;
// On Windows nothing limits it; what may be open is the same rule everywhere.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "Windows has no limit on open handles")
)]
mod open_files;
mod starting;
mod support;

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

pub use error::{InspectError, ProcessError, ProgramError, SpawnError, SpawnStage};
pub use facts::{
    Isolation, LinuxFacts, LockFacts, MIN_LANDLOCK_ABI, MacosFacts, NAMESPACE_STEPS,
    NamespaceFacts, NamespaceFailure, Walls, WindowsFacts, walls,
};
pub use handle::{BorrowedRaw, OwnedRaw};
pub use starting::{Starting, starting};
pub use support::{KernelSupport, ReducedIsolation, Support, UserNamespaceSupport, Why};
/// Why [`lock`] did not lock the process. Each system has its own reasons; what they share is that
/// the process must report the error and end.
pub use sys::Error;
/// The program that runs without a lock, which only Windows has: the dialogs helper.
#[cfg(windows)]
pub use sys::UnconfinedProgram;
/// The worker's program, opened once and checked: nobody but the user and the system may be able
/// to change it or to put another file in its place. Cloning is cheap.
///
/// `WorkerProgram::open(path)` wants an absolute path and blocks for a few questions to the file
/// system; `path()` is the path it was given.
pub use sys::WorkerProgram;

/// What only Linux has: policies for its helpers, system-call groups, the map writer, and a
/// command that can place any descriptor. For the roles that exist on Linux alone.
#[cfg(target_os = "linux")]
pub mod linux {
    pub use crate::sys::{
        DEFAULT_MAX_OPEN_FILES, Error, LandlockReport, MAP_WRITER_ROLE, NameResolutionReport,
        NamespaceReport, Policy, ResolverFileWall, SandboxReport, SeccompReport, SyscallGroup,
        Worker, WorkerCommand, WorkerProgram, confine, probe, run_map_writer,
    };
}
/// The names the Linux roles have used so far; they move to [`linux`] with those roles (docs/PORT.md
/// section 13, parts A5 and B1).
#[cfg(target_os = "linux")]
pub use sys::{
    DEFAULT_MAX_OPEN_FILES, LandlockReport, MAP_WRITER_ROLE, NameResolutionReport, NamespaceReport,
    Policy, ResolverFileWall, SandboxReport, SeccompReport, SyscallGroup, confine, probe,
    run_map_writer,
};

/// The descriptor a worker finds its channel on (Linux and macOS). On Windows the handle's value
/// comes with the arguments, as the last of them: `--channel=` and a decimal number.
pub const CHANNEL_NUMBER: i32 = 3;

/// The descriptor of the first folder a worker was given; the others follow (Linux and macOS).
pub const FIRST_FOLDER_NUMBER: i32 = 4;

/// How many folders one worker can be given.
pub const MAX_FOLDERS: usize = 32;

/// How a confined process may use an allowed folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirAccess {
    /// List the folder and read files in it, below it too.
    ReadOnly,
    /// Also create, write, truncate, rename and remove regular files and folders. Never
    /// executables, symbolic links, device nodes, named pipes or sockets.
    ReadWrite,
}

/// A folder a worker may use.
///
/// On Linux and macOS the worker gets the folder itself. On Windows no folder is handed over: the
/// main process opens the files there (docs/PORT.md 3.3), and both functions below are errors.
#[derive(Debug)]
pub struct GrantedFolder {
    /// The open folder.
    pub handle: OwnedRaw,
    /// Its real path, without links. macOS's rules are about paths, so there the lock refuses a
    /// path that no longer leads to `handle`.
    pub path: PathBuf,
    /// What the worker may do in it.
    pub access: DirAccess,
}

impl GrantedFolder {
    /// Opens `path`, in the main process, to give it to a worker. Links in it are followed once,
    /// here; what counts afterwards is the folder they led to. Blocks.
    ///
    /// On macOS the user's Documents, Desktop and Downloads and other disks are guarded by the
    /// system besides: opening one may put a question on the user's screen, and whether a locked
    /// worker can then work in it is not known yet (docs/PORT.md 5.1).
    pub fn open(path: &Path, access: DirAccess) -> io::Result<Self> {
        sys::open_folder(path, access)
    }

    /// Takes the folder with this `index` (from 0, in the order of [`WorkerCommand::folder`]), in
    /// the worker, before anything else opened a file. Each can be taken once.
    pub fn received(index: usize, access: DirAccess) -> io::Result<Self> {
        sys::received_folder(index, access)
    }
}

/// What kind of process locks itself in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockRole {
    /// A session with a server.
    Session,
    /// The helper that talks to HashiCorp Vault or OpenBao. It may take connections from a
    /// listening socket it was given (the browser's answer to a sign-in), which on Linux needs a
    /// system call of its own.
    VaultClient,
    /// The helper that reads other programs' files.
    Import,
}

/// What kind of session a session is, which decides how many files it may have open
/// ([`SessionKind::open_files`]; docs/SSH.md 10.1) and nothing else of its lock. Without a word it is the
/// one that may have fewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SessionKind {
    /// SSH to the server itself, at the end of a way: terminals, files, and every connection of its
    /// tunnels.
    Ssh,
    /// SSH to a jump host, one on the way. It carries the connections that lead on and has no tunnels.
    SshHop,
    /// A remote screen (RDP, VNC).
    #[default]
    Remote,
}

/// What [`lock`] needs to know.
#[derive(Debug)]
pub struct Lockdown<'a> {
    /// What this process is.
    pub role: LockRole,
    /// What kind of session it is. Looked at if it is one.
    pub session: SessionKind,
    /// The channel to the main process: the one thing that stays open besides standard input,
    /// output and error and the folders.
    pub channel: BorrowedRaw<'a>,
    /// The folders that stay usable.
    pub folders: &'a [GrantedFolder],
    /// The user allowed a lock with a wall missing. Linux only; the other systems have no such
    /// lock and do not look at it.
    pub allow_reduced: bool,
}

/// The first thing a worker does, before it reads its channel: no memory dumps, no debugger, and
/// where the system would otherwise write one, no crash report (docs/PORT.md 2 and 5.3).
///
/// It can be called once, from the main thread. On an error the process must end.
///
/// On Linux, call `linux::run_map_writer` before it if the first argument asks for that role:
/// that process has to stay dumpable.
pub fn hygiene() -> Result<(), ProcessError> {
    sys::hygiene()
}

/// Locks this process in, for good. When it returns `Ok`, the walls stand and the system says so
/// or, where it cannot, what must fail was tried and failed in the expected way.
///
/// Call it after [`hygiene`], the handshake and the warming up, and before the async runtime and
/// anything untrusted. On Linux the process must have one thread. It blocks.
///
/// What it promises on every system: no file can be opened outside `folders`, no connection made
/// and none accepted beyond the sockets that are handed over later, no program started, no other
/// process touched, and no more memory taken than the role allows ([`LockRole::memory`]). On Linux and
/// macOS no more files are open at a time than the kind of session allows ([`SessionKind::open_files`]).
/// What is open and not named in `what` is closed on Linux and an error on macOS. What a system does
/// not promise is in docs/PORT.md section 10.
///
/// On an error the process may be locked partly. It must say so on the channel and end; it must
/// not read anything.
pub fn lock(what: &Lockdown<'_>) -> Result<LockFacts, Error> {
    sys::lock(what, None)
}

/// A part of the lock that the tests leave out, to prove that no session starts without it.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LockPart {
    /// What keeps the process from files and the network (Linux: Landlock and the namespaces;
    /// macOS: the profile; Windows: everything that is set when a worker is started).
    Walls,
    /// Linux: the filter of system calls.
    Filter,
    /// macOS and Windows: trying what must fail.
    Tries,
    /// Windows: the container.
    Container,
    /// Windows: the token that is allowed nothing. Without it there is no start token either.
    Token,
    /// Windows: giving up the token the worker started with.
    StartToken,
    /// Windows: the limits of the job. It still ends its worker with the main process.
    Job,
    /// Windows: one of the mitigation policies, a bit `WindowsFacts::MITIGATION_*`.
    Mitigation(u32),
}

/// [`lock`] without one part. Exists only with the `test-switches` feature, which nothing but this
/// crate's own tests turns on.
#[cfg(feature = "test-switches")]
#[doc(hidden)]
pub fn lock_without(what: &Lockdown<'_>, part: LockPart) -> Result<LockFacts, Error> {
    sys::lock(what, Some(part))
}

/// What this computer can offer, as far as it can be told without a worker. Blocks for a few
/// questions to the system; ask once.
pub fn support() -> Support {
    sys::support()
}

/// What becomes ready to read (Linux: a pidfd; macOS: a `kqueue`) or signalled (Windows: the
/// process) when a worker ends. An async runtime waits for it, **for reading only**, and then asks
/// [`Worker::try_wait`]. It can come a moment before the worker can be collected, so `None` from
/// `try_wait` right after it means: ask again shortly.
pub type EndSignal = OwnedRaw;

/// What a system's worker can do, so that a system that lacks something does not compile.
/// Dropping it must end the worker and collect it, without blocking the caller.
pub(crate) trait SystemWorker {
    /// See [`Worker::id`].
    fn id(&self) -> u32;
    /// See [`Worker::peer`].
    fn peer(&self) -> io::Result<Option<OwnedRaw>>;
    /// See [`Worker::inspect`].
    fn inspect(&self) -> Result<(), InspectError>;
    /// See [`Worker::try_wait`].
    fn try_wait(&mut self) -> io::Result<Option<WorkerExit>>;
    /// See [`Worker::kill`].
    fn kill(&self) -> io::Result<()>;
    /// See [`Worker::end_signal`].
    fn end_signal(&self) -> io::Result<EndSignal>;
}

/// How to start a worker.
///
/// It gets its arguments, its channel, its folders and nothing else: no environment (on Windows
/// two variables, which name the system's own folders), no other descriptor or handle, and nothing
/// to read from or write to on standard input, output and error.
///
/// ```no_run
/// # use asya_connect_sandbox::{OwnedRaw, WorkerCommand, WorkerProgram};
/// # fn channel() -> OwnedRaw { unimplemented!() }
/// let program = WorkerProgram::open("/usr/libexec/asya-connect/asya-connect-worker")?;
/// let worker = WorkerCommand::new(&program).arg("--session").channel(channel()).spawn()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct WorkerCommand {
    pub(crate) program: WorkerProgram,
    pub(crate) args: Vec<OsString>,
    pub(crate) channel: Option<OwnedRaw>,
    pub(crate) folders: Vec<GrantedFolder>,
    #[cfg_attr(
        target_os = "macos",
        allow(
            dead_code,
            reason = "a worker limits its memory itself there, and nobody else can ask for the limit"
        )
    )]
    pub(crate) role: LockRole,
    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            dead_code,
            reason = "only Linux says how many files a worker may have open"
        )
    )]
    pub(crate) session: SessionKind,
    /// What a test leaves out. Only `without` sets it, which the product does not have.
    #[cfg(windows)]
    pub(crate) without: Option<LockPart>,
}

impl WorkerCommand {
    /// A worker that runs `program`.
    pub fn new(program: &WorkerProgram) -> Self {
        Self {
            program: program.clone(),
            args: Vec::new(),
            channel: None,
            folders: Vec::new(),
            role: LockRole::Session,
            session: SessionKind::default(),
            #[cfg(windows)]
            without: None,
        }
    }

    /// Starts the worker without one part of its lock: on Windows most of it is set here, not in
    /// [`lock`]. Exists only with the `test-switches` feature, as [`lock_without`] does.
    #[cfg(all(windows, feature = "test-switches"))]
    #[doc(hidden)]
    #[must_use]
    pub fn without(mut self, part: LockPart) -> Self {
        self.without = Some(part);
        self
    }

    /// What the worker will be; a session without this. It must be the role that the worker locks
    /// itself in with ([`Lockdown::role`]): on Windows its memory is limited here
    /// ([`LockRole::memory`]), and a worker whose limit is too high for its role does not lock. On
    /// Linux the worker sets the limit, and [`Worker::inspect`] refuses one that is too high.
    #[must_use]
    pub fn role(mut self, role: LockRole) -> Self {
        self.role = role;
        self
    }

    /// What kind of session the worker will be, if it is one. It must be the one that the worker locks
    /// itself in with ([`Lockdown::session`]): on Linux [`Worker::inspect`] refuses a worker that may have
    /// more files open. Without this it is the kind that may have fewer.
    #[must_use]
    pub fn session(mut self, kind: SessionKind) -> Self {
        self.session = kind;
        self
    }

    /// Adds an argument. Never a secret: other programs of the user can read the arguments.
    #[must_use]
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// The worker's end of the channel. Required; a second one replaces the first. The main
    /// process's copy is closed when the worker has started, or failed to.
    #[must_use]
    pub fn channel(mut self, end: OwnedRaw) -> Self {
        self.channel = Some(end);
        self
    }

    /// Gives the worker a folder. What it may do there is its [`Lockdown`]'s matter: until it has
    /// locked itself in it has the user's rights.
    #[must_use]
    pub fn folder(mut self, folder: GrantedFolder) -> Self {
        self.folders.push(folder);
        self
    }

    /// Starts the worker and returns when it runs its program. Blocks for as long as that takes:
    /// call it from a blocking context.
    pub fn spawn(self) -> Result<Worker, SpawnError> {
        if self.channel.is_none() {
            return Err(SpawnError::NoChannel);
        }
        if self.folders.len() > MAX_FOLDERS {
            return Err(SpawnError::Folders {
                count: self.folders.len(),
            });
        }
        sys::start(self).map(Worker)
    }
}

/// A started worker. Dropping it ends the worker and collects it, without blocking.
///
/// Nobody else may collect it: a `waitpid(-1)` anywhere in the program would let the system give
/// its number to another process.
#[derive(Debug)]
pub struct Worker(sys::Worker);

impl Worker {
    /// Its process number, for logs.
    pub fn id(&self) -> u32 {
        SystemWorker::id(&self.0)
    }

    /// On Windows the process itself, which its channel needs to hand something over; `None` on
    /// the other systems, where a channel does that alone.
    pub fn peer(&self) -> io::Result<Option<OwnedRaw>> {
        SystemWorker::peer(&self.0)
    }

    /// Asks the system, not the worker, whether the worker is locked in. Call it after `Ready` and
    /// before the worker gets anything. Any error means: end it. Blocks for a few questions.
    ///
    /// Both this and [`walls`] are needed: the facts say more than the system tells about another
    /// process, and the system cannot be made to lie by a worker. What is **not** seen from here:
    ///
    /// - Linux: Landlock and the namespaces, which are the walls around the files and the network.
    ///   The kernel tells no other process about Landlock, and which namespaces a worker is in may
    ///   be read only by who may trace it, which a worker refuses. What is seen is the worker's own
    ///   seccomp filter (more filters than the main process has), `no_new_privs`, that nobody
    ///   traces it, and that its memory and its open files are limited to what its role and its kind
    ///   of session may have. The filter is
    ///   installed last, so a worker of ours that has it has passed the walls;
    /// - macOS: the limits on memory and on open files, and whether a descriptor was left open. These
    ///   are only the worker's own word;
    /// - Windows: whether what must fail was tried, and what other threads act with.
    pub fn inspect(&self) -> Result<(), InspectError> {
        SystemWorker::inspect(&self.0)
    }

    /// Collects the worker if it has ended, without waiting; afterwards it says the same again.
    pub fn try_wait(&mut self) -> io::Result<Option<WorkerExit>> {
        SystemWorker::try_wait(&mut self.0)
    }

    /// Ends the worker at once. Not an error if it has ended.
    pub fn kill(&self) -> io::Result<()> {
        SystemWorker::kill(&self.0)
    }

    /// Something to wait for the worker's end with. It is ready at once if the worker has ended
    /// already. Each call makes a new one.
    pub fn end_signal(&self) -> io::Result<EndSignal> {
        SystemWorker::end_signal(&self.0)
    }
}

/// How a worker ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerExit {
    /// It ended by itself with this code.
    Exited(i32),
    /// It crashed or was ended from outside. Linux and macOS: the signal's number (9 is also what
    /// [`Worker::kill`] leaves); on macOS 0 if somebody else collected it, so that nobody knows.
    /// Windows: the exception's code.
    Crashed(i64),
    /// Linux only: seccomp ended it for a system call that is not allowed. The other systems
    /// refuse a call and let the process go on, so they never say this.
    StoppedBySandbox,
}

impl WorkerExit {
    /// Whether the sandbox ended it.
    pub fn stopped_by_sandbox(self) -> bool {
        self == Self::StoppedBySandbox
    }
}
