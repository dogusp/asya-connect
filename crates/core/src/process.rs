//! One process of ours that runs the worker's program: starting it, checking its lock, waiting for
//! its end and ending it, the same on every system (docs/PORT.md 2, 3.5 and 5.4).
//!
//! Every worker and helper is started here, but for Linux's resolver helper, which the broker starts and
//! asks the system about by the same rule (`asya_connect_broker::helper`). In this order:
//!
//! 1. [`Process::start`]: unless a missing wall is allowed, asks whether this computer can lock a
//!    worker in at all; makes the channel; starts the program with its command line and its end of
//!    the channel; and tells our end of the channel whom its handles go to;
//! 2. the caller's handshake, and the worker's report of its lock;
//! 3. [`Process::confirm`]: the report must say that the walls stand, **and** the system must say
//!    that the process is locked in. Only then may the process get a connection, a credential or
//!    memory.
//!
//! Dropping a [`Process`] ends it, and so does every error of 1 and 3: nothing that was started and
//! is not locked in goes on.
//!
//! | | What becomes ready when it ends | Here |
//! | --- | --- | --- |
//! | Linux | its pidfd | `process/unix.rs`, tokio's `AsyncFd` |
//! | macOS | a `kqueue` with `NOTE_EXIT` | the same file: a `kqueue` can be waited for like any descriptor |
//! | Windows | the process | `process/windows.rs`, a wait of the system's thread pool |

use std::io;
use std::time::Duration;

use asya_connect_broker::SharedFolder;
use asya_connect_ipc::report_bits::windows::SAID_LESS_PRIVILEGED;
use asya_connect_ipc::{Channel, PeerProcess, SandboxReport};
use asya_connect_sandbox::{
    DirAccess, GrantedFolder, ReducedIsolation, Support, Worker, WorkerCommand, WorkerProgram,
};
use asya_connect_worker::Invocation;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::error::{ProcessError, StartError};
use crate::exit::WorkerExit;
use crate::isolation::{Isolation, IsolationLevel};

#[cfg_attr(unix, path = "process/unix.rs")]
#[cfg_attr(windows, path = "process/windows.rs")]
mod sys;

/// How long to wait for a process to be collected after it was ended, and after the system said that
/// it ended.
const KILL_WAIT: Duration = Duration::from_secs(5);

/// How often to ask for a process that has ended and cannot be collected yet. It is a moment (macOS
/// sends the event first and lets it be collected right after).
const COLLECT_EVERY: Duration = Duration::from_millis(5);

/// What to start.
#[derive(Debug)]
pub(crate) struct Start {
    /// The role and its flags.
    pub(crate) invocation: Invocation,
    /// Whether it may run with a wall missing. Only Linux has such a thing.
    pub(crate) reduced: ReducedIsolation,
    /// The folders it gets; none on Windows, where the main process opens the files.
    pub(crate) folders: Vec<GrantedFolder>,
}

/// A started process, watched on the runtime. Dropping it ends the process and collects it.
#[derive(Debug)]
pub(crate) struct Process {
    worker: Worker,
    ended: sys::Ended,
    /// We ended it, and it had not ended by itself before.
    killed: bool,
}

impl Process {
    /// Starts `program` and returns it with our end of its channel, ready for the handshake. Inside a
    /// Tokio runtime with I/O and time.
    ///
    /// If the future is dropped, whatever was started by then ends.
    ///
    /// # Errors
    ///
    /// [`ProcessError`]; nothing runs then.
    pub(crate) async fn start(
        program: &WorkerProgram,
        start: Start,
    ) -> Result<(Self, Channel), ProcessError> {
        let support = tokio::task::spawn_blocking(asya_connect_sandbox::support)
            .await
            .map_err(ProcessError::Interrupted)?;
        check_support(support, start.reduced)?;

        let (mut channel, theirs) = Channel::pair().map_err(ProcessError::Channel)?;
        let mut command = WorkerCommand::new(program).channel(theirs.into_raw());
        if let Some(role) = start.invocation.role.lock_role() {
            // The same kind as in the command line, by which the worker locks itself in: what the
            // system is asked about the process later goes by it too.
            command = command
                .role(role)
                .session(start.invocation.role.session_kind());
        }
        for arg in start.invocation.to_args() {
            command = command.arg(arg);
        }
        for folder in start.folders {
            command = command.folder(folder);
        }
        let worker = tokio::task::spawn_blocking(move || command.spawn())
            .await
            .map_err(ProcessError::Interrupted)?
            .map_err(ProcessError::Spawn)?;
        let peer = worker.peer().map_err(ProcessError::Watch)?;
        let process = Self::new(worker).map_err(ProcessError::Watch)?;
        channel
            .bind_peer(PeerProcess::from_raw(peer))
            .map_err(ProcessError::Channel)?;
        Ok((process, channel))
    }

    /// Watches `worker`, inside a Tokio runtime.
    pub(crate) fn new(worker: Worker) -> io::Result<Self> {
        let ended = sys::Ended::watch(worker.end_signal()?)?;
        Ok(Self {
            worker,
            ended,
            killed: false,
        })
    }

    /// Its process number, for logs.
    pub(crate) fn id(&self) -> u32 {
        self.worker.id()
    }

    /// Whether the process is locked in: by what it reported, and by what the system says about it.
    /// Both must agree, as the report is its own word. Call it once it sent its report, and give it
    /// nothing before.
    ///
    /// # Errors
    ///
    /// [`ProcessError::NoLock`], [`ProcessError::ReducedIsolationRefused`] and
    /// [`ProcessError::NotConfined`]; the process was ended and collected then.
    pub(crate) async fn confirm(
        mut self,
        report: &SandboxReport,
        reduced: ReducedIsolation,
    ) -> Result<(Self, Isolation), ProcessError> {
        let refused = match Isolation::from_report(report) {
            None => ProcessError::NoLock,
            Some(isolation)
                if isolation.level() == IsolationLevel::Reduced
                    && reduced == ReducedIsolation::Refuse =>
            {
                ProcessError::ReducedIsolationRefused { isolation }
            }
            Some(isolation) => {
                // A few questions to the system, which block. If this future is dropped meanwhile,
                // the process ends with the closure.
                let worker = self.worker;
                let (worker, seen) = tokio::task::spawn_blocking(move || {
                    let seen = worker.inspect();
                    (worker, seen)
                })
                .await
                .map_err(ProcessError::Interrupted)?;
                self = Self {
                    worker,
                    ended: self.ended,
                    killed: self.killed,
                };
                match seen {
                    Ok(()) => {
                        if leaves_the_container_open(report) {
                            debug!(
                                pid = self.id(),
                                "this Windows does not say whether a worker's container is a less \
                                 privileged one"
                            );
                        }
                        return Ok((self, isolation));
                    }
                    Err(error) => ProcessError::NotConfined(error),
                }
            }
        };
        self.end(None).await;
        Err(refused)
    }

    /// Ends the process, unless it has already ended: one that ended by itself and waits to be
    /// collected does not count as ended by us.
    fn kill(&mut self) {
        if let Ok(Some(_)) = self.worker.try_wait() {
            return;
        }
        match self.worker.kill() {
            Ok(()) => self.killed = true,
            Err(error) => warn!(pid = self.id(), %error, "could not end a worker"),
        }
    }

    /// Waits until the process has ended, and collects it. May be dropped and called again.
    async fn wait(&mut self) -> io::Result<asya_connect_sandbox::WorkerExit> {
        self.ended.wait().await?;
        let by = Instant::now() + KILL_WAIT;
        loop {
            if let Some(exit) = self.worker.try_wait()? {
                return Ok(exit);
            }
            if Instant::now() >= by {
                return Err(io::ErrorKind::TimedOut.into());
            }
            tokio::time::sleep(COLLECT_EVERY).await;
        }
    }

    /// Waits up to `grace` for the process to end by itself (`None`: not at all), then ends it, and
    /// collects it.
    pub(crate) async fn end(&mut self, grace: Option<Duration>) -> WorkerExit {
        if let Some(grace) = grace
            && let Ok(Ok(exit)) = tokio::time::timeout(grace, self.wait()).await
        {
            return WorkerExit::classify(exit, self.killed);
        }
        self.kill();
        match tokio::time::timeout(KILL_WAIT, self.wait()).await {
            Ok(Ok(exit)) => WorkerExit::classify(exit, self.killed),
            // It is collected in the background when the handle is dropped.
            _ => WorkerExit::Unknown,
        }
    }
}

/// Whether the worker's Windows did not say that its container is a less privileged one. Older ones do
/// not know the question; the container was asked for as one all the same, so this is for the log only.
fn leaves_the_container_open(report: &SandboxReport) -> bool {
    matches!(report, SandboxReport::Windows { tried, .. } if tried & SAID_LESS_PRIVILEGED == 0)
}

/// What a worker may do in a folder.
pub(crate) fn access(folder: &SharedFolder) -> DirAccess {
    if folder.read_only {
        DirAccess::ReadOnly
    } else {
        DirAccess::ReadWrite
    }
}

/// Opens the folders that a worker gets itself: all of them on Linux and macOS, none on Windows, where
/// `asya_connect_broker::SessionFolders` opens the files in them.
pub(crate) async fn granted(folders: &[SharedFolder]) -> Result<Vec<GrantedFolder>, StartError> {
    let folders = folders.to_vec();
    tokio::task::spawn_blocking(move || sys::granted(&folders))
        .await
        .map_err(ProcessError::Interrupted)?
        .map_err(|(path, source)| StartError::Folder { path, source })
}

/// Lets this process have as many files and connections open as it can need: each source that is
/// watched, each session and each connection takes some, and what systems allow a program without being
/// asked (1,024 on most Linux distributions, 256 on macOS) is soon used up. Once, at the start. A worker
/// has its own limit, set by its lock.
///
/// 10,240, or what the system allows at most if that is less; more is left as it is. macOS refuses a
/// higher number. Windows has no such limit, and nothing is done there.
///
/// # Errors
///
/// The system's error when it refuses; the old limit then stays, and the program can go on.
pub fn raise_open_files_limit() -> io::Result<()> {
    sys::raise_open_files_limit()
}

/// Whether a process may be started on a computer that offers this. A forecast: what counts is what
/// the process itself achieves ([`Process::confirm`]).
fn check_support(support: Support, reduced: ReducedIsolation) -> Result<(), ProcessError> {
    match support {
        Support::Full => Ok(()),
        Support::Reduced(_) if reduced == ReducedIsolation::Allow => Ok(()),
        // Without any lock nothing runs, whatever the user allowed.
        Support::Reduced(why) | Support::None(why) => {
            Err(ProcessError::InsufficientIsolation { why })
        }
    }
}

#[cfg(test)]
mod tests;
