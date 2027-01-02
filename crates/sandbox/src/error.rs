//! The typed errors that all systems share: of a program, of starting a worker, of ending one and of
//! looking at its lock from outside. Why a process could not be *locked* is each system's own
//! [`Error`](crate::Error).

use std::io;
use std::path::PathBuf;

/// What [`WorkerProgram::open`](crate::WorkerProgram::open) refuses, and on Windows the same call of
/// `UnconfinedProgram`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProgramError {
    /// The program path is not absolute; workers are never looked up in `PATH`.
    #[error("the program must be given by an absolute path")]
    RelativePath,

    /// The program, or the folder the walk reached, could not be opened or examined.
    #[error("{what} failed")]
    Examine {
        /// What was being done.
        what: &'static str,
        /// The error the system returned.
        #[source]
        source: std::io::Error,
    },

    /// The program is not a regular file.
    #[error("the program is not a regular file")]
    NotARegularFile,

    /// The program or one of its folders belongs to a user who is neither root nor the current
    /// user, who could replace the program. In a user namespace (Linux) that can be one who is not
    /// mapped into it, whom the system shows as `nobody`.
    #[error("{} belongs to user {owner}, neither root nor the current user", .path.display())]
    Owner {
        /// The file or folder.
        path: PathBuf,
        /// Its owner's user ID.
        owner: u32,
    },

    /// The program or one of its folders can be written by its group or by others, who could
    /// replace the program.
    #[error("{} can be written by its group or by others (mode {mode:o})", .path.display())]
    Writable {
        /// The file or folder.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },

    /// The program or one of its folders can be changed by somebody else in a way that its owner and
    /// its mode do not show: an access list (macOS), or a file system that another user mounted in a
    /// folder everybody may write (Linux). Or it was exchanged while it was being checked.
    #[error("{} {why}", .path.display())]
    Unsafe {
        /// The file or folder.
        path: PathBuf,
        /// What is wrong with it.
        why: String,
    },

    /// Windows: the program or one of its folders belongs to, or can be changed by, somebody who
    /// is neither the user nor the system or its administrators.
    #[error("{} can be changed by {who}", .path.display())]
    Rights {
        /// The file or folder.
        path: PathBuf,
        /// Who, as an account's identifier.
        who: String,
    },
}

/// What speaks against a worker that says it is locked in
/// ([`Worker::inspect`](crate::Worker::inspect)). Whatever it is, the worker is ended.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InspectError {
    /// The system says that a part of the lock is not there.
    #[error("the worker is not locked in: {what}")]
    NotLocked {
        /// Which part.
        what: &'static str,
    },

    /// The worker has ended, so nothing can be said about it.
    #[error("the worker ended before it could be checked")]
    Ended,

    /// The system gave no answer.
    #[error("the worker's lock could not be checked: {what}")]
    NoAnswer {
        /// What was asked.
        what: &'static str,
        /// The error the system returned.
        #[source]
        source: io::Error,
    },
}

/// Where in starting a worker something failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpawnStage {
    /// Giving every signal its default meaning again.
    Signals,
    /// Starting a new session (`setsid`).
    NewSession,
    /// Changing to the root directory.
    ChangeDirectory,
    /// Moving the given file descriptors to their places.
    FileDescriptors,
    /// Marking every other file descriptor close-on-exec (`close_range`, Linux 5.11).
    CloseOthers,
    /// Setting `no_new_privs`.
    NoNewPrivs,
    /// Executing the program.
    Exec,
}

impl std::fmt::Display for SpawnStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Signals => "resetting the signals",
            Self::NewSession => "starting a new session",
            Self::ChangeDirectory => "changing to the root directory",
            Self::FileDescriptors => "placing the file descriptors",
            Self::CloseOthers => "closing the other file descriptors",
            Self::NoNewPrivs => "setting no_new_privs",
            Self::Exec => "executing the program",
        })
    }
}

/// Why a worker could not be started.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SpawnError {
    /// The program path is not absolute; workers are never looked up in `PATH`.
    #[error("the worker program must be given by an absolute path")]
    RelativeProgram,

    /// An argument, an environment entry or the program path contains a NUL byte.
    #[error("{what} contains a NUL byte")]
    NulByte {
        /// Which input.
        what: &'static str,
    },

    /// An environment variable name is empty or contains `=`.
    #[error("invalid environment variable name")]
    InvalidEnvName,

    /// A target file descriptor number is negative or given twice.
    #[error("invalid or repeated target file descriptor {fd}")]
    InvalidTarget {
        /// The target number.
        fd: i32,
    },

    /// Preparing to start the worker failed (opening `/dev/null`, the status pipe).
    #[error("could not prepare the worker start: {what}")]
    Prepare {
        /// What was being prepared.
        what: &'static str,
        /// The error the kernel returned.
        #[source]
        source: io::Error,
    },

    /// The system did not make the process (`clone3` or `clone`, `posix_spawn`, `CreateProcessAsUserW`).
    #[error("could not create the worker process")]
    Create(#[source] io::Error),

    /// The command has no channel: a worker without one could neither report its lock nor be told
    /// anything.
    #[error("the worker was given no channel")]
    NoChannel,

    /// Folders are handed over to at most [`MAX_FOLDERS`](crate::MAX_FOLDERS) at once, and on
    /// Windows not at all: there the main process opens the files (docs/PORT.md 3.3).
    #[error("a worker cannot be given {count} folders here")]
    Folders {
        /// How many were asked for.
        count: usize,
    },

    /// What is at the program's path is not the file that was opened and checked (macOS and
    /// Windows, where a program can only be started by its path; on Windows another program of the
    /// user may have given the drive's letter another meaning). If a process was made, it was ended
    /// before it ran.
    #[error("the worker program was replaced since Asya Connect started; start it again")]
    ProgramChanged,

    /// The new process failed before it executed the program.
    #[error("the worker failed while {stage}")]
    Child {
        /// The step that failed.
        stage: SpawnStage,
        /// The error the kernel returned.
        #[source]
        source: io::Error,
    },

    /// The status pipe returned something the child never writes.
    #[error("the worker sent an unreadable start status")]
    Protocol,

    /// Waiting for a child that failed to start failed.
    #[error("could not collect the worker that failed to start")]
    Reap(#[source] io::Error),
}

/// Why a process could not protect itself, or a worker not be waited for or ended.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProcessError {
    /// Something the worker does for itself before it has read anything failed.
    #[error("the process could not protect itself: {step}")]
    Hygiene {
        /// What was being done.
        step: &'static str,
        /// The error the system returned.
        #[source]
        source: io::Error,
    },

    /// Waiting for the worker failed.
    #[error("could not wait for the worker")]
    Wait(#[source] io::Error),

    /// Ending the worker failed.
    #[error("could not signal the worker")]
    Signal(#[source] io::Error),
}
