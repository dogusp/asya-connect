//! Why a process could not be locked in on macOS.

use std::io;
use std::path::PathBuf;

/// Why [`lock`](crate::lock) did not lock the process. Whatever it is, the process must report it
/// and end without reading anything.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// This version of macOS no longer has a function that the lock rests on.
    #[error("this version of macOS has no {0}, which the lock rests on")]
    FunctionMissing(&'static str),

    /// The system did not take the profile.
    #[error("macOS refused the sandbox profile: {0}")]
    Profile(String),

    /// The main process ended, so nobody needs this one.
    #[error("the main process has ended")]
    ParentGone,

    /// The end of the main process could not be watched for. Nothing else would end a worker that
    /// is busy when the main process is killed.
    #[error("the main process could not be watched")]
    WatchParent(#[source] io::Error),

    /// Something is open that the worker was not given. The lock would not close it.
    #[error("descriptor {0} is open, which the worker was not given")]
    LeftOpen(i32),

    /// The open descriptors could not be counted.
    #[error("the open descriptors could not be listed")]
    Descriptors(#[source] io::Error),

    /// The open files of this process could not be limited.
    #[error("the open files could not be limited")]
    OpenFiles(#[source] io::Error),

    /// The memory of this process could not be limited.
    #[error("the memory could not be limited")]
    Memory(#[source] io::Error),

    /// A folder of the session is no longer where it was opened. The profile goes by paths.
    #[error("the folder {} was moved or replaced", .0.display())]
    FolderMoved(PathBuf),

    /// A folder of the session holds the system's own files, so giving it would leave no wall.
    #[error("the folder {} holds the system's own files and cannot be given to a session", .0.display())]
    FolderTooWide(PathBuf),

    /// A folder of the session could not be examined.
    #[error("the folder {} could not be examined", .path.display())]
    Folder {
        /// Which folder.
        path: PathBuf,
        /// The error the system returned.
        #[source]
        source: io::Error,
    },

    /// Something worked that the lock must refuse: there is no lock.
    #[error("the lock does not hold: {0} was not refused")]
    NotRefused(&'static str),

    /// Something failed, but not in the way the lock refuses it, so it says nothing about the lock.
    #[error("the lock could not be verified: {what} failed in another way")]
    OtherFailure {
        /// What was tried.
        what: &'static str,
        /// The error the system returned.
        #[source]
        source: io::Error,
    },
}
