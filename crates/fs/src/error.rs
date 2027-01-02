//! What can go wrong, in the same words on every system.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::name::NameProblem;

/// Why an operation failed. The system's own error is kept inside where there is one.
///
/// Unless a variant says otherwise, an error means that nothing was changed.
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    /// There is no file or folder of that name.
    #[error("there is no such file or folder")]
    NotFound,
    /// Something has that name already; nothing is ever replaced unasked.
    #[error("a file or folder of that name is already there")]
    AlreadyExists,
    /// The name is a symbolic link, a junction or another kind of link.
    #[error("it is a link, and links are not followed here")]
    Link,
    /// The name is a folder, a pipe, a device or anything else that is not an ordinary file.
    #[error("it is not an ordinary file")]
    NotAFile,
    /// The name is something else than a folder.
    #[error("it is not a folder")]
    NotAFolder,
    /// The folder still holds something.
    #[error("the folder is not empty")]
    NotEmpty,
    /// The file is larger than the caller reads.
    #[error("the file is larger than {max} bytes")]
    TooLarge {
        /// The caller's limit.
        max: u64,
    },
    /// A folder to remove holds more, or nests deeper, than one removal takes away. Part of it
    /// may be gone.
    #[error("the folder holds too much to remove at once")]
    TooMuch,
    /// The name cannot be used.
    #[error(transparent)]
    BadName(#[from] NameProblem),
    /// Another user of this computer could read, change or replace what has to be private.
    #[error(transparent)]
    Unsafe(#[from] Unsafe),
    /// The disk does not keep who may read a file (FAT, exFAT), so nothing on it can be private.
    #[error("this disk does not keep who may open a file, so nothing on it can be kept private")]
    NoRights,
    /// Who can open the file is decided by a server, in terms of users this computer does not know
    /// (a share, on Windows). It may be as private as it should be, but nobody here can say so: what
    /// is in it is not to be believed for being the user's.
    #[error("its server decides who may change it, which this computer cannot check")]
    ServerDecides,
    /// This process has the lock file open already ([`crate::Folder::lock`]).
    #[error("this program holds that lock file already")]
    HeldHere,
    /// The file system cannot lock files.
    #[error("this disk cannot lock files: {0}")]
    NoLocks(#[source] io::Error),
    /// The system refused: the user may not do this.
    #[error("the system refused: {0}")]
    Denied(#[source] io::Error),
    /// The disk, or its mount, is read-only.
    #[error("the disk is read-only: {0}")]
    ReadOnly(#[source] io::Error),
    /// Another program has the file open and lets nobody else at it (Windows).
    #[error("another program is using the file: {0}")]
    InUse(#[source] io::Error),
    /// The disk or the server behind it does not answer: not this file is wrong, everything on it
    /// is out of reach. What was asked of a server may still have been done, or be done when it is back.
    #[error("the disk or its server cannot be reached: {0}")]
    Unreachable(#[source] io::Error),
    /// A rename by hard link stopped half-way, and what came of it could not be seen or taken back,
    /// as when the server stopped answering. The file is complete; it is called by its new name, its
    /// old one or both, and a server that is back may still remove the old one. So
    /// nothing is to be removed before it was looked at what is there.
    #[error("the file is under its old name, its new one or both ({0}); look before removing any")]
    TwoNames(#[source] io::Error),
    /// Anything else the system reports.
    #[error(transparent)]
    Io(io::Error),
}

impl FsError {
    /// Whether the disk as a whole is out of reach, rather than this one entry being wrong.
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable(_))
    }

    /// An invalid argument, said in our words.
    pub(crate) fn invalid(what: &'static str) -> Self {
        Self::Io(io::Error::new(io::ErrorKind::InvalidInput, what))
    }
}

impl From<FsError> for io::Error {
    /// For callers whose own errors hold an [`io::Error`]: the system's error itself where there
    /// is one, else one of the matching kind with our words.
    fn from(error: FsError) -> Self {
        let kind = match error {
            FsError::NoLocks(source)
            | FsError::Denied(source)
            | FsError::ReadOnly(source)
            | FsError::InUse(source)
            | FsError::Unreachable(source)
            | FsError::Io(source) => return source,
            FsError::NotFound => io::ErrorKind::NotFound,
            FsError::AlreadyExists => io::ErrorKind::AlreadyExists,
            FsError::NotAFolder => io::ErrorKind::NotADirectory,
            FsError::NotEmpty => io::ErrorKind::DirectoryNotEmpty,
            FsError::TooLarge { .. } => io::ErrorKind::FileTooLarge,
            FsError::Unsafe(_) | FsError::NoRights | FsError::ServerDecides => {
                io::ErrorKind::PermissionDenied
            }
            FsError::HeldHere => io::ErrorKind::ResourceBusy,
            FsError::Link | FsError::NotAFile | FsError::BadName(_) => io::ErrorKind::InvalidInput,
            FsError::TooMuch | FsError::TwoNames(_) => io::ErrorKind::Other,
        };
        Self::new(kind, error)
    }
}

/// A file or folder that somebody else could read, change or replace.
///
/// The text names it, for the user. [`Debug`](std::fmt::Debug) does not: a path can hold the user's
/// name, and that form ends up in logs.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} {why}", .path.display())]
pub struct Unsafe {
    /// What was looked at: the file or folder itself, or the folder above it that is at fault.
    pub path: PathBuf,
    /// What is wrong with it.
    pub why: UnsafeWhy,
}

impl fmt::Debug for Unsafe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unsafe")
            .field("why", &self.why)
            .finish_non_exhaustive()
    }
}

impl Unsafe {
    pub(crate) fn error(path: &Path, why: UnsafeWhy) -> FsError {
        FsError::Unsafe(Self {
            path: path.to_path_buf(),
            why,
        })
    }
}

/// What is wrong with a file or folder ([`Unsafe`]).
///
/// "Another user" is anybody but the user and those who administer the computer: root; on macOS,
/// for the folders above and for programs, the group `admin` too; on Windows `SYSTEM`,
/// `Administrators` and `TrustedInstaller`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UnsafeWhy {
    /// It belongs to another user, who can give themselves every right to it.
    #[error("belongs to another user")]
    OtherOwner,
    /// Another user can write to it.
    #[error("can be written by other users")]
    OthersMayWrite,
    /// Its access list gives other users rights, whatever its permission bits say (macOS).
    #[error("has an access list that lets other users in")]
    AccessList,
    /// It has no access list at all, which gives everybody every right (Windows).
    #[error("has no access list, so everybody may change it")]
    NoAccessList,
    /// The file has a second name (a hard link) somewhere else.
    #[error("has a second name somewhere else")]
    SecondName,
}
