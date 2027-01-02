//! Files on the server: what the main process asks for and what the worker found (docs/SSH.md
//! section 9.1).
//!
//! Names and paths are the server's bytes. What is shown of them is made plain first, and what becomes
//! a name on this computer is checked by whoever makes it: nothing here says that a name is fit for
//! either.

use std::collections::VecDeque;

use asya_connect_ipc::{BoundedVec, MAX_PROTOCOL_BYTES};
use serde::{Deserialize, Serialize};

use crate::codec::{encoded_size, require};
use crate::error::WireError;
use crate::text::Plain;
use crate::types::{JobId, RemoteName, RemotePath, check_path};

/// The most entries of a folder in one [`FileEvent::Page`].
pub const MAX_PAGE_ENTRIES: usize = 256;

/// What is around the entries of a page in its message: the numbers of two variants, the job's number,
/// the list's length and whether it is the last, rounded up.
const AROUND_A_PAGE: usize = 32;

/// The bits a mode can have: read, write and execute for three, set-user-ID, set-group-ID and sticky.
const MODE_BITS: u32 = 0o7777;

/// What the main process asks of the server's files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileCommand {
    /// Start the file service; answered by [`FileEvent::Ready`] or [`FileEvent::Failed`].
    Open,
    /// The first page of a folder.
    List {
        /// Names this listing.
        job: JobId,
        /// The folder.
        path: RemotePath,
    },
    /// Its next page. None comes unasked.
    More {
        /// The listing.
        job: JobId,
    },
    /// What one thing is.
    Look {
        /// Names this request.
        job: JobId,
        /// The thing.
        path: RemotePath,
        /// What a link leads to, rather than the link.
        follow: bool,
    },
    /// The full path of `path` (`SSH_FXP_REALPATH`); `.` is the home folder.
    Real {
        /// Names this request.
        job: JobId,
        /// The path.
        path: RemotePath,
    },
    /// Make a folder.
    MakeFolder {
        /// Names this request.
        job: JobId,
        /// The folder.
        path: RemotePath,
        /// Its rights.
        mode: u32,
    },
    /// Rename or move.
    Rename {
        /// Names this request.
        job: JobId,
        /// What.
        from: RemotePath,
        /// Its new path.
        to: RemotePath,
        /// In place of what is there.
        replace: bool,
    },
    /// Remove one thing. The main process takes a tree apart itself.
    Remove {
        /// Names this request.
        job: JobId,
        /// The thing.
        path: RemotePath,
        /// It is a folder, an empty one.
        folder: bool,
    },
    /// Change rights or the time of the last change.
    Set {
        /// Names this request.
        job: JobId,
        /// The thing.
        path: RemotePath,
        /// What a link leads to. Without it a link is an error ([`FileFailure::Changed`]): somebody put
        /// it in the place of what the user saw.
        follow: bool,
        /// Its new rights.
        mode: Option<u32>,
        /// Its new time, in seconds since 1970.
        modified: Option<u32>,
    },
    /// From the server into the file it carries, beginning at `offset`.
    Get {
        /// Names this transfer.
        job: JobId,
        /// The server's file.
        path: RemotePath,
        /// Where to begin, in both files.
        offset: u64,
        /// What the server's file was when the transfer began, to go on with it only if it is the
        /// same.
        expected: Option<Mark>,
    },
    /// From the file it carries into a new file, or on into what an earlier one left.
    ///
    /// [`FileFailure::Changed`] says that what lies at `path` is not what the earlier one left. It is
    /// somebody else's then: it stays as it is, and the transfer starts again with a new name.
    ///
    /// A new one is made with the rights 0600. `mode` and `modified` are what it has in the end, set after
    /// the last byte and before it is closed; if that fails, [`FileEvent::Done`] says so. Nothing is to be
    /// set by its path afterwards: where that helps, the worker did it.
    Put {
        /// Names this transfer.
        job: JobId,
        /// The server's file.
        path: RemotePath,
        /// What the earlier one left ([`FileEvent::Trouble`]); both files go on at its `offset`. `None`
        /// makes a new file, from the beginning.
        partial: Option<Partial>,
        /// The rights it has in the end.
        mode: u32,
        /// The time of its last change it has in the end, in seconds since 1970. `None` leaves it at when
        /// the last byte came.
        modified: Option<u32>,
    },
    /// Stop this job.
    Stop {
        /// The job.
        job: JobId,
    },
}

/// What became of the server's files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileEvent {
    /// The file service runs.
    Ready {
        /// The version of the protocol it speaks.
        version: u32,
        /// What it takes at once.
        limits: Limits,
        /// What it can do beyond the protocol.
        can: Extensions,
        /// The home folder.
        home: RemotePath,
    },
    /// There is no file service.
    Failed {
        /// Why.
        why: NoSftp,
    },
    /// Part of a folder, without `.` and `..`.
    Page {
        /// The listing.
        job: JobId,
        /// As many entries as fit one message ([`FileEvent::page`]).
        entries: BoundedVec<RemoteEntry, MAX_PAGE_ENTRIES>,
        /// Nothing comes after it.
        last: bool,
    },
    /// The answer to [`FileCommand::Look`]. Its name is the last part of the path asked for, and empty
    /// for `/`.
    Found {
        /// The request.
        job: JobId,
        /// The thing.
        entry: RemoteEntry,
    },
    /// The answer to [`FileCommand::Real`].
    RealPath {
        /// The request.
        job: JobId,
        /// The full path.
        path: RemotePath,
    },
    /// A transfer goes on, four times a second at most.
    Progress {
        /// The transfer.
        job: JobId,
        /// Everything before this has arrived, without a gap.
        bytes: u64,
    },
    /// A request or a transfer is complete. The local file is flushed and closed.
    Done {
        /// The job.
        job: JobId,
        /// How many bytes a transfer moved.
        bytes: u64,
        /// The file arrived, and the server did not take its rights.
        mode_refused: bool,
        /// The same for the time of its last change.
        modified_refused: bool,
        /// Where the file that was replaced lies now, if it could not be removed.
        left_behind: Option<RemotePath>,
    },
    /// A request or a transfer failed.
    Trouble {
        /// The job.
        job: JobId,
        /// Why.
        what: FileFailure,
        /// Everything before this has arrived, without a gap.
        bytes: u64,
        /// What an upload left on the server and can go on with. `None` if there is nothing like that,
        /// and for everything else.
        partial: Option<Partial>,
    },
}

/// One thing in a folder of the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteEntry {
    /// Its name.
    pub name: RemoteName,
    /// What it is.
    pub kind: RemoteKind,
    /// Its size, if the server says it.
    pub size: Option<u64>,
    /// Its mode as the server says it, with or without the bits of its kind.
    pub mode: Option<u32>,
    /// The number of its owner.
    pub uid: Option<u32>,
    /// The number of its group.
    pub gid: Option<u32>,
    /// Its last change, in seconds since 1970.
    pub modified: Option<u32>,
    /// What is written in a link.
    pub link: Option<RemotePath>,
}

/// What a thing in a folder is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RemoteKind {
    /// A regular file.
    File,
    /// A folder.
    Folder,
    /// A symbolic link.
    Link {
        /// What it leads to.
        to: LinkTo,
    },
    /// A device, a pipe, a socket, or what the server does not say.
    Other,
}

/// What a link leads to, as the server says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LinkTo {
    /// A file.
    File,
    /// A folder.
    Folder,
    /// Nothing that is there.
    Nothing,
    /// It was not looked at, or the server did not say.
    Unknown,
}

/// What a file service takes at once, in bytes. The three sizes are never 0: where a server says 0 for
/// "no limit of mine" (`limits@openssh.com`) or nothing at all, the worker puts what it uses itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Limits {
    /// A whole packet.
    pub packet: u32,
    /// One read.
    pub read: u32,
    /// One write.
    pub write: u32,
    /// How many open files, if it says.
    pub handles: Option<u32>,
}

/// What a file service can do beyond the protocol (OpenSSH's extensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Extensions {
    /// Rename in place of what is there (`posix-rename@openssh.com`).
    pub posix_rename: bool,
    /// Flush a file to its disk (`fsync@openssh.com`).
    pub fsync: bool,
    /// A second name for a file (`hardlink@openssh.com`).
    pub hardlink: bool,
    /// The room on a disk (`statvfs@openssh.com`).
    pub statvfs: bool,
}

/// Why there is no file service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NoSftp {
    /// The server refused it.
    Refused,
    /// What came is not SFTP.
    NotSftp {
        /// It begins with letters: a start file of the shell that prints something, most likely.
        text: bool,
    },
    /// Its version is older than 3.
    TooOld {
        /// The version.
        version: u32,
    },
    /// It ended.
    Ended,
    /// Nothing came.
    NoAnswer,
}

/// What a file was, to see later whether it is still the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Mark {
    /// Its size.
    pub size: u64,
    /// Its last change, in seconds since 1970.
    pub modified: Option<u32>,
}

/// What an upload that did not end left on the server: how far it is good, and how to know it again.
/// Only the worker makes one; the main process gives it back as it came.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Partial {
    /// The server has everything before this, without a gap. Never 0.
    pub offset: u64,
    /// It can have no more than this, never less than `offset`.
    pub sent: u64,
    /// The numbers of its owner and its group.
    pub owner: Option<(u32, u32)>,
    /// A time at which it was there already, in seconds since 1970 by the server's clock.
    pub modified: Option<u32>,
}

/// Why something with a file failed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileFailure {
    /// It is not there.
    NotFound,
    /// The server does not allow it.
    Denied,
    /// Something with this name is there.
    Exists,
    /// The server's disk is full.
    NoSpace,
    /// The server cannot do this.
    NotSupported,
    /// The server's file is not the one the transfer began with.
    Changed,
    /// The file on this computer: the system's error number.
    LocalDisk(i32),
    /// The server did not answer.
    Timeout,
    /// The connection or the file service ended.
    Lost,
    /// Anything else the server said.
    Server {
        /// Its number.
        code: u32,
        /// Its words.
        text: Plain<256>,
    },
    /// It is no regular file: a folder, a pipe, a device.
    NotAFile,
    /// It is larger than we take.
    TooLarge {
        /// The most we take.
        most: u64,
    },
    /// Too much is open already.
    Busy,
    /// The path is empty, too long or holds a NUL.
    BadPath,
    /// The server's answer makes no sense.
    Nonsense,
    /// The file was not replaced, and the old one lies under another name.
    Displaced {
        /// Where the old one is now.
        at: RemotePath,
    },
    /// The server's file ended before the size the server stated. Everything it gave is in the local
    /// file, which is flushed and closed. A file of a system that only seems to have a size (`/sys`) ends
    /// so always; any other one was cut meanwhile.
    Short {
        /// The size it stated.
        stated: u64,
        /// Where the file ended.
        arrived: u64,
    },
}

impl FileCommand {
    /// The variant's name, for errors and logs.
    pub fn name(&self) -> &'static str {
        match self {
            FileCommand::Open => "Open",
            FileCommand::List { .. } => "List",
            FileCommand::More { .. } => "More",
            FileCommand::Look { .. } => "Look",
            FileCommand::Real { .. } => "Real",
            FileCommand::MakeFolder { .. } => "MakeFolder",
            FileCommand::Rename { .. } => "Rename",
            FileCommand::Remove { .. } => "Remove",
            FileCommand::Set { .. } => "Set",
            FileCommand::Get { .. } => "Get",
            FileCommand::Put { .. } => "Put",
            FileCommand::Stop { .. } => "Stop",
        }
    }

    /// The job it is about; none for [`FileCommand::Open`].
    pub fn job(&self) -> Option<JobId> {
        match self {
            FileCommand::Open => None,
            FileCommand::List { job, .. }
            | FileCommand::More { job }
            | FileCommand::Look { job, .. }
            | FileCommand::Real { job, .. }
            | FileCommand::MakeFolder { job, .. }
            | FileCommand::Rename { job, .. }
            | FileCommand::Remove { job, .. }
            | FileCommand::Set { job, .. }
            | FileCommand::Get { job, .. }
            | FileCommand::Put { job, .. }
            | FileCommand::Stop { job } => Some(*job),
        }
    }

    pub(crate) fn check(&self) -> Result<(), WireError> {
        match self {
            FileCommand::Open | FileCommand::More { .. } | FileCommand::Stop { .. } => Ok(()),
            FileCommand::List { path, .. }
            | FileCommand::Look { path, .. }
            | FileCommand::Real { path, .. }
            | FileCommand::Remove { path, .. }
            | FileCommand::Get { path, .. } => check_path(path),
            FileCommand::MakeFolder { path, mode, .. } => {
                check_mode(*mode)?;
                check_path(path)
            }
            FileCommand::Put {
                path,
                partial,
                mode,
                ..
            } => {
                check_mode(*mode)?;
                check_partial(partial.as_ref())?;
                check_path(path)
            }
            FileCommand::Set { path, mode, .. } => {
                check_mode(mode.unwrap_or(0))?;
                check_path(path)
            }
            FileCommand::Rename { from, to, .. } => {
                check_path(from)?;
                check_path(to)
            }
        }
    }
}

impl FileEvent {
    /// The variant's name, for errors and logs.
    pub fn name(&self) -> &'static str {
        match self {
            FileEvent::Ready { .. } => "Ready",
            FileEvent::Failed { .. } => "Failed",
            FileEvent::Page { .. } => "Page",
            FileEvent::Found { .. } => "Found",
            FileEvent::RealPath { .. } => "RealPath",
            FileEvent::Progress { .. } => "Progress",
            FileEvent::Done { .. } => "Done",
            FileEvent::Trouble { .. } => "Trouble",
        }
    }

    /// The job it is about; none for [`FileEvent::Ready`] and [`FileEvent::Failed`].
    pub fn job(&self) -> Option<JobId> {
        match self {
            FileEvent::Ready { .. } | FileEvent::Failed { .. } => None,
            FileEvent::Page { job, .. }
            | FileEvent::Found { job, .. }
            | FileEvent::RealPath { job, .. }
            | FileEvent::Progress { job, .. }
            | FileEvent::Done { job, .. }
            | FileEvent::Trouble { job, .. } => Some(*job),
        }
    }

    /// The next page of a listing: takes entries from the front of `waiting`, as many as fit one
    /// message. It is the last one when `complete` says that the server has no more and nothing is
    /// left in `waiting`.
    ///
    /// # Errors
    ///
    /// [`WireError::Encode`], which an entry cannot cause today.
    pub fn page(
        job: JobId,
        waiting: &mut VecDeque<RemoteEntry>,
        complete: bool,
    ) -> Result<FileEvent, WireError> {
        let mut room = MAX_PROTOCOL_BYTES - AROUND_A_PAGE;
        let mut entries = Vec::new();
        while entries.len() < MAX_PAGE_ENTRIES
            && let Some(next) = waiting.front()
        {
            // The largest entry is under 6 KiB, so the first one always fits.
            let size = encoded_size(next)?;
            if size > room {
                break;
            }
            room -= size;
            entries.extend(waiting.pop_front());
        }
        Ok(FileEvent::Page {
            job,
            entries: BoundedVec::new(entries).map_err(|error| WireError::TooLarge {
                len: error.len,
                max: error.max,
            })?,
            last: complete && waiting.is_empty(),
        })
    }

    pub(crate) fn check(&self) -> Result<(), WireError> {
        match self {
            FileEvent::Ready { limits, home, .. } => {
                let sizes = [limits.packet, limits.read, limits.write];
                require(!sizes.contains(&0), "a file service that takes nothing")?;
                check_path(home)
            }
            FileEvent::Page { entries, .. } => entries.iter().try_for_each(|entry| {
                let name = entry.name.as_slice();
                require(
                    !matches!(name, b"" | b"." | b".."),
                    "a name that no entry of a folder has",
                )?;
                entry.check()
            }),
            FileEvent::Found { entry, .. } => entry.check(),
            FileEvent::RealPath { path, .. } => check_path(path),
            FileEvent::Failed { .. } | FileEvent::Progress { .. } => Ok(()),
            FileEvent::Done { left_behind, .. } => left_behind.as_ref().map_or(Ok(()), check_path),
            FileEvent::Trouble { what, partial, .. } => {
                check_partial(partial.as_ref())?;
                what.check()
            }
        }
    }
}

impl FileFailure {
    pub(crate) fn check(&self) -> Result<(), WireError> {
        match self {
            FileFailure::Displaced { at } => check_path(at),
            FileFailure::Short { stated, arrived } => {
                require(arrived < stated, "a file that is short and is not")
            }
            FileFailure::NotFound
            | FileFailure::Denied
            | FileFailure::Exists
            | FileFailure::NoSpace
            | FileFailure::NotSupported
            | FileFailure::Changed
            | FileFailure::LocalDisk(_)
            | FileFailure::Timeout
            | FileFailure::Lost
            | FileFailure::Server { .. }
            | FileFailure::NotAFile
            | FileFailure::TooLarge { .. }
            | FileFailure::Busy
            | FileFailure::BadPath
            | FileFailure::Nonsense => Ok(()),
        }
    }
}

impl RemoteEntry {
    fn check(&self) -> Result<(), WireError> {
        require(
            !self.name.iter().any(|byte| matches!(byte, b'/' | 0)),
            "a name with a slash or a NUL",
        )?;
        self.link.as_ref().map_or(Ok(()), check_path)
    }
}

fn check_partial(partial: Option<&Partial>) -> Result<(), WireError> {
    require(
        partial.is_none_or(|partial| partial.offset > 0 && partial.sent >= partial.offset),
        "a partial file with nothing in it, or with less than it has",
    )
}

fn check_mode(mode: u32) -> Result<(), WireError> {
    require(
        mode & !MODE_BITS == 0,
        "a mode with bits that are no rights",
    )
}
