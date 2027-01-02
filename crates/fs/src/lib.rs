//! Files and folders of Asya Connect on Linux, Windows and macOS.
//!
//! Everything the program writes goes through this crate: the vault, the connections, the keys of
//! known servers, what this computer remembers. It owns how that is done on each system: opening
//! without following links, private files, replacing a file in one step, locks between programs,
//! which file is which, where the user's folders are, and whether a program is safe to start.
//! What is in the files is their owners' business.
//!
//! ```no_run
//! use asya_connect_fs::{FileName, Folder, Folders, FsError, Replace};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let data = Folders::of_user().ok_or("no home folder")?.data;
//! let folder = Folder::claim(&data)?;
//! let lock = folder.lock(&FileName::new("notes.lock")?)?;
//! if lock.try_exclusive()? {
//!     let _ = folder.write(&FileName::new("notes")?, b"text", Replace::Existing)?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # What is promised
//!
//! | | Linux | macOS | Windows |
//! |---|---|---|---|
//! | No link is followed ([`Folder`], every name) | `openat`, `O_NOFOLLOW` | the same | `NtCreateFile` in the open folder, `OBJ_DONT_REPARSE`; junctions too |
//! | A private file is never open to others, not for a moment | mode 0600 when it is made | the same; the folder has no access list to give on | its own access list when it is made: the user and `SYSTEM` |
//! | `name` is the old file or the new one, whole | `renameat` | the same | `FileRenameInformationEx` by handle |
//! | … also after a power cut | the file is synced before it is renamed | with `F_FULLFSYNC` | with `FlushFileBuffers`; the disk's journal keeps the order of names |
//! | The new file is the one that is there after a power cut | the folder is synced: [`Synced::Done`] | the same | not promised: [`Synced::NotOffered`]. Usually, as the file is flushed once more |
//! | Nothing is replaced unasked | `RENAME_NOREPLACE` | `RENAME_EXCL` | the rename refuses |
//! | Two programs are never at it at once ([`LockFile`]) | `flock` | `flock` | `LockFileEx` |
//! | A lock is gone when its program is | at once | at once | soon ("depends upon available system resources") |
//! | A download is marked as one ([`mark_downloaded`]) | nothing looks for a mark | `com.apple.quarantine` | `Zone.Identifier` |
//!
//! Administrators are not kept out on any system, and neither are other programs of the same user.
//!
//! # Where it is weaker
//!
//! **FAT and exFAT** (memory sticks) know no owners and no access lists.
//! - Private: refused ([`FsError::NoRights`]), on Linux too: the mount there may let in only the user
//!   who is at the computer, but whoever holds the stick can read and change all of it.
//! - Replacing is one step for other programs, but FAT has no journal: a power cut in that moment can
//!   damage the folder itself, the old file included.
//! - Times are in steps of two seconds, and a file's number is where its entry is: it changes when
//!   the file is renamed. [`Signature`] says what follows.
//! - On Linux it can rename without replacing; on macOS that is a look and a rename.
//!
//! **Network disks** (NFS, SMB, and what FUSE mounts): the server keeps the promises, or does not.
//! - Private: who can read a file is decided there. On Linux and macOS what the mount shows is
//!   checked; on Windows nothing is, as the server's users are not this computer's. [`Folder::trusted`]
//!   and [`Folder::others`] say so ([`FsError::ServerDecides`]), and nothing is believed for lying there.
//! - Replacing is one step on NFS and on SMB servers that can rename over a file. Another computer may
//!   see the old file for some seconds more (NFS keeps what it knows, `acregmin`), or "stale" for one
//!   it had open. A rename whose answer got lost is looked at, and is no error if it was done.
//!   When the server cannot be asked either, the error ([`FsError::Unreachable`],
//!   [`FsError::TwoNames`]) does not say that nothing happened: look again when it is back.
//! - Replacing in a shared folder keeps the file's rights, the server's list on NFS 4 included. What an
//!   SMB server keeps beside them is not seen on Linux, and the new file has what the folder gives.
//! - A file that somebody else replaces in the moment of our own rename, with one of the same length
//!   and time, is taken for ours on SMB and FAT, where a file's number does not stay.
//! - Renaming without replacing: see [`Folder::rename_new`]. On Windows the server does it in one
//!   step.
//! - Synced means the server said so.
//! - Locks: see [`LockFile`]. There, above all, compare what is there before replacing it.
//! - Changes from other computers are not reported by the system: [`VolumeKind::is_local`].
//!
//! # How it is laid out
//!
//! One file per system behind each module's interface, chosen where the module is declared; a system
//! without its file does not compile. There is no system-specific code anywhere else. Calls that no
//! safe crate offers are in `raw`, the only module with unsafe code.

mod entry;
mod error;
mod file;
mod flush;
mod folder;
mod folders;
mod lock;
mod mark;
mod name;
mod path;
#[cfg(windows)]
mod program_data;
#[cfg(any(windows, target_os = "macos"))]
mod raw;
mod replace;
mod retry;
mod rights;
#[cfg(unix)]
mod trust;
mod volume;

pub use entry::{Entry, EntryKind, FileId, Others, Rights, Signature, Volume, VolumeKind};
pub use error::{FsError, Unsafe, UnsafeWhy};
pub use flush::Synced;
pub use folder::{Folder, NewFile, Privacy, Replace, Written};
pub use folders::{Folders, home};
pub use lock::{LockFile, Mode};
pub use mark::{Marked, mark_downloaded};
pub use name::{FileName, NameProblem, RawName};
pub use path::{Place, check_program, place_of, read_file};
#[cfg(windows)]
pub use program_data::{SystemFile, SystemPath};
pub use retry::Patience;
#[cfg(windows)]
pub use rights::runs_as_system;
