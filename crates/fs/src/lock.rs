//! Lock files: whether another program is at work on something, or another window of this one.
//!
//! The lock is on a file of its own, beside what it guards: what is guarded gets replaced by
//! another file at every save, and a lock would stay with the old one. The file stays when the lock is
//! let go; removing it would let two programs lock two files of the same name.

use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::entry::{EntryKind, FileId};
use crate::error::FsError;
use crate::file::{Dir, entry_of};
use crate::name::FileName;
use crate::{Privacy, rights};

#[cfg_attr(unix, path = "lock/unix.rs")]
#[cfg_attr(windows, path = "lock/windows.rs")]
mod sys;

/// How a lock is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Together with others who hold it shared.
    Shared,
    /// Alone.
    Exclusive,
}

/// What came of turning one kind of lock into the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Changed {
    /// It is held the new way.
    Done,
    /// It is held the old way.
    NotDone,
    /// Somebody else came in between: it is not held at all.
    Lost,
}

/// The lock files this process has open.
static HELD: Mutex<BTreeSet<FileId>> = Mutex::new(BTreeSet::new());

fn held() -> MutexGuard<'static, BTreeSet<FileId>> {
    // Nothing panics while this is locked but a failing allocation, after which the set is whole.
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An open lock file ([`crate::Folder::lock`]). Opening it takes no lock. Dropping it lets the lock
/// go; so does the system when the program ends, however it ends.
///
/// It is **advice**: only programs that ask for the lock are kept out. Against another program that
/// writes the file without asking, compare what is there before replacing it.
///
/// On a network disk a lock is what the server makes of it. Between computers it holds on SMB and on
/// NFS with a working lock service; an NFS share mounted `nolock` or `local_lock` keeps only programs
/// of the same computer apart; some FUSE file systems do not pass locks on, and some disks refuse
/// with [`FsError::NoLocks`]. After a server was away the lock may be lost without notice.
#[derive(Debug)]
pub struct LockFile {
    /// Always there until dropped.
    file: Option<File>,
    id: FileId,
    mode: Mutex<Option<Mode>>,
}

impl LockFile {
    /// Opens the lock file, making it if it is missing.
    ///
    /// The list of files this process holds stays locked from the first look to the end. On NFS
    /// closing any descriptor of a file lets go of every lock the process has on it, so a second
    /// descriptor must never exist, not even for the moment it takes to find that out.
    pub(crate) fn open(
        dir: &Dir,
        name: &FileName,
        privacy: Privacy,
        path: &Path,
    ) -> Result<Self, FsError> {
        let mut held = held();
        match dir.look(name)? {
            Some(entry) if held.contains(&entry.signature.id) => return Err(FsError::HeldHere),
            Some(entry) if entry.kind == EntryKind::Link => return Err(FsError::Link),
            Some(entry) if entry.kind != EntryKind::File => return Err(FsError::NotAFile),
            _ => {}
        }
        let file = dir.open_lock(name)?;
        let entry = entry_of(&file)?;
        if entry.kind != EntryKind::File {
            return Err(FsError::NotAFile);
        }
        let id = entry.signature.id;
        if held.contains(&id) {
            return Err(FsError::HeldHere);
        }
        if privacy == Privacy::Private {
            rights::check_lock_file(dir, &file, entry.links, path)?;
        }
        held.insert(id);
        Ok(Self {
            file: Some(file),
            id,
            mode: Mutex::new(None),
        })
    }

    fn file(&self) -> Result<&File, FsError> {
        // Only `drop` takes the file out.
        self.file
            .as_ref()
            .ok_or_else(|| FsError::invalid("the lock file was closed"))
    }

    fn mode(&self) -> MutexGuard<'_, Option<Mode>> {
        self.mode.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How the lock is held now, if it is.
    pub fn held(&self) -> Option<Mode> {
        *self.mode()
    }

    /// Takes the lock shared, without waiting: `false` when somebody holds it exclusively.
    ///
    /// If this one holds it exclusively it becomes shared. On Linux and macOS somebody waiting for
    /// the lock can come in between; then it is `false`, and the lock is not held any more.
    pub fn try_shared(&self) -> Result<bool, FsError> {
        self.try_mode(Mode::Shared)
    }

    /// Takes the lock exclusively, without waiting: `false` when somebody else holds it in any way.
    ///
    /// If this one holds it shared, that is let go first (no system can turn one into the other in
    /// one step), and taken again when the exclusive one is not to be had. Somebody else can come in
    /// between, so **what was read under the shared lock is read again**, also after `true`; after
    /// `false`, [`LockFile::held`] says whether the shared one was still to be had.
    pub fn try_exclusive(&self) -> Result<bool, FsError> {
        self.try_mode(Mode::Exclusive)
    }

    fn try_mode(&self, wanted: Mode) -> Result<bool, FsError> {
        let file = self.file()?;
        let mut mode = self.mode();
        let Some(before) = *mode else {
            let taken = sys::take(file, wanted)?;
            if taken {
                *mode = Some(wanted);
            }
            return Ok(taken);
        };
        if before == wanted {
            return Ok(true);
        }
        // If changing fails with an error, what is held is not known: not held is the safe answer.
        *mode = None;
        let changed = sys::change(file, wanted)?;
        *mode = match changed {
            Changed::Done => Some(wanted),
            Changed::NotDone => Some(before),
            Changed::Lost => None,
        };
        Ok(changed == Changed::Done)
    }

    /// Takes the lock exclusively, waiting for as long as others hold it: **there is no end to the
    /// wait and no way to call it off**, so it belongs on a thread of its own. The system wakes the
    /// waiting program the moment the lock is free, in no promised order.
    ///
    /// A lock this one holds shared is let go first.
    pub fn exclusive(&self) -> Result<(), FsError> {
        let file = self.file()?;
        let mut mode = self.mode();
        match *mode {
            Some(Mode::Exclusive) => return Ok(()),
            Some(Mode::Shared) => {
                *mode = None;
                sys::release(file)?;
            }
            None => {}
        }
        sys::wait(file)?;
        *mode = Some(Mode::Exclusive);
        Ok(())
    }

    /// Lets the lock go; the file stays open. Does nothing when it is not held.
    pub fn release(&self) -> Result<(), FsError> {
        let file = self.file()?;
        let mut mode = self.mode();
        if mode.is_some() {
            sys::release(file)?;
            *mode = None;
        }
        Ok(())
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        // The file is closed before anybody else in this process may open it again.
        let mut held = held();
        drop(self.file.take());
        held.remove(&self.id);
    }
}
