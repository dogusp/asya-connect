//! Lock files: whether another program is at work on something, or another window of this one.
//!
//! The lock is on a file of its own, beside what it guards: what is guarded gets replaced by
//! another file at every save, and a lock would stay with the old one. The file stays when the lock is
//! let go; removing it would let two programs lock two files of the same name.

use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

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
pub(crate) enum Changed {
    /// It is held the new way.
    Done,
    /// It is held the old way.
    NotDone,
    /// Somebody else came in between: it is not held at all.
    Lost,
}

/// What of lock files this process is at.
///
/// It is locked only to put something in or take it out, **never while the disk is asked**: one
/// server that does not answer would keep every other lock from being opened or let go.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Taken {
    /// A lock file that is open, or about to be.
    File(FileId),
    /// A name in a folder that a thread is opening. The file may not exist yet, so it has no number.
    Name(FileId, FileName),
}

static TAKEN: Mutex<BTreeSet<Taken>> = Mutex::new(BTreeSet::new());

fn taken() -> MutexGuard<'static, BTreeSet<Taken>> {
    // Nothing panics while this is locked but a failing allocation, after which the set is whole.
    TAKEN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An entry of [`TAKEN`], taken out when dropped.
#[derive(Debug)]
struct Reserved(Taken);

impl Reserved {
    /// [`FsError::HeldHere`] when it is there already.
    fn file(id: FileId) -> Result<Self, FsError> {
        if taken().insert(Taken::File(id)) {
            Ok(Self(Taken::File(id)))
        } else {
            Err(FsError::HeldHere)
        }
    }

    fn name(folder: FileId, name: &FileName) -> Result<Self, FsError> {
        if taken().insert(Taken::Name(folder, name.clone())) {
            Ok(Self(Taken::Name(folder, name.clone())))
        } else {
            Err(FsError::HeldHere)
        }
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        taken().remove(&self.0);
    }
}

/// Where [`LockFile::open_steps`] is, for a test that comes in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Moment {
    /// The name is reserved, and the disk is asked next.
    BeforeTheLook,
    /// What has the name is known and reserved, and is opened next.
    AfterTheLook,
}

/// How a [`LockFile`] is held, as far as this process knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    Held(Mode),
    /// A thread waits in [`LockFile::exclusive`]. Nothing is held.
    Waiting,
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
///
/// The lock is on the file, and everybody finds the file by its name. So each time a lock was got it
/// is looked whether the name still leads to this file. If not, somebody removed or replaced it, and
/// another program can hold the lock on the new one: the lock is let go again, and the answer is
/// [`FsError::NotFound`]. Then drop this and open the lock file once more.
#[derive(Debug)]
pub struct LockFile {
    // The order counts: the file is closed before this process may open it again.
    file: File,
    _reserved: Reserved,
    id: FileId,
    dir: Dir,
    name: FileName,
    state: Mutex<State>,
    /// Told when a thread has stopped waiting.
    waited: Condvar,
}

impl LockFile {
    /// Opens the lock file, making it if it is missing.
    pub(crate) fn open(
        dir: &Dir,
        name: &FileName,
        privacy: Privacy,
        path: &Path,
    ) -> Result<Self, FsError> {
        Self::open_steps(dir, name, privacy, path, &mut |_| {})
    }

    /// `at` is called at each [`Moment`], for a test.
    ///
    /// On NFS closing any descriptor of a file lets go of every lock the process has on it. So no
    /// second one may ever exist, not even for the moment it takes to find that out: the file is
    /// reserved before it is opened, and its name before that.
    fn open_steps(
        dir: &Dir,
        name: &FileName,
        privacy: Privacy,
        path: &Path,
        at: &mut dyn FnMut(Moment),
    ) -> Result<Self, FsError> {
        let _name = Reserved::name(dir.id()?, name)?;
        at(Moment::BeforeTheLook);
        let mut reserved = None;
        if let Some(found) = dir.look(name)? {
            match found.kind {
                EntryKind::File => reserved = Some(Reserved::file(found.signature.id)?),
                EntryKind::Link => return Err(FsError::Link),
                EntryKind::Folder | EntryKind::Other => return Err(FsError::NotAFile),
            }
        }
        at(Moment::AfterTheLook);
        let kept = dir.try_clone()?;
        let file = dir.open_lock(name)?;
        let found = entry_of(&file)?;
        if found.kind != EntryKind::File {
            return Err(FsError::NotAFile);
        }
        let id = found.signature.id;
        let reserved = match reserved {
            Some(reserved) if reserved.0 == Taken::File(id) => reserved,
            // It was made just now, or another one was put in its place since it was looked at.
            _ => match Reserved::file(id) {
                Ok(reserved) => reserved,
                Err(error) => {
                    // Somebody gave a lock file we have open this name too, in this very moment. Our
                    // lock on it outweighs a descriptor that stays open until the program ends.
                    std::mem::forget(file);
                    return Err(error);
                }
            },
        };
        // From here on the two go together, and the file is closed first.
        let lock = Self {
            file,
            _reserved: reserved,
            id,
            dir: kept,
            name: name.clone(),
            state: Mutex::new(State::Free),
            waited: Condvar::new(),
        };
        if privacy == Privacy::Private {
            rights::check_lock_file(dir, &lock.file, found.links, path)?;
        }
        Ok(lock)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How the lock is held now, if it is.
    pub fn held(&self) -> Option<Mode> {
        match *self.state() {
            State::Held(mode) => Some(mode),
            State::Free | State::Waiting => None,
        }
    }

    /// Takes the lock shared, without waiting: `false` when somebody holds it exclusively, or when
    /// another thread waits for it in [`LockFile::exclusive`].
    ///
    /// If this one holds it exclusively it becomes shared. On Linux and macOS somebody waiting for
    /// the lock can come in between; then it is `false`, and the lock is not held any more.
    pub fn try_shared(&self) -> Result<bool, FsError> {
        self.try_mode(Mode::Shared)
    }

    /// Takes the lock exclusively, without waiting: `false` when somebody else holds it in any way,
    /// or when another thread waits for it in [`LockFile::exclusive`].
    ///
    /// If this one holds it shared, that is let go first (no system can turn one into the other in
    /// one step), and taken again when the exclusive one is not to be had. Somebody else can come in
    /// between, so **what was read under the shared lock is read again**, also after `true`; after
    /// `false`, [`LockFile::held`] says whether the shared one was still to be had.
    pub fn try_exclusive(&self) -> Result<bool, FsError> {
        self.try_mode(Mode::Exclusive)
    }

    fn try_mode(&self, wanted: Mode) -> Result<bool, FsError> {
        let mut state = self.state();
        let before = match *state {
            State::Held(mode) if mode == wanted => return Ok(true),
            State::Waiting => return Ok(false),
            State::Held(mode) => Some(mode),
            State::Free => None,
        };
        // If something fails, what is held is not known: not held is the safe answer.
        *state = State::Free;
        let now = match before {
            None if sys::take(&self.file, wanted)? => Some(wanted),
            None => None,
            Some(before) => match sys::change(&self.file, wanted)? {
                Changed::Done => Some(wanted),
                Changed::NotDone => Some(before),
                Changed::Lost => None,
            },
        };
        let Some(now) = now else {
            return Ok(false);
        };
        self.check_name()?;
        *state = State::Held(now);
        Ok(now == wanted)
    }

    /// Sees that the name still leads to the file that was just locked; if not, lets the lock go.
    fn check_name(&self) -> Result<(), FsError> {
        let error = match self.dir.look(&self.name) {
            Ok(Some(found)) if found.signature.id == self.id => return Ok(()),
            Ok(_) => FsError::NotFound,
            Err(error) => error,
        };
        // That the lock is worth nothing is what counts; dropping this lets it go in any case.
        let _ = sys::release(&self.file);
        Err(error)
    }

    /// Takes the lock exclusively, waiting for as long as others hold it: **there is no end to the
    /// wait and no way to call it off**, so it belongs on a thread of its own. The system wakes the
    /// waiting program the moment the lock is free, in no promised order.
    ///
    /// A lock this one holds shared is let go first. Meanwhile [`LockFile::held`] says that nothing is
    /// held and [`LockFile::release`] has nothing to do; a second thread that calls this waits for the
    /// first, and then has the same lock.
    pub fn exclusive(&self) -> Result<(), FsError> {
        let mut state = self.state();
        while *state == State::Waiting {
            state = self
                .waited
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        let before = *state;
        if before == State::Held(Mode::Exclusive) {
            return Ok(());
        }
        *state = State::Waiting;
        drop(state);

        let result = match before {
            State::Held(_) => sys::release(&self.file),
            State::Free | State::Waiting => Ok(()),
        }
        .and_then(|()| sys::wait(&self.file))
        .and_then(|()| self.check_name());

        *self.state() = match result {
            Ok(()) => State::Held(Mode::Exclusive),
            Err(_) => State::Free,
        };
        self.waited.notify_all();
        result
    }

    /// Lets the lock go; the file stays open. Does nothing when it is not held.
    pub fn release(&self) -> Result<(), FsError> {
        let mut state = self.state();
        if let State::Held(_) = *state {
            sys::release(&self.file)?;
            *state = State::Free;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::Links;

    fn name(name: &str) -> FileName {
        FileName::new(name).unwrap()
    }

    /// A server that does not answer while a lock file is opened must not keep another one, on a disk
    /// that is well, from being opened, taken and let go.
    #[test]
    fn a_disk_that_does_not_answer_is_in_nobody_elses_way() {
        let root = tempfile::tempdir().unwrap();
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let path = root.path().join("lock");
        let open = |name: &FileName| LockFile::open(&dir, name, Privacy::Private, &path);
        let (told, tell) = std::sync::mpsc::channel();
        let before = open(&name("before")).unwrap();
        let mut before = Some(before);
        std::thread::scope(|scope| {
            let (go_on, hang) = std::sync::mpsc::channel::<()>();
            let hanging = scope.spawn(|| {
                let answer = hang;
                LockFile::open_steps(
                    &dir,
                    &name("hanging"),
                    Privacy::Private,
                    &path,
                    &mut |moment| {
                        if moment != Moment::BeforeTheLook {
                            return;
                        }
                        told.send(()).unwrap();
                        // Until the other end is dropped.
                        let _ = answer.recv();
                    },
                )
                .map(drop)
            });
            tell.recv().unwrap();
            // The same things on a thread of their own, so that a failure is one and no endless wait.
            let (done, is_done) = std::sync::mpsc::channel();
            let before = before.take();
            let open = &open;
            scope.spawn(move || {
                drop(before);
                let other = open(&name("other")).unwrap();
                assert!(other.try_exclusive().unwrap());
                drop(other);
                assert!(matches!(open(&name("hanging")), Err(FsError::HeldHere)));
                done.send(()).unwrap();
            });
            let in_time = is_done.recv_timeout(std::time::Duration::from_secs(20));
            drop(go_on);
            in_time.expect("another lock waited for the disk that does not answer");
            hanging.join().unwrap().unwrap();
        });
        // Nothing stayed reserved.
        open(&name("hanging")).unwrap();
        open(&name("before")).unwrap();
    }

    /// Opens `name` and lets somebody do something between the look and the opening.
    fn open_with(
        dir: &Dir,
        name: &FileName,
        path: &Path,
        after_the_look: impl Fn(),
    ) -> Result<LockFile, FsError> {
        LockFile::open_steps(dir, name, Privacy::AsTheFolder, path, &mut |moment| {
            if moment == Moment::AfterTheLook {
                after_the_look();
            }
        })
    }

    #[test]
    fn a_file_put_there_after_the_look_is_the_one_that_is_reserved() {
        let root = tempfile::tempdir().unwrap();
        let path = |name: &str| root.path().join(name);
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let open =
            |name: &FileName| LockFile::open(&dir, name, Privacy::AsTheFolder, &path("unused"));
        std::fs::write(path("lock"), b"").unwrap();
        std::fs::write(path("other"), b"").unwrap();
        std::fs::hard_link(path("other"), path("second")).unwrap();
        let lock = open_with(&dir, &name("lock"), &path("lock"), || {
            std::fs::rename(path("lock"), path("old")).unwrap();
            std::fs::rename(path("other"), path("lock")).unwrap();
        })
        .unwrap();
        assert!(lock.try_exclusive().unwrap());
        // It is reserved under every name it has, and the one that was looked at is free again.
        assert!(matches!(open(&name("second")), Err(FsError::HeldHere)));
        assert!(open(&name("old")).unwrap().try_exclusive().unwrap());
        drop(lock);
        assert!(open(&name("second")).unwrap().try_exclusive().unwrap());
    }

    /// The name was free, and then a lock file that this program has open gets it as well. The file is
    /// open twice then, and closing the second would, on NFS, let go of the lock on the first.
    #[test]
    fn a_lock_that_gets_a_second_name_after_the_look_is_not_lost() {
        let root = tempfile::tempdir().unwrap();
        let path = |name: &str| root.path().join(name);
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let open =
            |name: &FileName| LockFile::open(&dir, name, Privacy::AsTheFolder, &path("unused"));
        let first = open(&name("first")).unwrap();
        assert!(first.try_exclusive().unwrap());
        let second = open_with(&dir, &name("second"), &path("second"), || {
            std::fs::hard_link(path("first"), path("second")).unwrap();
        });
        assert!(matches!(second, Err(FsError::HeldHere)), "{second:?}");
        // The descriptor was left open.
        #[cfg(target_os = "linux")]
        {
            let second = path("second").canonicalize().unwrap();
            let open = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
                .filter(|to| *to == second)
                .count();
            assert_eq!(open, 1);
        }
        // The first is still held, here and for everybody else.
        assert_eq!(first.held(), Some(Mode::Exclusive));
        let other = File::options()
            .read(true)
            .write(true)
            .open(path("first"))
            .unwrap();
        assert!(matches!(
            other.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        first.release().unwrap();
        assert!(first.try_exclusive().unwrap());
        // Nothing stays reserved but the file, and that only as long as the first has it.
        assert!(matches!(open(&name("second")), Err(FsError::HeldHere)));
        drop(first);
        assert!(open(&name("second")).unwrap().try_exclusive().unwrap());
    }

    #[test]
    fn nothing_stays_reserved_after_an_error() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("lock")).unwrap();
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let path = root.path().join("lock");
        let open = || LockFile::open(&dir, &name("lock"), Privacy::Private, &path);
        for _ in 0..2 {
            assert!(matches!(open(), Err(FsError::NotAFile)));
        }
        std::fs::remove_dir(&path).unwrap();
        // A file that is refused after it was opened.
        std::fs::write(&path, b"").unwrap();
        std::fs::hard_link(&path, root.path().join("second")).unwrap();
        for _ in 0..2 {
            assert!(matches!(open(), Err(FsError::Unsafe(_))));
        }
        std::fs::remove_file(root.path().join("second")).unwrap();
        open().unwrap();
    }
}
