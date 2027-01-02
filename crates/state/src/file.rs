//! The store's folder and files on disk: where they are, the checks made before SQLite opens
//! anything, and moving a damaged database aside. The same on every system; how each one opens,
//! checks, locks and renames is `asya-connect-fs`.
//!
//! The folder is Asya Connect's own and becomes the user's alone. One that others could write to
//! is refused all the same, and not only narrowed: what is in it may be theirs, an approval they
//! planted for instance. The checks of its files are made in the folder that was opened, by single
//! names.
//!
//! SQLite then opens the database by the folder's path without links, and its own files beside it.
//! On Linux and macOS it refuses a symbolic link on that path itself (`SQLITE_OPEN_NOFOLLOW`, and
//! `O_NOFOLLOW` for its own files). **On Windows that flag does nothing**: SQLite learns of links
//! from its Unix code only, and opens what a link points to. What holds on every system is the
//! folder, in which no other user can put anything, and a second look
//! ([`Place::still_the_same`]): after SQLite has opened the file, the names must still be what they
//! were before.
//!
//! The database file is made by us, for the user alone, before SQLite opens it, so SQLite never
//! creates it with the rights it would give. SQLite's `-wal`, `-shm` and `-journal` files get the
//! mode and owner of the database file on Linux and macOS, and the rights of the folder on Windows.

use std::ffi::{OsStr, OsString};
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asya_connect_fs::{
    Entry, EntryKind, FileId, FileName, Folder, Folders, FsError, LockFile, Others, Privacy,
    Synced, UnsafeWhy,
};

use crate::error::{Damage, IoStep, StateError};

/// The database's name in Asya Connect's folder for local state.
const FILE_NAME: &str = "state.sqlite";
/// SQLite's own files beside a database: the write-ahead log, its shared-memory index, and the
/// rollback journal (used on network file systems instead of the log).
pub(crate) const SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];
/// What a damaged database is renamed to: `<name>.damaged-<seconds>[-<n>]`, its SQLite files
/// beside it with their suffixes.
const DAMAGED_INFIX: &str = ".damaged-";
/// The lock file beside the database: `<name>.lock`.
const LOCK_SUFFIX: &str = ".lock";
/// The largest page SQLite has, so the largest database of one page.
const MAX_PAGE: u64 = 65_536;
/// How often the lock file is opened again when it is removed or replaced just as it is locked.
const LOCK_TRIES: usize = 3;
/// How long a handle sleeps between tries for the store's lock.
const LOCK_POLL: Duration = Duration::from_millis(10);
/// How many damaged copies are kept, newest first; older ones are removed when a newer one is
/// made. Local state is not precious (losing it asks approvals again, never grants them), and a
/// disk that damages it again and again must not fill the folder.
pub const MAX_DAMAGED_COPIES: usize = 3;

/// The local state's file for this user (ARCHITECTURE section 3): `state.sqlite` in
/// `$XDG_STATE_HOME/asya-connect`, else `~/.local/state/asya-connect`, on Linux; in the same
/// places' counterparts on Windows and macOS ([`Folders::state`]). `None` when the user has no home
/// folder.
pub fn default_path() -> Option<PathBuf> {
    Folders::of_user().map(|folders| path_in(&folders))
}

fn path_in(folders: &Folders) -> PathBuf {
    folders.state.join(FILE_NAME)
}

/// What a failed step with one of the files means. A path, which can hold the user's name, is not part
/// of it.
fn failed(step: IoStep) -> impl FnOnce(FsError) -> StateError {
    move |error| {
        StateError::io(step)(match error {
            FsError::Unsafe(found) => io::Error::new(io::ErrorKind::PermissionDenied, found.why),
            error => error.into(),
        })
    }
}

/// Why the folder was not opened.
fn not_opened(step: IoStep) -> impl FnOnce(FsError) -> StateError {
    move |error| match error {
        FsError::Unsafe(found) => StateError::UnsafeFolder(found),
        FsError::NoRights => StateError::NoPrivateDisk,
        error => failed(step)(error),
    }
}

/// `base` with a suffix.
fn sibling(base: &FileName, suffix: &str, step: IoStep) -> Result<FileName, StateError> {
    base.with("", suffix)
        .map_err(|problem| failed(step)(problem.into()))
}

/// The store's folder, open and checked, and its database's name in it.
#[derive(Debug)]
pub(crate) struct Place {
    folder: Folder,
    /// The database's name.
    name: FileName,
    /// The names of SQLite's own files, in the order of [`SIDECARS`].
    sidecars: [FileName; SIDECARS.len()],
    lock_name: FileName,
}

impl Place {
    /// Makes the folder of `path` if it is missing, follows the links in its path once, checks it
    /// and the folders above it, takes the rights of others off it, and opens it.
    pub(crate) fn prepare(path: &Path) -> Result<Self, StateError> {
        let invalid = |what: &str| {
            StateError::io(IoStep::CheckFolder)(io::Error::new(io::ErrorKind::InvalidInput, what))
        };
        if !path.is_absolute() {
            return Err(invalid("the local state path is not a full path"));
        }
        let name = path
            .file_name()
            .ok_or_else(|| invalid("the local state path does not name a file"))?;
        let name =
            FileName::new(name).map_err(|problem| failed(IoStep::CheckFolder)(problem.into()))?;
        let parent = path
            .parent()
            .ok_or_else(|| invalid("the local state path has no folder"))?;
        // Refused first if others can write to it, and only then made narrower, where others can
        // read it.
        drop(Folder::create(parent, Privacy::Private).map_err(not_opened(IoStep::CreateFolder))?);
        // What the user allowed is believed for lying in this folder, so it must have been checked: one
        // on a Windows share is not.
        let folder = Folder::claim(parent)
            .and_then(Folder::trusted)
            .map_err(not_opened(IoStep::CheckFolder))?;
        let beside = |suffix| sibling(&name, suffix, IoStep::CheckFolder);
        let [log, index, journal] = SIDECARS;
        Ok(Self {
            sidecars: [beside(log)?, beside(index)?, beside(journal)?],
            lock_name: beside(LOCK_SUFFIX)?,
            folder,
            name,
        })
    }

    /// The database's path, resolved, which SQLite opens.
    pub(crate) fn file(&self) -> PathBuf {
        self.folder.path().join(&self.name)
    }

    /// The database and SQLite's files.
    fn set(&self) -> impl Iterator<Item = &FileName> {
        std::iter::once(&self.name).chain(&self.sidecars)
    }

    /// Checks the database file and SQLite's files beside it before SQLite opens them, and makes
    /// the database file, for the user alone, when it is missing. Returns what it found.
    ///
    /// **On Linux and macOS no existing file is opened here.** Closing any descriptor of a file
    /// drops every POSIX lock the process holds on it, SQLite's included (SQLite's "How To Corrupt
    /// An SQLite Database File", 2.2). Existing files are checked by name ([`Folder::secure`]);
    /// the only file opened and closed is one made here. Closing it cannot drop another
    /// connection's lock: called only with this place's [`Lock`] held, and the process holds at
    /// most one lock, so one handle, per store ([`Place::lock`]); no other SQLite connection of
    /// this process has the file open. Another process's locks are its own and are not touched.
    pub(crate) fn check_files(&self) -> Result<Checked, StateError> {
        for name in &self.sidecars {
            if let Inspected::Damaged(damage) = self.inspect(name)? {
                return Ok(Checked::Damaged(damage));
            }
        }
        match self.inspect(&self.name)? {
            Inspected::Damaged(damage) => return Ok(Checked::Damaged(damage)),
            Inspected::Mine => return self.checked(),
            Inspected::Missing => {}
        }
        match self.folder.create_file(&self.name) {
            Ok(file) => {
                file.sync().map_err(failed(IoStep::OpenFile))?;
                drop(file);
                self.sync()?;
            }
            // Made meanwhile by another Asya Connect: checked as any existing file.
            Err(FsError::AlreadyExists) => {
                if let Inspected::Damaged(damage) = self.inspect(&self.name)? {
                    return Ok(Checked::Damaged(damage));
                }
            }
            Err(error) => return Err(failed(IoStep::OpenFile)(error)),
        }
        self.checked()
    }

    fn checked(&self) -> Result<Checked, StateError> {
        let found = self
            .folder
            .look(&self.name)
            .map_err(failed(IoStep::OpenFile))?;
        Ok(match found {
            Some(entry) => Checked::Good(entry.signature.id()),
            None => return Err(changed()),
        })
    }

    /// What is at `name`, not following a link: missing, an ordinary file of the user's with no
    /// other name that the user can read and write (made the user's alone if others could read it),
    /// or damaged. One that others could **write** to is damaged, and not only narrowed: taking their
    /// rights away does not take back what they wrote, an approval for instance. So is a log, an index
    /// or a journal beside it, whose pages SQLite would put into the database.
    /// A file of the user's that the user still cannot read or write (an immutable file, a
    /// security module's refusal) is [`StateError::Unreadable`], not damage: moving it aside would
    /// not make the next one readable, and every start would push a real copy out.
    fn inspect(&self, name: &FileName) -> Result<Inspected, StateError> {
        match self.folder.others(name) {
            Ok(Some(Others::Write)) => Ok(Inspected::Damaged(Damage::OpenToOthers)),
            Ok(None | Some(Others::Nothing | Others::Read)) => verdict(self.folder.secure(name)),
            Err(error) => verdict(Err(error)),
        }
    }

    /// Sees, after SQLite has opened the database, that what it opened is what
    /// [`Place::check_files`] found: the same file at the same name, with no second name, and
    /// SQLite's own files missing or ordinary files. An error otherwise, before anything of it is
    /// used.
    ///
    /// No other user can change anything in the folder, so this is about a program of the user's
    /// own that does so at that moment. It opens no file on Linux and macOS ([`Folder::look`]).
    pub(crate) fn still_the_same(&self, id: FileId) -> Result<(), StateError> {
        let look = |name| self.folder.look(name).map_err(failed(IoStep::OpenFile));
        let same = look(&self.name)?.is_some_and(|entry| {
            entry.kind == EntryKind::File && entry.signature.id() == id && entry.links <= 1
        });
        if !same {
            return Err(changed());
        }
        for name in &self.sidecars {
            if look(name)?.is_some_and(|entry| entry.kind != EntryKind::File) {
                return Err(changed());
            }
        }
        Ok(())
    }

    /// Opens the store's lock file, `<name>.lock` (made for the user alone if missing), and takes
    /// it shared, waiting at most [`crate::BUSY_TIMEOUT`] for a handle that holds it exclusively.
    /// Every handle holds it for its whole life, so a handle that finds the database damaged can
    /// tell whether anyone else has it open ([`Place::try_exclusive`]).
    ///
    /// **One handle per store in a process**: a second lock on the same lock file, by another
    /// spelling of the path too, is [`StateError::AlreadyOpen`], without a second descriptor of it
    /// ever existing ([`FsError::HeldHere`]; on NFS closing one would drop the first one's lock).
    ///
    /// A lock on a file that no longer has the name keeps nobody out. When the file was removed or
    /// replaced, it is opened again, [`LOCK_TRIES`] times at most.
    pub(crate) fn lock(&self) -> Result<Lock, StateError> {
        self.lock_steps(&mut || {})
    }

    /// `opened` is called between opening the lock file and locking it, for the tests.
    fn lock_steps(&self, opened: &mut dyn FnMut()) -> Result<Lock, StateError> {
        for _ in 0..LOCK_TRIES {
            let file = match self.folder.lock(&self.lock_name) {
                Ok(file) => file,
                Err(FsError::HeldHere) => return Err(StateError::AlreadyOpen),
                Err(error) => return Err(failed(IoStep::Lock)(error)),
            };
            opened();
            let lock = Lock { file };
            if lock.shared()? {
                return Ok(lock);
            }
        }
        Err(StateError::InUse)
    }

    /// Turns the shared lock into an exclusive one if no other process holds it; returns whether
    /// it did. Either way a lock is held when this returns, shared when it failed.
    ///
    /// No system can turn one into the other in one step, and the lock file may have been replaced
    /// meanwhile, so **another handle can have been at work in between**, also after `true`: what
    /// was found under the shared lock is compared again ([`Place::database`]).
    pub(crate) fn try_exclusive(&self, mut lock: Lock) -> Result<(Lock, bool), StateError> {
        for _ in 0..LOCK_TRIES {
            match lock.file.try_exclusive() {
                Ok(true) => return Ok((lock, true)),
                Ok(false) if lock.file.held().is_some() => return Ok((lock, false)),
                // Somebody came in between, or the file was replaced: nothing is held.
                Ok(false) | Err(FsError::NotFound) => lock = self.share(lock)?,
                Err(error) => return Err(failed(IoStep::Lock)(error)),
            }
        }
        Ok((lock, false))
    }

    /// Turns an exclusive lock back into a shared one, or takes the shared one again.
    pub(crate) fn share(&self, lock: Lock) -> Result<Lock, StateError> {
        if lock.shared()? {
            return Ok(lock);
        }
        // Closed first: this process can have a lock file open only once.
        drop(lock);
        self.lock()
    }

    /// What is at the database's name now, to tell whether it is still what was judged.
    pub(crate) fn database(&self) -> Result<Option<Entry>, StateError> {
        self.folder
            .look(&self.name)
            .map_err(failed(IoStep::OpenFile))
    }

    /// Whether the folder is on a network or FUSE file system, or on one the system does not name,
    /// where SQLite's write-ahead log cannot work: its index is shared memory, which other
    /// computers sharing the folder do not see (SQLite's documentation, "WAL mode does not work
    /// over a network filesystem").
    pub(crate) fn is_network(&self) -> Result<bool, StateError> {
        let volume = self.folder.volume().map_err(failed(IoStep::CheckFolder))?;
        Ok(!volume.kind.is_local())
    }

    /// Moves the database and SQLite's files beside it aside, to `<name>.damaged-<seconds>`
    /// (then `-<n>` within one second, `n` above every copy of that second still there) with
    /// their suffixes, never replacing a file; then removes the oldest damaged copies beyond
    /// [`MAX_DAMAGED_COPIES`]. Returns the copy's path.
    ///
    /// A set that never held data ([`Place::holds_no_data`]) is removed instead of kept, so a
    /// file that was only ever empty can never push a real copy out.
    ///
    /// Called with no connection of this handle open on the database and with the lock held
    /// exclusively, so no other process has it open either (and this process has one handle).
    pub(crate) fn move_aside(&self) -> Result<Option<PathBuf>, StateError> {
        if self.holds_no_data()? {
            for name in self.set() {
                self.folder
                    .remove_file(name)
                    .map_err(failed(IoStep::MoveAside))?;
            }
            self.sync()?;
            return Ok(None);
        }
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        self.keep_copy(seconds).map(Some)
    }

    /// Moves the set aside as a copy named for `seconds` (the clock's time, given here so tests
    /// can name several copies within one second) and prunes the old copies.
    ///
    /// Within one second the copy takes an attempt number above every copy of that second still
    /// there, never the lowest free one: pruning frees low numbers, and a new copy named with
    /// one would sort as the oldest of its second, so the next pruning would remove the newest
    /// real copy. A finer clock (nanoseconds) would only make the collision rarer, as copies
    /// can still share a tick of a coarse clock; the rule makes the order of one second the
    /// order of making, whatever the clock's resolution.
    fn keep_copy(&self, seconds: u64) -> Result<PathBuf, StateError> {
        let first = match self
            .damaged_bases()?
            .iter()
            .filter(|((second, _), _)| *second == seconds)
            .map(|((_, attempt), _)| *attempt)
            .max()
        {
            Some(highest) => highest.checked_add(1),
            None => Some(0),
        };
        let mut chosen = None;
        for attempt in first
            .into_iter()
            .flat_map(|first| first..first.saturating_add(1000))
        {
            let base = self.damaged_name(seconds, attempt)?;
            let mut free = !self.exists(&base)?;
            for suffix in SIDECARS {
                free = free && !self.exists(&sibling(&base, suffix, IoStep::MoveAside)?)?;
            }
            if free {
                chosen = Some(base);
                break;
            }
        }
        let base = chosen.ok_or_else(|| {
            StateError::io(IoStep::MoveAside)(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "no free name for the damaged copy",
            ))
        })?;
        self.rename_aside(&self.name, &base)?;
        for (name, suffix) in self.sidecars.iter().zip(SIDECARS) {
            self.rename_aside(name, &sibling(&base, suffix, IoStep::MoveAside)?)?;
        }
        self.sync()?;
        self.prune(&base)?;
        Ok(self.folder.path().join(base))
    }

    /// Whether the database and its SQLite files certainly hold nothing: the database missing,
    /// an empty regular file, or a regular file of one page with no application id (an SQLite
    /// file with no table, since every table needs a page of its own); the log and the journal
    /// missing or empty regular files; the shared-memory index missing or a regular file (it is
    /// rebuilt from the log). A link, a folder or anything else is kept, whatever it holds.
    fn holds_no_data(&self) -> Result<bool, StateError> {
        let size = |name: &FileName| -> Result<Option<(EntryKind, u64)>, StateError> {
            let found = self.folder.look(name).map_err(failed(IoStep::MoveAside))?;
            Ok(found.map(|entry| (entry.kind, entry.signature.len())))
        };
        let [log, index, journal] = &self.sidecars;
        for name in [log, journal] {
            match size(name)? {
                None | Some((EntryKind::File, 0)) => {}
                Some(_) => return Ok(false),
            }
        }
        match size(index)? {
            None | Some((EntryKind::File, _)) => {}
            Some(_) => return Ok(false),
        }
        match size(&self.name)? {
            None | Some((EntryKind::File, 0)) => Ok(true),
            Some((EntryKind::File, bytes)) if bytes <= MAX_PAGE => self.one_empty_page(),
            Some(_) => Ok(false),
        }
    }

    /// Whether the database file is an SQLite file of exactly one page without an application
    /// id. Read only here, with the lock held exclusively, so no SQLite connection of any handle
    /// has the file open and closing it again drops no one's lock.
    fn one_empty_page(&self) -> Result<bool, StateError> {
        let read = self
            .folder
            .read(&self.name, MAX_PAGE)
            .map_err(failed(IoStep::MoveAside))?;
        Ok(read.is_some_and(|(bytes, _)| {
            bytes
                .first_chunk::<100>()
                .is_some_and(|header| is_one_empty_page(header, bytes.len() as u64))
        }))
    }

    fn damaged_name(&self, seconds: u64, attempt: u32) -> Result<FileName, StateError> {
        let suffix = if attempt == 0 {
            format!("{DAMAGED_INFIX}{seconds}")
        } else {
            format!("{DAMAGED_INFIX}{seconds}-{attempt}")
        };
        sibling(&self.name, &suffix, IoStep::MoveAside)
    }

    fn exists(&self, name: &FileName) -> Result<bool, StateError> {
        let found = self.folder.look(name).map_err(failed(IoStep::MoveAside))?;
        Ok(found.is_some())
    }

    /// Renames `from` to `to` if `from` exists, never replacing `to`.
    fn rename_aside(&self, from: &FileName, to: &FileName) -> Result<(), StateError> {
        match self.folder.rename_new(from, &self.folder, to) {
            Ok(()) | Err(FsError::NotFound) => Ok(()),
            Err(error) => Err(failed(IoStep::MoveAside)(error)),
        }
    }

    /// The damaged copies in the folder, by their base name, newest first by the time in their
    /// names (which follows the clock: after the clock went back, a new copy can come after
    /// older ones).
    pub(crate) fn damaged_copies(&self) -> Result<Vec<PathBuf>, StateError> {
        Ok(self
            .damaged_bases()?
            .into_iter()
            .map(|(_, base)| self.folder.path().join(base))
            .collect())
    }

    /// The base names of the damaged copies, with the (seconds, attempt) they were named by,
    /// newest first. Only names exactly of the form [`Place::move_aside`] makes are listed.
    fn damaged_bases(&self) -> Result<Vec<(Stamp, FileName)>, StateError> {
        let mut prefix: OsString = self.name.as_os_str().to_owned();
        prefix.push(DAMAGED_INFIX);
        let mut stems: Vec<(Stamp, String)> = Vec::new();
        self.folder
            .names(|name| {
                if let Some(found) = stem_of(&name.to_os_string(), &prefix)
                    && !stems.contains(&found)
                {
                    stems.push(found);
                }
                ControlFlow::Continue(())
            })
            .map_err(failed(IoStep::RemoveOldCopy))?;
        stems.sort_by_key(|(stamp, _)| std::cmp::Reverse(*stamp));
        stems
            .into_iter()
            .map(|(stamp, stem)| {
                let suffix = format!("{DAMAGED_INFIX}{stem}");
                Ok((stamp, sibling(&self.name, &suffix, IoStep::RemoveOldCopy)?))
            })
            .collect()
    }

    /// Keeps [`MAX_DAMAGED_COPIES`] copies: `kept`, the copy just made, and the newest of the
    /// others by the time in their names; removes the files of the rest (regular files only;
    /// anything else at such a name is left alone).
    ///
    /// The copy just made is kept whatever its name says. Names carry the clock's time, and
    /// after the clock went back (a wrong clock corrected, a restored snapshot) older copies
    /// can carry later times than it: ordered by name alone, it would be removed at once and
    /// the recovery would name a copy that is gone. The others are still ordered by their
    /// names, the only time of theirs that is ours: a file's change time moves with every
    /// rename or `chmod`, and follows the same clock anyway.
    fn prune(&self, kept: &FileName) -> Result<(), StateError> {
        let gone = IoStep::RemoveOldCopy;
        let bases = self.damaged_bases()?;
        let others = bases.iter().filter(|(_, base)| base != kept);
        for (_, base) in others.skip(MAX_DAMAGED_COPIES.saturating_sub(1)) {
            let mut names = vec![base.clone()];
            for suffix in SIDECARS {
                names.push(sibling(base, suffix, gone)?);
            }
            for name in names {
                let found = self.folder.look(&name).map_err(failed(gone))?;
                if found.is_some_and(|entry| entry.kind == EntryKind::File) {
                    self.folder.remove_file(&name).map_err(failed(gone))?;
                }
            }
        }
        self.sync()
    }

    /// Asks for the folder's names to be on the disk. Where the system has no way to say so (always
    /// on Windows) the work goes on: a power cut that undoes the renames brings the damaged
    /// database back, which the next start finds damaged again, and never an approval that was not
    /// in it.
    fn sync(&self) -> Result<(), StateError> {
        match self.folder.sync().map_err(failed(IoStep::SyncFolder))? {
            Synced::Done | Synced::NotOffered => Ok(()),
            Synced::Failed => Err(StateError::io(IoStep::SyncFolder)(io::Error::other(
                "the folder could not be written to the disk",
            ))),
        }
    }
}

/// The store's lock file, held shared while the handle lives ([`Place::lock`]).
#[derive(Debug)]
pub(crate) struct Lock {
    file: LockFile,
}

impl Lock {
    /// Takes the lock shared (also from exclusive), waiting at most [`crate::BUSY_TIMEOUT`] for a
    /// handle of another process that holds it exclusively (only while it moves a damaged database
    /// aside). `false` when the lock file was removed or replaced: then nothing is held, and the
    /// file has to be opened again.
    fn shared(&self) -> Result<bool, StateError> {
        let deadline = Instant::now() + crate::BUSY_TIMEOUT;
        loop {
            match self.file.try_shared() {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(FsError::NotFound) => return Ok(false),
                Err(error) => return Err(failed(IoStep::Lock)(error)),
            }
            if Instant::now() >= deadline {
                return Err(StateError::InUse);
            }
            std::thread::sleep(LOCK_POLL);
        }
    }
}

/// What [`Place::check_files`] found.
#[derive(Debug)]
pub(crate) enum Checked {
    /// The database is an ordinary file of the user's alone; which one it is.
    Good(FileId),
    Damaged(Damage),
}

/// What a name in the folder holds.
#[derive(Debug)]
enum Inspected {
    Missing,
    Mine,
    Damaged(Damage),
}

/// What [`Folder::others`] or [`Folder::secure`] says about a file of the set.
fn verdict(secured: Result<bool, FsError>) -> Result<Inspected, StateError> {
    match secured {
        Ok(true) => Ok(Inspected::Mine),
        Ok(false) => Ok(Inspected::Missing),
        Err(FsError::Link | FsError::NotAFile) => Ok(Inspected::Damaged(Damage::NotARegularFile)),
        Err(FsError::Unsafe(found)) => Ok(Inspected::Damaged(match found.why {
            UnsafeWhy::OtherOwner => Damage::OtherOwner,
            UnsafeWhy::SecondName => Damage::HardLinked,
            // Others could write to it: what it says may not be the user's.
            UnsafeWhy::OthersMayWrite | UnsafeWhy::AccessList | UnsafeWhy::NoAccessList => {
                Damage::OpenToOthers
            }
        })),
        Err(FsError::Denied(source)) => Err(StateError::Unreadable(source)),
        Err(error) => Err(failed(IoStep::OpenFile)(error)),
    }
}

fn changed() -> StateError {
    StateError::io(IoStep::OpenFile)(io::Error::other(
        "another program changed it while it was being opened",
    ))
}

/// Whether a database header (its first 100 bytes) is SQLite's, for a file of `bytes` bytes that
/// is exactly one page, with no application id: an SQLite file that holds no table.
fn is_one_empty_page(header: &[u8; 100], bytes: u64) -> bool {
    let magic = header.get(..16) == Some(b"SQLite format 3\0".as_slice());
    let page = match header.get(16..18) {
        Some(&[high, low]) => match u16::from_be_bytes([high, low]) {
            1 => 65_536,
            size => u64::from(size),
        },
        _ => 0,
    };
    let application_id = header.get(68..72) == Some([0_u8; 4].as_slice());
    magic && page >= 512 && bytes == page && application_id
}

/// When a damaged copy was made: the seconds since 1970 and the attempt within that second.
type Stamp = (u64, u32);

/// `<seconds>` or `<seconds>-<attempt>`, decimal digits only.
fn parse_stamp(stem: &[u8]) -> Option<Stamp> {
    fn number<T: std::str::FromStr>(part: &[u8]) -> Option<T> {
        if part.is_empty() || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse().ok()
    }
    match stem.iter().position(|&byte| byte == b'-') {
        None => Some((number(stem)?, 0)),
        Some(at) => Some((number(stem.get(..at)?)?, number(stem.get(at + 1..)?)?)),
    }
}

/// The stamp in the name of a damaged copy, or of one of SQLite's files beside it, and its text.
fn stem_of(name: &OsStr, prefix: &OsStr) -> Option<(Stamp, String)> {
    let rest = name
        .as_encoded_bytes()
        .strip_prefix(prefix.as_encoded_bytes())?;
    let stem = SIDECARS
        .iter()
        .find_map(|suffix| rest.strip_suffix(suffix.as_bytes()))
        .unwrap_or(rest);
    let stamp = parse_stamp(stem)?;
    Some((stamp, std::str::from_utf8(stem).ok()?.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use asya_connect_fs::Unsafe;

    use super::*;

    #[test]
    fn the_file_is_in_the_folder_for_local_state() {
        let root = tempfile::tempdir().unwrap();
        let folders = Folders::below(root.path());
        let path = path_in(&folders);
        assert_eq!(path, folders.state.join("state.sqlite"));
        assert!(path.starts_with(root.path()));
        // And this user's is a full path.
        assert!(default_path().unwrap().is_absolute());
    }

    #[test]
    fn stamps_parse_only_in_the_form_written() {
        assert_eq!(parse_stamp(b"1700000000"), Some((1_700_000_000, 0)));
        assert_eq!(parse_stamp(b"1700000000-12"), Some((1_700_000_000, 12)));
        for bad in [&b""[..], b"-1", b"1-", b"1-2-3", b"x", b"1-x", b"+1", b"1 "] {
            assert_eq!(parse_stamp(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn copies_are_known_by_their_names_only() {
        let prefix = OsStr::new("state.sqlite.damaged-");
        let stem = |name: &str| stem_of(OsStr::new(name), prefix);
        assert_eq!(
            stem("state.sqlite.damaged-17-2"),
            Some(((17, 2), "17-2".to_owned()))
        );
        assert_eq!(
            stem("state.sqlite.damaged-17-wal"),
            Some(((17, 0), "17".to_owned()))
        );
        for other in [
            "state.sqlite",
            "state.sqlite-wal",
            "state.sqlite.damaged-",
            "state.sqlite.damaged-notes.txt",
            "other.sqlite.damaged-17",
        ] {
            assert_eq!(stem(other), None, "{other}");
        }
    }

    #[test]
    fn what_is_wrong_with_a_file_is_told_apart() {
        assert!(matches!(verdict(Ok(true)), Ok(Inspected::Mine)));
        assert!(matches!(verdict(Ok(false)), Ok(Inspected::Missing)));
        for error in [FsError::Link, FsError::NotAFile] {
            assert!(matches!(
                verdict(Err(error)),
                Ok(Inspected::Damaged(Damage::NotARegularFile))
            ));
        }
        for (why, damage) in [
            (UnsafeWhy::OtherOwner, Damage::OtherOwner),
            (UnsafeWhy::SecondName, Damage::HardLinked),
            (UnsafeWhy::AccessList, Damage::OpenToOthers),
        ] {
            let path = PathBuf::from("state.sqlite");
            let found = verdict(Err(FsError::Unsafe(Unsafe { path, why })));
            assert!(
                matches!(found, Ok(Inspected::Damaged(found)) if found == damage),
                "{why:?}"
            );
        }
        // A file the user may not read is an error, not damage.
        let refused = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(matches!(
            verdict(Err(FsError::Denied(refused))),
            Err(StateError::Unreadable(_))
        ));
        // A read-only disk, or a file another program holds: the step's error.
        for error in [
            FsError::ReadOnly(io::ErrorKind::ReadOnlyFilesystem.into()),
            FsError::InUse(io::ErrorKind::ResourceBusy.into()),
        ] {
            assert!(matches!(
                verdict(Err(error)),
                Err(StateError::Io {
                    step: IoStep::OpenFile,
                    ..
                })
            ));
        }
    }

    fn good(place: &Place) -> FileId {
        match place.check_files().unwrap() {
            Checked::Good(id) => id,
            Checked::Damaged(damage) => panic!("{damage:?}"),
        }
    }

    /// Nobody is kept out by a lock on a file that has lost its name.
    #[test]
    fn a_lock_file_removed_while_it_is_locked_is_opened_again() {
        let root = tempfile::tempdir().unwrap();
        let place = Place::prepare(&root.path().join("state.sqlite")).unwrap();
        let file = root.path().join("state.sqlite.lock");
        let mut times = 0;
        let lock = place
            .lock_steps(&mut || {
                times += 1;
                if times == 1 {
                    fs::remove_file(&file).unwrap();
                }
            })
            .unwrap();
        assert_eq!(times, 2);
        assert!(matches!(place.lock(), Err(StateError::AlreadyOpen)));

        // Removed while it is held: the next change of the lock notices and takes the new file's.
        fs::remove_file(&file).unwrap();
        let (lock, alone) = place.try_exclusive(lock).unwrap();
        assert!(alone);
        assert!(file.is_file());
        fs::remove_file(&file).unwrap();
        let lock = place.share(lock).unwrap();
        assert!(file.is_file());
        assert!(matches!(place.lock(), Err(StateError::AlreadyOpen)));
        drop(lock);

        // Removed every time: an end, and nothing stays held.
        let refused = place.lock_steps(&mut || fs::remove_file(&file).unwrap());
        assert!(matches!(refused, Err(StateError::InUse)));
        place.lock().unwrap();
    }

    /// The second look finds every way in which the names can have changed since the first, on
    /// every system; on Windows nothing else would.
    #[test]
    fn a_set_changed_while_sqlite_opens_it_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let place = Place::prepare(&root.path().join("state.sqlite")).unwrap();
        let id = good(&place);
        place.still_the_same(id).unwrap();
        // SQLite's own files come and go.
        let log = root.path().join("state.sqlite-wal");
        fs::write(&log, b"").unwrap();
        place.still_the_same(id).unwrap();
        fs::remove_file(&log).unwrap();
        // Something else than a file in the place of one of them.
        fs::create_dir(&log).unwrap();
        assert!(place.still_the_same(id).is_err());
        fs::remove_dir(&log).unwrap();
        place.still_the_same(id).unwrap();
        // A second name.
        let second = root.path().join("second");
        fs::hard_link(place.file(), &second).unwrap();
        assert!(place.still_the_same(id).is_err());
        fs::remove_file(&second).unwrap();
        place.still_the_same(id).unwrap();
        // Another file at the name; the first one stays, so it cannot have the same number.
        fs::rename(place.file(), &second).unwrap();
        assert!(place.still_the_same(id).is_err());
        fs::write(place.file(), b"").unwrap();
        assert!(place.still_the_same(id).is_err());
        assert_ne!(good(&place), id);
    }

    fn header(page: u16, application_id: [u8; 4]) -> [u8; 100] {
        let mut header = [0_u8; 100];
        header[..16].copy_from_slice(b"SQLite format 3\0");
        header[16..18].copy_from_slice(&page.to_be_bytes());
        header[68..72].copy_from_slice(&application_id);
        header
    }

    #[test]
    fn only_one_page_without_an_application_id_holds_no_data() {
        assert!(is_one_empty_page(&header(4096, [0; 4]), 4096));
        // 1 means 65,536.
        assert!(is_one_empty_page(&header(1, [0; 4]), 65_536));
        // A second page holds a table or a free page.
        assert!(!is_one_empty_page(&header(4096, [0; 4]), 8192));
        // Ours, or another program's.
        assert!(!is_one_empty_page(&header(4096, *b"asyc"), 4096));
        assert!(!is_one_empty_page(&header(4096, [0, 0, 0, 1]), 4096));
        // Not SQLite's header, or no valid page size.
        let mut other = header(4096, [0; 4]);
        other[0] = b's';
        assert!(!is_one_empty_page(&other, 4096));
        assert!(!is_one_empty_page(&header(0, [0; 4]), 0));
        assert!(!is_one_empty_page(&header(256, [0; 4]), 256));
    }

    /// A place in a fresh private folder, with a database file holding `content`.
    fn place_with(root: &Path, content: &str) -> Place {
        let place = Place::prepare(&root.join("state.sqlite")).unwrap();
        fs::write(place.file(), content).unwrap();
        place
    }

    fn base_names(place: &Place) -> Vec<String> {
        place
            .damaged_copies()
            .unwrap()
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn copies_within_one_second_keep_the_order_they_were_made_in_through_pruning() {
        let root = tempfile::Builder::new()
            .prefix("asya-connect-state-")
            .tempdir()
            .unwrap();
        let place = place_with(root.path(), "copy 0");
        let mut made = Vec::new();
        // All in one second; pruning removes the lowest attempts as it goes.
        for n in 0..MAX_DAMAGED_COPIES + 4 {
            fs::write(place.file(), format!("copy {n}")).unwrap();
            made.push(place.keep_copy(1_000).unwrap());
        }
        let names = base_names(&place);
        assert_eq!(
            names,
            [
                "state.sqlite.damaged-1000-6",
                "state.sqlite.damaged-1000-5",
                "state.sqlite.damaged-1000-4"
            ]
        );
        // The newest copies, by what they hold, are the ones kept.
        for (n, path) in made.iter().enumerate() {
            let kept = n + MAX_DAMAGED_COPIES >= made.len();
            assert_eq!(path.exists(), kept, "copy {n}");
            if kept {
                assert_eq!(fs::read_to_string(path).unwrap(), format!("copy {n}"));
            }
        }
    }

    #[test]
    fn a_new_copy_is_named_above_the_highest_of_its_second() {
        let root = tempfile::Builder::new()
            .prefix("asya-connect-state-")
            .tempdir()
            .unwrap();
        let place = place_with(root.path(), "now");
        // Only a high attempt of this second is left, and an older second's copy.
        fs::write(root.path().join("state.sqlite.damaged-1000-7"), "seven").unwrap();
        fs::write(root.path().join("state.sqlite.damaged-999"), "older").unwrap();
        let made = place.keep_copy(1_000).unwrap();
        assert!(made.ends_with("state.sqlite.damaged-1000-8"));
        // Another second starts again at 0.
        fs::write(place.file(), "later").unwrap();
        let later = place.keep_copy(1_001).unwrap();
        assert!(later.ends_with("state.sqlite.damaged-1001"));
        assert_eq!(
            base_names(&place),
            [
                "state.sqlite.damaged-1001",
                "state.sqlite.damaged-1000-8",
                "state.sqlite.damaged-1000-7"
            ]
        );
        // The highest attempt there is cannot be passed: no name, nothing moved or removed.
        fs::write(
            root.path()
                .join(format!("state.sqlite.damaged-1002-{}", u32::MAX)),
            "last",
        )
        .unwrap();
        fs::write(place.file(), "kept in place").unwrap();
        assert!(place.keep_copy(1_002).is_err());
        assert_eq!(fs::read_to_string(place.file()).unwrap(), "kept in place");
    }
}
