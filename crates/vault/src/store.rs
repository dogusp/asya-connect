//! The vault on disk: its sibling files, the lock, bounded reads and the atomic save
//! (docs/VAULT-FORMAT.md, "Saving"), the same on every system.
//!
//! How a system opens, checks, replaces and locks files is `asya-connect-fs`: the folder is opened
//! once and checked, and everything after that happens in the folder that was opened, by single
//! names, so a folder renamed or replaced by a link after the check is never followed. What is
//! here is the vault's own: which files there are, the order of the steps, and what a failure
//! means for the vault.
//!
//! Every step that changes the disk goes through a hook. The product's hook does nothing; the
//! tests' hooks fail a step (a full disk, a failing device) or copy the folder before it (a crash
//! at that point), so every intermediate state of a save is opened and checked.

use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use asya_connect_fs::{
    EntryKind, FileName, Folder as OpenFolder, FsError, LockFile, NameProblem, Privacy, Synced,
    place_of,
};

use crate::error::{IoStep, VaultError};
use crate::format::MAX_FILE_BYTES;

/// Called before every step that changes the disk; an error stops the save at that step.
pub(crate) type Hook<'a> = &'a mut dyn FnMut(IoStep) -> io::Result<()>;

/// Whether a missing folder is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Folder {
    /// Opening a vault: a missing folder is *not found*.
    Existing,
    /// Creating a vault: a missing folder is created, for the user alone.
    Create,
}

/// How sure it is that a save outlives a power cut in the seconds after it
/// ([`crate::Vault::save`]). Against a crash of the program every save is safe, and in both cases
/// the vault file is a complete version, never a broken one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Saved {
    /// The system says the new version is on the disk.
    Confirmed,
    /// The new version is written and is what every program reads, but the system has no way to
    /// say that its **name** is on the disk too: always so on Windows, and on some network and
    /// FUSE file systems. A power cut in the next seconds may bring the version before it back,
    /// whole. That version opens with the password it had: after a password change or a change of
    /// automatic unlock the interface says so, rather than promise that the old way is gone.
    Unconfirmed,
}

impl Saved {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Confirmed, Self::Confirmed) => Self::Confirmed,
            _ => Self::Unconfirmed,
        }
    }
}

/// The vault's folder, open, and the names of the vault file and its siblings in it.
#[derive(Debug)]
pub(crate) struct Paths {
    dir: OpenFolder,
    /// The vault file's path (for messages only; nothing is opened by it).
    pub(crate) main: PathBuf,
    main_name: FileName,
    backup_name: FileName,
    temp_name: FileName,
    backup_temp_name: FileName,
    lock_name: FileName,
}

/// One of the vault's files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Which {
    Vault,
    Backup,
}

impl Which {
    const fn step(self) -> IoStep {
        match self {
            Self::Vault => IoStep::ReadVault,
            Self::Backup => IoStep::ReadBackup,
        }
    }
}

/// What a failed step with one of the vault's files means.
fn failed(step: IoStep) -> impl FnOnce(FsError) -> VaultError {
    move |error| match error {
        FsError::Link | FsError::NotAFile => VaultError::NotAFile(step),
        error => VaultError::io(step)(error.into()),
    }
}

/// Why the vault's folder was not opened.
fn not_opened(step: IoStep) -> impl FnOnce(FsError) -> VaultError {
    move |error| match error {
        FsError::Unsafe(found) => VaultError::UnsafeFolder(found),
        FsError::NoRights => VaultError::NoPrivateDisk,
        error => VaultError::io(step)(error.into()),
    }
}

impl Paths {
    /// Finds the file `path` names, opens its folder (and, with [`Folder::Create`], creates it
    /// first) and checks it.
    ///
    /// Links in the path and a link at `path` itself are followed once, here, so the vault is saved
    /// next to the file the link points to and the link stays a link. A link to nothing is kept as
    /// it is: opening refuses it, creating does not replace it.
    ///
    /// The folder is opened [`Privacy::Private`]: refused if another user could change what is in
    /// it or put another folder in its place ([`VaultError::UnsafeFolder`]), or where the disk
    /// cannot keep others out at all ([`VaultError::NoPrivateDisk`]).
    pub(crate) fn open(path: &Path, folder: Folder) -> Result<Self, VaultError> {
        if path.file_name().is_none() {
            // `/` or `folder/..`, which following the path would turn into the name of a folder.
            return Err(VaultError::io(IoStep::ResolvePath)(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the vault path does not name a file",
            )));
        }
        let place = place_of(path).map_err(not_opened(IoStep::ResolvePath))?;
        let dir = match folder {
            Folder::Existing => match OpenFolder::open(&place.folder, Privacy::Private) {
                Err(FsError::NotFound) => return Err(VaultError::NotFound),
                opened => opened.map_err(not_opened(IoStep::CheckFolder))?,
            },
            Folder::Create => OpenFolder::create(&place.folder, Privacy::Private)
                .map_err(not_opened(IoStep::CreateFolder))?,
        };
        let name = place.name;
        let sibling = |suffix: &str| {
            name.with("", suffix)
                .map_err(|problem| failed(IoStep::ResolvePath)(problem.into()))
        };
        Ok(Self {
            main: dir.path().join(&name),
            dir,
            backup_name: sibling(".bak")?,
            temp_name: sibling(".tmp")?,
            backup_temp_name: sibling(".bak.tmp")?,
            lock_name: sibling(".lock")?,
            main_name: name,
        })
    }

    const fn name(&self, which: Which) -> &FileName {
        match which {
            Which::Vault => &self.main_name,
            Which::Backup => &self.backup_name,
        }
    }

    /// The `attempt`-th name for a damaged vault file moved aside at `seconds`:
    /// `<vault>.damaged-<seconds>`, then `<vault>.damaged-<seconds>-<attempt>`.
    fn damaged(&self, seconds: u64, attempt: u32) -> Result<FileName, NameProblem> {
        let suffix = if attempt == 0 {
            format!("{DAMAGED_INFIX}{seconds}")
        } else {
            format!("{DAMAGED_INFIX}{seconds}-{attempt}")
        };
        self.main_name.with("", &suffix)
    }
}

/// What follows the vault's name in the name of a damaged vault file moved aside.
const DAMAGED_INFIX: &str = ".damaged-";

/// The vault's lock: `<vault>.lock`, locked exclusively while the vault is open, so a second
/// Asya Connect cannot open (and later overwrite) the same vault. Released when dropped.
#[derive(Debug)]
pub(crate) struct Lock {
    _file: LockFile,
}

/// How often the lock file is opened again when it is removed or replaced just as it is locked.
/// Once is a clean-up at an unlucky moment; every time is another program at work on it.
const LOCK_TRIES: usize = 3;

pub(crate) fn lock(paths: &Paths) -> Result<Lock, VaultError> {
    lock_steps(paths, &mut || {})
}

/// `opened` is called between opening the lock file and locking it, for the tests.
fn lock_steps(paths: &Paths, opened: &mut dyn FnMut()) -> Result<Lock, VaultError> {
    for _ in 0..LOCK_TRIES {
        let file = match paths.dir.lock(&paths.lock_name) {
            Ok(file) => file,
            // This process has the vault open already, or another thread is opening it now.
            Err(FsError::HeldHere) => return Err(VaultError::InUse),
            Err(error) => return Err(failed(IoStep::Lock)(error)),
        };
        opened();
        match file.try_exclusive() {
            Ok(true) => return Ok(Lock { _file: file }),
            Ok(false) => return Err(VaultError::InUse),
            // The name leads to another file now, or to none: a lock on this one keeps nobody out.
            Err(FsError::NotFound) => {}
            Err(error) => return Err(failed(IoStep::Lock)(error)),
        }
    }
    Err(VaultError::InUse)
}

/// What reading a vault file found.
pub(crate) enum Found {
    Bytes(Vec<u8>),
    Missing,
    /// Larger than [`MAX_FILE_BYTES`].
    TooLarge,
}

/// Reads a whole file of the vault of at most [`MAX_FILE_BYTES`]: only an ordinary file (else
/// [`VaultError::NotAFile`]), never through a link and never waiting for one.
pub(crate) fn read(paths: &Paths, which: Which) -> Result<Found, VaultError> {
    match paths.dir.read(paths.name(which), MAX_FILE_BYTES as u64) {
        Ok(Some((bytes, _))) => Ok(Found::Bytes(bytes)),
        Ok(None) => Ok(Found::Missing),
        Err(FsError::TooLarge { .. }) => Ok(Found::TooLarge),
        Err(error) => Err(failed(which.step())(error)),
    }
}

/// Whether anything (a file, a link, anything else) has the name of this file.
fn exists(paths: &Paths, which: Which) -> Result<bool, VaultError> {
    let found = paths.dir.look(paths.name(which));
    Ok(found.map_err(failed(which.step()))?.is_some())
}

/// Whether a backup file exists.
pub(crate) fn backup_exists(paths: &Paths) -> Result<bool, VaultError> {
    exists(paths, Which::Backup)
}

/// Whether a vault file or a backup exists.
pub(crate) fn vault_exists(paths: &Paths) -> Result<bool, VaultError> {
    Ok(exists(paths, Which::Vault)? || exists(paths, Which::Backup)?)
}

/// Removes the temporary files an interrupted save left behind. Called with the lock held, after
/// the vault opened: no save is running.
pub(crate) fn remove_stale(paths: &Paths) -> Result<(), VaultError> {
    for name in [&paths.temp_name, &paths.backup_temp_name] {
        paths
            .dir
            .remove_file(name)
            .map_err(failed(IoStep::RemoveStale))?;
    }
    Ok(())
}

/// The names of the copies of damaged vault files moved aside by earlier saves
/// (`<vault>.damaged-*`, ordinary files only), sorted.
fn damaged_names(paths: &Paths) -> Result<Vec<FileName>, VaultError> {
    let mut prefix = paths.main_name.as_os_str().to_owned();
    prefix.push(DAMAGED_INFIX);
    let mut named = Vec::new();
    paths
        .dir
        .names(|name| {
            let name = name.to_os_string();
            let ours = name
                .as_encoded_bytes()
                .strip_prefix(prefix.as_encoded_bytes())
                .is_some_and(|rest| !rest.is_empty());
            // A name this system cannot use is none of ours.
            if ours && let Ok(name) = FileName::new(&name) {
                named.push(name);
            }
            ControlFlow::Continue(())
        })
        .map_err(failed(IoStep::ListFolder))?;
    let mut names = Vec::new();
    for name in named {
        let found = paths.dir.look(&name).map_err(failed(IoStep::ListFolder))?;
        if found.is_some_and(|entry| entry.kind == EntryKind::File) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// The copies of damaged vault files, as paths, sorted.
pub(crate) fn damaged_copies(paths: &Paths) -> Result<Vec<PathBuf>, VaultError> {
    Ok(damaged_names(paths)?
        .into_iter()
        .map(|name| paths.dir.path().join(name))
        .collect())
}

/// Removes one of [`damaged_copies`]. Returns whether `path` was one (nothing else is removed).
pub(crate) fn remove_damaged(paths: &Paths, path: &Path) -> Result<bool, VaultError> {
    if path.parent() != Some(paths.dir.path()) {
        return Ok(false);
    }
    let names = damaged_names(paths)?;
    let Some(name) = names
        .iter()
        .find(|copy| path.file_name() == Some(copy.as_os_str()))
    else {
        return Ok(false);
    };
    paths
        .dir
        .remove_file(name)
        .map_err(failed(IoStep::RemoveDamaged))?;
    flush(paths).map_err(failed(IoStep::SyncFolder))?;
    Ok(true)
}

/// Moves the damaged vault file aside, to a name no file has; an earlier damaged copy (from the
/// same second, say) is never replaced.
fn move_damaged(paths: &Paths) -> Result<(), FsError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    for attempt in 0..1000 {
        let target = paths.damaged(seconds, attempt)?;
        match paths.dir.rename_new(&paths.main_name, &paths.dir, &target) {
            Err(FsError::AlreadyExists) => {}
            result => return result,
        }
    }
    Err(FsError::AlreadyExists)
}

fn step<T>(
    hook: Hook<'_>,
    step: IoStep,
    f: impl FnOnce() -> Result<T, FsError>,
) -> Result<T, VaultError> {
    hook(step)
        .map_err(FsError::Io)
        .and_then(|()| f())
        .map_err(failed(step))
}

/// Asks for the folder's names to be on the disk. A failure is an error; a system that cannot be
/// asked is [`Saved::Unconfirmed`].
fn flush(paths: &Paths) -> Result<Saved, FsError> {
    match paths.dir.sync()? {
        Synced::Done => Ok(Saved::Confirmed),
        Synced::NotOffered => Ok(Saved::Unconfirmed),
        Synced::Failed => Err(FsError::Io(io::Error::other(
            "the folder could not be written to the disk",
        ))),
    }
}

fn sync_folder(paths: &Paths, hook: Hook<'_>) -> Result<Saved, VaultError> {
    step(hook, IoStep::SyncFolder, || flush(paths))
}

/// Writes `bytes` to a new file `name`, the user's alone, flushes it to disk and closes it (Windows
/// settles a file's times when it is closed, before it is renamed). A file left at `name` by an
/// interrupted save is removed first: the lock says no one else is saving.
fn write_new(
    paths: &Paths,
    name: &FileName,
    bytes: &[u8],
    hook: Hook<'_>,
) -> Result<(), VaultError> {
    step(hook, IoStep::RemoveStale, || paths.dir.remove_file(name))?;
    let mut file = step(hook, IoStep::CreateTemp, || paths.dir.create_file(name))?;
    step(hook, IoStep::WriteTemp, || file.write_all(bytes))?;
    step(hook, IoStep::SyncTemp, || file.sync())
}

/// Renames the temporary backup over the backup. A folder in the backup's place is
/// [`VaultError::NotAFile`]: the user has to move it away (a link or any other file is replaced
/// itself, never followed).
fn rename_backup(paths: &Paths, hook: Hook<'_>) -> Result<(), VaultError> {
    step(hook, IoStep::RenameBackup, || {
        paths
            .dir
            .replace(&paths.backup_temp_name, &paths.backup_name)
    })
}

fn rename_vault(paths: &Paths, hook: Hook<'_>) -> Result<(), VaultError> {
    step(hook, IoStep::RenameVault, || {
        paths.dir.replace(&paths.temp_name, &paths.main_name)
    })
}

/// Writes the first version of a new vault. Refuses when a vault or a backup is already there.
pub(crate) fn create(paths: &Paths, bytes: &[u8], hook: Hook<'_>) -> Result<Saved, VaultError> {
    if vault_exists(paths)? {
        return Err(VaultError::AlreadyExists);
    }
    let result = write_new(paths, &paths.temp_name, bytes, hook)
        .and_then(|()| rename_vault(paths, hook))
        .and_then(|()| sync_folder(paths, hook));
    if result.is_err() {
        let _ = paths.dir.remove_file(&paths.temp_name);
    }
    result
}

/// What happens to the backup in a save.
pub(crate) enum Backup<'a> {
    /// The backup already holds the previous version (the vault was recovered from it).
    Keep,
    /// The backup becomes these bytes, the version being replaced, before the vault file changes.
    Previous(&'a [u8]),
    /// The backup becomes the new version too, after the vault file changed: a way to open the
    /// vault was removed or replaced, and the previous version (which still has it) must not
    /// stay on disk.
    New,
}

/// One save.
pub(crate) struct Save<'a> {
    pub(crate) new: &'a [u8],
    /// The bytes the vault file must still hold, or `None` when the vault was recovered from its
    /// backup (the vault file is damaged or missing and is moved aside, never overwritten).
    pub(crate) expected: Option<&'a [u8]>,
    pub(crate) backup: Backup<'a>,
}

/// A save that failed.
#[derive(Debug)]
pub(crate) struct Failed {
    pub(crate) error: VaultError,
    /// The vault file had already been replaced by the new version when the failure came (in
    /// the folder flush after it, or while the backup was retired): the new version is the one
    /// on disk, though perhaps not yet durable.
    pub(crate) replaced: bool,
}

/// Saves atomically. At every point (crash or failure) the vault file is either the previous
/// version or the new one, complete, and a crash leaves at most temporary files behind.
pub(crate) fn save(paths: &Paths, plan: &Save<'_>, hook: Hook<'_>) -> Result<Saved, Failed> {
    let mut replaced = false;
    let result = save_steps(paths, plan, hook, &mut replaced);
    result.map_err(|error| {
        // Best effort: the next open or save removes them anyway.
        let _ = paths.dir.remove_file(&paths.temp_name);
        let _ = paths.dir.remove_file(&paths.backup_temp_name);
        Failed { error, replaced }
    })
}

fn save_steps(
    paths: &Paths,
    plan: &Save<'_>,
    hook: Hook<'_>,
    replaced: &mut bool,
) -> Result<Saved, VaultError> {
    match plan.expected {
        Some(expected) => match read(paths, Which::Vault)? {
            Found::Bytes(bytes) if bytes == expected => {}
            _ => return Err(VaultError::ChangedOnDisk),
        },
        None => {
            if exists(paths, Which::Vault)? {
                step(hook, IoStep::MoveDamaged, || move_damaged(paths))?;
                sync_folder(paths, hook)?;
            }
        }
    }

    write_new(paths, &paths.temp_name, plan.new, hook)?;
    if let Backup::Previous(previous) = plan.backup {
        write_new(paths, &paths.backup_temp_name, previous, hook)?;
        rename_backup(paths, hook)?;
        sync_folder(paths, hook)?;
    }
    rename_vault(paths, hook)?;
    *replaced = true;
    let mut saved = sync_folder(paths, hook)?;
    if let Backup::New = plan.backup {
        write_new(paths, &paths.backup_temp_name, plan.new, hook)?;
        rename_backup(paths, hook)?;
        saved = saved.and(sync_folder(paths, hook)?);
    }
    Ok(saved)
}

#[cfg(test)]
impl Paths {
    fn sibling(&self, name: &FileName) -> PathBuf {
        self.dir.path().join(name)
    }
    pub(crate) fn backup(&self) -> PathBuf {
        self.sibling(&self.backup_name)
    }
    pub(crate) fn temp(&self) -> PathBuf {
        self.sibling(&self.temp_name)
    }
    pub(crate) fn backup_temp(&self) -> PathBuf {
        self.sibling(&self.backup_temp_name)
    }
    pub(crate) fn lock_path(&self) -> PathBuf {
        self.sibling(&self.lock_name)
    }
}

#[cfg(test)]
mod tests;
