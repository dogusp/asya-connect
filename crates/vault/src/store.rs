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

use std::fmt;
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use asya_connect_fs::{
    EntryKind, FileName, Folder as OpenFolder, FsError, LockFile, NameProblem, Others, Privacy,
    Synced, place_of,
};

use crate::error::{IoStep, VaultError};
use crate::format::{self, Header, MAX_FILE_BYTES, VaultId};
use crate::kdf::Policy;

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
pub(crate) struct Paths {
    dir: OpenFolder,
    /// The vault file's path (for messages only; nothing is opened by it).
    pub(crate) main: PathBuf,
    main_name: FileName,
    backup_name: FileName,
    lock_name: FileName,
}

impl fmt::Debug for Paths {
    /// Without the path, which can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Paths").finish_non_exhaustive()
    }
}

/// One of the vault's files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultFile {
    /// The vault file itself.
    Vault,
    /// Its backup, `<vault>.bak`.
    Backup,
}

impl VaultFile {
    const fn step(self) -> IoStep {
        match self {
            Self::Vault => IoStep::ReadVault,
            Self::Backup => IoStep::ReadBackup,
        }
    }
}

/// The system's error, for a [`VaultError`]'s source. A path is not part of it.
fn source_of(error: FsError) -> io::Error {
    match error {
        FsError::Unsafe(found) => io::Error::new(io::ErrorKind::PermissionDenied, found.why),
        error => error.into(),
    }
}

/// What a failed step with one of the vault's files means.
fn failed(step: IoStep) -> impl FnOnce(FsError) -> VaultError {
    move |error| match error {
        FsError::Link | FsError::NotAFile => VaultError::NotAFile(step),
        error => VaultError::io(step)(source_of(error)),
    }
}

/// Why the vault's folder was not opened.
fn not_opened(step: IoStep) -> impl FnOnce(FsError) -> VaultError {
    move |error| match error {
        FsError::Unsafe(found) => VaultError::UnsafeFolder(found),
        FsError::NoRights => VaultError::NoPrivateDisk,
        error => VaultError::io(step)(source_of(error)),
    }
}

impl Paths {
    /// Finds the file `path` names, opens its folder (and, with [`Folder::Create`], creates it
    /// first) and checks it.
    ///
    /// Links in the path and a link at `path` itself are followed once, here, so the vault is saved
    /// next to the file the link points to and the link stays a link. A link to nothing is kept as
    /// it is: opening refuses it, creating does not replace it. So is one on the way to the folder:
    /// what it stands for may be on a disk that is not there now, so it is not *not found*.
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
                Err(FsError::NotFound) if place.dangling => {
                    return Err(VaultError::io(IoStep::ResolvePath)(io::Error::new(
                        io::ErrorKind::NotFound,
                        "a link on the way to the vault leads nowhere",
                    )));
                }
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
            lock_name: sibling(".lock")?,
            main_name: name,
        })
    }

    const fn name(&self, which: VaultFile) -> &FileName {
        match which {
            VaultFile::Vault => &self.main_name,
            VaultFile::Backup => &self.backup_name,
        }
    }

    /// The `attempt`-th name for a file moved aside at `seconds`: `<vault>.damaged-<seconds>`, then
    /// `<vault>.damaged-<seconds>-<attempt>`.
    fn aside(&self, aside: Aside, seconds: u64, attempt: u32) -> Result<FileName, NameProblem> {
        let infix = aside.infix();
        let suffix = if attempt == 0 {
            format!("{infix}{seconds}")
        } else {
            format!("{infix}{seconds}-{attempt}")
        };
        self.main_name.with("", &suffix)
    }
}

/// What is moved aside, and so what follows the vault's name in its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Aside {
    /// A damaged vault file, after a recovery.
    Damaged,
    /// A backup that may hold what the vault file does not.
    Kept,
}

impl Aside {
    const fn infix(self) -> &'static str {
        match self {
            Self::Damaged => ".damaged-",
            Self::Kept => ".kept-",
        }
    }

    const fn removal(self) -> IoStep {
        match self {
            Self::Damaged => IoStep::RemoveDamaged,
            Self::Kept => IoStep::RemoveKept,
        }
    }
}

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
pub(crate) fn read(paths: &Paths, which: VaultFile) -> Result<Found, VaultError> {
    match paths.dir.read(paths.name(which), MAX_FILE_BYTES as u64) {
        Ok(Some((bytes, _))) => Ok(Found::Bytes(bytes)),
        Ok(None) => Ok(Found::Missing),
        Err(FsError::TooLarge { .. }) => Ok(Found::TooLarge),
        Err(error) => Err(failed(which.step())(error)),
    }
}

/// Whether anything (a file, a link, anything else) has the name of this file.
fn exists(paths: &Paths, which: VaultFile) -> Result<bool, VaultError> {
    let found = paths.dir.look(paths.name(which));
    Ok(found.map_err(failed(which.step()))?.is_some())
}

/// Whether a backup file exists.
pub(crate) fn backup_exists(paths: &Paths) -> Result<bool, VaultError> {
    exists(paths, VaultFile::Backup)
}

/// Whether a vault file or a backup exists.
pub(crate) fn vault_exists(paths: &Paths) -> Result<bool, VaultError> {
    Ok(exists(paths, VaultFile::Vault)? || exists(paths, VaultFile::Backup)?)
}

/// The temporary files saves have left, by their names: every save makes names of its own, so that a
/// rename a server does late never meets a file that is being written. Only ordinary files.
fn temporaries(paths: &Paths) -> Result<Vec<FileName>, FsError> {
    let mut named = Vec::new();
    paths.dir.names(|name| {
        if let Ok(name) = name.to_file_name()
            && (name.is_temporary_of(&paths.main_name) || name.is_temporary_of(&paths.backup_name))
        {
            named.push(name);
        }
        ControlFlow::Continue(())
    })?;
    let mut files = Vec::new();
    for name in named {
        let found = paths.dir.look(&name)?;
        if found.is_some_and(|entry| entry.kind == EntryKind::File) {
            files.push(name);
        }
    }
    Ok(files)
}

/// Removes the temporary files of earlier saves, except `current`, each if it can; the first error is
/// returned.
fn remove_temporaries(paths: &Paths, current: Option<&FileName>) -> Result<(), FsError> {
    let mut result = Ok(());
    for name in temporaries(paths)? {
        if Some(&name) != current {
            result = result.and(paths.dir.remove_file(&name).map(drop));
        }
    }
    result
}

/// Removes the temporary files an interrupted save left behind, each if it can. Called with the lock
/// held, after the vault opened: no save is running.
pub(crate) fn remove_stale(paths: &Paths) -> Result<(), VaultError> {
    remove_temporaries(paths, None).map_err(failed(IoStep::RemoveStale))
}

/// The names of the files moved aside earlier (`<vault>.damaged-*` or `<vault>.kept-*`, ordinary
/// files only) and their sizes, sorted.
fn names_aside(paths: &Paths, aside: Aside) -> Result<Vec<(FileName, u64)>, VaultError> {
    let mut prefix = paths.main_name.as_os_str().to_owned();
    prefix.push(aside.infix());
    let mut named = Vec::new();
    paths
        .dir
        .names(|name| {
            let name = name.to_os_string();
            let ours = name
                .as_encoded_bytes()
                .strip_prefix(prefix.as_encoded_bytes())
                // What follows is the time and a count. The files beside a copy that was opened as
                // a vault of its own (its lock, its backup) go on from there, and are not copies.
                .is_some_and(|rest| {
                    !rest.is_empty() && rest.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'-'))
                });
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
        if let Some(entry) = found
            && entry.kind == EntryKind::File
        {
            names.push((name, entry.signature.len));
        }
    }
    names.sort();
    Ok(names)
}

/// The files moved aside, sorted by name.
pub(crate) fn copies_aside(paths: &Paths, aside: Aside) -> Result<Vec<OldCopy>, VaultError> {
    Ok(names_aside(paths, aside)?
        .into_iter()
        .map(|(name, size)| OldCopy {
            path: paths.dir.path().join(name),
            size,
        })
        .collect())
}

/// The bytes of one of [`copies_aside`]; `None` when `path` is none of them or cannot be read.
pub(crate) fn read_aside(paths: &Paths, path: &Path) -> Option<Vec<u8>> {
    if path.parent() != Some(paths.dir.path()) {
        return None;
    }
    let (name, _) = [Aside::Kept, Aside::Damaged]
        .into_iter()
        .filter_map(|aside| names_aside(paths, aside).ok())
        .flatten()
        .find(|(name, _)| path.file_name() == Some(name.as_os_str()))?;
    let (bytes, _) = paths.dir.read(&name, MAX_FILE_BYTES as u64).ok()??;
    Some(bytes)
}

/// The backup and every kept copy, as far as they can be read, each with its path if it is a copy.
pub(crate) fn backups(paths: &Paths) -> impl Iterator<Item = (Option<OldCopy>, Vec<u8>)> {
    let copies = names_aside(paths, Aside::Kept).unwrap_or_default();
    std::iter::once((paths.backup_name.clone(), None))
        .chain(copies.into_iter().map(|(name, size)| (name, Some(size))))
        .filter_map(move |(name, size)| {
            let (bytes, _) = paths.dir.read(&name, MAX_FILE_BYTES as u64).ok()??;
            let copy = size.map(|size| OldCopy {
                path: paths.dir.path().join(&name),
                size,
            });
            Some((copy, bytes))
        })
}

/// Whether `path` leads to one of the vault's own files or to a name they may get: nothing else may be
/// written there.
pub(crate) fn is_own_place(paths: &Paths, folder: &OpenFolder, name: &FileName) -> bool {
    let same_folder = match (folder.id(), paths.dir.id()) {
        (Ok(one), Ok(other)) => one == other,
        // Not known: then the name alone decides.
        _ => true,
    };
    let lower = |name: &FileName| name.as_os_str().to_string_lossy().to_lowercase();
    same_folder && lower(name).starts_with(&lower(&paths.main_name))
}

/// Removes one of [`copies_aside`]. Returns whether `path` was one (nothing else is removed).
pub(crate) fn remove_aside(paths: &Paths, aside: Aside, path: &Path) -> Result<bool, VaultError> {
    if path.parent() != Some(paths.dir.path()) {
        return Ok(false);
    }
    let names = names_aside(paths, aside)?;
    let Some((name, _)) = names
        .iter()
        .find(|(copy, _)| path.file_name() == Some(copy.as_os_str()))
    else {
        return Ok(false);
    };
    paths
        .dir
        .remove_file(name)
        .map_err(failed(aside.removal()))?;
    flush(paths).map_err(failed(IoStep::SyncFolder))?;
    Ok(true)
}

/// Moves one of the vault's files aside, to a name no file has, and returns that name; an earlier copy
/// (from the same second, say) is never replaced.
fn move_aside(paths: &Paths, file: VaultFile, aside: Aside) -> Result<FileName, FsError> {
    name_aside(paths, paths.name(file), aside)
}

/// [`move_aside`] for any file in the vault's folder.
fn name_aside(paths: &Paths, from: &FileName, aside: Aside) -> Result<FileName, FsError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    for attempt in 0..1000 {
        let target = paths.aside(aside, seconds, attempt)?;
        match paths.dir.rename_new(from, &paths.dir, &target) {
            Err(FsError::AlreadyExists) => {}
            result => return result.map(|()| target),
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
/// settles a file's times when it is closed, before it is renamed). The name is a new one
/// ([`new_name`]), and a file that has it all the same is not touched.
fn write_new(
    paths: &Paths,
    name: &FileName,
    bytes: &[u8],
    hook: Hook<'_>,
) -> Result<(), VaultError> {
    let mut file = step(hook, IoStep::CreateTemp, || paths.dir.create_file(name))?;
    step(hook, IoStep::WriteTemp, || file.write_all(bytes))?;
    step(hook, IoStep::SyncTemp, || file.sync())
}

/// A name for a file that will be renamed to `target`.
fn new_name(target: &FileName) -> Result<FileName, VaultError> {
    target.temporary().map_err(failed(IoStep::CreateTemp))
}

/// Renames the temporary backup over the backup. A folder in the backup's place is
/// [`VaultError::NotAFile`]: the user has to move it away (a link or any other file is replaced
/// itself, never followed).
fn rename_backup(paths: &Paths, temp: &FileName, hook: Hook<'_>) -> Result<(), VaultError> {
    step(hook, IoStep::RenameBackup, || {
        paths.dir.replace(temp, &paths.backup_name)
    })
}

/// What became of the vault file when a save failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// It is the version it was.
    NotSaved,
    /// It is the new version; what failed came after (the folder's flush, the backup).
    Saved,
    /// The answer was lost, as when a server goes away: it is the version it was or the new one,
    /// or still turns into the new one.
    Unknown,
}

/// A save that failed.
#[derive(Debug)]
pub(crate) struct Failed {
    pub(crate) error: VaultError,
    pub(crate) outcome: Outcome,
}

impl Failed {
    fn not_saved(error: VaultError) -> Self {
        Self {
            error,
            outcome: Outcome::NotSaved,
        }
    }
}

/// What an error from renaming the new version into place means, by what the vault file is now.
fn after_rename(
    error: &FsError,
    now: Option<&Found>,
    new: &[u8],
    is_before: impl FnOnce(&Found) -> bool,
) -> Outcome {
    // What was asked of a server may still be done when it is back, whatever is there now.
    let lost = matches!(error, FsError::Unreachable(_) | FsError::TwoNames(_));
    match now {
        Some(Found::Bytes(bytes)) if bytes == new => Outcome::Saved,
        Some(found) if !lost && is_before(found) => Outcome::NotSaved,
        _ => Outcome::Unknown,
    }
}

/// Renames the new version, complete in its temporary file `temp`, into the vault file's place. An error is
/// not believed: what is there afterwards says whether it was done. `taken` is the error when
/// something has the name that should have been free.
fn put_in_place(
    paths: &Paths,
    temp: &FileName,
    new: &[u8],
    is_before: impl FnOnce(&Found) -> bool,
    taken: VaultError,
    rename: impl FnOnce() -> Result<(), FsError>,
    hook: Hook<'_>,
) -> Result<(), Failed> {
    let renamed = hook(IoStep::RenameVault)
        .map_err(FsError::Io)
        .and_then(|()| rename());
    let Err(error) = renamed else {
        return Ok(());
    };
    let now = read(paths, VaultFile::Vault).ok();
    let outcome = after_rename(&error, now.as_ref(), new, is_before);
    match (outcome, error) {
        (Outcome::Saved, _) => {
            // A rename by hard link may have left the old name too.
            let _ = paths.dir.remove_file(temp);
            Ok(())
        }
        (_, FsError::AlreadyExists) => Err(Failed::not_saved(taken)),
        (Outcome::NotSaved, error) => Err(Failed::not_saved(failed(IoStep::RenameVault)(error))),
        (Outcome::Unknown, error) => Err(Failed {
            error: VaultError::SaveUnknown {
                source: source_of(error),
            },
            outcome,
        }),
    }
}

/// Removes the temporary file of a save that failed; best effort, the next open removes it anyway. When
/// the outcome is unknown it stays: it may be all there is of the new version.
fn clean_up(paths: &Paths, temp: &FileName, failed: &Failed) {
    if failed.outcome != Outcome::Unknown {
        let _ = paths.dir.remove_file(temp);
    }
}

/// Writes the first version of a new vault. Refuses when a vault or a backup is already there, also
/// when it came while this was writing.
///
/// Once the file has its name the vault is made: a folder that cannot be flushed is
/// [`Saved::Unconfirmed`], not a vault that was not created.
pub(crate) fn create(paths: &Paths, bytes: &[u8], hook: Hook<'_>) -> Result<Saved, VaultError> {
    if vault_exists(paths)? {
        return Err(VaultError::AlreadyExists);
    }
    let temp = new_name(&paths.main_name)?;
    let result = write_new(paths, &temp, bytes, hook)
        .map_err(Failed::not_saved)
        .and_then(|()| {
            put_in_place(
                paths,
                &temp,
                bytes,
                |found| matches!(found, Found::Missing),
                VaultError::AlreadyExists,
                || paths.dir.rename_new(&temp, &paths.dir, &paths.main_name),
                hook,
            )
        });
    if let Err(failed) = result {
        clean_up(paths, &temp, &failed);
        return Err(failed.error);
    }
    Ok(sync_folder(paths, hook).unwrap_or(Saved::Unconfirmed))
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

/// What the vault file must still be for a save to touch it.
pub(crate) enum Before<'a> {
    /// This version.
    Version(&'a [u8]),
    /// The vault was recovered from its backup: what was found damaged when it was opened, which is
    /// moved aside and never overwritten, or by now nothing.
    Damaged(&'a Found),
}

/// The version of a vault that is open, to judge its backup by.
#[derive(Clone, Copy)]
pub(crate) struct Mine<'a> {
    pub(crate) vault_id: VaultId,
    pub(crate) generation: u64,
    pub(crate) policy: Policy,
    /// The bytes it was read from or last written as.
    pub(crate) bytes: &'a [u8],
}

/// One save.
pub(crate) struct Save<'a> {
    pub(crate) new: &'a [u8],
    pub(crate) before: Before<'a>,
    /// The versions of earlier saves whose outcome is unknown: the vault file may be one of them too.
    pub(crate) pending: Vec<&'a [u8]>,
    pub(crate) mine: Mine<'a>,
    pub(crate) backup: Backup<'a>,
}

/// What a save found in the vault file's place, all of which it expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Now {
    /// A version of this vault, to be replaced.
    Ours,
    /// The damaged file that was there when the vault was opened.
    Damaged,
    /// Nothing, after a recovery.
    Missing,
}

impl Save<'_> {
    /// `None`: something else wrote or removed the vault file.
    fn expected(&self, found: &Found) -> Option<Now> {
        if let Found::Bytes(bytes) = found
            && self.pending.contains(&bytes.as_slice())
        {
            return Some(Now::Ours);
        }
        match (&self.before, found) {
            (Before::Version(version), Found::Bytes(bytes)) if bytes == version => Some(Now::Ours),
            (Before::Damaged(_), Found::Missing) => Some(Now::Missing),
            (Before::Damaged(Found::Bytes(damaged)), Found::Bytes(bytes)) if bytes == damaged => {
                Some(Now::Damaged)
            }
            (Before::Damaged(Found::TooLarge), Found::TooLarge) => Some(Now::Damaged),
            _ => None,
        }
    }

    fn look(&self, paths: &Paths) -> Result<Now, VaultError> {
        self.expected(&read(paths, VaultFile::Vault)?)
            .ok_or(VaultError::ChangedOnDisk)
    }
}

/// Saves atomically. At every point (crash or failure) the vault file is either the previous
/// version or the new one, complete, and a crash leaves at most temporary files behind.
///
/// A backup that is not simply an older version of this vault is moved aside before its name is used
/// ([`standing`]); `kept` is set then, whether or not the save succeeds.
pub(crate) fn save(
    paths: &Paths,
    plan: &Save<'_>,
    hook: Hook<'_>,
    kept: &mut Option<KeptBackup>,
) -> Result<Saved, Failed> {
    let temp = new_name(&paths.main_name).map_err(Failed::not_saved)?;
    let result = save_steps(paths, &temp, plan, hook, kept);
    if let Err(failed) = &result {
        clean_up(paths, &temp, failed);
    }
    result
}

fn save_steps(
    paths: &Paths,
    temp: &FileName,
    plan: &Save<'_>,
    hook: Hook<'_>,
    kept: &mut Option<KeptBackup>,
) -> Result<Saved, Failed> {
    let now = write_versions(paths, temp, plan, hook, kept).map_err(Failed::not_saved)?;
    put_in_place(
        paths,
        temp,
        plan.new,
        |found| plan.expected(found).is_some(),
        VaultError::ChangedOnDisk,
        || match now {
            Now::Ours => paths.dir.replace(temp, &paths.main_name),
            // Nothing was there a moment ago, and what came since is not overwritten.
            Now::Missing | Now::Damaged => paths.dir.rename_new(temp, &paths.dir, &paths.main_name),
        },
        hook,
    )?;
    settle(paths, plan, hook, kept).map_err(|error| Failed {
        error,
        outcome: Outcome::Saved,
    })
}

/// Everything before the vault file is replaced. Returns what is in its place, looked at last of
/// all, so that the time in which another program's version could be overwritten is a moment and
/// not the time that writing takes.
///
/// The temporary files of saves with an unknown outcome are removed before that look: once one is
/// gone, no server can still rename it into the vault file's place. When a way to open the vault is
/// removed, every other one goes too, as it has the old way.
fn write_versions(
    paths: &Paths,
    temp: &FileName,
    plan: &Save<'_>,
    hook: Hook<'_>,
    kept: &mut Option<KeptBackup>,
) -> Result<Now, VaultError> {
    if plan.look(paths)? == Now::Damaged {
        step(hook, IoStep::MoveDamaged, || {
            move_aside(paths, VaultFile::Vault, Aside::Damaged)
        })?;
        sync_folder(paths, hook)?;
    }
    write_new(paths, temp, plan.new, hook)?;
    if let Backup::Previous(previous) = plan.backup {
        replace_backup(paths, previous, &plan.mine, hook, kept)?;
    }
    if !plan.pending.is_empty() || matches!(plan.backup, Backup::New) {
        step(hook, IoStep::RemoveStale, || {
            remove_temporaries(paths, Some(temp))
        })?;
    }
    plan.look(paths)
}

/// Everything after it.
fn settle(
    paths: &Paths,
    plan: &Save<'_>,
    hook: Hook<'_>,
    kept: &mut Option<KeptBackup>,
) -> Result<Saved, VaultError> {
    let mut saved = sync_folder(paths, hook)?;
    if let Backup::New = plan.backup {
        saved = saved.and(replace_backup(paths, plan.new, &plan.mine, hook, kept)?);
    }
    Ok(saved)
}

/// Makes the backup these bytes, moving the present one aside first if it must not be lost.
fn replace_backup(
    paths: &Paths,
    bytes: &[u8],
    mine: &Mine<'_>,
    hook: Hook<'_>,
    kept: &mut Option<KeptBackup>,
) -> Result<Saved, VaultError> {
    let temp = new_name(&paths.backup_name)?;
    let mut renamed = || {
        write_new(paths, &temp, bytes, hook)?;
        if let Standing::Keep(reason) = standing(paths, mine)? {
            keep_backup(paths, reason, hook, kept)?;
        }
        rename_backup(paths, &temp, hook)
    };
    if let Err(error) = renamed() {
        let _ = paths.dir.remove_file(&temp);
        return Err(error);
    }
    sync_folder(paths, hook)
}

/// What the backup is to the version of the vault that is open.
pub(crate) enum Standing {
    /// There is none.
    Missing,
    /// It is that very version.
    Same,
    /// It says it is an earlier version of this vault.
    Older(Box<Header>),
    /// It is damaged, or no file at all: nothing is lost with it.
    Damaged,
    /// It may hold what the vault file does not, so it is never overwritten.
    Keep(KeptReason),
}

/// Judges the backup. Its header was not authenticated, as that takes the key: anybody who can write
/// the file can write any generation. So what it says decides only whether the file is **kept**; it is
/// never a reason to open it, or to trust it more than the vault file.
pub(crate) fn standing(paths: &Paths, mine: &Mine<'_>) -> Result<Standing, VaultError> {
    let found = paths.dir.look(&paths.backup_name);
    match found
        .map_err(failed(IoStep::ReadBackup))?
        .map(|entry| entry.kind)
    {
        None => return Ok(Standing::Missing),
        Some(EntryKind::File) => {}
        // A link is replaced itself, and a folder is in the way, which the rename says.
        Some(_) => return Ok(Standing::Damaged),
    }
    Ok(match read(paths, VaultFile::Backup) {
        Ok(Found::Bytes(bytes)) => judge(&bytes, mine),
        Ok(Found::Missing) => Standing::Missing,
        Ok(Found::TooLarge) | Err(_) => Standing::Keep(KeptReason::Unreadable),
    })
}

fn judge(bytes: &[u8], mine: &Mine<'_>) -> Standing {
    if bytes == mine.bytes {
        return Standing::Same;
    }
    match format::parse(bytes, mine.policy).map(|parsed| parsed.header) {
        Ok(header) if header.vault_id != mine.vault_id => Standing::Keep(KeptReason::OtherVault),
        Ok(header) if header.generation < mine.generation => Standing::Older(Box::new(header)),
        // The same generation with other contents: two programs went on from one version.
        Ok(_) => Standing::Keep(KeptReason::Newer),
        Err(VaultError::UnsupportedVersion { .. }) => Standing::Keep(KeptReason::NewerFormat),
        Err(VaultError::Damaged { .. }) => Standing::Damaged,
        Err(_) => Standing::Keep(KeptReason::Unreadable),
    }
}

/// Moves the backup to a name of its own, `<vault>.kept-<seconds>`, where nothing overwrites it, and
/// makes it the user's alone first. When a copy with the same bytes was kept earlier (the program that
/// keeps folders in step brings the same file again and again), the backup stays where it is, free to be
/// overwritten.
pub(crate) fn keep_backup(
    paths: &Paths,
    reason: KeptReason,
    hook: Hook<'_>,
    kept: &mut Option<KeptBackup>,
) -> Result<(), VaultError> {
    let exposed = close(paths, VaultFile::Backup);
    let (name, is_new) = match same_copy(paths)? {
        Some(name) => (name, false),
        None => {
            let name = step(hook, IoStep::MoveBackup, || {
                move_aside(paths, VaultFile::Backup, Aside::Kept)
            })?;
            (name, true)
        }
    };
    *kept = Some(KeptBackup {
        path: paths.dir.path().join(name),
        reason,
        is_new,
        exposed,
    });
    sync_folder(paths, hook).map(drop)
}

/// The kept copy with the backup's very bytes. A backup that cannot be read is like none.
fn same_copy(paths: &Paths) -> Result<Option<FileName>, VaultError> {
    match read(paths, VaultFile::Backup) {
        Ok(Found::Bytes(backup)) => copy_of(paths, &backup),
        _ => Ok(None),
    }
}

/// Writes a version of the vault to a name of its own beside it, `<vault>.kept-<seconds>`, whole or not at
/// all, and returns it. No other file is touched. When a copy has these bytes already, that one is
/// it.
pub(crate) fn write_copy(
    paths: &Paths,
    bytes: &[u8],
    hook: Hook<'_>,
) -> Result<OldCopy, VaultError> {
    let name = match copy_of(paths, bytes)? {
        Some(name) => name,
        None => {
            let temp = new_name(&paths.main_name)?;
            let named = write_new(paths, &temp, bytes, hook).and_then(|()| {
                step(hook, IoStep::NameCopy, || {
                    name_aside(paths, &temp, Aside::Kept)
                })
            });
            if named.is_err() {
                let _ = paths.dir.remove_file(&temp);
            }
            named?
        }
    };
    sync_folder(paths, hook)?;
    Ok(OldCopy {
        path: paths.dir.path().join(name),
        size: bytes.len() as u64,
    })
}

/// The kept copy with these bytes.
fn copy_of(paths: &Paths, bytes: &[u8]) -> Result<Option<FileName>, VaultError> {
    let is_same = |name: &FileName| {
        let read = paths.dir.read(name, MAX_FILE_BYTES as u64);
        matches!(read, Ok(Some((copy, _))) if copy == bytes)
    };
    Ok(names_aside(paths, Aside::Kept)?
        .into_iter()
        .find(|(name, size)| *size == bytes.len() as u64 && is_same(name))
        .map(|(name, _)| name))
}

/// Why a backup was moved aside instead of being overwritten ([`KeptBackup`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeptReason {
    /// It says it is a version of this vault as new as the vault file, or newer, and not the same:
    /// the vault file was probably put back from an older copy, by a restore or a program that keeps
    /// folders in step.
    Newer,
    /// It is another vault.
    OtherVault,
    /// A newer Asya Connect wrote it, in a format this one does not read.
    NewerFormat,
    /// It could not be read, is too large, or has key derivation parameters that are not accepted.
    Unreadable,
}

/// A backup that was moved aside, as it may hold what the vault file does not
/// ([`crate::Opened::kept_backup`], [`crate::Vault::kept_backup`]).
///
/// The interface tells the user, and where the file is: opened as a vault of its own, with the
/// password it had then, it shows what is in it. Nothing in it was checked with the key, so it says
/// what it is, and proves nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct KeptBackup {
    /// The file.
    pub path: PathBuf,
    /// Why it was not overwritten.
    pub reason: KeptReason,
    /// `false` when a copy with the very same bytes had been kept before: `path` is that one, and the
    /// user was told of it then.
    pub is_new: bool,
    /// What others could do with it until it was moved, when they could open it: a copy may have been
    /// taken. One found while opening is in [`crate::Opened::exposed`] instead.
    pub exposed: Option<Exposure>,
}

impl fmt::Debug for KeptBackup {
    /// Without the path, which can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeptBackup")
            .field("reason", &self.reason)
            .field("is_new", &self.is_new)
            .field("exposed", &self.exposed)
            .finish_non_exhaustive()
    }
}

/// An earlier version of the vault that was moved aside: a kept backup ([`crate::Vault::kept_copies`])
/// or a damaged vault file. It opens with the password or key it had then, and nothing deletes it by
/// itself.
#[derive(Clone, PartialEq, Eq)]
pub struct OldCopy {
    /// The file.
    pub path: PathBuf,
    /// Its size in bytes.
    pub size: u64,
}

impl fmt::Debug for OldCopy {
    /// Without the path, which can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OldCopy")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// What other users of this computer could do with one of the vault's files when it was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ByOthers {
    /// Read it, and so try passwords on a copy of it.
    Read,
    /// Write to it too. What it says is still this vault's, which the key proves; but it may have
    /// been put back to an earlier version.
    Write,
    /// It belongs to another user, who can do everything with it.
    Own,
}

/// A file of the vault that was not the user's alone ([`crate::Opened::exposed`],
/// [`KeptBackup::exposed`]): a restore or a copy
/// can leave it so. The interface says so, as a copy may have been taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Exposure {
    /// Which file.
    pub file: VaultFile,
    /// What others could do with it.
    pub others: ByOthers,
    /// Whether it is the user's alone now. If not, the next save makes it so, as it writes new files.
    pub closed: bool,
}

/// Sees who else could open the vault's files, and takes that away from them.
pub(crate) fn close_to_others(paths: &Paths) -> Vec<Exposure> {
    [VaultFile::Vault, VaultFile::Backup]
        .into_iter()
        .filter_map(|file| close(paths, file))
        .collect()
}

/// [`close_to_others`] for one file; `None` when it was the user's alone.
fn close(paths: &Paths, file: VaultFile) -> Option<Exposure> {
    let name = paths.name(file);
    let others = match paths.dir.others(name) {
        Ok(Some(Others::Read)) => ByOthers::Read,
        Ok(Some(Others::Write)) => ByOthers::Write,
        Err(FsError::Unsafe(_)) => ByOthers::Own,
        // Nothing, or an error that reading the file has said or will say.
        Ok(None | Some(Others::Nothing)) | Err(_) => return None,
    };
    Some(Exposure {
        file,
        others,
        closed: others != ByOthers::Own && paths.dir.secure(name).is_ok(),
    })
}

#[cfg(test)]
impl Paths {
    fn sibling(&self, name: &FileName) -> PathBuf {
        self.dir.path().join(name)
    }
    pub(crate) fn backup(&self) -> PathBuf {
        self.sibling(&self.backup_name)
    }
    pub(crate) fn temporaries(&self) -> Vec<PathBuf> {
        let names = temporaries(self).unwrap();
        names.iter().map(|name| self.sibling(name)).collect()
    }
    pub(crate) fn lock_path(&self) -> PathBuf {
        self.sibling(&self.lock_name)
    }
}

#[cfg(test)]
mod tests;
