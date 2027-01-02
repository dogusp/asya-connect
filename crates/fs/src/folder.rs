//! [`Folder`]: an open folder, and everything done in it. The same for every system; what differs is
//! in `file`, `replace`, `flush`, `rights`, `lock` and `volume`.

use std::fmt;
use std::fs::File;
use std::io::Write;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use crate::entry::{Entry, EntryKind, FileId, Others, Rights, Signature, Volume, VolumeKind};
use crate::error::FsError;
use crate::file::{Dir, Doing, Links, entry_of, from_io};
use crate::flush::{self, Synced};
use crate::lock::LockFile;
use crate::name::{FileName, RawName};
use crate::retry::{Patience, retry};
use crate::rights::{Held, Say};
use crate::{folders, replace, rights, volume};

#[cfg(test)]
mod tests;

/// How deep folders may nest in one that [`Folder::remove_all`] removes.
const MAX_DEPTH: usize = 64;
/// How many files and folders it removes at most.
const MAX_ENTRIES: u64 = 1_000_000;
/// How many names it keeps at a time.
const BATCH: usize = 1024;

/// Who a folder, and what is made in it, is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Privacy {
    /// The user alone. What is made can be read by nobody else from the moment it exists, and the
    /// folder is opened only if nobody else can change what is in it.
    Private,
    /// Whoever the folder is for: what is made gets the rights the system gives there (the umask;
    /// on Windows the folder's list), and the folder is not checked. For folders a team shares.
    AsTheFolder,
}

/// What a write does with a file that has the name already.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Replace {
    /// Takes its place. In a folder opened [`Privacy::AsTheFolder`] the new file gets the old one's
    /// own rights: its group, its permission bits and its access list; on Windows the entries of its
    /// access list that are its own. Nobody gets more than before: where the user may not give the file
    /// to that group, the group gets nothing and everybody else no more than it had; where the list is
    /// not known or cannot be carried over (Linux), only the owner gets rights.
    Existing,
    /// Fails with [`FsError::AlreadyExists`].
    New,
}

/// A write that happened: every reader sees the new file, whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "says whether the write would survive a power cut"]
pub struct Written {
    /// The version that was written, to know it again. If somebody replaced it in the same moment it
    /// is still that of our file, so theirs is noticed as another one.
    pub signature: Signature,
    /// Whether the file's name is on the disk; its contents are.
    pub folder: Synced,
}

/// The steps of a write, for the tests that stop before each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Create,
    KeepRights,
    Write,
    Sync,
    Rename,
    SyncFolder,
}

/// An open folder.
///
/// Everything is done in the folder that was opened, by single names: when its path is given to
/// another folder meanwhile, nothing goes there. No name is ever followed if it is a link.
///
/// The calls wait for the disk, or the server behind it, for as long as that takes, and on Windows up
/// to a second for another program that is in the way: they belong on a thread that may wait.
pub struct Folder {
    dir: Dir,
    path: PathBuf,
    privacy: Privacy,
    /// Whether who can change it was checked: not for one that is not private, and not for one whose
    /// server decides that.
    checked: bool,
    /// How long all reading in it may wait for other programs, when that is not for each call.
    patience: Option<Patience>,
}

impl fmt::Debug for Folder {
    /// Without its path, which can hold the user's name: this ends up in logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Folder")
            .field("privacy", &self.privacy)
            .finish_non_exhaustive()
    }
}

impl Folder {
    /// Opens a folder by its path, following links in it: the user may have chosen one.
    ///
    /// With [`Privacy::Private`] it is refused, with what is wrong ([`FsError::Unsafe`]), if
    ///
    /// - it belongs to another user, or others can change what is in it (that others can **list** it
    ///   is no reason: what is in it is private by itself). On macOS also if its access list gives
    ///   others anything, as what is made in it could get that;
    /// - a folder above it belongs to another user, or others can rename what is in it, up to the
    ///   user's home folder, or to the top when it is not in there;
    /// - its disk does not keep rights ([`FsError::NoRights`]).
    ///
    /// On a Windows share the access lists are the server's and are **not checked**: the folder is
    /// opened all the same. Whoever believes what is in it for being the user's asks for more, with
    /// [`Folder::trusted`].
    pub fn open(path: &Path, privacy: Privacy) -> Result<Self, FsError> {
        Self::open_with(path, privacy, false)
    }

    /// Opens a folder, making it and every missing one above it first. What is made is for the user
    /// alone if `privacy` says so.
    ///
    /// Before a private one is made, the nearest folder that is there and everything above it is
    /// checked as [`Folder::open`] does, so that nothing is left behind where it is refused.
    pub fn create(path: &Path, privacy: Privacy) -> Result<Self, FsError> {
        let path = std::path::absolute(path).map_err(from_io)?;
        make_missing(&path, privacy)?;
        Self::open_with(&path, privacy, false)
    }

    /// [`Folder::create`] for a private folder that is the program's own: if it is there and others
    /// have rights to it, those are taken away instead of refusing it. Rights are only ever taken
    /// away, never given to the user.
    ///
    /// On Windows this goes on to what takes its rights from the folder. It is also what makes files
    /// private that another library makes there (SQLite's `-wal` and `-shm`).
    pub fn claim(path: &Path) -> Result<Self, FsError> {
        let path = std::path::absolute(path).map_err(from_io)?;
        make_missing(&path, Privacy::Private)?;
        Self::open_with(&path, Privacy::Private, true)
    }

    fn open_with(path: &Path, privacy: Privacy, tighten: bool) -> Result<Self, FsError> {
        let path = std::path::absolute(path).map_err(from_io)?;
        if privacy == Privacy::AsTheFolder {
            return Ok(Self {
                dir: Dir::open(&path, Links::Followed)?,
                path,
                privacy,
                checked: false,
                patience: None,
            });
        }
        // Checked is the path without links, and a link that is there when it is opened was put
        // there since. Somebody who can do that fails the check.
        let path = path.canonicalize().map_err(from_io)?;
        let dir = Dir::open(&path, Links::Refused)?;
        if tighten {
            // Says first if the disk keeps no rights, where there is nothing to take away.
            let _ = rights::say(&dir)?;
            rights::tighten(&dir, &path)?;
        }
        let home = folders::home().and_then(|home| home.canonicalize().ok());
        let checked = rights::check_private(&dir, &path, home.as_deref())? == Say::Checked;
        Ok(Self {
            dir,
            path,
            privacy,
            checked,
            patience: None,
        })
    }

    /// This folder, if it was found that nobody else can change what is in it: for what is believed
    /// because it lies here (keys of known servers, what the user allowed).
    /// [`FsError::ServerDecides`] for one on a Windows share, where nobody can say so, and for one
    /// opened [`Privacy::AsTheFolder`] an error as well.
    pub fn trusted(self) -> Result<Self, FsError> {
        match (self.privacy, self.checked) {
            (Privacy::Private, true) => Ok(self),
            (Privacy::Private, false) => Err(FsError::ServerDecides),
            (Privacy::AsTheFolder, _) => Err(FsError::invalid(
                "only a private folder is checked for who can change it",
            )),
        }
    }

    /// This folder, and every one opened in it, with one patience for all that is read: a folder with
    /// many files that other programs hold then costs no more waiting than one. Changes keep their own.
    #[must_use]
    pub fn with_patience(mut self, patience: Patience) -> Self {
        self.patience = Some(patience);
        self
    }

    /// Reads something, waiting for a program that is in the way.
    fn reading<T>(&self, action: impl FnMut() -> Result<T, FsError>) -> Result<T, FsError> {
        match &self.patience {
            Some(patience) => patience.retry(action),
            None => retry(Doing::Reading, action),
        }
    }

    /// Where the folder was when it was opened. Of a private one without links; on Windows that is
    /// its long form (`\\?\C:\…`).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Which folder it is.
    pub fn id(&self) -> Result<FileId, FsError> {
        self.dir.id()
    }

    /// Which version of it is there ([`Signature::same_contents`]): another one once a name in it was
    /// made, removed or renamed.
    pub fn signature(&self) -> Result<Signature, FsError> {
        self.dir.signature()
    }

    /// The disk it is on.
    pub fn volume(&self) -> Result<Volume, FsError> {
        volume::volume(&self.dir)
    }

    /// Whether the user may make files in it, as far as the system says; whether it is so shows when
    /// one is made.
    pub fn is_writable(&self) -> Result<bool, FsError> {
        self.dir.is_writable()
    }

    /// Opens the folder `name` in this one, with the same privacy.
    pub fn sub(&self, name: &FileName) -> Result<Self, FsError> {
        let dir = self.reading(|| self.dir.sub(name))?;
        let path = self.path.join(name);
        // What is above it was checked when this one was opened.
        let checked = self.privacy == Privacy::Private
            && rights::check_private(&dir, &path, Some(&path))? == Say::Checked;
        Ok(Self {
            dir,
            path,
            privacy: self.privacy,
            checked,
            patience: self.patience.clone(),
        })
    }

    /// What `name` is; `None` when there is nothing. On Linux and macOS it is not opened for that, so
    /// this is safe for a file SQLite has locked; on Windows it is, which has no effect there.
    pub fn look(&self, name: &FileName) -> Result<Option<Entry>, FsError> {
        self.reading(|| self.dir.look(name))
    }

    /// Calls `each` with every name until it says to stop, in no order. Links, temporary files and
    /// names that are no text are among them. What is made or removed meanwhile may be missing or not.
    pub fn names(
        &self,
        mut each: impl FnMut(RawName<'_>) -> ControlFlow<()>,
    ) -> Result<(), FsError> {
        self.dir.each(&mut each)
    }

    /// Reads the ordinary file `name`, at most `max` bytes, and says which version that was. `None`
    /// when there is none.
    ///
    /// A file replaced by [`Folder::write`] is read whole, the old or the new one. One that another
    /// program changes in place can be read half changed; its signature, taken before, then differs
    /// from what is there.
    pub fn read(&self, name: &FileName, max: u64) -> Result<Option<(Vec<u8>, Signature)>, FsError> {
        self.reading(|| self.dir.read(name, max))
    }

    /// Writes the file `name`, whole or not at all: into a new file beside it, which is flushed to the
    /// disk and then renamed, and the folder after it.
    ///
    /// **After an error nothing has changed**, with one exception: a server that went away
    /// ([`FsError::Unreachable`], [`FsError::TwoNames`]) may have done what it was asked, or do it when
    /// it is back. Then `name` is the old file or the new one, whole, and has to be looked at again; after
    /// [`FsError::TwoNames`] the temporary file can be left over too.
    ///
    /// When this is stopped half-way, by a crash or a power cut, `name` is the old file or the new one,
    /// whole; a file with a name of [`FileName::temporary`] can be left over.
    ///
    /// A link called `name` is replaced, not followed. A folder there is [`FsError::NotAFile`].
    pub fn write(
        &self,
        name: &FileName,
        contents: &[u8],
        replace: Replace,
    ) -> Result<Written, FsError> {
        self.write_through(&name.temporary()?, name, contents, replace)
    }

    /// [`Folder::write`] with a temporary name of the caller's. It must not be there.
    pub fn write_through(
        &self,
        temporary: &FileName,
        name: &FileName,
        contents: &[u8],
        replace: Replace,
    ) -> Result<Written, FsError> {
        self.write_steps(temporary, name, contents, replace, &mut |_| Ok(()))
    }

    fn write_steps(
        &self,
        temporary: &FileName,
        name: &FileName,
        contents: &[u8],
        replace: Replace,
        before: &mut dyn FnMut(Step) -> Result<(), FsError>,
    ) -> Result<Written, FsError> {
        before(Step::Create)?;
        let mut file = self.create_file(temporary)?;
        let mut write = || -> Result<Signature, FsError> {
            if replace == Replace::Existing && self.privacy == Privacy::AsTheFolder {
                before(Step::KeepRights)?;
                rights::keep(&self.dir, name, &file.file)?;
            }
            before(Step::Write)?;
            file.write_all(contents)?;
            before(Step::Sync)?;
            file.sync()?;
            file.signature()
        };
        let written = write();
        let held = match self.privacy {
            // It has the rights we gave it, and no others.
            Privacy::Private => None,
            Privacy::AsTheFolder => Held::of(&file.file),
        };
        // Closed before it is renamed: Windows settles a file's times when it is closed. So they are
        // asked for after that.
        drop(file);
        let renamed = written.and_then(|written| {
            let ours = match self.look(temporary)? {
                Some(now)
                    if now.signature.id == written.id
                        || (now.signature.len == written.len && !self.numbers_stay()) =>
                {
                    now.signature
                }
                _ => written,
            };
            before(Step::Rename)?;
            match replace {
                Replace::Existing => self.replace(temporary, name)?,
                Replace::New => self.rename_new(temporary, self, name)?,
            }
            Ok(ours)
        });
        let ours = match renamed {
            Ok(signature) => signature,
            Err(error) => {
                if !matches!(error, FsError::TwoNames(_)) {
                    // It is ours and has not become `name`. What went wrong is the error that
                    // counts; a file that cannot be removed is a leftover, as after a crash.
                    self.discard(temporary, held);
                }
                return Err(error);
            }
        };
        let folder = match before(Step::SyncFolder).and_then(|()| self.sync()) {
            Ok(synced) => synced,
            Err(_) => Synced::Failed,
        };
        // Renaming changes the file's entry, so it is looked at once more. Somebody may have been
        // there meanwhile: theirs is not to be taken for ours, or it would never be noticed.
        let signature = match self.look(name) {
            Ok(Some(now)) => {
                // The disk is asked only if it matters.
                let numbers_stay = now.signature.id == ours.id || self.numbers_stay();
                if is_same_version(&ours, &now.signature, numbers_stay) {
                    now.signature
                } else {
                    ours
                }
            }
            _ => ours,
        };
        Ok(Written { signature, folder })
    }

    /// Removes the temporary file of a write that failed. If its access list forbids even that, the
    /// list is taken off first; not before, as a server can have renamed the file without saying so,
    /// and then the list is that of `name`.
    fn discard(&self, temporary: &FileName, held: Option<Held>) {
        if let (Err(FsError::Denied(_)), Some(held)) = (self.remove_file(temporary), held)
            && held.let_go(&self.dir, temporary).is_ok()
        {
            let _ = self.remove_file(temporary);
        }
    }

    /// Whether a file on this disk keeps its number when it is renamed.
    fn numbers_stay(&self) -> bool {
        self.volume().map_or(true, |volume| numbers_stay(&volume))
    }

    /// Makes the file `name` to write to, for callers that take the steps of a write themselves.
    /// [`FsError::AlreadyExists`] if anything has the name, a link too.
    pub fn create_file(&self, name: &FileName) -> Result<NewFile, FsError> {
        retry(Doing::Changing, || self.dir.create(name, self.privacy)).map(|file| NewFile { file })
    }

    /// Renames the file `from` to `to`, in the place of a file of that name. In one step: `to` is the
    /// old one or the new one, never missing.
    pub fn replace(&self, from: &FileName, to: &FileName) -> Result<(), FsError> {
        retry(Doing::Changing, || replace::replace(&self.dir, from, to))
    }

    /// Renames the file or folder `from` to `to` in the folder `into` of the same disk, and never in
    /// the place of anything: [`FsError::AlreadyExists`]. Changing only the case of a name works
    /// where the disk does not tell it apart.
    ///
    /// On Linux and macOS a disk may have no such step. Then a file is given the second name and the
    /// first one is removed; a folder, or a file where that is not possible either (SMB), is renamed
    /// after a look, and **another computer could put something there in between**.
    ///
    /// On Windows a folder cannot be renamed while anything in it is open, a [`Folder`] of this
    /// program included: [`FsError::Denied`] or [`FsError::InUse`].
    pub fn rename_new(&self, from: &FileName, into: &Self, to: &FileName) -> Result<(), FsError> {
        retry(Doing::Changing, || {
            replace::rename_new(&self.dir, from, &into.dir, to)
        })
    }

    /// Makes the folder `name`.
    pub fn make(&self, name: &FileName) -> Result<(), FsError> {
        retry(Doing::Changing, || self.dir.make(name, self.privacy))
    }

    /// Removes the file `name`, or the link itself. `false` when there is none.
    pub fn remove_file(&self, name: &FileName) -> Result<bool, FsError> {
        was_there(retry(Doing::Changing, || self.dir.unlink(name)))
    }

    /// Removes the folder `name`, which must be empty. `false` when there is none.
    pub fn remove_empty(&self, name: &FileName) -> Result<bool, FsError> {
        was_there(retry(Doing::Changing, || self.dir.unlink_folder(name)))
    }

    /// Removes `name` and, if it is a folder, everything in it. Links are removed, what they point to
    /// is left alone. `false` when there is none.
    ///
    /// This is not one step: after an error, or [`FsError::TooMuch`] (more than a million entries, or
    /// more than 64 folders in each other), part of it is gone.
    pub fn remove_all(&self, name: &FileName) -> Result<bool, FsError> {
        let mut left = MAX_ENTRIES;
        was_there(remove_tree(&self.dir, name, MAX_DEPTH, &mut left))
    }

    /// Makes the file `name` the user's alone, if it is there (`false` if not), and sees that the user
    /// can read and write it. For a file another library reads and writes (SQLite).
    ///
    /// On Linux and macOS the file is **not opened**: closing it would drop the locks SQLite has on it.
    ///
    /// Refused are a link and anything but an ordinary file, a file of another user, one with a second
    /// name somewhere else, and ([`FsError::Denied`]) one the user may not read and write. In a folder
    /// opened [`Privacy::AsTheFolder`] every call is refused: somebody else could put a link in the
    /// file's place while it is looked at.
    pub fn secure(&self, name: &FileName) -> Result<bool, FsError> {
        if self.privacy != Privacy::Private {
            return Err(FsError::invalid(
                "a file is only made private in a private folder",
            ));
        }
        let Some(found) = self.look(name)? else {
            return Ok(false);
        };
        match found.kind {
            EntryKind::File => {}
            EntryKind::Link => return Err(FsError::Link),
            EntryKind::Folder | EntryKind::Other => return Err(FsError::NotAFile),
        }
        let path = self.path.join(name);
        was_there(retry(Doing::Changing, || {
            rights::secure(&self.dir, name, &found, &path)
        }))
    }

    /// What others can do with the ordinary file `name` now; `None` when there is none. It is not
    /// changed, and on Linux and macOS not opened. Ask before [`Folder::secure`]: a file others could
    /// write to may hold what they wrote, and taking their rights away does not change that.
    ///
    /// Refused are a link and anything but an ordinary file, and ([`FsError::Unsafe`]) a file of
    /// another user, who can give themselves every right. In a folder opened
    /// [`Privacy::AsTheFolder`] every call is refused, as [`Folder::secure`] is. On a Windows share
    /// there is no answer ([`FsError::ServerDecides`]): the lists there name the server's users.
    pub fn others(&self, name: &FileName) -> Result<Option<Others>, FsError> {
        self.ask_others(name, rights::others)
    }

    /// [`Folder::others`] by what the file's owner and list say, also on a Windows share, where the
    /// server could say anything: for the rules of another program that believes it. An account of
    /// the server's own is another user here.
    pub fn others_by_list(&self, name: &FileName) -> Result<Option<Others>, FsError> {
        self.ask_others(name, rights::others_by_list)
    }

    fn ask_others(
        &self,
        name: &FileName,
        ask: impl Fn(&Dir, &FileName, &Path) -> Result<Others, FsError>,
    ) -> Result<Option<Others>, FsError> {
        if self.privacy != Privacy::Private {
            return Err(FsError::invalid(
                "who can open a file is only asked in a private folder",
            ));
        }
        match self.look(name)?.map(|found| found.kind) {
            None => return Ok(None),
            Some(EntryKind::File) => {}
            Some(EntryKind::Link) => return Err(FsError::Link),
            Some(EntryKind::Folder | EntryKind::Other) => return Err(FsError::NotAFile),
        }
        let path = self.path.join(name);
        match self.reading(|| ask(&self.dir, name, &path)) {
            Ok(others) => Ok(Some(others)),
            Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Sees that the folder's names are on the disk, after renaming or removing something.
    /// [`Folder::write`] does it by itself.
    pub fn sync(&self) -> Result<Synced, FsError> {
        flush::folder(&self.dir)
    }

    /// Opens the lock file `name`, making it if it is missing. This takes no lock yet.
    ///
    /// The file is always the user's alone, so it keeps programs of one user apart, on one computer or
    /// on several. In a private folder one that others could open is made private, and one that
    /// belongs to another user or has a second name is refused.
    ///
    /// A process can have a lock file open once: [`FsError::HeldHere`]. Two parts of a program that
    /// both need it share the [`LockFile`]. That is also the answer while another thread is opening it.
    pub fn lock(&self, name: &FileName) -> Result<LockFile, FsError> {
        let path = self.path.join(name);
        retry(Doing::Changing, || {
            LockFile::open(&self.dir, name, self.privacy, &path)
        })
    }
}

/// A new file that is being written ([`Folder::create_file`]). Dropping it closes it and leaves it
/// where it is.
#[derive(Debug)]
pub struct NewFile {
    file: File,
}

impl NewFile {
    /// Writes all of `contents` after what is there.
    pub fn write_all(&mut self, contents: &[u8]) -> Result<(), FsError> {
        self.file.write_all(contents).map_err(from_io)
    }

    /// The contents are on the disk when this returns, as far as the system and the drive tell the
    /// truth.
    pub fn sync(&self) -> Result<(), FsError> {
        flush::file(&self.file)
    }

    /// Which version of which file it is now.
    pub fn signature(&self) -> Result<Signature, FsError> {
        Ok(entry_of(&self.file)?.signature)
    }

    /// The open file itself, for what is written by somebody else: a download, whose handle a
    /// session's worker gets. It was opened to be written only.
    pub fn into_file(self) -> File {
        self.file
    }
}

/// "There is none" as an answer.
fn was_there(result: Result<(), FsError>) -> Result<bool, FsError> {
    match result {
        Ok(()) => Ok(true),
        Err(FsError::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Makes the folder at an absolute path, and every missing one above it.
fn make_missing(path: &Path, privacy: Privacy) -> Result<(), FsError> {
    let mut missing = Vec::new();
    let mut at = path;
    let mut dir = loop {
        match Dir::open(at, Links::Followed) {
            Ok(dir) => break dir,
            Err(FsError::NotFound) => {}
            Err(error) => return Err(error),
        }
        let (Some(above), Some(name)) = (at.parent(), at.file_name()) else {
            return Err(FsError::NotFound);
        };
        missing.push(FileName::new(name)?);
        at = above;
    };
    if privacy == Privacy::Private && !missing.is_empty() {
        // Made in the folder that is checked, not in what its path leads to afterwards.
        let real = at.canonicalize().map_err(from_io)?;
        dir = Dir::open(&real, Links::Refused)?;
        let home = folders::home().and_then(|home| home.canonicalize().ok());
        rights::check_above(&dir, &real, home.as_deref())?;
    }
    while let Some(name) = missing.pop() {
        match retry(Doing::Changing, || dir.make(&name, privacy)) {
            // Another program made it in the meantime; or it is a link that leads nowhere, which
            // opening it says.
            Ok(()) | Err(FsError::AlreadyExists) => {}
            Err(error) => return Err(error),
        }
        dir = retry(Doing::Reading, || dir.sub(&name))?;
    }
    Ok(())
}

/// Whether what is there after a rename is the version that was there before it.
fn is_same_version(before: &Signature, now: &Signature, numbers_stay: bool) -> bool {
    now.len == before.len
        && now.modified == before.modified
        && (now.id == before.id || !numbers_stay)
}

/// On FAT a file's number is where its entry is, which is another place after a rename. Some SMB servers
/// make one up from the name, or have none and leave it to the client.
fn numbers_stay(volume: &Volume) -> bool {
    volume.rights != Rights::NotKept && volume.kind != VolumeKind::Smb
}

/// Removes an entry and what is in it. `depth`: how many folders may still be in each other; `left`:
/// how many entries may still be removed.
fn remove_tree(dir: &Dir, name: &FileName, depth: usize, left: &mut u64) -> Result<(), FsError> {
    *left = left.checked_sub(1).ok_or(FsError::TooMuch)?;
    let found = retry(Doing::Reading, || dir.look(name))?.ok_or(FsError::NotFound)?;
    if found.kind != EntryKind::Folder {
        return retry(Doing::Changing, || dir.unlink(name));
    }
    let depth = depth.checked_sub(1).ok_or(FsError::TooMuch)?;
    let inside = retry(Doing::Reading, || dir.sub(name))?;
    loop {
        // A part at a time: what is removed while a folder is listed can upset the listing.
        let mut batch = Vec::new();
        inside.each(&mut |name| {
            batch.push(name.to_file_name());
            if batch.len() < BATCH {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        })?;
        if batch.is_empty() {
            break;
        }
        for name in batch {
            match remove_tree(&inside, &name?, depth, left) {
                // Somebody else removed it.
                Ok(()) | Err(FsError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
    }
    // Windows does not remove a folder that is open.
    drop(inside);
    retry(Doing::RemovingEmptied, || dir.unlink_folder(name))
}
