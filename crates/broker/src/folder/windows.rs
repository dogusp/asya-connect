//! Windows: this process opens the files of a session's folders and hands over their handles
//! (docs/PORT.md 3.3, decision D7).
//!
//! - **One name at a time**, each in the folder opened before it ([`files::open_at`]), so a folder that
//!   is exchanged for a link between two steps changes nothing: what is open stays what it was, and
//!   the link is seen at the next step.
//! - **Every reparse point is refused**, on the way and at the end: links, junctions, mounted disks, and
//!   what OneDrive and others keep in a cloud. Each is opened itself, without following it, and then
//!   asked what it is. Looking at one says that it is a link; that is all that can be done with it.
//! - **A handle's rights are fixed when it is made**: [`READ`], and for writing [`WRITE`] too. No
//!   right to remove or rename the file, to run it, to change whose it is, who may use it or its
//!   times. A worker cannot ask for more through it, as its token is allowed no file.
//! - **How many files are open** is not taken from the worker. A copy of each handle stays here, and the
//!   system says how many there are ([`worker_still_has_it`]).
//! - **Files are marked as downloaded** (`Zone.Identifier` with `ZoneId=3`, as browsers do; Windows then
//!   warns before it runs one). A file the worker makes is marked as soon as it is made, before the
//!   worker has it, so there is no moment without the mark, whatever becomes of the session. One that
//!   was there before is marked when the worker has closed it, if it was changed: a server's program
//!   that opens the user's document to read and write, and writes nothing, leaves it as it was. The
//!   mark stays when the file is renamed. **A disk without streams** (FAT, exFAT, many network shares)
//!   cannot keep it: the file is then used as any other, without the mark. That is logged, and no
//!   reason to refuse the file.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, BorrowedHandle, OwnedHandle};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;

use asya_connect_ipc::{EntryInfo, EntryKind, FolderEntry, FolderProblem};
use tokio::sync::{mpsc::unbounded_channel, oneshot};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_OVERWRITE_IF,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, STATUS_ACCESS_DENIED,
    STATUS_CANNOT_DELETE, STATUS_DELETE_PENDING, STATUS_DIRECTORY_NOT_EMPTY, STATUS_DISK_FULL,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_FILE_LOCK_CONFLICT, STATUS_IO_REPARSE_TAG_NOT_HANDLED,
    STATUS_MEDIA_WRITE_PROTECTED, STATUS_NO_SUCH_FILE, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_PRIVILEGE_NOT_HELD, STATUS_QUOTA_EXCEEDED,
    STATUS_REPARSE_POINT_ENCOUNTERED, STATUS_SHARING_VIOLATION, STATUS_STOPPED_ON_SYMLINK,
    STATUS_USER_MAPPED_FILE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_TRAVERSE, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
    SYNCHRONIZE,
};

use super::check::{Entry, Grant, How, Make, Name, Place};
use super::clerk::{Clerk, Disk, Opened, serve};
use super::listing::{entries_in, info_of, kind_of};
use super::{FolderError, Line, SharedFolder};
use crate::raw::files::{self, Facts, NtStatus};

/// What a worker may do with every file it gets.
const READ: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
/// And with one it may write.
const WRITE: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA;
/// What the folders on the way are opened for. These handles stay here.
const PASS: u32 = FILE_TRAVERSE | LOOK;
/// What it takes to ask what something is.
const LOOK: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// How much of a listing is asked for at a time, in units of 8 bytes: 64 KiB, the most SMB gives.
const LISTING: usize = 8 * 1024;

/// What browsers write for a file from the internet.
const MARK: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// Starts the session's thread, which opens the folders.
pub(super) async fn open(
    folders: Vec<SharedFolder>,
    over: Arc<AtomicBool>,
) -> Result<Option<Line>, FolderError> {
    let (questions, asked) = mpsc::channel();
    let (reply, replies) = unbounded_channel();
    let (opened, is_open) = oneshot::channel();
    std::thread::Builder::new()
        .name("connect-folders".to_owned())
        .spawn(move || {
            files::expose_placeholders();
            let roots = match open_roots(&folders) {
                Ok(roots) => roots,
                Err(error) => {
                    // Nobody waits any more when this fails.
                    let _ = opened.send(Err(error));
                    return;
                }
            };
            if opened.send(Ok(())).is_err() {
                return;
            }
            let grants = folders
                .iter()
                .map(|folder| Grant {
                    read_only: folder.read_only,
                })
                .collect();
            serve(Clerk::new(Folders { roots }, grants), &asked, &reply, &over);
        })
        .map_err(FolderError::Thread)?;
    is_open
        .await
        .map_err(|_| FolderError::Thread(io::Error::other("the thread ended")))??;
    Ok(Some((questions, replies)))
}

fn open_roots(folders: &[SharedFolder]) -> Result<Vec<Root>, FolderError> {
    let open = |(index, folder): (usize, &SharedFolder)| -> Result<Root, FolderError> {
        let handle =
            open_root(&folder.path).map_err(|problem| FolderError::Folder { index, problem })?;
        Ok(Root {
            handle,
            read_only: folder.read_only,
        })
    };
    folders.iter().enumerate().map(open).collect()
}

/// Opens a folder by the path the user chose, through the links in it.
fn open_root(path: &Path) -> Result<OwnedHandle, FolderProblem> {
    let folder = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | PASS)
        .share_mode(files::SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        // If the path is a pipe, its server cannot act as the user.
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)
        .map_err(|error| of_io(&error))?;
    let handle = OwnedHandle::from(folder);
    match files::facts(handle.as_handle()).map_err(|error| of_io(&error))? {
        // Not what kind of entry it is: the user's own folder in OneDrive is a reparse point too.
        Some(facts) if facts.attributes & super::listing::DIRECTORY != 0 => Ok(handle),
        _ => Err(FolderProblem::NotAFolder),
    }
}

/// A folder of the session.
struct Root {
    handle: OwnedHandle,
    read_only: bool,
}

/// The folders of a session.
struct Folders {
    roots: Vec<Root>,
}

/// A file a worker has or had.
struct Kept {
    /// The same opening of the file as the worker's: nothing but [`worker_still_has_it`] and
    /// [`files::reopen`] is asked of it, as any other call would wait for the worker's own.
    handle: OwnedHandle,
    /// What it was, if it is to be marked when it changed.
    before: Option<Facts>,
}

/// A listing under way.
struct Listing {
    folder: OwnedHandle,
    read_only: bool,
}

impl Folders {
    fn root(&self, place: &Place) -> Result<&Root, FolderProblem> {
        self.roots
            .get(place.folder)
            .ok_or(FolderProblem::NotAllowed)
    }

    /// Opens the folder at a place, to go on from it or to rename into it.
    fn enter(&self, place: &Place) -> Result<OwnedHandle, FolderProblem> {
        let root = self.root(place)?.handle.as_handle();
        // A handle of its own also for the shared folder itself.
        let mut here = again(root, PASS)?;
        for name in &place.names {
            here = step(here.as_handle(), name)?;
        }
        Ok(here)
    }
}

/// Opens a folder again.
fn again(folder: BorrowedHandle<'_>, access: u32) -> Result<OwnedHandle, FolderProblem> {
    // The folder itself also when it is the user's OneDrive, which is a reparse point.
    let options = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
    files::open_at(folder, "", access, FILE_OPEN, options)
        .map(|(handle, _)| handle)
        .map_err(problem)
}

/// Opens the folder `name` in the open folder `parent`; never what stands for another one.
fn step(parent: BorrowedHandle<'_>, name: &Name) -> Result<OwnedHandle, FolderProblem> {
    let options = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
    let (folder, _) =
        files::open_at(parent, name.as_str(), PASS, FILE_OPEN, options).map_err(problem)?;
    match kind_of(facts(folder.as_handle())?.attributes) {
        EntryKind::Folder => Ok(folder),
        EntryKind::Link => Err(FolderProblem::NotAllowed),
        EntryKind::File | EntryKind::Other => Err(FolderProblem::NotAFolder),
    }
}

/// Opens the entry `name` itself, whatever it is, to ask about it and for `access`.
fn entry(
    parent: BorrowedHandle<'_>,
    name: &Name,
    access: u32,
) -> Result<(OwnedHandle, Facts), FolderProblem> {
    let options = FILE_OPEN_REPARSE_POINT;
    let (handle, _) = files::open_at(parent, name.as_str(), access | LOOK, FILE_OPEN, options)
        .map_err(problem)?;
    let facts = facts(handle.as_handle())?;
    Ok((handle, facts))
}

/// Opens an entry to rename or remove it: a file or a folder, and no link.
fn entry_to_change(parent: BorrowedHandle<'_>, name: &Name) -> Result<OwnedHandle, FolderProblem> {
    let (handle, facts) = entry(parent, name, DELETE)?;
    match kind_of(facts.attributes) {
        EntryKind::File | EntryKind::Folder => Ok(handle),
        EntryKind::Link | EntryKind::Other => Err(FolderProblem::NotAllowed),
    }
}

/// What is open, if it is on a disk.
fn facts(handle: BorrowedHandle<'_>) -> Result<Facts, FolderProblem> {
    files::facts(handle)
        .map_err(|error| of_io(&error))?
        .ok_or(FolderProblem::NotAllowed)
}

/// Opens or makes a file for a worker, and says whether it was made.
fn open_file(
    parent: BorrowedHandle<'_>,
    name: &Name,
    how: How,
) -> Result<(OwnedHandle, Facts, bool), FolderProblem> {
    let access = if how.write { READ | WRITE } else { READ };
    let disposition = match how.make {
        Make::Never => FILE_OPEN,
        Make::IfMissing => FILE_OPEN_IF,
        Make::Always => FILE_CREATE,
    };
    // Nothing of a file that is there is changed by opening it.
    let options = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
    let (handle, is_new) =
        files::open_at(parent, name.as_str(), access, disposition, options).map_err(problem)?;
    let facts = facts(handle.as_handle())?;
    match kind_of(facts.attributes) {
        EntryKind::File => Ok((handle, facts, is_new)),
        EntryKind::Folder => Err(FolderProblem::IsAFolder),
        EntryKind::Link | EntryKind::Other => Err(FolderProblem::NotAllowed),
    }
}

impl Disk for Folders {
    type File = Kept;
    type Listing = Listing;

    fn open(&mut self, file: &Entry, how: How) -> Result<Opened<Kept>, FolderProblem> {
        let parent = self.enter(&file.parent)?;
        let (handle, facts, is_new) = open_file(parent.as_handle(), &file.name, how)?;
        if is_new {
            mark(handle.as_handle());
        }
        // The same rights, and not inherited either.
        let handed = handle.try_clone().map_err(|error| of_io(&error))?;
        // What leaves this process is asked once more what it allows.
        let allowed = if how.write { READ | WRITE } else { READ };
        let rights = files::object(handed.as_handle()).map_err(problem)?.rights;
        if rights & !allowed != 0 {
            return Err(FolderProblem::Other);
        }
        Ok(Opened {
            kept: Kept {
                handle,
                before: (how.write && !is_new).then_some(facts),
            },
            handed,
        })
    }

    fn is_held(&self, file: &Kept) -> bool {
        worker_still_has_it(file.handle.as_handle())
    }

    fn let_go(&mut self, file: Kept) {
        let Kept { handle, before } = file;
        let Some(before) = before else {
            return;
        };
        // By a handle of its own, as the system settles the size and the time only when the last
        // one of the worker's opening is closed. It goes to the same file under any name. It fails
        // when the file was removed meanwhile; then there is nothing to mark.
        let Ok(file) = files::reopen(handle.as_handle(), LOOK) else {
            return;
        };
        drop(handle);
        // What cannot be told is taken for changed.
        if is_changed_by_worker(&before, files::facts(file.as_handle()).ok().flatten()) {
            mark(file.as_handle());
        }
    }

    fn list(&self, place: &Place) -> Result<Listing, FolderProblem> {
        let folder = self.enter(place)?;
        Ok(Listing {
            // A handle remembers how far its listing is, so each listing has its own.
            folder: again(folder.as_handle(), FILE_LIST_DIRECTORY | LOOK)?,
            read_only: self.root(place)?.read_only,
        })
    }

    fn more(&self, listing: &mut Listing) -> Result<Option<Vec<FolderEntry>>, FolderProblem> {
        let mut buffer = vec![0_u64; LISTING];
        let is_more =
            files::list(listing.folder.as_handle(), &mut buffer).map_err(|error| of_io(&error))?;
        if !is_more {
            return Ok(None);
        }
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
        entries_in(&bytes, listing.read_only)
            .map(Some)
            .map_err(|_| FolderProblem::Other)
    }

    fn look(&self, place: &Place) -> Result<EntryInfo, FolderProblem> {
        let root = self.root(place)?;
        let info =
            |facts: Facts| info_of(facts.attributes, facts.len, facts.modified, root.read_only);
        let Some((name, parents)) = place.names.split_last() else {
            // The user's choice, whatever it is made of.
            return Ok(EntryInfo {
                kind: EntryKind::Folder,
                ..info(facts(root.handle.as_handle())?)
            });
        };
        let parent = self.enter(&Place {
            folder: place.folder,
            names: parents.to_vec(),
        })?;
        entry(parent.as_handle(), name, 0).map(|(_, facts)| info(facts))
    }

    fn make_folder(&self, entry: &Entry) -> Result<(), FolderProblem> {
        let parent = self.enter(&entry.parent)?;
        let options = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
        files::open_at(
            parent.as_handle(),
            entry.name.as_str(),
            LOOK,
            FILE_CREATE,
            options,
        )
        .map(drop)
        .map_err(problem)
    }

    fn rename(&self, from: &Entry, to: &Entry, replace: bool) -> Result<(), FolderProblem> {
        let from_parent = self.enter(&from.parent)?;
        let to_parent = self.enter(&to.parent)?;
        let file = entry_to_change(from_parent.as_handle(), &from.name)?;
        if replace {
            // Only a file's place is taken. What changes after this look is replaced itself, in this
            // folder; nothing is followed.
            match entry(to_parent.as_handle(), &to.name, 0) {
                Ok((_, there)) => match kind_of(there.attributes) {
                    EntryKind::File => {}
                    // A folder whose name only changes its case is itself what is there.
                    EntryKind::Folder => {
                        return rename_new(&file, &to_parent, to);
                    }
                    EntryKind::Link | EntryKind::Other => return Err(FolderProblem::NotAllowed),
                },
                Err(FolderProblem::NotFound) => {}
                Err(problem) => return Err(problem),
            }
            return files::rename(
                file.as_handle(),
                to_parent.as_handle(),
                to.name.as_str(),
                true,
            )
            .map_err(problem);
        }
        rename_new(&file, &to_parent, to)
    }

    fn remove(&self, entry: &Entry) -> Result<(), FolderProblem> {
        let parent = self.enter(&entry.parent)?;
        let file = entry_to_change(parent.as_handle(), &entry.name)?;
        files::remove(file.as_handle()).map_err(problem)
    }
}

fn rename_new(file: &OwnedHandle, into: &OwnedHandle, to: &Entry) -> Result<(), FolderProblem> {
    files::rename(file.as_handle(), into.as_handle(), to.name.as_str(), false).map_err(problem)
}

/// Whether anybody but this process has the same opening of a file: the system counts the handles of
/// all processes, so a worker that says nothing, or something false, is counted right. To be measured
/// (`windows-folder`, W7): that the count is right for a handle that was copied into a worker, and when
/// that worker was killed.
fn worker_still_has_it(kept: BorrowedHandle<'_>) -> bool {
    // What cannot be told counts as open.
    files::object(kept).map_or(true, |object| object.handles > 1)
}

/// Whether the worker wrote into a file that was there before. To be measured (`windows-folder`, W7):
/// that the time changes also when it was written through a mapping, and on a share.
fn is_changed_by_worker(before: &Facts, now: Option<Facts>) -> bool {
    now.is_none_or(|now| (now.len, now.modified) != (before.len, before.modified))
}

/// Marks a file as downloaded, if its disk can keep that.
fn mark(file: BorrowedHandle<'_>) {
    match files::has_streams(file) {
        Ok(false) => {
            tracing::debug!("a file is not marked as downloaded: its disk cannot keep the mark");
            return;
        }
        // A share that does not say is asked by trying.
        Ok(true) | Err(_) => {}
    }
    // Without the name, as everywhere.
    if let Err(error) = write_mark(file) {
        tracing::warn!(?error, "a file could not be marked as downloaded");
    }
}

/// Writes the stream `Zone.Identifier` of an open file. Relative to the file itself, so it goes to this
/// one whatever has its name by now. To be measured (`windows-folder`, W7): that NTFS and a share take
/// a stream's name relative to a file's handle.
fn write_mark(file: BorrowedHandle<'_>) -> Result<(), FolderProblem> {
    let (stream, _) = files::open_at(
        file,
        ":Zone.Identifier",
        FILE_WRITE_DATA | SYNCHRONIZE,
        FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE,
    )
    .map_err(problem)?;
    File::from(stream)
        .write_all(MARK)
        .map_err(|error| of_io(&error))
}

/// An error of `ntdll`, in the words for a worker.
fn problem(status: NtStatus) -> FolderProblem {
    match status.0 {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_NO_SUCH_FILE => {
            FolderProblem::NotFound
        }
        STATUS_ACCESS_DENIED | STATUS_CANNOT_DELETE | STATUS_PRIVILEGE_NOT_HELD => {
            FolderProblem::Denied
        }
        STATUS_OBJECT_NAME_COLLISION => FolderProblem::Exists,
        STATUS_NOT_A_DIRECTORY => FolderProblem::NotAFolder,
        STATUS_FILE_IS_A_DIRECTORY => FolderProblem::IsAFolder,
        STATUS_DIRECTORY_NOT_EMPTY => FolderProblem::NotEmpty,
        STATUS_REPARSE_POINT_ENCOUNTERED
        | STATUS_STOPPED_ON_SYMLINK
        | STATUS_IO_REPARSE_TAG_NOT_HANDLED
        | STATUS_OBJECT_NAME_INVALID => FolderProblem::NotAllowed,
        STATUS_MEDIA_WRITE_PROTECTED => FolderProblem::ReadOnly,
        STATUS_DISK_FULL | STATUS_QUOTA_EXCEEDED => FolderProblem::Full,
        STATUS_SHARING_VIOLATION
        | STATUS_DELETE_PENDING
        | STATUS_FILE_LOCK_CONFLICT
        | STATUS_USER_MAPPED_FILE => FolderProblem::InUse,
        _ => FolderProblem::Other,
    }
}

/// The same for an error of Win32, which only opens the shared folder and asks about what is open.
fn of_io(error: &io::Error) -> FolderProblem {
    match error.raw_os_error().map(i32::cast_unsigned) {
        Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => FolderProblem::NotFound,
        Some(ERROR_ACCESS_DENIED) => FolderProblem::Denied,
        _ => FolderProblem::Other,
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod tests;
