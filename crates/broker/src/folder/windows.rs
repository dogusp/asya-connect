//! Windows: this process opens the files of a session's folders and hands over their handles
//! (docs/PORT.md 3.3, decision D7).
//!
//! - **One name at a time**, each in the folder opened before it ([`files::open_at`]), so a folder that
//!   is exchanged for a link between two steps changes nothing: what is open stays what it was, and
//!   the link is seen at the next step.
//! - **A reparse point is refused**, on the way and at the end: links, junctions, mounted disks, and
//!   every kind nobody here knows. Each is opened itself, without following it, and then asked what it
//!   is. Looking at one says that it is a link; that is all that can be done with it.
//! - **But for what is only kept elsewhere**: the cloud's files and folders (OneDrive, where Windows 11
//!   keeps Documents and Desktop for many people) and deduplicated files. They name no other place.
//!   Opened as themselves they would give a file without its content, so once it is known what one is,
//!   it is opened a second time for use ([`for_use`]), and Windows fetches what is missing when it is
//!   read. So a worker can make this computer fetch the files of a folder that was shared with it.
//! - **A handle's rights are fixed when it is made**: [`READ`], and for writing [`WRITE`] too. No
//!   right to remove or rename the file, to run it, to change whose it is, who may use it or its
//!   times. A worker cannot ask for more through it, as its token is allowed no file.
//! - **How many files are open** is not taken from the worker. A copy of each handle stays here, and the
//!   system says how many there are ([`worker_still_has_it`]). What is counted is handles: a worker that
//!   maps a file into its memory and closes the handle can go on reading it, and writing if it could
//!   before, and no count of the system's tells that from a file nobody uses. So nothing that matters
//!   waits for a file to be closed.
//! - **Files are marked as downloaded** (`Zone.Identifier` with `ZoneId=3`, as browsers do; Windows then
//!   warns before it runs one), all of them before the worker has them: one that is made, and one that
//!   was there and is opened to be written. So there is no moment without the mark, whatever becomes of
//!   the session, and a file that a worker opened to write and left alone has it too: what it wrote, and
//!   when, is its own business. The mark stays when the file is renamed. One that was there and warns as
//!   much is left as it is, with what it says of where the file came from ([`warns`]).
//!   **A disk without streams** (FAT,
//!   exFAT, many network shares) cannot keep it: the file is then used as any other, without the mark,
//!   which is logged. On a disk that can keep it, a file that could not be marked is not handed over, as
//!   a worker could bring that about (by filling the disk).
//! - **The right to write is the right to make a reparse point** of the file (`FSCTL_SET_REPARSE_POINT`).
//!   So nothing here opens a file a second time without `FILE_OPEN_REPARSE_POINT` after a worker had it
//!   to write, but for a cloud's; and one that became a name for another place in its hands is an
//!   ordinary file again when it is done with it ([`Became`]). One that became something else which is
//!   not known here stays so, as its content could be lost with it, and is opened for no session.
//! - **A file that was made and could not be handed over is removed again**, whatever went wrong.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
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
    ERROR_ACCESS_DENIED, ERROR_DISK_FULL, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_DISK_FULL,
    ERROR_PATH_NOT_FOUND, STATUS_ACCESS_DENIED, STATUS_CANNOT_DELETE, STATUS_DELETE_PENDING,
    STATUS_DIRECTORY_NOT_EMPTY, STATUS_DISK_FULL, STATUS_FILE_DELETED, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_FILE_LOCK_CONFLICT, STATUS_IO_REPARSE_TAG_NOT_HANDLED, STATUS_MEDIA_WRITE_PROTECTED,
    STATUS_NO_SUCH_FILE, STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_PRIVILEGE_NOT_HELD, STATUS_QUOTA_EXCEEDED, STATUS_REPARSE_POINT_ENCOUNTERED,
    STATUS_SHARING_VIOLATION, STATUS_STOPPED_ON_SYMLINK, STATUS_USER_MAPPED_FILE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_TRAVERSE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, SECURITY_IDENTIFICATION, SYNCHRONIZE,
};

use super::check::{Entry, Grant, How, Make, Name, Place};
use super::clerk::{Clerk, Disk, Opened, serve};
use super::listing::{Became, DIRECTORY, REPARSE_POINT, became, entries_in, info_of, kind_of};
use super::mark::{MARK, warns};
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

/// Where the mark of a downloaded file is, relative to the file.
const STREAM: &str = ":Zone.Identifier";
/// The most that is read of one that is there. Two addresses of 2,083 characters, the longest that
/// Windows itself takes, fit many times over.
const MAX_MARK: u64 = 16 * 1024;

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
            serve(
                Clerk::new(Folders::new(roots), grants, over),
                &asked,
                &reply,
            );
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
        Some(facts) if facts.attributes & DIRECTORY != 0 => Ok(handle),
        _ => Err(FolderProblem::NotAFolder),
    }
}

/// A folder of the session.
struct Root {
    handle: OwnedHandle,
    read_only: bool,
}

/// Which file of which disk.
type Id = (u32, u64);

/// How many numbers of files are kept in [`Folders::plain`]. A session has far fewer files at a time;
/// the rest is for those that were removed while the worker had them.
const MAX_NUMBERS: usize = 1024;

/// The folders of a session.
struct Folders {
    roots: Vec<Root>,
    /// The ordinary files the worker has to write, once for each opening, and those it had that were
    /// removed meanwhile: such a file can have another name (a hard link) under which it lives on.
    plain: Vec<Id>,
    /// One of them turned into a deduplicated one, or may have. None is opened any more in this session.
    no_deduplicated: bool,
}

/// A file a worker has or had.
struct Kept {
    /// The same opening of the file as the worker's: nothing but [`worker_still_has_it`] and
    /// [`files::reopen`] is asked of it, as any other call would wait for the worker's own.
    handle: OwnedHandle,
    /// Which it is, if it was an ordinary file and may be written.
    plain: Option<Id>,
}

/// A listing under way.
struct Listing {
    folder: OwnedHandle,
    read_only: bool,
}

impl Folders {
    fn new(roots: Vec<Root>) -> Self {
        Self {
            roots,
            plain: Vec::new(),
            no_deduplicated: false,
        }
    }

    /// Whether what is opened may be used, by what it is now and what the worker had of it.
    fn is_trusted(&mut self, facts: &Facts) -> bool {
        if facts.attributes & REPARSE_POINT == 0 || became(facts.tag) != Became::Distrusted {
            return true;
        }
        self.no_deduplicated |= self.plain.contains(&facts.id);
        !self.no_deduplicated
    }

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

/// Opens a folder again, for use: a cloud's folder is listed with what is not on this disk yet.
fn again(folder: BorrowedHandle<'_>, access: u32) -> Result<OwnedHandle, FolderProblem> {
    files::open_at(folder, "", access, FILE_OPEN, FILE_DIRECTORY_FILE)
        .map(|(handle, _)| handle)
        .map_err(problem)
}

/// What an entry is.
fn kind(facts: &Facts) -> EntryKind {
    kind_of(facts.attributes, facts.tag)
}

/// What was opened as the entry itself, and turned out to be allowed, as it is to be used: `None` if that
/// is the same. If its content is kept elsewhere it is a second opening of the same name, without
/// `FILE_OPEN_REPARSE_POINT`, so that the driver whose tag it is does its part. A link that took the
/// name meanwhile is still not followed (`OBJ_DONT_REPARSE`), and another file is noticed.
///
/// To be measured (`windows-folder`, W7): that the cloud's driver opens its files so although
/// `OBJ_DONT_REPARSE` is set, as `asya_connect_fs` expects it to.
fn for_use(
    parent: BorrowedHandle<'_>,
    name: &Name,
    access: u32,
    options: u32,
    // Borrowed, so it is open until this is over, and its number is nobody else's.
    _itself: BorrowedHandle<'_>,
    facts: &Facts,
) -> Result<Option<(OwnedHandle, Facts)>, FolderProblem> {
    if facts.attributes & (REPARSE_POINT | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) == 0 {
        return Ok(None);
    }
    let (used, _) =
        files::open_at(parent, name.as_str(), access, FILE_OPEN, options).map_err(problem)?;
    let now = self::facts(used.as_handle())?;
    if now.id != facts.id || kind(&now) != kind(facts) {
        return Err(FolderProblem::InUse);
    }
    Ok(Some((used, now)))
}

/// Opens the folder `name` in the open folder `parent`; never what stands for another one.
fn step(parent: BorrowedHandle<'_>, name: &Name) -> Result<OwnedHandle, FolderProblem> {
    let options = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
    let (folder, _) =
        files::open_at(parent, name.as_str(), PASS, FILE_OPEN, options).map_err(problem)?;
    let facts = facts(folder.as_handle())?;
    match kind(&facts) {
        EntryKind::Folder => {
            let options = FILE_DIRECTORY_FILE;
            let used = for_use(parent, name, PASS, options, folder.as_handle(), &facts)?;
            Ok(used.map_or(folder, |(used, _)| used))
        }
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

/// Opens an entry to rename or remove it: a file or a folder, and no link. One whose content is kept
/// elsewhere is opened as itself, so nothing is fetched for it.
fn entry_to_change(parent: BorrowedHandle<'_>, name: &Name) -> Result<OwnedHandle, FolderProblem> {
    let (handle, facts) = entry(parent, name, DELETE)?;
    match kind(&facts) {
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

/// Opens or makes a file for a worker, and says whether it was made. `is_trusted` is asked before what is
/// kept elsewhere is fetched.
fn open_file(
    parent: BorrowedHandle<'_>,
    name: &Name,
    how: How,
    is_trusted: impl FnOnce(&Facts) -> bool,
) -> Result<(OwnedHandle, Facts, bool), FolderProblem> {
    let access = if how.write { READ | WRITE } else { READ };
    let disposition = match how.make {
        Make::Never => FILE_OPEN,
        Make::IfMissing => FILE_OPEN_IF,
        Make::Always => FILE_CREATE,
    };
    // Nothing of a file that is there is changed by opening it.
    let options = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
    let (itself, is_new) =
        files::open_at(parent, name.as_str(), access, disposition, options).map_err(problem)?;
    let used = usable(parent, name, access, itself.as_handle(), is_trusted);
    let (used, facts) = or_take_back(itself.as_handle(), is_new, used)?;
    Ok((used.unwrap_or(itself), facts, is_new))
}

/// Whether `itself` is a file that may be used, and as what: `None` if as it was opened.
fn usable(
    parent: BorrowedHandle<'_>,
    name: &Name,
    access: u32,
    itself: BorrowedHandle<'_>,
    is_trusted: impl FnOnce(&Facts) -> bool,
) -> Result<(Option<OwnedHandle>, Facts), FolderProblem> {
    let facts = facts(itself)?;
    match kind(&facts) {
        EntryKind::File => {
            if !is_trusted(&facts) {
                return Err(FolderProblem::NotAllowed);
            }
            let options = FILE_NON_DIRECTORY_FILE;
            let used = for_use(parent, name, access, options, itself, &facts)?;
            Ok(match used {
                Some((used, facts)) => (Some(used), facts),
                None => (None, facts),
            })
        }
        EntryKind::Folder => Err(FolderProblem::IsAFolder),
        EntryKind::Link | EntryKind::Other => Err(FolderProblem::NotAllowed),
    }
}

/// Passes `result` on. If it is an error and the file was made for it, the file goes again: nobody gets
/// it, and the next try would find it there.
fn or_take_back<T>(
    file: BorrowedHandle<'_>,
    is_new: bool,
    result: Result<T, FolderProblem>,
) -> Result<T, FolderProblem> {
    if is_new && result.is_err() {
        take_back(file);
    }
    result
}

/// Marks a file that a worker may write or that was made for it, and makes the handle it gets.
fn hand_out(
    file: BorrowedHandle<'_>,
    write: bool,
    is_new: bool,
) -> Result<OwnedHandle, FolderProblem> {
    if write || is_new {
        mark(file)?;
    }
    // The same rights, and not inherited either.
    let handed = file.try_clone_to_owned().map_err(|error| of_io(&error))?;
    // What leaves this process is asked once more what it allows.
    let allowed = if write { READ | WRITE } else { READ };
    let rights = files::object(handed.as_handle()).map_err(problem)?.rights;
    if rights & !allowed != 0 {
        return Err(FolderProblem::Other);
    }
    Ok(handed)
}

impl Disk for Folders {
    type File = Kept;
    type Listing = Listing;

    fn open(&mut self, file: &Entry, how: How) -> Result<Opened<Kept>, FolderProblem> {
        let parent = self.enter(&file.parent)?;
        let (handle, facts, is_new) = open_file(parent.as_handle(), &file.name, how, |facts| {
            self.is_trusted(facts)
        })?;
        let handed = hand_out(handle.as_handle(), how.write, is_new);
        let handed = or_take_back(handle.as_handle(), is_new, handed)?;
        let plain = (how.write && facts.attributes & REPARSE_POINT == 0).then_some(facts.id);
        self.plain.extend(plain);
        Ok(Opened {
            kept: Kept { handle, plain },
            handed,
        })
    }

    fn is_held(&self, file: &Kept) -> bool {
        worker_still_has_it(file.handle.as_handle())
    }

    fn let_go(&mut self, file: Kept) {
        let Some(id) = file.plain else {
            return;
        };
        // Before anything else is done with it: what it is now.
        let became = what_it_became(file.handle.as_handle());
        if became.is_err() && self.plain.len() <= MAX_NUMBERS && is_removed(file.handle.as_handle())
        {
            // Nearly always that is all there is to it, and its number stays in `plain`.
            tracing::debug!("a session's file was removed while it was in use");
            return;
        }
        if let Some(at) = self.plain.iter().position(|plain| *plain == id) {
            self.plain.swap_remove(at);
        }
        match became {
            Ok(None | Some(Became::Kept)) => {}
            Ok(Some(Became::Distrusted)) => {
                self.no_deduplicated = true;
                tracing::warn!("a session's file turned into a deduplicated one: none is read now");
            }
            Ok(Some(Became::Removed)) => {
                tracing::warn!("a session made a file stand for something else: taken back");
            }
            Ok(Some(Became::LeftAlone)) => {
                tracing::warn!(
                    "a session's file turned into something that is not known here: left as it is"
                );
            }
            // It is still there, perhaps as a deduplicated one or as a name for another place. The second
            // is refused here as every such file; the first would not be.
            Err(error) => {
                self.no_deduplicated = true;
                tracing::warn!(
                    %error,
                    "a session's file could not be looked at again: no deduplicated one is read now"
                );
            }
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
        let info = |facts: Facts| {
            info_of(
                facts.attributes,
                facts.tag,
                facts.len,
                facts.modified,
                root.read_only,
            )
        };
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
                Ok((_, there)) => match kind(&there) {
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

/// Looks at a file that was an ordinary one when the worker got it to write, and makes it that again if
/// it is a name for another place by now. By a handle of its own, as another call on the worker's
/// opening can wait for
/// one of the worker's. `None` if it is still what it was. To be measured (`windows-folder`, W7): which
/// tags a worker can set through its handle at all.
fn what_it_became(file: BorrowedHandle<'_>) -> io::Result<Option<Became>> {
    let itself = files::reopen(file, LOOK)?;
    let Some(facts) = files::facts(itself.as_handle())? else {
        return Ok(None);
    };
    if facts.attributes & REPARSE_POINT == 0 {
        return Ok(None);
    }
    let became = became(facts.tag);
    if became == Became::Removed {
        let itself = files::reopen(file, LOOK | FILE_WRITE_ATTRIBUTES)?;
        files::remove_reparse_point(itself.as_handle())?;
    }
    Ok(Some(became))
}

/// Whether a file that cannot be opened again is one that was removed. Asked of `ntdll`, as Win32 says
/// "access denied" for that too (`RtlNtStatusToDosError`).
fn is_removed(file: BorrowedHandle<'_>) -> bool {
    matches!(
        files::open_at(file, "", LOOK, FILE_OPEN, FILE_OPEN_REPARSE_POINT),
        Err(NtStatus(STATUS_FILE_DELETED | STATUS_DELETE_PENDING))
    )
}

/// Removes a file that was just made and never handed over.
fn take_back(file: BorrowedHandle<'_>) {
    let removed = files::reopen(file, DELETE | LOOK)
        .map_err(|error| of_io(&error))
        .and_then(|file| files::remove(file.as_handle()).map_err(problem));
    if let Err(error) = removed {
        tracing::warn!(?error, "an empty file could not be removed again");
    }
}

/// Marks a file as downloaded, if its disk can keep that and it is not marked so yet. An error when the
/// disk says that it can, and
/// the mark is not there.
fn mark(file: BorrowedHandle<'_>) -> Result<(), FolderProblem> {
    let has_streams = files::has_streams(file);
    if matches!(has_streams, Ok(false)) {
        tracing::debug!("a file is not marked as downloaded: its disk cannot keep the mark");
        return Ok(());
    }
    if has_mark_that_warns(file) {
        return Ok(());
    }
    match (write_mark(file), has_streams) {
        (Ok(()), _) => Ok(()),
        // Without the name, as everywhere.
        (Err(error), Ok(_)) => {
            tracing::warn!(?error, "a file could not be marked as downloaded");
            Err(error)
        }
        // A share that does not say is asked by trying, and this is its answer.
        (Err(error), Err(_)) => {
            tracing::debug!(?error, "a file is not marked as downloaded");
            Ok(())
        }
    }
}

/// Whether the file has a mark already that is to stay. One that cannot be read is replaced.
fn has_mark_that_warns(file: BorrowedHandle<'_>) -> bool {
    let options = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
    let access = FILE_READ_DATA | SYNCHRONIZE;
    let Ok((stream, _)) = files::open_at(file, STREAM, access, FILE_OPEN, options) else {
        return false;
    };
    let mut mark = Vec::new();
    let read = File::from(stream).take(MAX_MARK).read_to_end(&mut mark);
    read.is_ok() && warns(&mark)
}

/// Writes the stream `Zone.Identifier` of an open file. Relative to the file itself, so it goes to this
/// one whatever has its name by now, and to the file itself if it stands for something else by now. To
/// be measured (`windows-folder`, W7): that NTFS and a share take a stream's name relative to a file's
/// handle.
fn write_mark(file: BorrowedHandle<'_>) -> Result<(), FolderProblem> {
    let (stream, _) = files::open_at(
        file,
        STREAM,
        FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
        FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
    )
    .map_err(problem)?;
    // So that a file which is only opened keeps its time. A disk that does not do this still gets the
    // mark.
    if let Err(error) = files::keep_times(stream.as_handle()) {
        tracing::debug!(%error, "a file's time changes with its mark");
    }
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
        Some(ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL) => FolderProblem::Full,
        _ => FolderProblem::Other,
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod tests;
