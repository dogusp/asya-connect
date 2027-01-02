//! Renaming by the handle of the file and the handle of the folder it goes to
//! (`FileRenameInformationEx`), so no path is looked up again and no link can come in between.

use std::os::windows::io::AsHandle;

use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_DATA,
};

use crate::entry::EntryKind;
use crate::error::FsError;
use crate::file::{Dir, entry_of_handle, from_status};
use crate::name::FileName;
use crate::raw::{self, Taken};

/// Renames `from` over whatever file is called `to`. A link there is replaced itself; a folder is
/// [`FsError::NotAFile`].
///
/// A file that others have open is replaced as well, if they share it for deletion. One that is marked
/// read-only is not.
pub(crate) fn replace(dir: &Dir, from: &FileName, to: &FileName) -> Result<(), FsError> {
    match rename(dir, from, dir, to, Taken::Replace) {
        // What Windows says of a folder in the way depends on the disk.
        Err(error @ (FsError::Denied(_) | FsError::AlreadyExists)) => match dir.look(to)? {
            Some(entry) if entry.kind == EntryKind::Folder => Err(FsError::NotAFile),
            _ => Err(error),
        },
        result => result,
    }
}

/// Renames without replacing, in one step on every disk.
pub(crate) fn rename_new(
    from_dir: &Dir,
    from: &FileName,
    to_dir: &Dir,
    to: &FileName,
) -> Result<(), FsError> {
    rename(from_dir, from, to_dir, to, Taken::Refuse)
}

fn rename(
    from_dir: &Dir,
    from: &FileName,
    to_dir: &Dir,
    to: &FileName,
    taken: Taken,
) -> Result<(), FsError> {
    let file = from_dir.entry(from, DELETE)?;
    let name = raw::wide(to.as_os_str());
    raw::rename(file.as_handle(), to_dir.handle(), &name, taken).map_err(from_status)?;
    if entry_of_handle(file.as_handle()).is_ok_and(|entry| entry.kind == EntryKind::File) {
        // The nearest there is to syncing the folder: flushing a file also writes the part of the
        // disk's journal that belongs to it. The rename is done and seen by everybody, and whether
        // this came to pass is not promised ([`crate::Synced::NotOffered`]), so a failure changes
        // nothing that could be reported.
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        if let Ok(file) = raw::reopen(file.as_handle(), FILE_WRITE_DATA, flags) {
            let _ = std::fs::File::from(file).sync_all();
        }
    }
    Ok(())
}
