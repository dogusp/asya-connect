//! Where a path the user chose leads, files read by their path, and programs.

use std::path::{Path, PathBuf};

use crate::entry::EntryKind;
use crate::error::FsError;
use crate::file::{Doing, entry_of, from_io, open_file, read_to_end};
use crate::name::FileName;
use crate::retry::retry;
use crate::rights::{self, Role};

/// Where a file is, or will be: a folder without any link in its path, and a name in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The folder.
    pub folder: PathBuf,
    /// The name in it.
    pub name: FileName,
    /// The name is a link that leads nowhere. Then `folder` and `name` are the link's own.
    pub dangling: bool,
}

/// Finds where a file named by the user really is, following the links in its path and at its end.
/// For a file kept elsewhere by choice (`~/.ssh/known_hosts` in a folder of dotfiles): it is then
/// replaced there, and the link stays.
///
/// The file need not exist; its folder must, unless it is to be made, and then is given as it was
/// asked for. What is found can be changed by others afterwards: open the folder with
/// [`crate::Folder::open`], which checks that nobody else can.
pub fn place_of(path: &Path) -> Result<Place, FsError> {
    let path = std::path::absolute(path).map_err(from_io)?;
    match path.canonicalize().map_err(from_io) {
        Ok(target) => return split(&target, false),
        Err(FsError::NotFound) => {}
        Err(error) => return Err(error),
    }
    // Nothing there: no such name, no such folder, or a link that leads nowhere.
    let dangling = match path.symlink_metadata().map_err(from_io) {
        Ok(_) => true,
        Err(FsError::NotFound) => false,
        Err(error) => return Err(error),
    };
    let mut place = split(&path, dangling)?;
    match place.folder.canonicalize().map_err(from_io) {
        Ok(folder) => place.folder = folder,
        Err(FsError::NotFound) => {}
        Err(error) => return Err(error),
    }
    Ok(place)
}

fn split(path: &Path, dangling: bool) -> Result<Place, FsError> {
    match (path.parent(), path.file_name()) {
        (Some(folder), Some(name)) => Ok(Place {
            folder: folder.to_path_buf(),
            name: FileName::new(name)?,
            dangling,
        }),
        _ => Err(FsError::invalid("the path names no file")),
    }
}

/// Reads a file by its path, **through any links**: for files of the system and of other programs,
/// where a link is their owner's choice. `None` when there is none. Anything but an ordinary file is
/// refused, and never waited for.
pub fn read_file(path: &Path, max: u64) -> Result<Option<Vec<u8>>, FsError> {
    retry(Doing::Reading, || {
        let Some(file) = open_file(path)? else {
            return Ok(None);
        };
        let found = entry_of(&file)?;
        if found.kind != EntryKind::File {
            return Err(FsError::NotAFile);
        }
        read_to_end(&file, found.signature.len, max).map(Some)
    })
}

/// Checks a program before it is started: it, and every folder above it, belongs to the user or to
/// those who administer the computer; nobody else can change it, put anything beside it, or put
/// another in its place. In the folders further up others may add what is their own (`C:\`, `/tmp`).
/// Returns its path without links, which is the one to start.
///
/// On a disk that does not keep rights (FAT), or whose rights are a server's, this says what the
/// system shows for it; on Windows a disk without access lists is refused
/// ([`UnsafeWhy::NoAccessList`](crate::UnsafeWhy::NoAccessList)).
pub fn check_program(path: &Path) -> Result<PathBuf, FsError> {
    let path = path.canonicalize().map_err(from_io)?;
    let file = open_file(&path)?.ok_or(FsError::NotFound)?;
    if entry_of(&file)?.kind != EntryKind::File {
        return Err(FsError::NotAFile);
    }
    for (up, part) in path.ancestors().enumerate() {
        // The program and its own folder, where Windows looks for libraries too, are nobody else's
        // to put anything in. Further up it matters only who could rename or remove the way down:
        // `C:\` lets every user make folders.
        let role = if up < 2 { Role::Program } else { Role::Above };
        rights::check_path(part, role)?;
    }
    Ok(path)
}
