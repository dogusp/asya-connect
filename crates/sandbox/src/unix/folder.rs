//! Folders handed to a worker as descriptors: the same on Linux and macOS, which each include this
//! file. What differs, `real_path` and `NO_LINKS`, comes from the system's `lock`.

use std::io;
use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::FdFlags;

use super::lock::{NO_LINKS, real_path};
use crate::{DirAccess, FIRST_FOLDER_NUMBER, GrantedFolder, MAX_FOLDERS};

/// How a folder is opened: for reading its names, and never anything that is not a folder.
const FOLDER: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// See [`GrantedFolder::open`]. The path is first resolved by the system, then opened again
/// without following a link, and has to be the same folder: so `path` has no link in it, and leads
/// to what was opened.
pub(crate) fn open_folder(path: &Path, access: DirAccess) -> io::Result<GrantedFolder> {
    let first = rustix::fs::open(path, FOLDER, Mode::empty())?;
    let real = real_path(&first)?;
    let handle = open_real(&real)?;
    if !same_file(&first, &handle)? {
        return Err(io::Error::other("the folder was moved while it was opened"));
    }
    Ok(GrantedFolder {
        handle,
        path: real,
        access,
    })
}

/// Opens a path that must not hold a link.
pub(super) fn open_real(path: &Path) -> io::Result<OwnedFd> {
    Ok(rustix::fs::open(
        path,
        FOLDER.union(NO_LINKS),
        Mode::empty(),
    )?)
}

/// Whether two descriptors are the same file.
pub(super) fn same_file(one: &OwnedFd, other: &OwnedFd) -> io::Result<bool> {
    let (one, other) = (rustix::fs::fstat(one)?, rustix::fs::fstat(other)?);
    Ok(one.st_dev == other.st_dev && one.st_ino == other.st_ino)
}

/// The folders already taken, one bit each.
static TAKEN: AtomicU32 = AtomicU32::new(0);
// One bit per folder.
const _: () = assert!(MAX_FOLDERS <= u32::BITS as usize);

/// See [`GrantedFolder::received`].
pub(crate) fn received_folder(index: usize, access: DirAccess) -> io::Result<GrantedFolder> {
    let invalid = |what: &'static str| io::Error::new(io::ErrorKind::InvalidInput, what);
    let number = i32::try_from(index)
        .ok()
        .filter(|_| index < MAX_FOLDERS)
        .and_then(|index| FIRST_FOLDER_NUMBER.checked_add(index))
        .ok_or_else(|| invalid("a worker has no folder with this number"))?;
    let bit = 1 << index;
    if TAKEN.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
        return Err(invalid("this folder was already taken"));
    }
    let handle = take(number)?;
    let path = real_path(&handle)?;
    Ok(GrantedFolder {
        handle,
        path,
        access,
    })
}

/// Takes a descriptor this process was started with. What it was given has no close-on-exec flag,
/// while everything Rust opens has one: so a number that was not given, and that something else in
/// this process uses, is refused.
fn take(number: i32) -> io::Result<OwnedFd> {
    // SAFETY: borrowed for two questions only. If nothing is open there, they fail with EBADF.
    let given = unsafe { BorrowedFd::borrow_raw(number) };
    if rustix::io::fcntl_getfd(given)?.contains(FdFlags::CLOEXEC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the process was not started with this folder",
        ));
    }
    if FileType::from_raw_mode(rustix::fs::fstat(given)?.st_mode) != FileType::Directory {
        return Err(io::Error::from(io::ErrorKind::NotADirectory));
    }
    rustix::io::fcntl_setfd(given, FdFlags::CLOEXEC)?;
    // SAFETY: it is open, came from the process that started this one, and `received_folder` takes
    // each number once, so nobody else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(number) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_is_given_by_its_real_path() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        std::fs::create_dir(real.join("a \"quoted\" ğ name")).unwrap();
        std::os::unix::fs::symlink("a \"quoted\" ğ name", real.join("link")).unwrap();
        let folder = open_folder(&real.join("link"), DirAccess::ReadOnly).unwrap();
        assert_eq!(folder.path, real.join("a \"quoted\" ğ name"));
        assert!(
            rustix::io::fcntl_getfd(&folder.handle)
                .unwrap()
                .contains(FdFlags::CLOEXEC)
        );
    }

    #[test]
    fn only_a_folder_can_be_given() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(open_folder(&file, DirAccess::ReadOnly).is_err());
        assert!(open_folder(&dir.path().join("missing"), DirAccess::ReadOnly).is_err());
    }

    #[test]
    fn a_folder_that_was_not_given_is_refused() {
        // Out of range, without touching any descriptor.
        assert!(received_folder(MAX_FOLDERS, DirAccess::ReadOnly).is_err());
        assert!(received_folder(usize::MAX, DirAccess::ReadOnly).is_err());
        // Nothing this test process opened itself is taken for a given one.
        let own = open_real(&std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let number = std::os::fd::AsRawFd::as_raw_fd(&own);
        assert!(take(number).is_err());
        assert!(rustix::fs::fstat(&own).is_ok(), "it must stay open");
    }
}
