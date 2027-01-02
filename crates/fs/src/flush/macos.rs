//! `F_FULLFSYNC`: `fsync` on macOS only hands the data to the drive, which may keep it in memory of
//! its own and write it in another order (`fsync(2)`, "Note that while fsync()…").
//!
//! Not every file system has it (SMB, some FUSE ones). There `fsync` is what can be had, as SQLite
//! does it (`full_fsync` in `os_unix.c`).

use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};

use rustix::fs::{fcntl_fullfsync, fsync};
use rustix::io::Errno;

use super::Synced;
use crate::error::FsError;
use crate::file::{Dir, from_io};

fn full(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    // Whatever the reason: a real fault of the disk shows in the `fsync` as well.
    fcntl_fullfsync(fd).or_else(|_| fsync(fd))
}

/// The contents of a file are on the disk when this returns; on a disk without `F_FULLFSYNC` they
/// are with the drive or the server.
pub(crate) fn file(file: &File) -> Result<(), FsError> {
    full(file.as_fd()).map_err(|errno| from_io(errno.into()))
}

/// The names in a folder are on the disk when this returns [`Synced::Done`].
pub(crate) fn folder(dir: &Dir) -> Result<Synced, FsError> {
    match full(dir.fd()) {
        Ok(()) => Ok(Synced::Done),
        Err(errno)
            if [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::ROFS].contains(&errno) =>
        {
            Ok(Synced::NotOffered)
        }
        Err(errno) => Err(from_io(errno.into())),
    }
}
