//! `F_FULLFSYNC`: `fsync` on macOS only hands the data to the drive, which may keep it in memory of
//! its own and write it in another order (`fsync(2)`, "Note that while fsync()…").
//!
//! Not every file system has it (SMB, some FUSE ones). There `fsync` is what can be had, as SQLite
//! does it (`full_fsync` in `os_unix.c`); but only there, where SQLite does it after any error.

use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};

use rustix::fs::{fcntl_fullfsync, fsync};
use rustix::io::{Errno, retry_on_intr};

use super::Synced;
use crate::error::FsError;
use crate::file::{Dir, from_io};

/// The disk does not know `F_FULLFSYNC`, or its driver cannot do it.
const NOT_KNOWN: [Errno; 5] = [
    Errno::NOTSUP,
    Errno::OPNOTSUPP,
    Errno::INVAL,
    Errno::NOTTY,
    Errno::NODEV,
];

fn full(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    with_fallback(retry_on_intr(|| fcntl_fullfsync(fd)), || {
        retry_on_intr(|| fsync(fd))
    })
}

/// Goes on to `plain` only where `full` is not known. Any other error says that something was not
/// written, and may be said only once: a second call would succeed and hide it.
fn with_fallback(
    full: Result<(), Errno>,
    plain: impl FnOnce() -> Result<(), Errno>,
) -> Result<(), Errno> {
    match full {
        Err(errno) if NOT_KNOWN.contains(&errno) => plain(),
        result => result,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_error_is_not_hidden_by_a_second_try() {
        for errno in [
            Errno::IO,
            Errno::NOSPC,
            Errno::DQUOT,
            Errno::STALE,
            Errno::ROFS,
        ] {
            let result = with_fallback(Err(errno), || panic!("it was tried again"));
            assert_eq!(result, Err(errno));
        }
        assert_eq!(
            with_fallback(Ok(()), || panic!("it was tried again")),
            Ok(())
        );
        for errno in NOT_KNOWN {
            assert_eq!(with_fallback(Err(errno), || Ok(())), Ok(()));
            assert_eq!(with_fallback(Err(errno), || Err(Errno::IO)), Err(Errno::IO));
        }
    }
}
