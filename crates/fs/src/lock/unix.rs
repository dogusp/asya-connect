//! `flock`: it belongs to the open file, and the kernel lets it go when the last descriptor is
//! closed, however the program ends.
//!
//! On NFS Linux carries it as a POSIX lock on the whole file, which belongs to the process
//! (`flock(2)`, "NFS details"). That is why a process opens a lock file only once
//! ([`crate::Folder::lock`]).

use std::fs::File;

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;

use super::{Changed, Mode};
use crate::error::FsError;
use crate::file::from_io;

fn failed(errno: Errno) -> FsError {
    if [Errno::NOLCK, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS].contains(&errno) {
        FsError::NoLocks(errno.into())
    } else {
        from_io(errno.into())
    }
}

/// Takes the lock on a file that has none, if nobody else's is in the way.
pub(crate) fn take(file: &File, mode: Mode) -> Result<bool, FsError> {
    let operation = match mode {
        Mode::Shared => FlockOperation::NonBlockingLockShared,
        Mode::Exclusive => FlockOperation::NonBlockingLockExclusive,
    };
    loop {
        match flock(file, operation) {
            Ok(()) => return Ok(true),
            Err(Errno::WOULDBLOCK) => return Ok(false),
            Err(Errno::INTR) => {}
            Err(errno) => return Err(failed(errno)),
        }
    }
}

/// Takes the exclusive lock on a file that has none, waiting for as long as others have theirs.
pub(crate) fn wait(file: &File) -> Result<(), FsError> {
    loop {
        match flock(file, FlockOperation::LockExclusive) {
            Ok(()) => return Ok(()),
            Err(Errno::INTR) => {}
            Err(errno) => return Err(failed(errno)),
        }
    }
}

/// Makes the lock held into the other kind. Both kernels let the old one go before they try the
/// new one (`flock(2)`), so if the new one is not to be had, the old one is asked for again.
pub(crate) fn change(file: &File, to: Mode) -> Result<Changed, FsError> {
    if take(file, to)? {
        return Ok(Changed::Done);
    }
    match to {
        Mode::Exclusive if take(file, Mode::Shared)? => Ok(Changed::NotDone),
        _ => Ok(Changed::Lost),
    }
}

/// Lets the lock go.
pub(crate) fn release(file: &File) -> Result<(), FsError> {
    flock(file, FlockOperation::Unlock).map_err(failed)
}
