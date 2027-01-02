//! `LockFileEx` on one byte far behind the end of the file.
//!
//! A lock on Windows keeps everybody, other handles of the same program included, from reading or
//! writing the bytes it covers. So it covers a byte nobody reads; a region behind the end of a
//! file may be locked (Microsoft, `LockFileEx`, "Remarks"). Windows lets go of it when the handle is
//! closed, however the program ends, though "the time it takes … depends upon available system
//! resources".

use std::fs::File;
use std::os::windows::io::AsHandle;

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_IO_PENDING, ERROR_LOCK_VIOLATION, ERROR_NOT_SUPPORTED,
};

use super::{Changed, Mode};
use crate::error::FsError;
use crate::file::from_io;
use crate::raw::{self, code_of};

fn failed(error: std::io::Error) -> FsError {
    match code_of(&error) {
        Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => FsError::NoLocks(error),
        _ => from_io(error),
    }
}

/// Takes the lock on a file that has none, if nobody else's is in the way.
pub(crate) fn take(file: &File, mode: Mode) -> Result<bool, FsError> {
    match raw::lock(file.as_handle(), mode == Mode::Exclusive, false) {
        Ok(()) => Ok(true),
        Err(error)
            if matches!(
                code_of(&error),
                Some(ERROR_LOCK_VIOLATION | ERROR_IO_PENDING)
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(failed(error)),
    }
}

/// Takes the exclusive lock on a file that has none, waiting for as long as others have theirs.
/// The file was opened without overlapped I/O, so the call itself waits.
pub(crate) fn wait(file: &File) -> Result<(), FsError> {
    raw::lock(file.as_handle(), true, true).map_err(failed)
}

/// Makes the lock held into the other kind.
pub(crate) fn change(file: &File, to: Mode) -> Result<Changed, FsError> {
    match to {
        // A shared lock may lie over an exclusive one of the same handle, and the first unlock
        // then takes the exclusive one away (Microsoft, `LockFileEx`): nobody gets in between.
        Mode::Shared => {
            if take(file, Mode::Shared)? {
                raw::unlock(file.as_handle()).map_err(failed)?;
                Ok(Changed::Done)
            } else {
                release(file)?;
                Ok(Changed::Lost)
            }
        }
        // The other way round Windows refuses, so the shared lock is let go first.
        Mode::Exclusive => {
            release(file)?;
            if take(file, Mode::Exclusive)? {
                Ok(Changed::Done)
            } else if take(file, Mode::Shared)? {
                Ok(Changed::NotDone)
            } else {
                Ok(Changed::Lost)
            }
        }
    }
}

/// Lets the lock go.
pub(crate) fn release(file: &File) -> Result<(), FsError> {
    raw::unlock(file.as_handle()).map_err(failed)
}
