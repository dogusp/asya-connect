//! Trying what the lock must refuse, before the worker says that it is locked in.
//!
//! Each must fail with the one error the lock refuses it with. Another error proves nothing (a
//! missing file), so it is an error here as well.

use std::fs::File;
use std::io;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_DYNAMIC_CODE_BLOCKED};

use super::error::Error;
use super::raw;

/// A file of the system that everybody can read, containers too, and that every Windows has.
fn open_system_file() -> io::Result<()> {
    File::open(raw::system_folder()?.join("ntdll.dll")).map(drop)
}

/// Before the start token is given up: the file must open, or that it does not afterwards would
/// prove nothing.
pub(crate) fn look_at_system_file() -> Result<(), Error> {
    open_system_file().map_err(|source| Error::OtherFailure {
        what: "opening a file of the system before the lock",
        source,
    })
}

/// Afterwards.
pub(crate) fn try_system_file() -> Result<(), Error> {
    refused(
        "opening a file of the system",
        open_system_file(),
        ERROR_ACCESS_DENIED,
    )
}

/// Executable memory is refused from the first instruction on, so there is nothing to see before.
/// The error is one that only the policy gives.
pub(crate) fn try_dynamic_code() -> Result<(), Error> {
    refused(
        "new executable memory",
        raw::make_executable_memory(),
        ERROR_DYNAMIC_CODE_BLOCKED,
    )
}

fn refused(what: &'static str, tried: io::Result<()>, code: u32) -> Result<(), Error> {
    match tried {
        Ok(()) => Err(Error::NotRefused(what)),
        Err(error) if error.raw_os_error() == Some(code.cast_signed()) => Ok(()),
        Err(source) => Err(Error::OtherFailure { what, source }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};

    #[test]
    fn only_the_locks_own_error_is_a_refusal() {
        let failed = |code: u32| Err(io::Error::from_raw_os_error(code.cast_signed()));
        assert!(refused("x", failed(ERROR_ACCESS_DENIED), ERROR_ACCESS_DENIED).is_ok());
        assert!(matches!(
            refused("x", Ok(()), ERROR_ACCESS_DENIED),
            Err(Error::NotRefused("x"))
        ));
        for other in [
            ERROR_FILE_NOT_FOUND,
            ERROR_PATH_NOT_FOUND,
            ERROR_DYNAMIC_CODE_BLOCKED,
        ] {
            assert!(matches!(
                refused("x", failed(other), ERROR_ACCESS_DENIED),
                Err(Error::OtherFailure { what: "x", .. })
            ));
        }
    }

    /// Without the lock the tries must be an error.
    #[test]
    fn without_a_lock_nothing_passes_for_one() {
        look_at_system_file().unwrap();
        assert!(matches!(try_system_file(), Err(Error::NotRefused(_))));
        assert!(matches!(try_dynamic_code(), Err(Error::NotRefused(_))));
    }
}
