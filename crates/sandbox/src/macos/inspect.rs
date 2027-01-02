//! What the system says about a worker, asked from outside
//! ([`Worker::inspect`](crate::Worker::inspect)).

use std::ffi::CStr;
use std::io;

use rustix::io::Errno;
use rustix::process::Pid;

use super::raw;
use crate::InspectError;

/// A file outside every folder a session can have: [`lock`](crate::lock) refuses one around it.
const OUTSIDE: &CStr = c"/private/etc/passwd";

/// Asks whether `pid` is under a profile, and whether that refuses connections and files.
///
/// **Rests on M1**: what `sandbox_check` answers for a worker with and without the lock. The same
/// question about a file without a path is asked only of a worker that has no folder: what it
/// means for one that may read somewhere is not known.
pub(crate) fn m1_inspect(pid: Pid, has_folders: bool) -> Result<(), InspectError> {
    let ask = |what, operation, path| judge(what, raw::sandbox_check(pid, operation, path));
    ask("it has no sandbox", None, None)?;
    ask("it may connect", Some(c"network-outbound"), None)?;
    ask("it may read files", Some(c"file-read-data"), Some(OUTSIDE))?;
    if !has_folders {
        ask("it may read some files", Some(c"file-read-data"), None)?;
    }
    Ok(())
}

/// `Ok(true)` is a refusal. Everything else, an unclear answer too, speaks against the worker.
fn judge(what: &'static str, refused: io::Result<bool>) -> Result<(), InspectError> {
    match refused {
        Ok(true) => Ok(()),
        Ok(false) => Err(InspectError::NotLocked { what }),
        Err(error) if error.raw_os_error() == Some(Errno::SRCH.raw_os_error()) => {
            Err(InspectError::Ended)
        }
        Err(source) => Err(InspectError::NoAnswer { what, source }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clear_refusal_passes() {
        assert!(judge("x", Ok(true)).is_ok());
        assert!(matches!(
            judge("x", Ok(false)),
            Err(InspectError::NotLocked { what: "x" })
        ));
        assert!(matches!(
            judge("x", Err(Errno::SRCH.into())),
            Err(InspectError::Ended)
        ));
        assert!(matches!(
            judge("x", Err(Errno::INVAL.into())),
            Err(InspectError::NoAnswer { what: "x", .. })
        ));
    }

    /// This test process is not locked in, and the system must say so.
    #[test]
    fn an_unlocked_process_is_found_out() {
        assert!(matches!(
            m1_inspect(rustix::process::getpid(), false),
            Err(InspectError::NotLocked {
                what: "it has no sandbox"
            })
        ));
    }
}
