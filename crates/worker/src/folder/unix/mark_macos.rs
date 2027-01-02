//! macOS: a file that a session makes or may write gets the mark of a download, so that the system asks
//! the user before it is opened or run (Gatekeeper), as for what a browser saved.
//!
//! The worker sets it, as the worker opens the files here (docs/PORT.md 5.1) and the main process does not
//! hear of them. So it protects from a server that sends something harmful through an honest worker, and
//! not from a worker that was taken over: that one can leave the mark out, or take it off again.
//!
//! **To be measured (M1)**: that the mark can be set from inside the lock, that macOS then asks, and what
//! a disk without extended attributes says (exFAT, a share), where the system keeps them in a second
//! file, `._name`.

use std::os::fd::OwnedFd;
use std::time::SystemTime;

use asya_connect_ipc::FolderProblem;
use rustix::fs::{XattrFlags, fgetxattr, fsetxattr};
use rustix::io::Errno;

use super::quarantine;

pub(super) const NAME: &str = "com.apple.quarantine";

/// More than any mark has: three short numbers and a program's name.
const LONGEST: usize = 1024;

/// Marks an open file, before anything is written into it. A mark that is there and does the same stays,
/// with what it says of where the file came from.
///
/// On a disk that cannot keep it the file is used as any other, without the mark.
///
/// # Errors
///
/// The disk could keep it, and it is not there: the file must not be used then.
pub(super) fn mark(file: &OwnedFd) -> Result<(), FolderProblem> {
    let mut there = [0; LONGEST];
    // One that is not there, too long or not to be read is replaced.
    let asks = fgetxattr(file, NAME, &mut there)
        .is_ok_and(|length| there.get(..length).is_some_and(quarantine::asks));
    if asks {
        return Ok(());
    }
    let mark = quarantine::mark(SystemTime::now());
    match fsetxattr(file, NAME, mark.as_bytes(), XattrFlags::empty()) {
        Ok(()) | Err(Errno::NOTSUP | Errno::OPNOTSUPP) => Ok(()),
        Err(error) => Err(super::problem(error)),
    }
}
