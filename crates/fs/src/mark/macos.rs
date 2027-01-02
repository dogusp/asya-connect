//! macOS: `com.apple.quarantine`, as for what a browser saved.
//!
//! **To be measured (M1)**: what a disk without extended attributes says (exFAT, a share), where the
//! system keeps them in a second file, `._name`.

use std::fs::File;
use std::time::SystemTime;

use rustix::fs::{XattrFlags, fgetxattr, fsetxattr};
use rustix::io::Errno;

use super::{Marked, quarantine};
use crate::error::FsError;
use crate::file::from_io;

const NAME: &str = "com.apple.quarantine";

/// More than any mark has: three short numbers and a program's name.
const LONGEST: usize = 1024;

pub(super) fn mark(file: &File) -> Result<Marked, FsError> {
    let mut there = [0; LONGEST];
    // One that is not there, too long or not to be read is replaced.
    let asks = fgetxattr(file, NAME, &mut there)
        .is_ok_and(|length| there.get(..length).is_some_and(quarantine::asks));
    if asks {
        return Ok(Marked::Yes);
    }
    let mark = quarantine::mark(SystemTime::now());
    match fsetxattr(file, NAME, mark.as_bytes(), XattrFlags::empty()) {
        Ok(()) => Ok(Marked::Yes),
        Err(Errno::NOTSUP | Errno::OPNOTSUPP) => Ok(Marked::NotKept),
        Err(error) => Err(from_io(error.into())),
    }
}
