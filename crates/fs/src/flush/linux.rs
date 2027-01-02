//! `fsync` of the file, then of the folder that names it.

use std::fs::File;

use rustix::fs::fsync;
use rustix::io::{Errno, retry_on_intr};

use super::Synced;
use crate::error::FsError;
use crate::file::{Dir, from_io};

/// The contents of a file are on the disk when this returns.
pub(crate) fn file(file: &File) -> Result<(), FsError> {
    file.sync_all().map_err(from_io)
}

/// The names in a folder are on the disk when this returns [`Synced::Done`].
pub(crate) fn folder(dir: &Dir) -> Result<Synced, FsError> {
    match retry_on_intr(|| fsync(dir.fd())) {
        Ok(()) => Ok(Synced::Done),
        // Some FUSE file systems and older CIFS cannot sync a folder, and a read-only one has
        // nothing to.
        Err(errno) if [Errno::INVAL, Errno::NOTSUP, Errno::NOSYS, Errno::ROFS].contains(&errno) => {
            Ok(Synced::NotOffered)
        }
        Err(errno) => Err(from_io(errno.into())),
    }
}
