//! Linux and macOS: both have the same opening of the file, and nobody waits for the other.

use std::fs::File;
use std::io;

use asya_connect_ipc::OwnedRaw;

use super::FileNow;

pub(super) fn workers(file: &File) -> io::Result<OwnedRaw> {
    Ok(file.try_clone()?.into())
}

/// It may, and then it can go on changing the content, as its server could have before. Nobody is asked
/// to wait for something that the system cannot tell.
pub(super) fn worker_has(_file: &File) -> bool {
    false
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "the same function can fail on Windows"
)]
pub(super) fn as_it_is(_file: &File) -> io::Result<FileNow> {
    Ok(FileNow::Ordinary)
}

pub(super) fn size(file: &File) -> io::Result<u64> {
    Ok(file.metadata()?.len())
}
