//! `FlushFileBuffers` for files. There is no documented way to flush a folder.

use std::fs::File;

use super::Synced;
use crate::error::FsError;
use crate::file::{Dir, from_io};

/// The contents of a file are on the disk when this returns (`FlushFileBuffers`, which the
/// standard library's `sync_all` is).
pub(crate) fn file(file: &File) -> Result<(), FsError> {
    file.sync_all().map_err(from_io)
}

/// Nothing to ask for: see [`Synced::NotOffered`]. What can be done is done when a file is
/// replaced, where the renamed file itself is flushed once more.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the same signature as on the other systems"
)]
pub(crate) fn folder(_dir: &Dir) -> Result<Synced, FsError> {
    Ok(Synced::NotOffered)
}
