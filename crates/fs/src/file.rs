//! An open folder, and what can be done with one name in it. One file per system; the interface is
//! the same:
//!
//! - `Dir`: `open`, `sub`, `id`, `look`, `read`, `create`, `open_lock`, `make`, `each`, `unlink`,
//!   `unlink_folder`, `is_writable`;
//! - `entry_of` and `open_file` for a file by itself;
//! - `from_io`: the system's error in our words;
//! - `passes`: whether an error may be gone in a moment.

use std::fs::File;
use std::io::Read;

use crate::error::FsError;

#[cfg_attr(unix, path = "file/unix.rs")]
#[cfg_attr(windows, path = "file/windows.rs")]
mod sys;

pub(crate) use sys::{Dir, entry_of, from_io, open_file, passes};
#[cfg(windows)]
pub(crate) use sys::{entry_of_handle, from_status, open_to_look};

/// What is done with a link at the end of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Links {
    /// The user chose the path, and may have chosen a link.
    Followed,
    /// The path was resolved and checked before; a link there now was put there since.
    Refused,
}

/// What failed, to decide whether trying again can help.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Doing {
    /// Opening a file to read it.
    Reading,
    /// Making, renaming or removing one.
    Changing,
    /// Removing a folder that was just emptied. On Windows what was removed from it can still be
    /// there for a moment.
    RemovingEmptied,
}

/// Reads an open file to its end, at most `max` bytes. `len` is its size as the system gave it; a
/// file that grew since is noticed by reading one byte more than the limit. Room for all of it is
/// taken at once: a buffer that grows leaves copies behind that nobody wipes, and this may be a
/// key. The 32 bytes more keep `read_to_end` from trying the end with a buffer of its own.
pub(crate) fn read_to_end(file: &File, len: u64, max: u64) -> Result<Vec<u8>, FsError> {
    if len > max {
        return Err(FsError::TooLarge { max });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0).saturating_add(32));
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(from_io)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > max) {
        return Err(FsError::TooLarge { max });
    }
    Ok(bytes)
}
