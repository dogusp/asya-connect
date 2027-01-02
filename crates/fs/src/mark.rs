//! The mark of a file that came from somewhere else, by which the system warns before such a file is
//! opened or run.
//!
//! - **Windows** (`mark/windows.rs`): the stream `Zone.Identifier` beside the file's content, with the
//!   zone of the internet. SmartScreen and Office's protected view go by it.
//! - **macOS** (`mark/macos.rs`): the attribute `com.apple.quarantine`, by which Gatekeeper asks.
//! - **Linux** (`mark/linux.rs`): there is none that anything looks at.
//!
//! What a mark says is text, and that text is in files of its own (`mark/zone.rs`,
//! `mark/quarantine.rs`), so that it is tested on every system. Neither names the server.

use std::fs::File;

use crate::error::FsError;

#[cfg_attr(target_os = "linux", path = "mark/linux.rs")]
#[cfg_attr(target_os = "macos", path = "mark/macos.rs")]
#[cfg_attr(windows, path = "mark/windows.rs")]
mod sys;

#[cfg(any(target_os = "macos", test))]
mod quarantine;
#[cfg(any(windows, test))]
mod zone;

/// What came of [`mark_downloaded`]. None of these is a reason not to use the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Marked {
    /// The file has the mark now, or had one before that warns as much; that one stays, with what it
    /// says of where the file came from.
    Yes,
    /// Its disk cannot keep the mark (FAT, exFAT, many shares): worth a line in the log.
    NotKept,
    /// This system has no such mark (Linux).
    NotOffered,
}

/// Marks an open file as downloaded, before anything of a server's is written into it. The file must
/// have been opened to be written. Its content stays, and so does its time of change where the disk
/// allows that.
///
/// # Errors
///
/// The disk could keep the mark, and it is not there. Then the file must not be used: whoever
/// writes it could bring that about, by filling the disk.
pub fn mark_downloaded(file: &File) -> Result<Marked, FsError> {
    sys::mark(file)
}
