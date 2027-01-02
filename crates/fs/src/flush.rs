//! Getting what was written from the system's memory onto the disk.
//!
//! `file(&File)` and `folder(&Dir)`; one file per system.

#[cfg_attr(target_os = "linux", path = "flush/linux.rs")]
#[cfg_attr(target_os = "macos", path = "flush/macos.rs")]
#[cfg_attr(windows, path = "flush/windows.rs")]
mod sys;

pub(crate) use sys::{file, folder};

/// What became of the wish to have a folder's names on the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Synced {
    /// They are on the disk, as far as the system can tell.
    Done,
    /// The system, or this disk, has no way to ask for it. The change is made and everybody sees
    /// it; a power cut in the next seconds may bring the old file back, whole. Always so on Windows
    /// (NTFS writes its names to a journal, in order and soon), and on Linux and macOS for some
    /// network file systems.
    NotOffered,
    /// It was asked for and failed. Like [`Synced::NotOffered`], and something is wrong with the
    /// disk.
    Failed,
}
