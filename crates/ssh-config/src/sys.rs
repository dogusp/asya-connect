//! What each system does in its own way: who the user is, where OpenSSH keeps its files, and how it
//! is told who could have written one. One file per kind of system.

use std::path::PathBuf;

use crate::paths::Paths;

#[cfg_attr(unix, path = "sys/unix.rs")]
#[cfg_attr(windows, path = "sys/windows.rs")]
mod here;

pub(crate) use here::*;

/// This computer and its user, as the `ssh` of the system takes them.
#[derive(Debug)]
pub(crate) struct Computer {
    /// The user's name.
    pub(crate) user: String,
    /// `%i`.
    pub(crate) uid: u32,
    /// The home folder: a full path that is text.
    pub(crate) home: PathBuf,
    /// The computer's name.
    pub(crate) host_name: String,
    /// Whether `~` in an `Include` follows `$HOME`.
    pub(crate) follows_home: bool,
    /// How paths are written here.
    pub(crate) paths: Paths,
}
