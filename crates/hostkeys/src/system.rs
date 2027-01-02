//! The known hosts files of the whole computer (OpenSSH's `GlobalKnownHostsFile`): where they are,
//! and how far they can be believed. One file per system.

#[cfg_attr(unix, path = "system/unix.rs")]
#[cfg_attr(windows, path = "system/windows.rs")]
mod sys;

pub(crate) use sys::{files, read};
