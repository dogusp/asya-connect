//! Linux: a POSIX access list is covered by the mode, whose group bits are the most anybody in the
//! list can have (`acl(5)`, "mask"), also for a file made in a folder with a default list. So there
//! is nothing to add to what the mode says.

#![allow(
    clippy::unnecessary_wraps,
    reason = "the same signatures as on macOS, where the system is asked"
)]

use std::os::fd::BorrowedFd;
use std::path::Path;

use super::Given;
use crate::error::FsError;

/// No group is trusted: what a group is for is each distribution's own affair.
pub(crate) fn group_administers(_group: u32) -> bool {
    false
}

pub(crate) fn list_of(_fd: BorrowedFd<'_>) -> Result<Given, FsError> {
    Ok(Given::default())
}

pub(crate) fn list_of_path(_path: &Path) -> Result<Given, FsError> {
    Ok(Given::default())
}

pub(crate) fn clear_list(_fd: BorrowedFd<'_>) -> Result<(), FsError> {
    Ok(())
}
