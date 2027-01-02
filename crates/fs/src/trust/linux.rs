//! Linux: a POSIX access list is covered by the mode, whose group bits are the most anybody in the
//! list can have (`acl(5)`, "mask"), also for a file made in a folder with a default list. So there
//! is nothing to add to what the mode says.
//!
//! It does count when a file is replaced: the group bits of a file with a list are not what its group
//! may do. The list goes along, as the bytes the kernel keeps (`system.posix_acl_access`).

#![allow(
    clippy::unnecessary_wraps,
    reason = "the same signatures as on macOS, where the system is asked"
)]

use std::os::fd::BorrowedFd;
use std::path::Path;

use rustix::fs::{XattrFlags, fgetxattr, fgetxattr_query, fremovexattr, fsetxattr};
use rustix::io::Errno;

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

pub(crate) fn clear_list_of_path(_path: &Path) -> Result<(), FsError> {
    Ok(())
}

/// The name the kernel gives the list of a file.
const LIST: &str = "system.posix_acl_access";

/// Gives a new file the list of the one it replaces, or none if that has none, whatever the folder
/// gave it. `false`: that could not be done, and the group bits of the old file must not be given to
/// the new one.
pub(crate) fn carry_list(old: BorrowedFd<'_>, new: BorrowedFd<'_>) -> Result<bool, FsError> {
    let carried = match (read_list(old), read_list(new)) {
        (Ok(Some(list)), _) => fsetxattr(new, LIST, &list, XattrFlags::empty()),
        (Ok(None), Ok(None)) => Ok(()),
        (Ok(None), Ok(Some(_))) => fremovexattr(new, LIST),
        (Err(errno), _) | (_, Err(errno)) => Err(errno),
    };
    Ok(carried.is_ok())
}

/// The list of a file, as the kernel gives it; `None` when it has none or its disk knows none.
fn read_list(fd: BorrowedFd<'_>) -> Result<Option<Vec<u8>>, Errno> {
    let mut list = match fgetxattr_query(fd, LIST) {
        Ok(size) => vec![0; size],
        Err(errno) if [Errno::NODATA, Errno::NOTSUP].contains(&errno) => return Ok(None),
        Err(errno) => return Err(errno),
    };
    let size = fgetxattr(fd, LIST, list.as_mut_slice())?;
    list.truncate(size);
    Ok(Some(list))
}
