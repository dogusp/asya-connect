//! macOS: a file can have an access list that is asked before the mode, so a file of mode 0600 may
//! still be open to others; and a folder can give its list to what is made in it (`chmod(1)`, "ACL
//! MANIPULATION OPTIONS").

use std::os::fd::BorrowedFd;
use std::path::Path;

use super::Given;
use crate::error::FsError;
use crate::file::from_io;
use crate::raw::{self, AclEntry};

/// `wheel` and `admin`: who is in them can become root. `/Applications` belongs to `admin` and is
/// writable by it.
pub(crate) fn group_administers(group: u32) -> bool {
    matches!(group, 0 | 80)
}

/// What the access list of an open file or folder gives to others.
pub(crate) fn list_of(fd: BorrowedFd<'_>) -> Result<Given, FsError> {
    given(&raw::acl_of(fd).map_err(from_io)?)
}

/// What the access list of the file or folder at a path gives to others.
pub(crate) fn list_of_path(path: &Path) -> Result<Given, FsError> {
    given(&raw::acl_of_path(path).map_err(from_io)?)
}

/// Takes the access list off.
pub(crate) fn clear_list(fd: BorrowedFd<'_>) -> Result<(), FsError> {
    // Most folders have none, and a disk without access lists refuses to be told so.
    if raw::acl_of(fd).map_err(from_io)?.is_empty() {
        return Ok(());
    }
    raw::remove_acl(fd).map_err(from_io)
}

/// Takes the access list off a file that must not be opened.
pub(crate) fn clear_list_of_path(path: &Path) -> Result<(), FsError> {
    raw::remove_acl_of_path(path).map_err(from_io)
}

/// Gives a new file the list of the one it replaces, in place of what it got from the folder. Always
/// `true`: if it cannot be done that is an error, as an entry that forbids something would be lost.
/// It names people and groups by themselves and says nothing of the file's own group, so it goes
/// along whatever group that is.
///
/// Whatever the list forbids, the owner can still change the mode and the list: XNU grants them
/// `KAUTH_VNODE_WRITE_SECURITY` before it reads the list (`vfs_subr.c`, `vnode_authorize_simple`).
pub(crate) fn carry_list(
    old: BorrowedFd<'_>,
    new: BorrowedFd<'_>,
    _same_group: bool,
) -> Result<bool, FsError> {
    if raw::acl_of(old).map_err(from_io)?.is_empty() {
        clear_list(new)?;
    } else {
        raw::copy_acl(old, new).map_err(from_io)?;
    }
    Ok(true)
}

/// Whether the list of a file can keep even its owner from removing it: an entry that denies "delete"
/// counts before what the folder allows (`vfs_subr.c`, `vnode_authorize_delete`). A list that cannot
/// be read may.
pub(crate) fn may_hold(file: BorrowedFd<'_>) -> bool {
    !raw::acl_of(file).is_ok_and(|list| list.is_empty())
}

/// Takes the list off a file that [`may_hold`], without reading it first.
pub(crate) fn let_go(file: BorrowedFd<'_>) -> Result<(), FsError> {
    raw::remove_acl(file).map_err(from_io)
}

fn given(list: &[AclEntry]) -> Result<Given, FsError> {
    if !list.iter().any(|entry| entry.allows) {
        // The usual case: no list, or "everyone may not delete this", which every home folder has.
        return Ok(Given::default());
    }
    let me = raw::my_uuid().map_err(from_io)?;
    Ok(judge(list, me))
}

/// A list that lets a group in counts as letting others in, also if the user is its only member.
fn judge(list: &[AclEntry], me: [u8; 16]) -> Given {
    let rights = list
        .iter()
        .filter(|entry| entry.allows && entry.who != me)
        .fold(0, |rights, entry| rights | entry.rights);
    Given {
        anything: rights != 0,
        writing: rights & WRITING != 0,
    }
}

/// `KAUTH_VNODE_WRITE_RIGHTS` of XNU's `sys/kauth.h` (write or add a file, delete, append or add a
/// folder, delete a child, write attributes, extended attributes, the list itself, the owner) and
/// the generic "all" and "write" of an entry (`KAUTH_ACE_GENERIC_ALL`, `KAUTH_ACE_GENERIC_WRITE`).
const WRITING: u64 = (1 << 2)
    | (1 << 4)
    | (1 << 5)
    | (1 << 6)
    | (1 << 8)
    | (1 << 10)
    | (1 << 12)
    | (1 << 13)
    | (1 << 21)
    | (1 << 23);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_others_are_allowed_counts() {
        let me = [1; 16];
        let entry = |allows, who, rights| AclEntry {
            allows,
            who: [who; 16],
            rights,
        };
        assert_eq!(judge(&[entry(true, 1, u64::MAX)], me), Given::default());
        assert_eq!(judge(&[entry(false, 2, u64::MAX)], me), Given::default());
        assert_eq!(
            judge(&[entry(true, 2, 1 << 1)], me),
            Given {
                anything: true,
                writing: false
            }
        );
        for right in [2, 4, 5, 6, 8, 10, 12, 13] {
            assert!(judge(&[entry(true, 2, 1 << right)], me).writing, "{right}");
        }
    }
}
