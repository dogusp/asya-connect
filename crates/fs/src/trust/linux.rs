//! Linux: a POSIX access list is covered by the mode, whose group bits are the most anybody in the
//! list can have (`acl(5)`, "mask"), also for a file made in a folder with a default list. So there
//! is nothing to add to what the mode says.
//!
//! It does count when a file is replaced: the group bits of a file with a list are not what its group
//! may do. The list goes along, as the bytes the kernel gives.
//!
//! There are two kinds. On NFS 4 the kernel refuses the POSIX one (`fs/posix_acl.c`, `do_get_acl`:
//! only a disk with `SB_POSIXACL`, which `fs/nfs/super.c` sets for version 3), and the server's own is
//! `system.nfs4_acl` (`fs/nfs/nfs4proc.c`). There **every** file has one, as most servers make it up
//! from the mode; it cannot be removed, only replaced.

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
use crate::file::from_io;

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

/// The names the kernel gives the list of a file.
const POSIX: &str = "system.posix_acl_access";
const NFS4: &str = "system.nfs4_acl";

/// A list for NFS 4 with one entry (RFC 7530, 6.2.1, as XDR): `OWNER@` is allowed everything.
const OWNER_ONLY: [u8; 28] = [
    0, 0, 0, 1, // one entry
    0, 0, 0, 0, // it allows
    0, 0, 0, 0, // no flags
    0, 0x1F, 0x01, 0xFF, // `ACE4_GENERIC_*` and the rest: every right a file has
    0, 0, 0, 6, b'O', b'W', b'N', b'E', b'R', b'@', 0, 0,
];

/// Where a file's list is read and written; a test has one without such a disk.
trait Lists {
    fn get(&self, name: &str) -> Result<Vec<u8>, Errno>;
    fn set(&self, name: &str, list: &[u8]) -> Result<(), Errno>;
    fn remove(&self, name: &str) -> Result<(), Errno>;
}

impl Lists for BorrowedFd<'_> {
    fn get(&self, name: &str) -> Result<Vec<u8>, Errno> {
        let mut list = vec![0; fgetxattr_query(self, name)?];
        let size = fgetxattr(self, name, list.as_mut_slice())?;
        list.truncate(size);
        Ok(list)
    }

    fn set(&self, name: &str, list: &[u8]) -> Result<(), Errno> {
        fsetxattr(self, name, list, XattrFlags::empty())
    }

    fn remove(&self, name: &str) -> Result<(), Errno> {
        fremovexattr(self, name)
    }
}

/// Gives a new file the list of the one it replaces, or none if that has none, whatever the folder
/// gave it. A list also says what the file's group may do, so it does not go to another group.
///
/// `false`: the old file has a list that could not be given to the new one, or it is not known
/// whether it has. Then its permission bits say nothing about the group and the others.
pub(crate) fn carry_list(
    old: BorrowedFd<'_>,
    new: BorrowedFd<'_>,
    same_group: bool,
) -> Result<bool, FsError> {
    Ok(carry(&old, &new, same_group))
}

fn carry(old: &impl Lists, new: &impl Lists, same_group: bool) -> bool {
    let (Ok(old), Ok(now)) = (read_list(old), read_list(new)) else {
        return false;
    };
    match (old, now) {
        (None, None) => true,
        (None, Some((name, _))) => new.remove(name).is_ok(),
        (Some(_), _) if !same_group => false,
        // What the server gave the new one is usually the same, and setting it is a question more.
        (old, now) if old == now => true,
        (Some((name, list)), _) => new.set(name, &list).is_ok(),
    }
}

/// The list of a file with the name of its kind; `None` when it has none or its disk knows none.
fn read_list(file: &impl Lists) -> Result<Option<(&'static str, Vec<u8>)>, Errno> {
    for name in [POSIX, NFS4] {
        match file.get(name) {
            Ok(list) => return Ok(Some((name, list))),
            Err(Errno::NODATA) => return Ok(None),
            // Not this kind. `EOPNOTSUPP`, the same number.
            Err(Errno::NOTSUP) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(None)
}

/// Whether the list of a file can keep even its owner from removing it. A POSIX one cannot: that is
/// a matter of the folder.
pub(crate) fn may_hold(file: BorrowedFd<'_>) -> bool {
    matches!(read_list(&file), Ok(Some((NFS4, _))))
}

/// Gives a file that [`may_hold`] a list that keeps its owner from nothing.
pub(crate) fn let_go(file: BorrowedFd<'_>) -> Result<(), FsError> {
    file.set(NFS4, &OWNER_ONLY)
        .map_err(|errno| from_io(errno.into()))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;

    /// A file on a disk that knows the lists in `known`.
    struct Fake {
        known: &'static [&'static str],
        lists: RefCell<BTreeMap<String, Vec<u8>>>,
        /// What every question about it is answered with, if set.
        broken: Option<Errno>,
        read_only: bool,
    }

    impl Fake {
        fn new(known: &'static [&'static str], list: Option<(&str, &[u8])>) -> Self {
            Self {
                known,
                lists: RefCell::new(
                    list.iter()
                        .map(|(name, list)| ((*name).to_owned(), list.to_vec()))
                        .collect(),
                ),
                broken: None,
                read_only: false,
            }
        }

        fn has(&self, name: &str) -> Option<Vec<u8>> {
            self.lists.borrow().get(name).cloned()
        }

        fn knows(&self, name: &str) -> Result<(), Errno> {
            match self.broken {
                Some(errno) => Err(errno),
                None if self.known.contains(&name) => Ok(()),
                None => Err(Errno::NOTSUP),
            }
        }
    }

    impl Lists for Fake {
        fn get(&self, name: &str) -> Result<Vec<u8>, Errno> {
            self.knows(name)?;
            self.has(name).ok_or(Errno::NODATA)
        }

        fn set(&self, name: &str, list: &[u8]) -> Result<(), Errno> {
            self.knows(name)?;
            if self.read_only {
                return Err(Errno::PERM);
            }
            self.lists
                .borrow_mut()
                .insert(name.to_owned(), list.to_vec());
            Ok(())
        }

        fn remove(&self, name: &str) -> Result<(), Errno> {
            self.knows(name)?;
            if name == NFS4 {
                return Err(Errno::INVAL);
            }
            self.lists.borrow_mut().remove(name);
            Ok(())
        }
    }

    #[test]
    fn a_list_goes_along_whichever_kind_the_disk_has() {
        for kind in [&[POSIX], &[NFS4]] {
            let old = Fake::new(kind, Some((kind[0], b"old")));
            for given in [None, Some((kind[0], &b"from the folder"[..]))] {
                let new = Fake::new(kind, given);
                assert!(carry(&old, &new, true));
                assert_eq!(new.has(kind[0]).unwrap(), b"old");
            }
            // Not to another group, and not when it is refused.
            assert!(!carry(&old, &Fake::new(kind, None), false));
            let refusing = Fake {
                read_only: true,
                ..Fake::new(kind, None)
            };
            assert!(!carry(&old, &refusing, true));
        }
    }

    /// As on an NFS 4 server that makes the list up from the mode: nothing is set, so a server that
    /// takes none does not matter.
    #[test]
    fn the_same_list_is_not_set_again() {
        let old = Fake::new(&[NFS4], Some((NFS4, b"made up")));
        let new = Fake {
            read_only: true,
            ..Fake::new(&[NFS4], Some((NFS4, b"made up")))
        };
        assert!(carry(&old, &new, true));
    }

    #[test]
    fn a_file_without_a_list_gives_none() {
        for known in [&[][..], &[POSIX]] {
            for same_group in [true, false] {
                let (old, new) = (Fake::new(known, None), Fake::new(known, None));
                assert!(carry(&old, &new, same_group));
            }
        }
        let new = Fake::new(&[POSIX], Some((POSIX, b"from the folder")));
        assert!(carry(&Fake::new(&[POSIX], None), &new, true));
        assert_eq!(new.has(POSIX), None);
        // What cannot be taken off is not overlooked.
        let new = Fake::new(&[NFS4], Some((NFS4, b"from the folder")));
        assert!(!carry(&Fake::new(&[NFS4], None), &new, true));
    }

    #[test]
    fn what_cannot_be_read_is_not_taken_for_no_list() {
        let fine = || Fake::new(&[NFS4], None);
        for errno in [Errno::ACCESS, Errno::IO, Errno::RANGE] {
            let broken = Fake {
                broken: Some(errno),
                ..fine()
            };
            assert!(!carry(&broken, &fine(), true), "{errno:?}");
            assert!(!carry(&fine(), &broken, true), "{errno:?}");
        }
    }

    #[test]
    fn the_list_for_the_owner_alone_is_whole() {
        let (head, who) = OWNER_ONLY.split_at(20);
        let numbers: Vec<u32> = head
            .chunks(4)
            .map(|word| u32::from_be_bytes(word.try_into().unwrap()))
            .collect();
        assert_eq!(numbers, [1, 0, 0, 0x001F_01FF, 6]);
        assert_eq!(who, b"OWNER@\0\0");
    }
}
