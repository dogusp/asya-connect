//! Owner, permission bits, and what `trust` adds to them.

use std::fs::File;
use std::os::fd::AsFd;
use std::path::Path;

use rustix::fs::{
    Access, AtFlags, FileType, Mode, RawMode, Stat, accessat, chmodat, fchmod, fchown, fstat, stat,
};
use rustix::io::retry_on_intr;
use rustix::process::{Gid, geteuid};

use super::Role;
use crate::entry::{Entry, Rights};
use crate::error::{FsError, Unsafe, UnsafeWhy};
use crate::file::{Dir, from_io};
use crate::name::FileName;
use crate::trust::{self, Given};
use crate::volume;

/// The bits that let others write.
const OTHERS_WRITE: RawMode = 0o022;
/// The bits that let others do anything.
const OTHERS: RawMode = 0o077;
/// What others put in the folder only they can rename and remove.
const STICKY: RawMode = 0o1000;

fn failed(errno: rustix::io::Errno) -> FsError {
    from_io(errno.into())
}

/// Checks the private folder itself.
pub(super) fn check(dir: &Dir, path: &Path) -> Result<(), FsError> {
    verdict(&dir.stat()?, trust::list_of(dir.fd())?, path, Role::Private)
}

/// Checks a folder above it, or a program or a folder above that.
pub(crate) fn check_path(path: &Path, role: Role) -> Result<(), FsError> {
    let found = retry_on_intr(|| stat(path)).map_err(failed)?;
    verdict(&found, trust::list_of_path(path)?, path, role)
}

fn verdict(stat: &Stat, list: Given, path: &Path, role: Role) -> Result<(), FsError> {
    let (owner, group) = (stat.st_uid, stat.st_gid);
    match judge(stat.st_mode, owner, group, geteuid().as_raw(), list, role) {
        None => Ok(()),
        Some(why) => Err(Unsafe::error(path, why)),
    }
}

/// What is wrong with a file or folder of this mode, owner, group and list, if anything.
fn judge(
    mode: RawMode,
    owner: u32,
    group: u32,
    me: u32,
    list: Given,
    role: Role,
) -> Option<UnsafeWhy> {
    if owner != me && owner != 0 {
        return Some(UnsafeWhy::OtherOwner);
    }
    let mut writable = mode & OTHERS_WRITE;
    if role != Role::Private && trust::group_administers(group) {
        writable &= !0o020;
    }
    if writable != 0 && !(role == Role::Above && mode & STICKY != 0) {
        return Some(UnsafeWhy::OthersMayWrite);
    }
    let let_in = match role {
        // What is made in the folder can get its list, so a right to read counts too.
        Role::Private => list.anything,
        Role::Above | Role::Program => list.writing,
    };
    let_in.then_some(UnsafeWhy::AccessList)
}

/// Takes from a folder of the user what others may do with it. Rights are only ever taken away: a
/// folder the user made read-only for themselves stays so.
pub(crate) fn tighten(dir: &Dir, path: &Path) -> Result<(), FsError> {
    let stat = dir.stat()?;
    if stat.st_uid != geteuid().as_raw() {
        return Err(Unsafe::error(path, UnsafeWhy::OtherOwner));
    }
    if stat.st_mode & OTHERS != 0 && keeps_rights(dir)? {
        set_mode(dir.fd(), stat.st_mode & 0o700)?;
    }
    trust::clear_list(dir.fd())
}

fn set_mode(fd: impl AsFd, mode: RawMode) -> Result<(), FsError> {
    retry_on_intr(|| fchmod(&fd, Mode::from_raw_mode(mode))).map_err(failed)
}

fn keeps_rights(dir: &Dir) -> Result<bool, FsError> {
    Ok(volume::volume(dir)?.rights != Rights::NotKept)
}

/// Makes the file `name`, which was just looked at, the user's alone, and sees that the user can read
/// and write it. It is **not opened** ([`Dir::look`]).
pub(crate) fn secure(
    dir: &Dir,
    name: &FileName,
    found: &Entry,
    path: &Path,
) -> Result<(), FsError> {
    let Some(found_now) = dir.stat_at(name)? else {
        return Err(FsError::NotFound);
    };
    if FileType::from_raw_mode(found_now.st_mode) != FileType::RegularFile {
        return Err(FsError::NotAFile);
    }
    if found_now.st_uid != geteuid().as_raw() {
        return Err(Unsafe::error(path, UnsafeWhy::OtherOwner));
    }
    if found.links > 1 {
        return Err(Unsafe::error(path, UnsafeWhy::SecondName));
    }
    if found_now.st_mode & 0o777 != 0o600 && keeps_rights(dir)? {
        // Not through a link: what is there was just seen to be a file, in a folder nobody else
        // can change.
        let mode = Mode::from_raw_mode(0o600);
        retry_on_intr(|| chmodat(dir.fd(), name.as_os_str(), mode, AtFlags::empty()))
            .map_err(failed)?;
    }
    // A file made before the folder was ours alone can have got a list from it. As the file is not to
    // be opened, its list is reached by the path only, which must still lead to this very file.
    if trust::list_of_path(path)?.anything {
        let there = retry_on_intr(|| stat(path)).map_err(failed)?;
        if (there.st_dev, there.st_ino) != (found_now.st_dev, found_now.st_ino) {
            return Err(FsError::invalid("the folder was moved"));
        }
        trust::clear_list_of_path(path)?;
        if trust::list_of_path(path)?.anything {
            return Err(Unsafe::error(path, UnsafeWhy::AccessList));
        }
    }
    let access = Access::READ_OK | Access::WRITE_OK;
    retry_on_intr(|| accessat(dir.fd(), name.as_os_str(), access, AtFlags::EACCESS)).map_err(failed)
}

/// An open lock file has to be the user's, and becomes theirs alone: whoever can open it can keep
/// the user waiting.
pub(super) fn own(file: &File, path: &Path) -> Result<(), FsError> {
    let stat = retry_on_intr(|| fstat(file)).map_err(failed)?;
    if stat.st_uid != geteuid().as_raw() {
        return Err(Unsafe::error(path, UnsafeWhy::OtherOwner));
    }
    if stat.st_mode & OTHERS != 0 {
        set_mode(file, 0o600)?;
    }
    trust::clear_list(file.as_fd())
}

/// Gives the file that will replace `name` its group, its access list and its permission bits.
pub(crate) fn keep(dir: &Dir, name: &FileName, new: &File) -> Result<(), FsError> {
    let Some(old) = dir.stat_at(name)? else {
        return Ok(());
    };
    if FileType::from_raw_mode(old.st_mode) != FileType::RegularFile {
        return Ok(());
    }
    // Only its list is read. One that the user may not read can still be replaced: then it is not
    // known whether it has a list.
    let list = dir.open_to_read(name).ok();
    give(&old, list.as_ref(), new)
}

/// Gives `new` the rights of `old`. Nobody gets more than they had: what the group bits stand for is
/// the group, or the list; where neither can be given to the new file, the bits are left out.
fn give(old: &Stat, list: Option<&File>, new: &File) -> Result<(), FsError> {
    let made = retry_on_intr(|| fstat(new)).map_err(failed)?;
    // The user may give a file only to a group they are in.
    let has_group = made.st_gid == old.st_gid
        || retry_on_intr(|| fchown(new, None, Some(Gid::from_raw(old.st_gid)))).is_ok();
    let has_list = match list {
        // A list also says what the file's group may do, so it does not go to another group.
        Some(list) if has_group => trust::carry_list(list.as_fd(), new.as_fd())?,
        _ => false,
    };
    let mut wanted = old.st_mode & 0o777;
    if !has_list {
        wanted &= !0o070;
    }
    // Asked first, as a disk without rights refuses to change them, and they are the same there.
    let now = retry_on_intr(|| fstat(new)).map_err(failed)?;
    if now.st_mode & 0o777 != wanted {
        set_mode(new, wanted)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: u32 = 1000;
    const NO_LIST: Given = Given {
        anything: false,
        writing: false,
    };

    fn mode(mode: RawMode, role: Role) -> Option<UnsafeWhy> {
        judge(mode, ME, ME, ME, NO_LIST, role)
    }

    #[test]
    fn the_owner_is_the_user_or_root() {
        for role in [Role::Private, Role::Above, Role::Program] {
            assert_eq!(judge(0o755, 0, 0, ME, NO_LIST, role), None);
            assert_eq!(
                judge(0o700, 1001, ME, ME, NO_LIST, role),
                Some(UnsafeWhy::OtherOwner)
            );
        }
    }

    fn made(root: &Path, name: &str, mode: RawMode) -> File {
        let file = File::create(root.join(name)).unwrap();
        set_mode(&file, mode).unwrap();
        file
    }

    /// A file of a group the user is not in: its bits for the group are not for the user's own.
    #[test]
    fn a_group_that_cannot_be_given_takes_its_rights_with_it() {
        let root = tempfile::tempdir().unwrap();
        let old = made(root.path(), "old", 0o664);
        let new = made(root.path(), "new", 0o600);
        let mut stat = fstat(&old).unwrap();
        let mine = stat.st_gid;
        // Root may give a file to any group, and then the bits are right.
        let other = if geteuid().is_root() {
            1
        } else {
            4_000_000_000
        };
        stat.st_gid = other;
        give(&stat, Some(&old), &new).unwrap();
        let found = fstat(&new).unwrap();
        if geteuid().is_root() {
            assert_eq!((found.st_gid, found.st_mode & 0o777), (other, 0o664));
        } else {
            assert_eq!((found.st_gid, found.st_mode & 0o777), (mine, 0o604));
        }
    }

    #[test]
    fn the_group_goes_along_when_the_user_is_in_it() {
        let root = tempfile::tempdir().unwrap();
        let mut groups: Vec<u32> = rustix::process::getgroups()
            .unwrap()
            .iter()
            .map(|group| group.as_raw())
            .collect();
        groups.push(rustix::process::getegid().as_raw());
        for group in groups {
            let old = made(root.path(), "old", 0o660);
            fchown(&old, None, Some(Gid::from_raw(group))).unwrap();
            let new = made(root.path(), "new", 0o600);
            give(&fstat(&old).unwrap(), Some(&old), &new).unwrap();
            let found = fstat(&new).unwrap();
            assert_eq!((found.st_gid, found.st_mode & 0o777), (group, 0o660));
        }
    }

    /// Whether the old file has a list is not known, so its group bits are not trusted.
    #[test]
    fn a_file_whose_list_is_not_known_gives_its_group_nothing() {
        let root = tempfile::tempdir().unwrap();
        let old = made(root.path(), "old", 0o664);
        let new = made(root.path(), "new", 0o600);
        give(&fstat(&old).unwrap(), None, &new).unwrap();
        assert_eq!(fstat(&new).unwrap().st_mode & 0o777, 0o604);
    }

    #[test]
    fn nobody_else_writes() {
        for role in [Role::Private, Role::Above, Role::Program] {
            assert_eq!(mode(0o700, role), None);
            assert_eq!(mode(0o755, role), None);
            assert_eq!(mode(0o775, role), Some(UnsafeWhy::OthersMayWrite));
            assert_eq!(mode(0o702, role), Some(UnsafeWhy::OthersMayWrite));
        }
        // /tmp: others can add files, and not touch ours.
        assert_eq!(mode(0o1777, Role::Above), None);
        for role in [Role::Private, Role::Program] {
            assert_eq!(mode(0o1777, role), Some(UnsafeWhy::OthersMayWrite));
        }
    }

    #[test]
    fn access_lists_count_where_the_system_has_them() {
        let reading = Given {
            anything: true,
            writing: false,
        };
        let list = |list, role| judge(0o700, ME, ME, ME, list, role);
        assert_eq!(list(reading, Role::Private), Some(UnsafeWhy::AccessList));
        assert_eq!(list(reading, Role::Above), None);
        let writing = Given {
            anything: true,
            writing: true,
        };
        assert_eq!(list(writing, Role::Above), Some(UnsafeWhy::AccessList));
        assert_eq!(list(writing, Role::Program), Some(UnsafeWhy::AccessList));
    }
}
