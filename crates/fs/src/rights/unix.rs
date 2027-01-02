//! Owner, permission bits, and what `trust` adds to them.

use std::fs::File;
use std::os::fd::AsFd;
use std::path::Path;

use rustix::fs::{
    Access, AtFlags, FileType, Mode, RawMode, Stat, accessat, chmodat, fchmod, fstat, stat,
};
use rustix::process::geteuid;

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
    let found = stat(path).map_err(failed)?;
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
        fchmod(dir.fd(), Mode::from_raw_mode(stat.st_mode & 0o700)).map_err(failed)?;
    }
    trust::clear_list(dir.fd())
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
    let Some(stat) = dir.stat_at(name)? else {
        return Err(FsError::NotFound);
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(FsError::NotAFile);
    }
    if stat.st_uid != geteuid().as_raw() {
        return Err(Unsafe::error(path, UnsafeWhy::OtherOwner));
    }
    if found.links > 1 {
        return Err(Unsafe::error(path, UnsafeWhy::SecondName));
    }
    if stat.st_mode & 0o777 != 0o600 && keeps_rights(dir)? {
        // Not through a link: what is there was just seen to be a file, in a folder nobody else
        // can change.
        let mode = Mode::from_raw_mode(0o600);
        chmodat(dir.fd(), name.as_os_str(), mode, AtFlags::empty()).map_err(failed)?;
    }
    if trust::list_of_path(path)?.anything {
        return Err(Unsafe::error(path, UnsafeWhy::AccessList));
    }
    let access = Access::READ_OK | Access::WRITE_OK;
    accessat(dir.fd(), name.as_os_str(), access, AtFlags::EACCESS).map_err(failed)
}

/// An open lock file has to be the user's, and becomes theirs alone: whoever can open it can keep
/// the user waiting.
pub(super) fn own(file: &File, path: &Path) -> Result<(), FsError> {
    let stat = fstat(file).map_err(failed)?;
    if stat.st_uid != geteuid().as_raw() {
        return Err(Unsafe::error(path, UnsafeWhy::OtherOwner));
    }
    if stat.st_mode & OTHERS != 0 {
        fchmod(file, Mode::from_raw_mode(0o600)).map_err(failed)?;
    }
    trust::clear_list(file.as_fd())
}

/// Gives the file that will replace `name` its permission bits.
pub(crate) fn keep(dir: &Dir, name: &FileName, new: &File) -> Result<(), FsError> {
    let Some(old) = dir.stat_at(name)? else {
        return Ok(());
    };
    if FileType::from_raw_mode(old.st_mode) != FileType::RegularFile {
        return Ok(());
    }
    let wanted = old.st_mode & 0o777;
    // Asked first, as a disk without rights refuses to change them, and they are the same there.
    if fstat(new).map_err(failed)?.st_mode & 0o777 != wanted {
        fchmod(new, Mode::from_raw_mode(wanted)).map_err(failed)?;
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
