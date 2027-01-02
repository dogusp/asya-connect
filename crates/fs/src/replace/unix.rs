//! `renameat`, and a rename that replaces nothing: `renameat2(RENAME_NOREPLACE)` on Linux,
//! `renameatx_np(RENAME_EXCL)` on macOS (both through `rustix`).

use rustix::fs::{AtFlags, RenameFlags, linkat, renameat, renameat_with, unlinkat};
use rustix::io::Errno;

use crate::entry::EntryKind;
use crate::error::FsError;
use crate::file::{Dir, from_io};
use crate::name::FileName;

/// The file system has no such rename.
const NOT_OFFERED: [Errno; 4] = [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP];
/// The file system has no hard links, or not for this file.
const NO_LINK: [Errno; 5] = [
    Errno::PERM,
    Errno::NOTSUP,
    Errno::OPNOTSUPP,
    Errno::MLINK,
    Errno::XDEV,
];

fn failed(errno: Errno) -> FsError {
    from_io(errno.into())
}

/// Renames `from` over whatever file is called `to`. A link there is replaced itself; a folder is
/// [`FsError::NotAFile`].
pub(crate) fn replace(dir: &Dir, from: &FileName, to: &FileName) -> Result<(), FsError> {
    renameat(dir.fd(), from.as_os_str(), dir.fd(), to.as_os_str()).map_err(failed)
}

/// Renames without replacing.
///
/// Where the file system cannot do it in one step (NFS, FAT on macOS, some FUSE ones): a hard link
/// and the removal of the old name for files, which is as good. For folders, and where hard links
/// are refused too (SMB), a look and a rename, which another computer could come between.
pub(crate) fn rename_new(
    from_dir: &Dir,
    from: &FileName,
    to_dir: &Dir,
    to: &FileName,
) -> Result<(), FsError> {
    match renameat_with(
        from_dir.fd(),
        from.as_os_str(),
        to_dir.fd(),
        to.as_os_str(),
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => return Ok(()),
        Err(errno) if NOT_OFFERED.contains(&errno) => {}
        Err(Errno::EXIST) if is_one_entry(from_dir, from, to_dir, to)? => {
            return renameat(from_dir.fd(), from.as_os_str(), to_dir.fd(), to.as_os_str())
                .map_err(failed);
        }
        Err(errno) => return Err(failed(errno)),
    }
    let is_folder = from_dir
        .look(from)?
        .is_some_and(|entry| entry.kind == EntryKind::Folder);
    if !is_folder && by_link(from_dir, from, to_dir, to)? {
        return Ok(());
    }
    if to_dir.look(to)?.is_some() && !is_one_entry(from_dir, from, to_dir, to)? {
        return Err(FsError::AlreadyExists);
    }
    renameat(from_dir.fd(), from.as_os_str(), to_dir.fd(), to.as_os_str()).map_err(failed)
}

/// Whether two names are the same entry of a folder, on a disk that does not tell upper from lower
/// case (usual on macOS): then "the other name" that is there is the file itself, and renaming it
/// only changes how its name is written.
fn is_one_entry(
    from_dir: &Dir,
    from: &FileName,
    to_dir: &Dir,
    to: &FileName,
) -> Result<bool, FsError> {
    if from == to || from_dir.id()? != to_dir.id()? {
        return Ok(false);
    }
    let (Some(one), Some(other)) = (from_dir.look(from)?, to_dir.look(to)?) else {
        return Ok(false);
    };
    // A file with two names would look the same. A folder has one name only.
    Ok(one.signature.id() == other.signature.id()
        && (one.kind == EntryKind::Folder || one.links == 1))
}

/// Renames a file by a second name and the removal of the first; `false` when the file system has
/// no second names. If the old name cannot be removed the new one is taken back, so that the file
/// never stays under two names.
fn by_link(from_dir: &Dir, from: &FileName, to_dir: &Dir, to: &FileName) -> Result<bool, FsError> {
    match linkat(
        from_dir.fd(),
        from.as_os_str(),
        to_dir.fd(),
        to.as_os_str(),
        AtFlags::empty(),
    ) {
        Ok(()) => {}
        Err(errno) if NO_LINK.contains(&errno) => return Ok(false),
        Err(errno) => return Err(failed(errno)),
    }
    let remove =
        |dir: &Dir, name: &FileName| unlinkat(dir.fd(), name.as_os_str(), AtFlags::empty());
    let Err(errno) = remove(from_dir, from) else {
        return Ok(true);
    };
    if remove(from_dir, from).is_ok() {
        return Ok(true);
    }
    match remove(to_dir, to) {
        Ok(()) => Err(failed(errno)),
        Err(_) => Err(FsError::TwoNames(errno.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::Links;

    fn name(name: &str) -> FileName {
        FileName::new(name).unwrap()
    }

    /// The way for file systems without an exclusive rename, which the disk of this test has: so
    /// it is called directly.
    #[test]
    fn a_rename_by_link_moves_the_file_and_replaces_nothing() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("to")).unwrap();
        std::fs::write(root.path().join("a"), b"a").unwrap();
        std::fs::write(root.path().join("to/taken"), b"taken").unwrap();
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let to = dir.sub(&name("to")).unwrap();
        assert!(matches!(
            by_link(&dir, &name("a"), &to, &name("taken")),
            Err(FsError::AlreadyExists)
        ));
        assert!(by_link(&dir, &name("a"), &to, &name("b")).unwrap());
        assert!(!root.path().join("a").exists());
        assert_eq!(std::fs::read(root.path().join("to/b")).unwrap(), b"a");
        assert_eq!(
            std::fs::read(root.path().join("to/taken")).unwrap(),
            b"taken"
        );
        assert_eq!(to.look(&name("b")).unwrap().unwrap().links, 1);
        assert!(matches!(
            by_link(&dir, &name("gone"), &to, &name("c")),
            Err(FsError::NotFound)
        ));
    }
}
