//! `renameat`, and a rename that replaces nothing: `renameat2(RENAME_NOREPLACE)` on Linux,
//! `renameatx_np(RENAME_EXCL)` on macOS (both through `rustix`).

use rustix::fs::{AtFlags, RenameFlags, linkat, renameat, renameat_with, unlinkat};
use rustix::io::{Errno, retry_on_intr};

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
    rename(dir, from, dir, to)
}

fn rename(from_dir: &Dir, from: &FileName, to_dir: &Dir, to: &FileName) -> Result<(), FsError> {
    retry_on_intr(|| renameat(from_dir.fd(), from.as_os_str(), to_dir.fd(), to.as_os_str()))
        .map_err(failed)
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
    let renamed = retry_on_intr(|| {
        renameat_with(
            from_dir.fd(),
            from.as_os_str(),
            to_dir.fd(),
            to.as_os_str(),
            RenameFlags::NOREPLACE,
        )
    });
    match renamed {
        Ok(()) => return Ok(()),
        Err(errno) if NOT_OFFERED.contains(&errno) => {}
        Err(Errno::EXIST) if is_one_entry(from_dir, from, to_dir, to)? => {
            return rename(from_dir, from, to_dir, to);
        }
        Err(errno) => return Err(failed(errno)),
    }
    if is_one_entry(from_dir, from, to_dir, to)? {
        return rename(from_dir, from, to_dir, to);
    }
    let found = from_dir.look(from)?.ok_or(FsError::NotFound)?;
    if found.kind != EntryKind::Folder
        && by_link(from_dir, from, to_dir, to, &mut link, &mut unlink)?
    {
        return Ok(());
    }
    if to_dir.look(to)?.is_some() {
        return Err(FsError::AlreadyExists);
    }
    rename(from_dir, from, to_dir, to)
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

/// Gives the file a second name.
fn link(from_dir: &Dir, from: &FileName, to_dir: &Dir, to: &FileName) -> Result<(), Errno> {
    retry_on_intr(|| {
        linkat(
            from_dir.fd(),
            from.as_os_str(),
            to_dir.fd(),
            to.as_os_str(),
            AtFlags::empty(),
        )
    })
}

/// Removes a name.
fn unlink(dir: &Dir, name: &FileName) -> Result<(), Errno> {
    retry_on_intr(|| unlinkat(dir.fd(), name.as_os_str(), AtFlags::empty()))
}

/// How a test makes the two steps of [`by_link`] go wrong.
type Link<'a> = dyn FnMut(&Dir, &FileName, &Dir, &FileName) -> Result<(), Errno> + 'a;
type Unlink<'a> = dyn FnMut(&Dir, &FileName) -> Result<(), Errno> + 'a;

/// Renames a file by a second name and the removal of the first; `false` when the file system has
/// no second names.
///
/// An error does not mean that nothing was done: over NFS the answer of a step that was carried out
/// can get lost, and the question that is sent again is answered "it is there already" or "there is
/// no such file" (`open(2)`, `O_EXCL`, says to look at the file instead). So after an error it is
/// looked at what is there, and **a name is only ever removed while the file is seen under the
/// other one**.
fn by_link(
    from_dir: &Dir,
    from: &FileName,
    to_dir: &Dir,
    to: &FileName,
    link: &mut Link<'_>,
    unlink: &mut Unlink<'_>,
) -> Result<bool, FsError> {
    let file = from_dir
        .look(from)?
        .ok_or(FsError::NotFound)?
        .signature
        .id();
    if to_dir.look(to)?.is_some() {
        return Err(FsError::AlreadyExists);
    }
    let is_file = |dir: &Dir, name: &FileName| -> Result<bool, FsError> {
        Ok(dir
            .look(name)?
            .is_some_and(|found| found.signature.id() == file))
    };
    match link(from_dir, from, to_dir, to) {
        Ok(()) => {}
        Err(errno) if NO_LINK.contains(&errno) => return Ok(false),
        // The name was free a moment ago. If it is our file now, this is what gave it the name.
        Err(Errno::EXIST) if is_file(to_dir, to)? => {}
        Err(errno) => return Err(failed(errno)),
    }
    let mut first = None;
    for _ in 0..2 {
        let errno = match unlink(from_dir, from) {
            // Gone is what was wanted, whoever did it.
            Ok(()) | Err(Errno::NOENT) => return Ok(true),
            Err(errno) => errno,
        };
        match is_file(from_dir, from) {
            Ok(false) => return Ok(true),
            Ok(true) => {
                first.get_or_insert(errno);
            }
            // Not to be seen, so nothing more is removed.
            Err(_) => return Err(FsError::TwoNames(errno.into())),
        }
    }
    // Both attempts failed, and the file is still there under its old name.
    let errno = first.unwrap_or(Errno::IO);
    let error = failed(errno);
    if error.is_unreachable() {
        // The server may still carry the removal out when it is back. Without the new name the file
        // would be gone then.
        return Err(FsError::TwoNames(errno.into()));
    }
    match is_file(to_dir, to) {
        Ok(true) => match unlink(to_dir, to) {
            Ok(()) | Err(Errno::NOENT) => Err(error),
            Err(_) => Err(FsError::TwoNames(errno.into())),
        },
        // Somebody took the new name away, or gave it to another file.
        Ok(false) => Err(error),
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
            by_link(
                &dir,
                &name("a"),
                &to,
                &name("taken"),
                &mut link,
                &mut unlink
            ),
            Err(FsError::AlreadyExists)
        ));
        assert!(by_link(&dir, &name("a"), &to, &name("b"), &mut link, &mut unlink).unwrap());
        assert!(!root.path().join("a").exists());
        assert_eq!(std::fs::read(root.path().join("to/b")).unwrap(), b"a");
        assert_eq!(
            std::fs::read(root.path().join("to/taken")).unwrap(),
            b"taken"
        );
        assert_eq!(to.look(&name("b")).unwrap().unwrap().links, 1);
        assert!(matches!(
            by_link(&dir, &name("gone"), &to, &name("c"), &mut link, &mut unlink),
            Err(FsError::NotFound)
        ));
    }

    /// A folder with the file `a`, and what is in it after a rename to `b` whose steps were `link`
    /// and `unlink`.
    fn renamed(
        link: &mut Link<'_>,
        unlink: &mut Unlink<'_>,
    ) -> (Result<bool, FsError>, Vec<String>) {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("a"), b"ours").unwrap();
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let result = by_link(&dir, &name("a"), &dir, &name("b"), link, unlink);
        let mut names: Vec<String> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| std::fs::read(entry.path()).unwrap() == b"ours")
            .map(|entry| entry.file_name().into_string().unwrap())
            .collect();
        names.sort();
        (result, names)
    }

    /// The step is carried out, and its answer gets lost: the client sends the question again, and is
    /// told what comes of doing it twice.
    #[test]
    fn a_step_that_was_done_and_says_it_failed_loses_nothing() {
        for lost in [Errno::NOENT, Errno::IO, Errno::TIMEDOUT, Errno::ACCESS] {
            let mut times = 0;
            let (result, names) = renamed(&mut link, &mut |dir, name| {
                times += 1;
                unlink(dir, name)?;
                if times == 1 { Err(lost) } else { Ok(()) }
            });
            assert!(result.unwrap(), "{lost:?}");
            assert_eq!(names, ["b"], "{lost:?}");
        }
        let (result, names) = renamed(
            &mut |from_dir, from, to_dir, to| {
                link(from_dir, from, to_dir, to)?;
                Err(Errno::EXIST)
            },
            &mut unlink,
        );
        assert!(result.unwrap());
        assert_eq!(names, ["b"]);
    }

    #[test]
    fn a_name_that_cannot_be_removed_leaves_the_file_as_it_was() {
        let (result, names) = renamed(&mut link, &mut |dir, name| {
            if name.to_str() == Some("a") {
                return Err(Errno::ACCESS);
            }
            unlink(dir, name)
        });
        assert!(matches!(result, Err(FsError::Denied(_))), "{result:?}");
        assert_eq!(names, ["a"]);
    }

    /// A server that is gone may still remove the old name when it is back.
    #[test]
    fn nothing_is_taken_back_from_a_server_that_does_not_answer() {
        let (result, names) = renamed(&mut link, &mut |_, _| Err(Errno::TIMEDOUT));
        assert!(matches!(result, Err(FsError::TwoNames(_))), "{result:?}");
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn somebody_elses_file_is_neither_taken_for_ours_nor_removed() {
        // Another one takes the new name first.
        let (result, names) = renamed(
            &mut |from_dir, from, to_dir, to| {
                drop(to_dir.create(to, crate::Privacy::Private).unwrap());
                link(from_dir, from, to_dir, to)
            },
            &mut unlink,
        );
        assert!(matches!(result, Err(FsError::AlreadyExists)), "{result:?}");
        assert_eq!(names, ["a"]);
        // Another one puts a file under the old name, after ours has gone from there.
        let mut times = 0;
        let (result, names) = renamed(&mut link, &mut |dir, name| {
            times += 1;
            assert_eq!(times, 1, "what is there now is not ours to remove");
            unlink(dir, name)?;
            drop(dir.create(name, crate::Privacy::Private).unwrap());
            Err(Errno::IO)
        });
        assert!(result.unwrap());
        assert_eq!(names, ["b"]);
    }
}
