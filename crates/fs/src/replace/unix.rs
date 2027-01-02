//! `renameat`, and a rename that replaces nothing: `renameat2(RENAME_NOREPLACE)` on Linux,
//! `renameatx_np(RENAME_EXCL)` on macOS (both through `rustix`).

use rustix::fs::{AtFlags, RenameFlags, linkat, renameat, renameat_with, unlinkat};
use rustix::io::{Errno, retry_on_intr};

use crate::entry::{Entry, EntryKind, FileId};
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

/// Answers that say for certain that a name was not removed, and will not be.
const REFUSED: [Errno; 4] = [Errno::ACCESS, Errno::PERM, Errno::ROFS, Errno::BUSY];

fn failed(errno: Errno) -> FsError {
    from_io(errno.into())
}

/// What is asked of the disk here. A test answers in its place, as a server does that is out of reach
/// now and then.
trait Disk {
    fn look(&mut self, dir: &Dir, name: &FileName) -> Result<Option<Entry>, FsError>;
    /// Renames, in the place of a file that is there.
    fn rename(&mut self, from: (&Dir, &FileName), to: (&Dir, &FileName)) -> Result<(), Errno>;
    /// Renames, and never in the place of anything.
    fn rename_new(&mut self, from: (&Dir, &FileName), to: (&Dir, &FileName)) -> Result<(), Errno>;
    /// Gives the file a second name.
    fn link(&mut self, from: (&Dir, &FileName), to: (&Dir, &FileName)) -> Result<(), Errno>;
    /// Removes a name.
    fn unlink(&mut self, dir: &Dir, name: &FileName) -> Result<(), Errno>;
}

/// The disk itself.
struct System;

impl Disk for System {
    fn look(&mut self, dir: &Dir, name: &FileName) -> Result<Option<Entry>, FsError> {
        dir.look(name)
    }

    fn rename(&mut self, from: (&Dir, &FileName), to: (&Dir, &FileName)) -> Result<(), Errno> {
        retry_on_intr(|| renameat(from.0.fd(), from.1.as_os_str(), to.0.fd(), to.1.as_os_str()))
    }

    fn rename_new(&mut self, from: (&Dir, &FileName), to: (&Dir, &FileName)) -> Result<(), Errno> {
        retry_on_intr(|| {
            renameat_with(
                from.0.fd(),
                from.1.as_os_str(),
                to.0.fd(),
                to.1.as_os_str(),
                RenameFlags::NOREPLACE,
            )
        })
    }

    fn link(&mut self, from: (&Dir, &FileName), to: (&Dir, &FileName)) -> Result<(), Errno> {
        retry_on_intr(|| {
            linkat(
                from.0.fd(),
                from.1.as_os_str(),
                to.0.fd(),
                to.1.as_os_str(),
                AtFlags::empty(),
            )
        })
    }

    fn unlink(&mut self, dir: &Dir, name: &FileName) -> Result<(), Errno> {
        retry_on_intr(|| unlinkat(dir.fd(), name.as_os_str(), AtFlags::empty()))
    }
}

/// Renames `from` over whatever file is called `to`. A link there is replaced itself; a folder is
/// [`FsError::NotAFile`].
pub(crate) fn replace(dir: &Dir, from: &FileName, to: &FileName) -> Result<(), FsError> {
    let file = id_of(&mut System, (dir, from))?;
    rename(&mut System, file, (dir, from), (dir, to))
}

fn id_of(disk: &mut impl Disk, (dir, name): (&Dir, &FileName)) -> Result<FileId, FsError> {
    let found = disk.look(dir, name)?.ok_or(FsError::NotFound)?;
    Ok(found.signature.id())
}

/// Renames the file or folder `file`, which is called `from` now.
fn rename(
    disk: &mut impl Disk,
    file: FileId,
    from: (&Dir, &FileName),
    to: (&Dir, &FileName),
) -> Result<(), FsError> {
    match disk.rename(from, to) {
        Err(errno) if !is_renamed(disk, file, from, to) => Err(failed(errno)),
        _ => Ok(()),
    }
}

/// Whether a rename that reported an error was done all the same. Over NFS its answer can get lost;
/// the question is sent again then, and the server answers that there is no such file.
///
/// It was if the file has the new name **and not the old one**: one that had both before is not
/// renamed. What cannot be seen does not count as done.
fn is_renamed(
    disk: &mut impl Disk,
    file: FileId,
    from: (&Dir, &FileName),
    to: (&Dir, &FileName),
) -> bool {
    matches!(is_file(disk, file, to), Ok(true)) && matches!(is_file(disk, file, from), Ok(false))
}

/// Whether the name leads to this file.
fn is_file(
    disk: &mut impl Disk,
    file: FileId,
    (dir, name): (&Dir, &FileName),
) -> Result<bool, FsError> {
    Ok(disk
        .look(dir, name)?
        .is_some_and(|found| found.signature.id() == file))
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
    rename_new_on(&mut System, (from_dir, from), (to_dir, to))
}

fn rename_new_on(
    disk: &mut impl Disk,
    from: (&Dir, &FileName),
    to: (&Dir, &FileName),
) -> Result<(), FsError> {
    let found = disk.look(from.0, from.1)?.ok_or(FsError::NotFound)?;
    let file = found.signature.id();
    match disk.rename_new(from, to) {
        Ok(()) => return Ok(()),
        Err(errno) if NOT_OFFERED.contains(&errno) => {}
        Err(Errno::EXIST) if is_one_entry(from.0, from.1, to.0, to.1)? => {
            return rename(disk, file, from, to);
        }
        Err(_) if is_renamed(disk, file, from, to) => return Ok(()),
        Err(errno) => return Err(failed(errno)),
    }
    if is_one_entry(from.0, from.1, to.0, to.1)? {
        return rename(disk, file, from, to);
    }
    if found.kind != EntryKind::Folder && by_link(disk, file, from, to)? {
        return Ok(());
    }
    if disk.look(to.0, to.1)?.is_some() {
        return Err(FsError::AlreadyExists);
    }
    rename(disk, file, from, to)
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
/// no second names.
///
/// An error does not mean that nothing was done: over NFS the answer of a step that was carried out
/// can get lost, and the question that is sent again is answered "it is there already" or "there is
/// no such file" (`open(2)`, `O_EXCL`, says to look at the file instead). And what a server did not
/// answer it can still carry out **later**. So after an error it is looked at what is there, and the
/// new name is taken back only if every attempt to remove the old one was plainly refused: then
/// nothing is under way that could take the old one too. The file never has no name.
fn by_link(
    disk: &mut impl Disk,
    file: FileId,
    from: (&Dir, &FileName),
    to: (&Dir, &FileName),
) -> Result<bool, FsError> {
    if disk.look(to.0, to.1)?.is_some() {
        return Err(FsError::AlreadyExists);
    }
    match disk.link(from, to) {
        Ok(()) => {}
        Err(errno) if NO_LINK.contains(&errno) => return Ok(false),
        // The name was free a moment ago. If it is our file now, this is what gave it the name.
        Err(errno) => match is_file(disk, file, to) {
            Ok(true) => {}
            Ok(false) => return Err(failed(errno)),
            Err(_) => return Err(FsError::TwoNames(errno.into())),
        },
    }
    let (mut refused, mut unanswered) = (None, None);
    for _ in 0..2 {
        let errno = match disk.unlink(from.0, from.1) {
            // Gone is what was wanted, whoever did it.
            Ok(()) | Err(Errno::NOENT) => return Ok(true),
            Err(errno) => errno,
        };
        match is_file(disk, file, from) {
            Ok(false) => return Ok(true),
            Ok(true) if REFUSED.contains(&errno) => refused.get_or_insert(errno),
            Ok(true) => unanswered.get_or_insert(errno),
            // Not to be seen, so nothing more is removed.
            Err(_) => return Err(FsError::TwoNames(errno.into())),
        };
    }
    // Both attempts failed, and the file is still there under its old name.
    let errno = match (unanswered, refused) {
        (None, Some(errno)) => errno,
        (Some(errno), _) => return Err(FsError::TwoNames(errno.into())),
        // Each attempt left one of the two.
        (None, None) => return Err(FsError::TwoNames(Errno::IO.into())),
    };
    // If somebody took the new name away, or gave it to another file, there is nothing to take back.
    let taken_back = match is_file(disk, file, to) {
        Ok(true) => match disk.unlink(to.0, to.1) {
            Ok(()) | Err(Errno::NOENT) => true,
            Err(_) => matches!(is_file(disk, file, to), Ok(false)),
        },
        Ok(false) => true,
        Err(_) => false,
    };
    Err(if taken_back {
        failed(errno)
    } else {
        FsError::TwoNames(errno.into())
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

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
        let a = name("a");
        let file = id_of(&mut System, (&dir, &a)).unwrap();
        assert!(matches!(
            by_link(&mut System, file, (&dir, &a), (&to, &name("taken"))),
            Err(FsError::AlreadyExists)
        ));
        assert!(by_link(&mut System, file, (&dir, &a), (&to, &name("b"))).unwrap());
        assert!(!root.path().join("a").exists());
        assert_eq!(std::fs::read(root.path().join("to/b")).unwrap(), b"a");
        assert_eq!(
            std::fs::read(root.path().join("to/taken")).unwrap(),
            b"taken"
        );
        assert_eq!(to.look(&name("b")).unwrap().unwrap().links, 1);
        assert!(matches!(
            rename_new(&dir, &name("gone"), &to, &name("c")),
            Err(FsError::NotFound)
        ));
        assert!(matches!(
            replace(&dir, &name("gone"), &name("c")),
            Err(FsError::NotFound)
        ));
    }

    /// What a server does with a question.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Answer {
        /// It does it and says so.
        Done,
        /// It does it, and something else is heard.
        DoneBut(Errno),
        /// It does not do it.
        Not(Errno),
        /// Nothing is heard, and it does it when everything else is over.
        Later(Errno),
    }
    use Answer::{Done, DoneBut, Later, Not};

    /// A disk that answers as it is told, and what it still has to do.
    struct Told<'a> {
        root: &'a Path,
        rename: Answer,
        link: Answer,
        unlinks: std::vec::IntoIter<Answer>,
        /// Which look fails, counted from 0.
        blind: Option<usize>,
        looks: usize,
        later: Vec<Box<dyn FnOnce() + 'a>>,
    }

    impl<'a> Told<'a> {
        fn new(root: &'a Path) -> Self {
            Self {
                root,
                rename: Done,
                link: Done,
                unlinks: Vec::new().into_iter(),
                blind: None,
                looks: 0,
                later: Vec::new(),
            }
        }

        fn answer(
            &mut self,
            answer: Answer,
            step: impl FnOnce() -> std::io::Result<()> + 'a,
        ) -> Result<(), Errno> {
            match answer {
                Done => step().map_err(|error| Errno::from_io_error(&error).unwrap()),
                DoneBut(errno) => {
                    let _ = step();
                    Err(errno)
                }
                Not(errno) => Err(errno),
                Later(errno) => {
                    self.later.push(Box::new(move || {
                        let _ = step();
                    }));
                    Err(errno)
                }
            }
        }

        fn carry_out_the_rest(&mut self) {
            for step in self.later.drain(..) {
                step();
            }
        }
    }

    /// All names are in the folder `root`.
    impl Disk for Told<'_> {
        fn look(&mut self, dir: &Dir, name: &FileName) -> Result<Option<Entry>, FsError> {
            self.looks += 1;
            if self.blind == Some(self.looks - 1) {
                return Err(failed(Errno::TIMEDOUT));
            }
            dir.look(name)
        }

        fn rename(&mut self, from: (&Dir, &FileName), to: (&Dir, &FileName)) -> Result<(), Errno> {
            let (from, to) = (self.root.join(from.1), self.root.join(to.1));
            self.answer(self.rename, move || std::fs::rename(from, to))
        }

        fn rename_new(
            &mut self,
            _from: (&Dir, &FileName),
            _to: (&Dir, &FileName),
        ) -> Result<(), Errno> {
            // As NFS does.
            Err(Errno::INVAL)
        }

        fn link(&mut self, from: (&Dir, &FileName), to: (&Dir, &FileName)) -> Result<(), Errno> {
            let (from, to) = (self.root.join(from.1), self.root.join(to.1));
            self.answer(self.link, move || std::fs::hard_link(from, to))
        }

        fn unlink(&mut self, _dir: &Dir, name: &FileName) -> Result<(), Errno> {
            let path = self.root.join(name);
            let answer = self.unlinks.next().expect("at most three removals");
            self.answer(answer, move || std::fs::remove_file(path))
        }
    }

    /// The names of our file.
    fn ours(root: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| std::fs::read(entry.path()).unwrap() == b"ours")
            .map(|entry| entry.file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Every order of answers to the link and the removals, each with every look failing once: the
    /// file never has no name, also when the server does later what it did not answer; and what is
    /// reported is so.
    #[test]
    fn whatever_the_server_answers_the_file_keeps_a_name() {
        const LINKS: [Answer; 6] = [
            Done,
            DoneBut(Errno::EXIST),
            DoneBut(Errno::TIMEDOUT),
            Not(Errno::TIMEDOUT),
            Later(Errno::TIMEDOUT),
            Not(Errno::PERM),
        ];
        const REMOVALS: [Answer; 8] = [
            Done,
            DoneBut(Errno::NOENT),
            DoneBut(Errno::TIMEDOUT),
            Not(Errno::ACCESS),
            Not(Errno::BUSY),
            Not(Errno::TIMEDOUT),
            Later(Errno::TIMEDOUT),
            Later(Errno::IO),
        ];
        // To the new name; after the link; after each of two removals; before and after taking back.
        const LOOKS: usize = 6;
        let root = tempfile::tempdir().unwrap();
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let (a, b) = (name("a"), name("b"));
        let (path_a, path_b) = (root.path().join("a"), root.path().join("b"));
        let removals = REMOVALS.iter().flat_map(|&first| {
            REMOVALS
                .iter()
                .flat_map(move |&second| REMOVALS.iter().map(move |&third| [first, second, third]))
        });
        for unlinks in removals {
            for link in LINKS {
                for blind in std::iter::once(None).chain((0..LOOKS).map(Some)) {
                    let case = format!("{link:?}, {unlinks:?}, blind at {blind:?}");
                    let _ = std::fs::remove_file(&path_b);
                    std::fs::write(&path_a, b"ours").unwrap();
                    let file = id_of(&mut System, (&dir, &a)).unwrap();
                    let mut disk = Told {
                        link,
                        unlinks: unlinks.to_vec().into_iter(),
                        blind,
                        ..Told::new(root.path())
                    };
                    let result = by_link(&mut disk, file, (&dir, &a), (&dir, &b));
                    assert!(disk.looks <= LOOKS, "{case}");
                    let now = ours(root.path());
                    disk.carry_out_the_rest();
                    let later = ours(root.path());
                    assert!(!now.is_empty() && !later.is_empty(), "{case}: {result:?}");
                    match result {
                        Ok(true) => {
                            assert!(now.contains(&"b".to_owned()), "{case}");
                            assert_eq!(later, ["b"], "{case}");
                        }
                        Ok(false) => assert_eq!(now, ["a"], "{case}"),
                        // Which of them it has is what the caller is told to look at.
                        Err(FsError::TwoNames(_)) => {}
                        Err(error) => assert_eq!(now, ["a"], "{case}: {error:?}"),
                    }
                }
            }
        }
    }

    /// What the caller hears in the cases that matter, and what is there then.
    #[test]
    fn what_is_heard_says_what_came_of_it() {
        let heard = |link: Answer, unlinks: &[Answer], blind: Option<usize>| {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("a"), b"ours").unwrap();
            let dir = Dir::open(root.path(), Links::Followed).unwrap();
            let mut disk = Told {
                link,
                unlinks: unlinks.to_vec().into_iter(),
                blind,
                ..Told::new(root.path())
            };
            // The look at `from` in `rename_new_on` is the first, that of `by_link` at `to` the next.
            let result = rename_new_on(&mut disk, (&dir, &name("a")), (&dir, &name("b")));
            (result, ours(root.path()))
        };
        // A link that was made and whose answer got lost, whatever is heard instead.
        for errno in [Errno::EXIST, Errno::TIMEDOUT, Errno::IO] {
            let (result, names) = heard(DoneBut(errno), &[Done], None);
            result.unwrap();
            assert_eq!(names, ["b"]);
            let (result, names) = heard(DoneBut(errno), &[], Some(2));
            assert!(matches!(result, Err(FsError::TwoNames(_))), "{result:?}");
            assert_eq!(names, ["a", "b"]);
        }
        let (result, names) = heard(Not(Errno::TIMEDOUT), &[], None);
        assert!(matches!(result, Err(FsError::Unreachable(_))), "{result:?}");
        assert_eq!(names, ["a"]);

        // Refused both times: as if nothing had been.
        let (result, names) = heard(Done, &[Not(Errno::BUSY), Not(Errno::ACCESS), Done], None);
        assert!(matches!(result, Err(FsError::Io(_))), "{result:?}");
        assert_eq!(names, ["a"]);
        // One of the two was not answered: it may still be carried out, so the new name stays.
        for unlinks in [
            [Not(Errno::ACCESS), Later(Errno::TIMEDOUT)],
            [Later(Errno::TIMEDOUT), Not(Errno::BUSY)],
        ] {
            let (result, names) = heard(Done, &unlinks, None);
            assert!(matches!(result, Err(FsError::TwoNames(_))), "{result:?}");
            assert_eq!(names, ["a", "b"]);
        }
        // The new name was taken back, which is not heard and not seen either: one name is left.
        let (result, names) = heard(
            Done,
            &[
                Not(Errno::ACCESS),
                Not(Errno::ACCESS),
                DoneBut(Errno::TIMEDOUT),
            ],
            Some(5),
        );
        let error = result.unwrap_err();
        assert!(matches!(error, FsError::TwoNames(_)), "{error:?}");
        assert!(
            error.to_string().contains("look before removing any"),
            "{error}"
        );
        assert_eq!(names, ["a"]);
    }

    /// The answer of an ordinary rename gets lost, and the second question is answered "no such
    /// file".
    #[test]
    fn a_rename_that_was_done_is_no_error() {
        let root = tempfile::tempdir().unwrap();
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let (a, b) = (name("a"), name("b"));
        let try_it = |answer: Answer, blind: Option<usize>| {
            std::fs::write(root.path().join("a"), b"ours").unwrap();
            std::fs::write(root.path().join("b"), b"old").unwrap();
            let file = id_of(&mut System, (&dir, &a)).unwrap();
            let mut disk = Told {
                rename: answer,
                blind,
                ..Told::new(root.path())
            };
            let result = rename(&mut disk, file, (&dir, &a), (&dir, &b));
            (result, ours(root.path()))
        };
        for errno in [Errno::NOENT, Errno::TIMEDOUT, Errno::IO] {
            let (result, names) = try_it(DoneBut(errno), None);
            result.unwrap();
            assert_eq!(names, ["b"], "{errno:?}");
            // Neither look may be missing.
            for blind in [0, 1] {
                let (result, _) = try_it(DoneBut(errno), Some(blind));
                result.unwrap_err();
            }
            let (result, names) = try_it(Not(errno), None);
            result.unwrap_err();
            assert_eq!(names, ["a"], "{errno:?}");
        }

        // A file that had both names before was not renamed.
        std::fs::write(root.path().join("a"), b"ours").unwrap();
        std::fs::remove_file(root.path().join("b")).unwrap();
        std::fs::hard_link(root.path().join("a"), root.path().join("b")).unwrap();
        let file = id_of(&mut System, (&dir, &a)).unwrap();
        let mut disk = Told {
            rename: Not(Errno::ACCESS),
            ..Told::new(root.path())
        };
        assert!(matches!(
            rename(&mut disk, file, (&dir, &a), (&dir, &b)),
            Err(FsError::Denied(_))
        ));
    }

    /// Others who come between the steps.
    #[test]
    fn somebody_elses_file_is_neither_taken_for_ours_nor_removed() {
        /// Runs something before the link, or after the first removal.
        struct Between<'a> {
            before_link: &'a dyn Fn(),
            after_unlink: &'a dyn Fn(),
            unlinks: usize,
        }

        impl Disk for Between<'_> {
            fn look(&mut self, dir: &Dir, name: &FileName) -> Result<Option<Entry>, FsError> {
                System.look(dir, name)
            }
            fn rename(
                &mut self,
                from: (&Dir, &FileName),
                to: (&Dir, &FileName),
            ) -> Result<(), Errno> {
                System.rename(from, to)
            }
            fn rename_new(
                &mut self,
                _from: (&Dir, &FileName),
                _to: (&Dir, &FileName),
            ) -> Result<(), Errno> {
                Err(Errno::INVAL)
            }
            fn link(
                &mut self,
                from: (&Dir, &FileName),
                to: (&Dir, &FileName),
            ) -> Result<(), Errno> {
                (self.before_link)();
                System.link(from, to)
            }
            fn unlink(&mut self, dir: &Dir, name: &FileName) -> Result<(), Errno> {
                self.unlinks += 1;
                assert_eq!(self.unlinks, 1, "what is there now is not ours to remove");
                System.unlink(dir, name)?;
                (self.after_unlink)();
                Err(Errno::IO)
            }
        }

        let root = tempfile::tempdir().unwrap();
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let theirs = |name: &str| std::fs::write(root.path().join(name), b"theirs").unwrap();
        std::fs::write(root.path().join("a"), b"ours").unwrap();
        // Another one takes the new name first.
        let mut disk = Between {
            before_link: &|| theirs("b"),
            after_unlink: &|| (),
            unlinks: 0,
        };
        let result = rename_new_on(&mut disk, (&dir, &name("a")), (&dir, &name("b")));
        assert!(matches!(result, Err(FsError::AlreadyExists)), "{result:?}");
        assert_eq!(ours(root.path()), ["a"]);
        // Another one puts a file under the old name, after ours has gone from there. Its number may
        // not be the one ours has: ours still exists, as `c`.
        let mut disk = Between {
            before_link: &|| (),
            after_unlink: &|| theirs("a"),
            unlinks: 0,
        };
        rename_new_on(&mut disk, (&dir, &name("a")), (&dir, &name("c"))).unwrap();
        assert_eq!(ours(root.path()), ["c"]);
        assert_eq!(std::fs::read(root.path().join("a")).unwrap(), b"theirs");
    }
}
