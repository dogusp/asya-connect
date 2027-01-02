//! The steps taken in a source's folder, on top of `asya-connect-fs`, which does them on each
//! system.
//!
//! Every name inside a source is opened in the folder above it, one name at a time, never through a
//! symbolic link or a junction: nothing (and no name swapped for a link while we look) leads outside
//! the source. That is also why a path inside a source may be longer than what Windows takes in one
//! call. The source's own folder is the user's choice, and may be reached through links.
//!
//! What is here is what a source adds to that: its own hidden names for what is being written
//! (`crate::names`), listings with a limit, and what became of a change.

use std::ops::{ControlFlow, Deref};
use std::path::Path;

use asya_connect_fs::{
    Entry, FileName, Folder, FsError, NameProblem, Privacy, Replace, Signature, Synced, Written,
};

use crate::names::{ItemPath, temp_name};

/// Opens a source's own folder. What is made in it gets the rights the folder gives: a source may be
/// a team's.
pub(crate) fn open_root(root: &Path) -> Result<Folder, FsError> {
    Folder::open(root, Privacy::AsTheFolder)
}

/// An open folder of a source: its own, or one below it.
#[derive(Debug)]
pub(crate) enum Place<'a> {
    Root(&'a Folder),
    Below(Folder),
}

impl Deref for Place<'_> {
    type Target = Folder;

    fn deref(&self) -> &Folder {
        match self {
            Self::Root(folder) => folder,
            Self::Below(folder) => folder,
        }
    }
}

/// Opens the folder at `path` inside the source, one name at a time. Only the last one stays open:
/// Windows renames no folder while anything in it is.
pub(crate) fn open_path<'a>(root: &'a Folder, path: &ItemPath) -> Result<Place<'a>, FsError> {
    let mut place = Place::Root(root);
    for name in path.components() {
        place = Place::Below(open_dir(&place, name)?);
    }
    Ok(place)
}

/// Opens the folder `name` in `dir`.
pub(crate) fn open_dir(dir: &Folder, name: &str) -> Result<Folder, FsError> {
    dir.sub(&FileName::new(name)?)
}

/// What `name` in `dir` is; `None` when there is nothing.
pub(crate) fn look(dir: &Folder, name: &str) -> Result<Option<Entry>, FsError> {
    dir.look(&FileName::new(name)?)
}

/// Reads the ordinary file `name`, at most `max` bytes, with its signature; `None` when there is
/// none.
pub(crate) fn read(
    dir: &Folder,
    name: &str,
    max: u64,
) -> Result<Option<(Vec<u8>, Signature)>, FsError> {
    dir.read(&FileName::new(name)?, max)
}

/// Writes the file `name`, whole or not at all, through a hidden file of ours beside it, whose name
/// says when it was made (`crate::Source::sweep_leftovers`).
pub(crate) fn write(
    dir: &Folder,
    name: &str,
    contents: &[u8],
    replace: Replace,
) -> Result<Written, FsError> {
    #[cfg(test)]
    lost::before(lost::Step::Write)?;
    let written = dir.write_through(
        &FileName::new(temp_name(name))?,
        &FileName::new(name)?,
        contents,
        replace,
    )?;
    #[cfg(test)]
    lost::after(lost::Step::Write)?;
    Ok(written)
}

/// Renames `old` to `new` in the folder `into`, in the place of nothing. Says whether both folders'
/// names are on the disk: once it is renamed, that is no error.
pub(crate) fn rename(dir: &Folder, old: &str, into: &Folder, new: &str) -> Result<Synced, FsError> {
    #[cfg(test)]
    lost::before(lost::Step::Rename)?;
    dir.rename_new(&FileName::new(old)?, into, &FileName::new(new)?)?;
    #[cfg(test)]
    lost::after(lost::Step::Rename)?;
    let synced = sync(into);
    Ok(if std::ptr::eq(dir, into) {
        synced
    } else {
        weaker(synced, sync(dir))
    })
}

/// Makes the folder `name`.
pub(crate) fn make_dir(dir: &Folder, name: &str) -> Result<(), FsError> {
    dir.make(&FileName::new(name)?)
}

/// Removes `name` and everything in it; no error when there is none.
pub(crate) fn remove(dir: &Folder, name: &str) -> Result<(), FsError> {
    dir.remove_all(&FileName::new(name)?).map(drop)
}

/// Whether the folder's names are on the disk now.
pub(crate) fn sync(dir: &Folder) -> Synced {
    dir.sync().unwrap_or(Synced::Failed)
}

/// What holds of two steps together.
pub(crate) fn weaker(a: Synced, b: Synced) -> Synced {
    match (a, b) {
        (Synced::Failed, _) | (_, Synced::Failed) => Synced::Failed,
        (Synced::NotOffered, _) | (_, Synced::NotOffered) => Synced::NotOffered,
        (Synced::Done, Synced::Done) => Synced::Done,
    }
}

/// Whether nothing that could be used is there: no such name, a link, or a file in a folder's place.
pub(crate) fn is_gone(error: &FsError) -> bool {
    matches!(
        error,
        FsError::NotFound | FsError::NotAFolder | FsError::Link
    )
}

/// A name in a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    /// The name; what is not Unicode is U+FFFD in it.
    pub(crate) name: String,
    /// Why this system cannot use it, if it cannot. Windows lists names made elsewhere that it opens
    /// for nobody (`a:b`).
    pub(crate) problem: Option<NameProblem>,
}

/// The names in a folder, sorted, at most `max` of them; the flag says whether more were there.
pub(crate) fn list(dir: &Folder, max: usize) -> Result<(Vec<Listed>, bool), FsError> {
    let mut names = Vec::new();
    let mut more = false;
    dir.names(|raw| {
        if names.len() == max {
            more = true;
            return ControlFlow::Break(());
        }
        names.push(match raw.to_str() {
            Some(name) => Listed {
                problem: FileName::new(&*name).err(),
                name: name.into_owned(),
            },
            None => Listed {
                name: raw.to_lossy(),
                problem: Some(NameProblem::NotText),
            },
        });
        ControlFlow::Continue(())
    })?;
    names.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((names, more))
}

/// Calls `each` with every name that is text, until it says to stop, at most `max` names of any kind.
/// Returns how many there were, and whether the limit ended it. Nothing is kept, so a folder of any
/// size costs no memory. What `each` is given is not to be removed before this returns: removing
/// while a folder is listed can upset the listing.
pub(crate) fn each_name(
    dir: &Folder,
    max: usize,
    mut each: impl FnMut(&str) -> ControlFlow<()>,
) -> Result<(usize, bool), FsError> {
    let mut looked = 0;
    let mut more = false;
    dir.names(|raw| {
        if looked == max {
            more = true;
            return ControlFlow::Break(());
        }
        looked += 1;
        raw.to_str()
            .map_or(ControlFlow::Continue(()), |name| each(&name))
    })?;
    Ok((looked, more))
}

/// A server whose answer gets lost, for the tests: the next step of a kind fails, done or not.
#[cfg(test)]
pub(crate) mod lost {
    use std::cell::RefCell;

    use super::FsError;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        Write,
        Rename,
    }

    struct Lost {
        step: Step,
        done: bool,
        error: FsError,
        then: Box<dyn FnOnce()>,
    }

    thread_local! {
        static NEXT: RefCell<Option<Lost>> = const { RefCell::new(None) };
    }

    /// The next `step` of this thread is done or not, then `then` happens, and it fails with `error`.
    pub(crate) fn next(step: Step, done: bool, error: FsError, then: impl FnOnce() + 'static) {
        NEXT.set(Some(Lost {
            step,
            done,
            error,
            then: Box::new(then),
        }));
    }

    /// Whether what [`next`] asked for has not happened yet.
    pub(crate) fn is_waiting() -> bool {
        NEXT.with_borrow(Option::is_some)
    }

    pub(super) fn before(step: Step) -> Result<(), FsError> {
        happen(step, false)
    }

    pub(super) fn after(step: Step) -> Result<(), FsError> {
        happen(step, true)
    }

    fn happen(step: Step, done: bool) -> Result<(), FsError> {
        let lost = NEXT
            .with_borrow_mut(|next| next.take_if(|lost| lost.step == step && lost.done == done));
        match lost {
            Some(lost) => {
                (lost.then)();
                Err(lost.error)
            }
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::{is_hidden, trash_name};

    fn open(dir: &tempfile::TempDir) -> Folder {
        open_root(dir.path()).unwrap()
    }

    #[test]
    fn what_is_written_is_whole_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let root = open(&dir);
        let first = write(&root, "a.toml", b"one", Replace::New).unwrap();
        assert!(matches!(
            write(&root, "a.toml", b"two", Replace::New),
            Err(FsError::AlreadyExists)
        ));
        let second = write(&root, "a.toml", b"three", Replace::Existing).unwrap();
        assert_ne!(first.signature, second.signature);
        let (bytes, signature) = read(&root, "a.toml", 100).unwrap().unwrap();
        assert_eq!(
            (bytes.as_slice(), signature),
            (&b"three"[..], second.signature)
        );
        assert!(matches!(
            read(&root, "a.toml", 4),
            Err(FsError::TooLarge { max: 4 })
        ));
        assert!(read(&root, "none", 100).unwrap().is_none());
        let (names, more) = list(&root, 10).unwrap();
        assert_eq!((names.len(), more), (1, false), "{names:?}");
    }

    #[test]
    fn a_path_is_opened_name_by_name() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/file"), b"x").unwrap();
        let root = open(&dir);
        let at = |path: &str| open_path(&root, &ItemPath::parse(path).unwrap());
        assert!(matches!(at("").unwrap(), Place::Root(_)));
        write(&at("a/b").unwrap(), "x", b"x", Replace::New).unwrap();
        assert!(dir.path().join("a/b/x").exists());
        for path in ["c", "a/file", "a/file/x"] {
            let error = at(path).unwrap_err();
            assert!(is_gone(&error), "{path}: {error:?}");
        }
    }

    /// No folder of ours is in the way of a rename, which Windows would refuse.
    #[test]
    fn a_folder_opened_in_passing_can_be_renamed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b/c")).unwrap();
        let root = open(&dir);
        let c = open_path(&root, &ItemPath::parse("a/b/c").unwrap()).unwrap();
        drop(c);
        let a = open_path(&root, &ItemPath::parse("a").unwrap()).unwrap();
        rename(&a, "b", &root, "moved").unwrap();
        assert!(dir.path().join("moved/c").exists());
        assert!(matches!(
            rename(&root, "moved", &root, "a"),
            Err(FsError::AlreadyExists)
        ));
        assert!(matches!(
            rename(&root, "none", &root, "x"),
            Err(FsError::NotFound)
        ));
    }

    #[test]
    fn listings_are_sorted_and_have_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["b", "a", "c"] {
            std::fs::write(dir.path().join(name), b"").unwrap();
        }
        let root = open(&dir);
        let (names, more) = list(&root, 3).unwrap();
        let names: Vec<_> = names.into_iter().map(|listed| listed.name).collect();
        assert_eq!(
            (names, more),
            (vec!["a".into(), "b".into(), "c".into()], false)
        );
        let (names, more) = list(&root, 2).unwrap();
        assert_eq!((names.len(), more), (2, true));
        let go_on = |_: &str| ControlFlow::Continue(());
        assert_eq!(each_name(&root, 3, go_on).unwrap(), (3, false));
        assert_eq!(each_name(&root, 2, go_on).unwrap(), (2, true));
        let stop = |_: &str| ControlFlow::Break(());
        assert_eq!(each_name(&root, 9, stop).unwrap(), (1, false));
    }

    #[test]
    fn removing_takes_everything_and_is_no_error_twice() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("gone/inner")).unwrap();
        std::fs::write(dir.path().join("gone/inner/f"), b"x").unwrap();
        let root = open(&dir);
        remove(&root, "gone").unwrap();
        assert!(!dir.path().join("gone").exists());
        remove(&root, "gone").unwrap();
    }

    #[test]
    fn two_steps_are_as_good_as_the_weaker_one() {
        use Synced::{Done, Failed, NotOffered};
        assert_eq!(weaker(Done, Done), Done);
        assert_eq!(weaker(Done, NotOffered), NotOffered);
        assert_eq!(weaker(NotOffered, Done), NotOffered);
        assert_eq!(weaker(NotOffered, Failed), Failed);
        assert_eq!(weaker(Failed, Done), Failed);
    }

    #[test]
    fn our_temporary_names_are_hidden_and_usable_everywhere() {
        let long = "x".repeat(255);
        // Cut to 255 bytes, they end in a dot or a space.
        let dots = ". ".repeat(127);
        for name in ["web.toml", &long, &dots] {
            for hidden in [temp_name(name), trash_name(name)] {
                assert!(is_hidden(&hidden));
                assert_eq!(FileName::new(&hidden).unwrap().portable(), Ok(()));
            }
        }
    }
}
