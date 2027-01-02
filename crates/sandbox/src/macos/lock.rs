//! Locking this process in: the profile, and the proof that it holds (docs/PORT.md 5.1 and 5.3).

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use rustix::fs::OFlags;

use super::error::Error;
use super::folder::{open_real, same_file};
use super::hygiene::{limit_open_files, m1_limit_memory};
use super::profile::{Profile, m1_profile};
use super::tries::Witnesses;
use super::{parent, raw};
use crate::{GrantedFolder, LockFacts, LockPart, Lockdown, MacosFacts, Support, Why};

/// No link anywhere in a path.
pub(super) const NO_LINKS: OFlags = OFlags::NOFOLLOW_ANY;

/// Where an open file is (`F_GETPATH`).
pub(super) fn real_path(fd: &OwnedFd) -> io::Result<PathBuf> {
    let path = rustix::fs::getpath(fd)?;
    Ok(PathBuf::from(std::ffi::OsString::from_vec(
        path.into_bytes(),
    )))
}

/// See [`lock`](crate::lock). The order:
///
/// 1. the folders are still where they were opened;
/// 2. the witnesses: what has to be refused afterwards works now, or the later refusal would prove
///    nothing;
/// 3. the limit on open files, which until now is the highest that any kind has, and the one on memory,
///    while there is one thread;
/// 4. the thread that ends this process with the main process;
/// 5. nothing is open that was not given: the profile closes nothing, and a file that is open stays
///    usable. It is refused and not closed, because whoever opened it may use its number later, and
///    because the system ends a process that closes some of its own;
/// 6. the profile, for every thread and for good;
/// 7. the witnesses again: each must be refused, with the lock's own error.
pub(crate) fn lock(what: &Lockdown<'_>, without: Option<LockPart>) -> Result<LockFacts, Error> {
    for folder in what.folders {
        check_folder(folder)?;
    }
    let witnesses = Witnesses::look(what.folders)?;
    limit_open_files(what.open_files()).map_err(Error::OpenFiles)?;
    m1_limit_memory(what.role.memory()).map_err(Error::Memory)?;
    let queue = parent::watch_parent()?;
    let open = raw::open_descriptors().map_err(Error::Descriptors)?;
    if let Some(stray) = stray(&open, &given(what, queue)) {
        return Err(Error::LeftOpen(stray));
    }
    let profile = m1_profile(what.folders)
        .map_err(|_| Error::Profile("a folder's path holds a zero".to_owned()))?;
    let locked = without != Some(LockPart::Walls);
    if locked {
        take(&profile)?;
    }
    let tried = if without == Some(LockPart::Tries) {
        0
    } else {
        witnesses.try_again()?
    };
    Ok(LockFacts::Macos(MacosFacts {
        profile: locked,
        tried,
    }))
}

/// What a worker may have open: standard input, output and error, its channel, its folders, and the
/// queue that waits for the end of the main process.
fn given(what: &Lockdown<'_>, queue: RawFd) -> Vec<RawFd> {
    let folders = what.folders.iter().map(|folder| folder.handle.as_raw_fd());
    [0, 1, 2, what.channel.as_raw_fd(), queue]
        .into_iter()
        .chain(folders)
        .collect()
}

/// The first open descriptor that was not given.
fn stray(open: &[RawFd], given: &[RawFd]) -> Option<RawFd> {
    open.iter().copied().find(|fd| !given.contains(fd))
}

/// The profile goes by paths, so the path must still lead to the folder that was handed over.
fn check_folder(folder: &GrantedFolder) -> Result<(), Error> {
    let moved = || Error::FolderMoved(folder.path.clone());
    let failed = |source| Error::Folder {
        path: folder.path.clone(),
        source,
    };
    if real_path(&folder.handle).map_err(failed)? != folder.path {
        return Err(moved());
    }
    let there = open_real(&folder.path).map_err(failed)?;
    if same_file(&there, &folder.handle).map_err(failed)? {
        Ok(())
    } else {
        Err(moved())
    }
}

fn take(profile: &Profile) -> Result<(), Error> {
    raw::sandbox_init(&profile.text, &profile.parameters).map_err(|refused| match refused {
        raw::Refused::Missing(name) => Error::FunctionMissing(name),
        raw::Refused::Text(text) => Error::Profile(text),
    })
}

/// See [`support`](crate::support). There is no lock with a wall missing here.
pub(crate) fn support() -> Support {
    match raw::missing_function() {
        Some(name) => Support::None(Why::FunctionMissing(name)),
        None => Support::Full,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DirAccess;
    use std::os::fd::AsFd;

    #[test]
    fn this_system_has_every_function() {
        assert_eq!(support(), Support::Full);
    }

    #[test]
    fn only_what_was_given_may_be_open() {
        assert_eq!(stray(&[0, 1, 2, 3, 9], &[0, 1, 2, 3, 9, 4]), None);
        assert_eq!(stray(&[0, 1, 2, 3, 5, 9], &[0, 1, 2, 3, 9]), Some(5));
        let channel = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        let folder = GrantedFolder::open(&std::env::temp_dir(), DirAccess::ReadOnly).unwrap();
        let folders = [folder];
        let what = Lockdown {
            role: crate::LockRole::Session,
            session: crate::SessionKind::default(),
            channel: channel.as_fd(),
            folders: &folders,
            allow_reduced: false,
        };
        let given = given(&what, 99);
        let folder = folders[0].handle.as_raw_fd();
        assert_eq!(given, [0, 1, 2, channel.as_raw_fd(), 99, folder]);
        // The system lists what is open.
        let open = raw::open_descriptors().unwrap();
        assert!(open.contains(&folder) && open.contains(&channel.as_raw_fd()));
        assert!(!open.contains(&99_999));
    }

    /// More than the first list has room for.
    #[test]
    fn a_long_list_is_not_cut() {
        let files: Vec<_> = (0..100)
            .map(|_| OwnedFd::from(std::fs::File::open("/dev/null").unwrap()))
            .collect();
        let open = raw::open_descriptors().unwrap();
        assert!(files.iter().all(|file| open.contains(&file.as_raw_fd())));
    }

    #[test]
    fn a_folder_that_was_moved_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let inside = dir.path().join("folder");
        std::fs::create_dir(&inside).unwrap();
        let folder = GrantedFolder::open(&inside, DirAccess::ReadOnly).unwrap();
        check_folder(&folder).unwrap();
        std::fs::rename(&inside, dir.path().join("elsewhere")).unwrap();
        assert!(matches!(check_folder(&folder), Err(Error::FolderMoved(_))));
        // Another folder in its place does not make it right.
        std::fs::create_dir(&inside).unwrap();
        assert!(matches!(check_folder(&folder), Err(Error::FolderMoved(_))));
    }
}
