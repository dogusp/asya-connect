//! Locking this process in: the profile, and the proof that it holds (docs/PORT.md 5.1 and 5.3).

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use rustix::fs::OFlags;

use super::error::Error;
use super::folder::{open_real, same_file};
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
/// 3. the thread that ends this process with the main process;
/// 4. the profile, for every thread and for good;
/// 5. the witnesses again: each must be refused, with the lock's own error.
pub(crate) fn lock(what: &Lockdown<'_>, without: Option<LockPart>) -> Result<LockFacts, Error> {
    for folder in what.folders {
        check_folder(folder)?;
    }
    let witnesses = Witnesses::look(what.folders)?;
    parent::watch_parent()?;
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

    #[test]
    fn this_system_has_every_function() {
        assert_eq!(support(), Support::Full);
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
