//! Who besides the user can read, change or replace a file or folder.
//!
//! One file per system: `check` (one folder or program), `tighten` (a folder), `others` (what they can
//! do with a file, by name; `others_by_list` also where a server keeps the list), `secure` (that file), `check_lock_file`, `keep` (a replaced file's rights,
//! for the new one) and `Held` (a new file whose rights keep even us from removing it).

use std::path::Path;

use crate::entry::Rights;
use crate::error::FsError;
use crate::file::Dir;
use crate::volume;

#[cfg_attr(unix, path = "rights/unix.rs")]
#[cfg_attr(windows, path = "rights/windows.rs")]
mod sys;

pub(crate) use sys::{Held, check_path, keep, others, others_by_list, secure, tighten};
#[cfg(windows)]
pub(crate) use sys::{check_handle, private_list, runs_as_system};

/// What is being checked, which decides what others may do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// The private folder itself: nobody else changes what is in it.
    Private,
    /// A folder above a private one: nobody else can rename or remove what is in it. Others may
    /// put files of their own there, where they cannot touch ours: `/tmp`, `C:\`. Also a folder
    /// above the one a program is in.
    Above,
    /// A program, or the folder it is in: nobody else puts anything there.
    Program,
}

/// What this computer can say about who opens the files of a disk. Whoever goes on after `Nothing` has
/// checked nothing, and passes that on: a decision of trust needs `Checked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a folder nobody checked is not one that was found to be private"]
pub(crate) enum Say {
    /// Everything: it is checked.
    Checked,
    /// Nothing: whoever made the file system or runs the server decides.
    Nothing,
}

/// Whether rights on the disk of `dir` can be checked, or why nothing private may be there.
pub(crate) fn say(dir: &Dir) -> Result<Say, FsError> {
    Ok(match volume::volume(dir)?.rights {
        Rights::Kept => Say::Checked,
        Rights::NotKept => return Err(FsError::NoRights),
        Rights::Unsure if !volume::RIGHTS_OF_SERVERS_COUNT => Say::Nothing,
        // What the mount shows is checked: it says who can reach the files from this computer.
        Rights::Unsure => Say::Checked,
    })
}

/// Checks a private folder that is open, and everything above its path: up to the user's home folder
/// if it is in there, otherwise up to the top. `path` has no links in it. Says whether there was
/// anything to check.
pub(crate) fn check_private(dir: &Dir, path: &Path, home: Option<&Path>) -> Result<Say, FsError> {
    if say(dir)? == Say::Nothing {
        return Ok(Say::Nothing);
    }
    sys::check(dir, path)?;
    if home == Some(path) {
        return Ok(Say::Checked);
    }
    sys::is_there(dir, path)?;
    for above in path.ancestors().skip(1) {
        check_path(above, Role::Above)?;
        if home == Some(above) {
            break;
        }
    }
    Ok(Say::Checked)
}

/// Checks the nearest folder that is there, open, before private ones are made below it: as a folder
/// above them, and everything above it. Nothing is made where it would be refused afterwards.
pub(crate) fn check_above(dir: &Dir, path: &Path, home: Option<&Path>) -> Result<(), FsError> {
    if say(dir)? == Say::Nothing {
        return Ok(());
    }
    sys::is_there(dir, path)?;
    for above in path.ancestors() {
        check_path(above, Role::Above)?;
        if home == Some(above) {
            break;
        }
    }
    Ok(())
}

/// Checks a lock file that was just opened in a private folder, and makes it the user's alone.
pub(crate) fn check_lock_file(
    dir: &Dir,
    file: &std::fs::File,
    links: u64,
    path: &Path,
) -> Result<(), FsError> {
    if links > 1 {
        return Err(crate::error::Unsafe::error(
            path,
            crate::error::UnsafeWhy::SecondName,
        ));
    }
    if volume::volume(dir)?.rights == Rights::Kept {
        sys::own(file, path)?;
    }
    Ok(())
}
