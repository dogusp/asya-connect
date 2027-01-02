//! Names on Windows: 16-bit units that need not be valid Unicode, at most 255 of them.
//!
//! The names go to `NtCreateFile`, which takes them as they are: `CON` or a name ending in a dot,
//! which the older calls would change into something else, are ordinary names there. So files that
//! Linux put on a share under such names can be opened.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};

use super::NameProblem;

/// The longest name NTFS, ReFS, FAT and SMB take, in UTF-16 units.
const NAME_MAX: usize = 255;

/// A name as a folder's listing gives it.
pub(crate) type Raw<'a> = &'a [u16];

pub(super) fn check(name: &OsStr) -> Result<(), NameProblem> {
    let mut units = 0;
    for unit in name.encode_wide() {
        units += 1;
        if units > NAME_MAX {
            return Err(NameProblem::TooLong);
        }
        // A surrogate is no character by itself, and none of the forbidden ones.
        if char::from_u32(u32::from(unit)).is_some_and(super::is_forbidden_on_windows) {
            return Err(NameProblem::Character);
        }
    }
    Ok(())
}

pub(super) fn to_os_string(name: Raw<'_>) -> OsString {
    OsString::from_wide(name)
}

pub(super) fn to_str(name: Raw<'_>) -> Option<Cow<'_, str>> {
    String::from_utf16(name).ok().map(Cow::Owned)
}
