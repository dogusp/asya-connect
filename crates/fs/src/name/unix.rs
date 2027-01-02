//! Names on Linux and macOS: bytes without `/` and NUL, at most 255 of them.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

use super::NameProblem;

/// `NAME_MAX` of both systems.
const NAME_MAX: usize = 255;

/// A name as `readdir` gives it.
pub(crate) type Raw<'a> = &'a [u8];

pub(super) fn check(name: &OsStr) -> Result<(), NameProblem> {
    let name = name.as_bytes();
    if name.len() > NAME_MAX {
        return Err(NameProblem::TooLong);
    }
    if name.iter().any(|byte| matches!(byte, b'/' | 0)) {
        return Err(NameProblem::Character);
    }
    Ok(())
}

pub(super) fn to_os_string(name: Raw<'_>) -> OsString {
    OsStr::from_bytes(name).to_owned()
}

pub(super) fn to_str(name: Raw<'_>) -> Option<Cow<'_, str>> {
    std::str::from_utf8(name).ok().map(Cow::Borrowed)
}
