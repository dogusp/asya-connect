//! Linux and macOS: a path is bytes, and is kept as those.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

pub(super) fn to_bytes(path: &OsStr) -> Vec<u8> {
    path.as_bytes().to_vec()
}

pub(super) fn from_bytes(bytes: Vec<u8>) -> Option<OsString> {
    Some(OsString::from_vec(bytes))
}
