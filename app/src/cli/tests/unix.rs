use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;

/// An option with a byte that is no text.
pub(super) fn bad_option() -> OsString {
    OsString::from_vec(vec![b'-', b'-', 0xff, b'x'])
}
