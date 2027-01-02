use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt as _;

/// An option with half of a surrogate pair.
pub(super) fn bad_option() -> OsString {
    OsString::from_wide(&[u16::from(b'-'), u16::from(b'-'), 0xd800, u16::from(b'x')])
}
