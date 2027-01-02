use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;
use std::path::PathBuf;

/// Folders with a newline and a space in their names, and with bytes that are no text.
pub(super) fn odd_roots() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/srv/a b\nc"),
        PathBuf::from(OsString::from_vec(b"/srv/\xff\xfe".to_vec())),
    ]
}
