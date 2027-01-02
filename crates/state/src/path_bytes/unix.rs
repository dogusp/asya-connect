//! Linux and macOS: a path is bytes already.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

#[allow(
    clippy::unnecessary_wraps,
    reason = "on Windows there are paths this cannot keep"
)]
pub(crate) fn encode(path: &Path) -> Option<Vec<u8>> {
    Some(path.as_os_str().as_bytes().to_vec())
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "on Windows there are bytes that are no path"
)]
pub(crate) fn decode(bytes: Vec<u8>) -> Option<PathBuf> {
    Some(OsString::from_vec(bytes).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_that_is_no_text_comes_back_as_it_was() {
        let bytes = b"/home/u/\xff\xfe".to_vec();
        let path = decode(bytes.clone()).unwrap();
        assert_eq!(encode(&path), Some(bytes));
    }
}
