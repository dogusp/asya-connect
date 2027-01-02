use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt as _;
use std::path::PathBuf;

/// A share, a name with a space and letters of several alphabets, and half of a surrogate pair.
pub(super) fn odd_roots() -> Vec<PathBuf> {
    let mut half: Vec<u16> = r"C:\srv\".encode_utf16().collect();
    half.push(0xd800);
    vec![
        PathBuf::from(r"\\server\share\team"),
        PathBuf::from("C:\\srv\\a b \u{11f} \u{6f22}"),
        PathBuf::from(OsString::from_wide(&half)),
    ]
}

#[test]
fn half_a_unit_is_no_path() {
    use super::super::sys::{from_bytes, to_bytes};
    let mut bytes = to_bytes(std::ffi::OsStr::new(r"C:\a"));
    assert!(from_bytes(bytes.clone()).is_some());
    bytes.pop();
    assert!(from_bytes(bytes).is_none());
}
