//! Windows: a path is UTF-16, kept as UTF-8. One with half a character in it (an unpaired surrogate)
//! has no such form and is not kept.

use std::path::{Path, PathBuf};

pub(crate) fn encode(path: &Path) -> Option<Vec<u8>> {
    Some(path.to_str()?.as_bytes().to_vec())
}

pub(crate) fn decode(bytes: Vec<u8>) -> Option<PathBuf> {
    String::from_utf8(bytes).ok().map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    use super::*;

    #[test]
    fn half_a_character_is_not_kept() {
        let half = PathBuf::from(OsString::from_wide(&[0x43, 0x3A, 0x5C, 0xD800]));
        assert_eq!(encode(&half), None);
        assert_eq!(decode(vec![0xFF]), None);
    }
}
