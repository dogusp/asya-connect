//! How the path of a folder is kept in the database: as bytes, since a path need not be text
//! everywhere. One file per system; local state never leaves the computer, so the two forms never
//! meet.

#[cfg_attr(unix, path = "path_bytes/unix.rs")]
#[cfg_attr(windows, path = "path_bytes/windows.rs")]
mod sys;

pub(crate) use sys::{decode, encode};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn paths_come_back_as_they_were() {
        for text in [
            "downloads",
            "/home/u/\u{0130}ndirilenler",
            "C:\\Users\\u\\two words",
        ] {
            let bytes = encode(Path::new(text)).unwrap();
            assert_eq!(bytes, text.as_bytes());
            assert_eq!(decode(bytes).unwrap(), Path::new(text));
        }
    }
}
