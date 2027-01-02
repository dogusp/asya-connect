//! Linux and macOS: by the mode.

use std::fs::{Permissions, metadata, set_permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

pub(crate) struct Taken(PathBuf, u32);

impl Drop for Taken {
    fn drop(&mut self) {
        set_permissions(&self.0, Permissions::from_mode(self.1)).unwrap();
    }
}

fn take(path: &Path, mode: u32) -> Taken {
    let before = metadata(path).unwrap().permissions().mode();
    set_permissions(path, Permissions::from_mode(mode)).unwrap();
    Taken(path.to_owned(), before)
}

/// Nothing can be made, renamed or removed in the folder `dir`.
pub(crate) fn read_only(dir: &Path) -> Taken {
    take(dir, 0o500)
}

/// The file at `path` is there and cannot be read.
pub(crate) fn unreadable(path: &Path) -> Taken {
    take(path, 0)
}
