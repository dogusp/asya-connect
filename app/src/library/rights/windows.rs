//! Windows: a folder by its access list, a file by holding it open for nobody else.

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Everybody, whatever the language of Windows.
const EVERYBODY: &str = "*S-1-1-0";

pub(crate) struct Denied(PathBuf);

impl Drop for Denied {
    fn drop(&mut self) {
        icacls(&self.0, ["/remove:d", EVERYBODY]);
    }
}

fn icacls<const N: usize>(path: &Path, arguments: [&str; N]) {
    let status = Command::new("icacls")
        .arg(path)
        .args(arguments)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
}

/// Nothing can be made, renamed or removed in the folder `dir`.
pub(crate) fn read_only(dir: &Path) -> Denied {
    // `WD` and `AD` are to make files and folders in it, `DC` to remove what is in it.
    icacls(dir, ["/deny", &format!("{EVERYBODY}:(WD,AD,DC)")]);
    Denied(dir.to_owned())
}

/// The file at `path` is there and cannot be read.
pub(crate) fn unreadable(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .unwrap()
}
