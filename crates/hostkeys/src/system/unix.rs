//! Linux and macOS: in `/etc/ssh`, where only the administrator can write. Read as OpenSSH reads
//! them, through any links.

use std::path::{Path, PathBuf};

use asya_connect_fs::{FsError, read_file};

pub(crate) fn files() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/etc/ssh/ssh_known_hosts"),
        PathBuf::from("/etc/ssh/ssh_known_hosts2"),
    ]
}

pub(crate) fn read(path: &Path, max: u64) -> Result<Option<Vec<u8>>, FsError> {
    read_file(path, max)
}
