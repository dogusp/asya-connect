//! No folder is handed over on Windows (docs/PORT.md 3.3): a locked worker's token is allowed
//! nothing, and the system checks it again for each file opened through a folder's handle.

use std::io;
use std::path::Path;

use crate::{DirAccess, GrantedFolder};

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "a worker cannot be given a folder on Windows; the main process opens its files",
    )
}

/// See [`GrantedFolder::open`]. Always an error.
pub(crate) fn open_folder(_: &Path, _: DirAccess) -> io::Result<GrantedFolder> {
    Err(refused())
}

/// See [`GrantedFolder::received`]. Always an error.
pub(crate) fn received_folder(_: usize, _: DirAccess) -> io::Result<GrantedFolder> {
    Err(refused())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_are_no_folders_here() {
        let kind = |result: io::Result<GrantedFolder>| result.unwrap_err().kind();
        let access = DirAccess::ReadOnly;
        assert_eq!(
            kind(GrantedFolder::open(Path::new(r"C:\Windows"), access)),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            kind(GrantedFolder::received(0, access)),
            io::ErrorKind::Unsupported
        );
    }
}
