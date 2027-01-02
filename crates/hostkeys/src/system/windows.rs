//! Windows: in `%ProgramData%\\ssh`, as in OpenSSH for Windows.
//!
//! `ProgramData` lets every user of the computer make folders. Where OpenSSH's server was never
//! installed, anybody can be the first to make `ssh` there and put keys of their own in it. So a file
//! is read only if nobody but the user and the administrators can change its folder; otherwise it
//! is reported as one that could not be read.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use asya_connect_fs::{Folder, FsError, Privacy, place_of};

pub(crate) fn files() -> Vec<PathBuf> {
    files_in(std::env::var_os("ProgramData"))
}

/// None when the variable says nothing useful. It is the user's own to change; what it leads to is
/// checked.
fn files_in(program_data: Option<OsString>) -> Vec<PathBuf> {
    let Some(folder) = program_data
        .map(PathBuf::from)
        .filter(|folder| folder.is_absolute())
    else {
        return Vec::new();
    };
    let ssh = folder.join("ssh");
    vec![ssh.join("ssh_known_hosts"), ssh.join("ssh_known_hosts2")]
}

pub(crate) fn read(path: &Path, max: u64) -> Result<Option<Vec<u8>>, FsError> {
    let place = place_of(path)?;
    match Folder::open(&place.folder, Privacy::Private) {
        Ok(folder) => Ok(folder.read(&place.name, max)?.map(|(contents, _)| contents)),
        Err(FsError::NotFound) => Ok(None),
        // There is nothing to miss in a folder without the file, whoever it belongs to.
        Err(error) => match path.symlink_metadata() {
            Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Err(error),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn the_files_are_in_program_data() {
        assert_eq!(
            files_in(Some("C:\\ProgramData".into())),
            [
                PathBuf::from("C:\\ProgramData\\ssh\\ssh_known_hosts"),
                PathBuf::from("C:\\ProgramData\\ssh\\ssh_known_hosts2"),
            ]
        );
        assert!(files_in(None).is_empty());
        assert!(files_in(Some("ProgramData".into())).is_empty());
        // And this computer has such a folder.
        assert_eq!(files().len(), 2);
    }

    #[test]
    fn a_folder_everybody_can_change_is_not_believed() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = dir.path().join("ssh");
        let file = ssh.join("ssh_known_hosts");
        assert!(read(&file, 100).unwrap().is_none());
        std::fs::create_dir(&ssh).unwrap();
        std::fs::write(&file, b"keys").unwrap();
        assert_eq!(read(&file, 100).unwrap().unwrap(), b"keys");
        let status = Command::new("icacls")
            .arg(&ssh)
            .args(["/grant", "*S-1-1-0:(OI)(CI)M"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(matches!(read(&file, 100), Err(FsError::Unsafe(_))));
        // The other file is not there: nothing to report.
        assert!(read(&ssh.join("ssh_known_hosts2"), 100).unwrap().is_none());
    }
}
