//! Windows: in `%ProgramData%\\ssh`, as in OpenSSH for Windows.
//!
//! `ProgramData` lets every user of the computer make folders. Where OpenSSH's server was never
//! installed, anybody can be the first to make `ssh` there and put keys of their own in it, or make it a
//! link to a server of theirs. So a file is read only if no link leads to it and nobody but the user
//! and the administrators can change it and its folder ([`SystemPath`]); otherwise it is reported as one
//! that could not be read.

use std::path::{Path, PathBuf};

use asya_connect_fs::{Folder, Folders, FsError, Privacy, SystemPath, place_of};

pub(crate) fn files() -> Vec<PathBuf> {
    files_in(Folders::program_data())
}

/// None when the system does not say where the folder is.
fn files_in(program_data: Option<PathBuf>) -> Vec<PathBuf> {
    let Some(folder) = program_data else {
        return Vec::new();
    };
    let ssh = folder.join("ssh");
    vec![ssh.join("ssh_known_hosts"), ssh.join("ssh_known_hosts2")]
}

pub(crate) fn read(path: &Path, max: u64) -> Result<Option<Vec<u8>>, FsError> {
    if let Some(place) = SystemPath::of(path)? {
        return read_system(&place, max);
    }
    // One the user's configuration names, somewhere else.
    let place = place_of(path)?;
    match Folder::open(&place.folder, Privacy::Private).and_then(Folder::trusted) {
        Ok(folder) => Ok(folder.read(&place.name, max)?.map(|(contents, _)| contents)),
        Err(FsError::NotFound) => Ok(None),
        Err(error) => match path.symlink_metadata() {
            Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Err(error),
        },
    }
}

fn read_system(place: &SystemPath, max: u64) -> Result<Option<Vec<u8>>, FsError> {
    // There is nothing to miss in a folder without the file, whoever it belongs to.
    let Some(file) = place.read(max)? else {
        return Ok(None);
    };
    file.trusted.map(|()| Some(file.contents))
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn read_in(base: &Path, path: &Path) -> Result<Option<Vec<u8>>, FsError> {
        read_system(&SystemPath::below(base, path)?.unwrap(), 100)
    }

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
        // And this computer has such a folder.
        assert_eq!(files().len(), 2);
    }

    #[test]
    fn a_folder_everybody_can_change_is_not_believed() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = dir.path().join("ssh");
        let file = ssh.join("ssh_known_hosts");
        let read = |file: &Path| {
            let found = read_in(dir.path(), file);
            // The same for a file somewhere else.
            let named = super::read(file, 100);
            assert_eq!(found.as_ref().ok(), named.as_ref().ok());
            assert_eq!(
                matches!(found, Err(FsError::Unsafe(_))),
                matches!(named, Err(FsError::Unsafe(_)))
            );
            found
        };
        assert!(read(&file).unwrap().is_none());
        std::fs::create_dir(&ssh).unwrap();
        std::fs::write(&file, b"keys").unwrap();
        assert_eq!(read(&file).unwrap().unwrap(), b"keys");
        let status = Command::new("icacls")
            .arg(&ssh)
            .args(["/grant", "*S-1-1-0:(OI)(CI)M"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(matches!(read(&file), Err(FsError::Unsafe(_))));
        // The other file is not there: nothing to report.
        assert!(read(&ssh.join("ssh_known_hosts2")).unwrap().is_none());
    }

    /// Another name of the folder for everybody is that folder: what is in it is judged as there.
    #[test]
    fn a_file_of_the_configuration_may_lie_in_program_data_by_another_name() {
        let users = Folders::program_data().unwrap();
        let drive = users.components().next().unwrap();
        let all = Path::new(drive.as_os_str()).join(r"\Users\All Users\no such folder\keys");
        assert!(SystemPath::of(&all).unwrap().is_some());
        assert!(super::read(&all, 100).unwrap().is_none());
        // Nobody can say where this leads: it is no file that is not there, but an error.
        let past = Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolume1\ProgramData\ssh\keys");
        assert!(super::read(past, 100).is_err());
    }

    /// Somebody else made `ssh` first, as a link: to a folder that is the user's own here, and would be
    /// believed; to a server of theirs in earnest, where Windows would sign in as the user.
    #[test]
    fn a_link_in_the_place_of_the_folder_is_not_gone_to() {
        let dir = tempfile::tempdir().unwrap();
        let private = tempfile::tempdir().unwrap();
        std::fs::write(private.path().join("ssh_known_hosts"), b"keys").unwrap();
        let ssh = dir.path().join("ssh");
        let refused = || {
            for name in ["ssh_known_hosts", "ssh_known_hosts2"] {
                let error = read_in(dir.path(), &ssh.join(name)).unwrap_err();
                assert!(matches!(error, FsError::Link), "{name}: {error:?}");
            }
        };
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&ssh)
            .arg(private.path())
            .status()
            .unwrap();
        assert!(status.success());
        refused();
        std::fs::remove_dir(&ssh).unwrap();
        std::os::windows::fs::symlink_dir(r"\\server.invalid\share", &ssh)
            .expect("turn on Windows' developer mode");
        refused();
    }
}
