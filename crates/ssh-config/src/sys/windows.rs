//! Windows: the account's own name, `%ProgramData%\ssh`, and the access list of each file.

use std::path::{Path, PathBuf};

use asya_connect_fs::{Folder, Folders, FsError, Others, Privacy, home, place_of, read_file};

use super::Computer;
use crate::files::{Access, FileContent, FileData};
use crate::paths::Paths;
use crate::{ConfigError, raw};

/// What `getuid` always answers in OpenSSH for Windows (`w32_getuid`), and so what `%i` is there.
/// Windows has no number for a user. A made-up one of our own would only make a path with `%i` name
/// another file than `ssh` does.
const UID: u32 = 1;

/// Where the numbers of services are.
pub(crate) fn services_file() -> Option<PathBuf> {
    let folder = PathBuf::from(raw::system_folder().ok()?);
    Some(folder.join("drivers").join("etc").join("services"))
}

/// This computer and its user as OpenSSH for Windows takes them (`get_passwd`).
pub(crate) fn computer() -> Result<Computer, ConfigError> {
    let lookup = |error: std::io::Error| match error.kind() {
        std::io::ErrorKind::InvalidData => ConfigError::LocalUserNotUtf8,
        _ => ConfigError::LocalUserLookup(error),
    };
    let account = raw::user_name().map_err(lookup)?;
    let home = home().ok_or(ConfigError::NoLocalUser)?;
    if home.to_str().is_none() {
        return Err(ConfigError::LocalUserNotUtf8);
    }
    let program_data =
        Folders::program_data().and_then(|folder| folder.into_os_string().into_string().ok());
    Ok(Computer {
        user: name_of(&account, &raw::computer_name().map_err(lookup)?),
        uid: UID,
        home,
        host_name: raw::host_name().map_err(lookup)?,
        follows_home: true,
        paths: Paths::Windows { program_data },
    })
}

/// The name `ssh` gives an account (`DOMAIN\user`): `user` for one of this computer and for Windows
/// itself, `domain\user` for any other, in small letters.
fn name_of(account: &str, computer: &str) -> String {
    let name = match account.split_once('\\') {
        Some((domain, user))
            if domain.eq_ignore_ascii_case(computer)
                || domain.to_lowercase() == computer.to_lowercase()
                || user.eq_ignore_ascii_case("SYSTEM") =>
        {
            user
        }
        _ => account,
    };
    name.to_lowercase()
}

/// Reads a file within `max` bytes, through any links, as `fopen` does, with whether anybody but the
/// user and the administrators could have written it.
///
/// OpenSSH for Windows looks at the file's own access list alone (`check_secure_file_permission`).
/// Here its folder counts too: who can rename in it can put another file there, and the lists of the
/// file and of its folder are read one after the other.
pub(crate) fn read(path: &Path, max: u64) -> Result<Option<FileData>, ConfigError> {
    let failed = |error: FsError| match error {
        FsError::TooLarge { .. } => ConfigError::TooLarge(path.to_path_buf()),
        FsError::NotAFile => ConfigError::NotAFile(path.to_path_buf()),
        error => ConfigError::Read {
            path: path.to_path_buf(),
            source: error.into(),
        },
    };
    // A folder has no lines to believe or not.
    if std::fs::metadata(path).is_ok_and(|found| found.is_dir()) {
        return Ok(Some(FileData {
            content: FileContent::Directory,
            access: Access::Judged { safe: true },
        }));
    }
    match read_safe(path, max) {
        Ok(found) => Ok(found.map(|(bytes, safe)| FileData {
            content: FileContent::Text(bytes),
            access: Access::Judged { safe },
        })),
        Err(FsError::NotFound) => Ok(None),
        // Somebody else's file, a folder others can change, a disk without access lists: it is read
        // where nobody asks who wrote it (`ssh -F`).
        Err(FsError::Unsafe(_) | FsError::NoRights) => {
            let bytes = read_file(path, max).map_err(failed)?;
            Ok(bytes.map(|bytes| FileData {
                content: FileContent::Text(bytes),
                access: Access::Judged { safe: false },
            }))
        }
        Err(error) => Err(failed(error)),
    }
}

/// The file's contents, and whether only the user and the administrators can write it; an error when
/// that cannot be said of its folder.
fn read_safe(path: &Path, max: u64) -> Result<Option<(Vec<u8>, bool)>, FsError> {
    let place = place_of(path)?;
    let folder = Folder::open(&place.folder, Privacy::Private)?;
    // Nobody else can put another file there between the two questions.
    let Some(others) = folder.others(&place.name)? else {
        return Ok(None);
    };
    let found = folder.read(&place.name, max)?;
    Ok(found.map(|(bytes, _)| (bytes, others != Others::Write)))
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn grant(path: &Path, rights: &str) {
        let status = Command::new("icacls")
            .arg(path)
            .args(["/grant", &format!("*S-1-1-0:{rights}")])
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn is_allowed(path: &Path) -> bool {
        let data = read(path, 100).unwrap().unwrap();
        assert_eq!(data.content, FileContent::Text(b"Port 2\n".to_vec()));
        data.access.is_allowed(UID)
    }

    #[test]
    fn a_file_others_can_write_is_not_the_users_alone() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        std::fs::write(&file, "Port 2\n").unwrap();
        assert!(is_allowed(&file));
        grant(&file, "(R)");
        assert!(is_allowed(&file), "others may read it");
        grant(&file, "(M)");
        assert!(!is_allowed(&file));
    }

    #[test]
    fn a_file_in_a_folder_others_can_change_is_read_and_not_believed() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("ssh");
        std::fs::create_dir(&folder).unwrap();
        let file = folder.join("config");
        std::fs::write(&file, "Port 2\n").unwrap();
        grant(&folder, "(M)");
        assert!(!is_allowed(&file));
        assert!(read(&folder.join("missing"), 100).unwrap().is_none());
    }

    #[test]
    fn what_is_no_file_is_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let data = read(dir.path(), 100).unwrap().unwrap();
        assert_eq!(data.content, FileContent::Directory);
        assert!(read(&dir.path().join("missing"), 100).unwrap().is_none());
        assert!(
            read(&dir.path().join("no folder").join("x"), 100)
                .unwrap()
                .is_none()
        );
        let big = dir.path().join("big");
        std::fs::write(&big, [b'#'; 101]).unwrap();
        assert!(matches!(read(&big, 100), Err(ConfigError::TooLarge(_))));
        // A device is never read as a file, whatever folder it is asked for in.
        assert!(!matches!(
            read(&dir.path().join("NUL"), 100),
            Ok(Some(FileData {
                content: FileContent::Text(_),
                ..
            }))
        ));
    }

    #[test]
    fn accounts_are_named_as_ssh_names_them() {
        assert_eq!(name_of(r"DESK\Alice", "DESK"), "alice");
        assert_eq!(name_of(r"desk\Alice", "DESK"), "alice");
        assert_eq!(name_of(r"EXAMPLE\Alice", "DESK"), r"example\alice");
        assert_eq!(name_of(r"NT AUTHORITY\SYSTEM", "DESK"), "system");
        assert_eq!(name_of("Alice", "DESK"), "alice");
    }

    #[test]
    fn this_computer_is_known() {
        let computer = computer().unwrap();
        assert_eq!(computer.uid, 1);
        assert_eq!(computer.user, computer.user.to_lowercase());
        assert!(!computer.host_name.is_empty() && computer.home.is_dir());
        let system = computer.paths.system_file("ssh_config").unwrap();
        assert!(
            system
                .to_lowercase()
                .ends_with(r"\programdata\ssh\ssh_config")
        );
        assert!(services_file().unwrap().is_file());
    }
}
