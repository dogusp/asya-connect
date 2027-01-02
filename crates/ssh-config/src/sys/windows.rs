//! Windows: the account's own name, `%ProgramData%\ssh`, and the access list of each file.

use std::ffi::OsString;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use asya_connect_fs::{
    EntryKind, Folder, Folders, FsError, Others, Privacy, SystemPath, home, place_of, read_file,
    runs_as_system,
};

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
        user: name_of(
            &account,
            &raw::computer_name().map_err(lookup)?,
            runs_as_system().map_err(|error| lookup(error.into()))?,
        ),
        uid: UID,
        home,
        host_name: raw::host_name().map_err(lookup)?,
        follows_home: true,
        paths: Paths::Windows { program_data },
    })
}

/// The name `ssh` gives an account (`DOMAIN\user`): `user` for one of this computer and for Windows
/// itself (`system`: it has another name in every language), `domain\user` for any other, in small
/// letters.
fn name_of(account: &str, computer: &str, system: bool) -> String {
    let name = match account.split_once('\\') {
        Some((domain, user))
            if system
                || domain.eq_ignore_ascii_case(computer)
                || domain.to_lowercase() == computer.to_lowercase() =>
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
///
/// A file in `%ProgramData%`, where every user may put a folder or a link, is never asked for by its
/// path ([`SystemPath`]), whatever way leads there: a link there is not followed but an error. So is a
/// path of which it is not known whether it leads there.
pub(crate) fn read(path: &Path, max: u64) -> Result<Option<FileData>, ConfigError> {
    let failed = |error: FsError| match error {
        FsError::TooLarge { .. } => ConfigError::TooLarge(path.to_path_buf()),
        FsError::NotAFile => ConfigError::NotAFile(path.to_path_buf()),
        error => ConfigError::Read {
            path: path.to_path_buf(),
            source: error.into(),
        },
    };
    if let Some(place) = SystemPath::of(path).map_err(failed)? {
        return read_system(&place, max).map_err(failed);
    }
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
        Err(FsError::Unsafe(_) | FsError::NoRights | FsError::ServerDecides) => {
            let bytes = read_file(path, max).map_err(failed)?;
            Ok(bytes.map(|bytes| FileData {
                content: FileContent::Text(bytes),
                access: Access::Judged { safe: false },
            }))
        }
        Err(error) => Err(failed(error)),
    }
}

/// [`read`] for a file in `%ProgramData%`.
fn read_system(place: &SystemPath, max: u64) -> Result<Option<FileData>, FsError> {
    match place.look()? {
        None => return Ok(None),
        Some(EntryKind::Folder) => {
            return Ok(Some(FileData {
                content: FileContent::Directory,
                access: Access::Judged { safe: true },
            }));
        }
        Some(_) => {}
    }
    Ok(place.read(max)?.map(|file| FileData {
        content: FileContent::Text(file.contents),
        access: Access::Judged {
            safe: file.trusted.is_ok(),
        },
    }))
}

/// The names in a folder, without `.` and `..`, until `each` says to stop; `None` when it cannot be
/// listed. A link on the way to one in `%ProgramData%` is an error, as in [`read`], and so is a path of
/// which it is not known whether it leads there.
pub(crate) fn list(
    path: &Path,
    each: &mut dyn FnMut(OsString) -> ControlFlow<()>,
) -> Result<Option<()>, ConfigError> {
    let failed = |error: FsError| ConfigError::Read {
        path: path.to_path_buf(),
        source: error.into(),
    };
    let Some(place) = SystemPath::of(path).map_err(failed)? else {
        return Ok(super::list_by_path(path, each));
    };
    match place.names(|name| match name.to_str() {
        Some(name) => each(OsString::from(name.into_owned())),
        // No pattern and no name in a configuration is such a name's.
        None => ControlFlow::Continue(()),
    }) {
        Ok(true) => Ok(Some(())),
        Err(error @ (FsError::Link | FsError::ServerDecides)) => Err(failed(error)),
        Ok(false) | Err(_) => Ok(None),
    }
}

/// Whether anything is at `path`. In `%ProgramData%` also when a link leads there, and also where that
/// is not known: reading it then tells.
pub(crate) fn exists(path: &Path) -> bool {
    match SystemPath::of(path) {
        Ok(Some(place)) => match place.look() {
            Ok(found) => found.is_some(),
            Err(error) => matches!(error, FsError::Link | FsError::ServerDecides),
        },
        Ok(None) => std::fs::symlink_metadata(path).is_ok(),
        Err(_) => true,
    }
}

/// The file's contents, and whether only the user and the administrators can write it; an error when
/// that cannot be said of its folder.
fn read_safe(path: &Path, max: u64) -> Result<Option<(Vec<u8>, bool)>, FsError> {
    let place = place_of(path)?;
    let folder = Folder::open(&place.folder, Privacy::Private)?;
    // Nobody else can put another file there between the two questions. Of a home folder on a server the
    // file's list is believed, as `ssh` does.
    let others = match folder.others(&place.name) {
        Err(FsError::ServerDecides) => folder.others_by_list(&place.name),
        others => others,
    }?;
    let Some(others) = others else {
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

    /// Somebody else made `ssh` in `%ProgramData%` first, as a link.
    #[test]
    fn a_link_to_the_systems_files_is_not_gone_to() {
        let dir = tempfile::tempdir().unwrap();
        let private = tempfile::tempdir().unwrap();
        std::fs::write(private.path().join("ssh_config"), "Port 2\n").unwrap();
        let ssh = dir.path().join("ssh");
        let place = || {
            SystemPath::below(dir.path(), &ssh.join("ssh_config"))
                .unwrap()
                .unwrap()
        };
        let refused = || assert!(matches!(read_system(&place(), 100), Err(FsError::Link)));
        assert!(read_system(&place(), 100).unwrap().is_none());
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
        std::fs::remove_dir(&ssh).unwrap();
        // One that is a folder is read, and believed or not.
        std::fs::create_dir(&ssh).unwrap();
        std::fs::write(ssh.join("ssh_config"), "Port 2\n").unwrap();
        let allowed = || {
            let data = read_system(&place(), 100).unwrap().unwrap();
            assert_eq!(data.content, FileContent::Text(b"Port 2\n".to_vec()));
            data.access.is_allowed(UID)
        };
        assert!(allowed());
        grant(&ssh, "(M)");
        assert!(!allowed());
    }

    /// The computer's own folder for everybody is asked through that way, by each of the three calls.
    #[test]
    fn the_folder_for_everybody_is_listed_and_looked_at() {
        let base = Folders::program_data().unwrap();
        let mut first = None;
        let listed = list(&base.join("Microsoft"), &mut |name| {
            first = Some(name);
            ControlFlow::Break(())
        });
        assert!(listed.unwrap().is_some() && first.is_some());
        assert!(exists(&base.join("Microsoft")) && !exists(&base.join("no such folder")));
        let data = read(&base.join("Microsoft"), 100).unwrap().unwrap();
        assert_eq!(data.content, FileContent::Directory);
        assert!(
            read(&base.join("no such folder").join("x"), 100)
                .unwrap()
                .is_none()
        );
    }

    /// A path that may lead there and cannot be gone by name is an error of each call, and is not
    /// tried by its path. Another name of the folder is the folder.
    #[test]
    fn no_other_way_leads_into_the_folder_for_everybody() {
        let stream = Folders::program_data().unwrap().join("a:b");
        let past = Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolume1\ProgramData\ssh");
        for path in [stream.as_path(), past] {
            let mut asked = false;
            let listed = list(path, &mut |_| {
                asked = true;
                ControlFlow::Continue(())
            });
            assert!(matches!(listed, Err(ConfigError::Read { .. })), "{path:?}");
            assert!(matches!(read(path, 100), Err(ConfigError::Read { .. })));
            assert!(exists(path) && !asked);
        }
        let dir = tempfile::tempdir().unwrap();
        let (way, server) = (dir.path().join("way"), dir.path().join("server"));
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&way)
            .arg(Folders::program_data().unwrap())
            .status()
            .unwrap();
        assert!(status.success());
        // Nobody but administrators can take names out of the real one again, so this asks for one
        // that is not there, and for one that is.
        let missing = way.join("no such folder").join("x");
        assert!(SystemPath::of(&missing).unwrap().is_some());
        assert!(read(&missing, 100).unwrap().is_none() && !exists(&missing));
        assert!(SystemPath::of(&way.join("Microsoft")).unwrap().is_some());
        assert!(exists(&way.join("Microsoft")));
        // A link of the user's own that leads elsewhere is followed, as before.
        std::fs::create_dir(&server).unwrap();
        std::fs::write(server.join("config"), "Port 2\n").unwrap();
        std::os::windows::fs::symlink_dir(&server, dir.path().join("mine"))
            .expect("turn on Windows' developer mode");
        assert!(is_allowed(&dir.path().join("mine").join("config")));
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
        let name = |account: &str| name_of(account, "DESK", false);
        assert_eq!(name(r"DESK\Alice"), "alice");
        assert_eq!(name(r"desk\Alice"), "alice");
        assert_eq!(name(r"EXAMPLE\Alice"), r"example\alice");
        assert_eq!(name("Alice"), "alice");
        // Windows itself is known by its number, in any language; somebody who only has its name is not.
        for (account, short) in [
            (r"NT AUTHORITY\SYSTEM", "system"),
            (r"NT-AUTORIT\u{c4}T\SYSTEM", "system"),
            ("AUTORITE NT\\Syst\u{e8}me", "syst\u{e8}me"),
        ] {
            assert_eq!(name_of(account, "DESK", true), short);
        }
        assert_eq!(name(r"EXAMPLE\System"), r"example\system");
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
