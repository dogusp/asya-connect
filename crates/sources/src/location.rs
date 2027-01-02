//! Where the default source lives: `connections` in Asya Connect's data folder
//! ([`Folders::data`]), that is `~/.local/share/asya-connect/connections` by default on Linux,
//! `%LOCALAPPDATA%\Asya Connect\connections` on Windows and
//! `~/Library/Application Support/Asya Connect/connections` on macOS (ARCHITECTURE section 3, DESIGN
//! `settings.png`).

use std::path::{Path, PathBuf};

use asya_connect_fs::{Folder, Folders, FsError, Privacy};

/// The default source's folder in Asya Connect's data folder.
const DEFAULT_SOURCE_DIR: &str = "connections";

/// The default source's folder for this user. `None` when the user has no home folder.
pub fn default_location() -> Option<PathBuf> {
    Folders::of_user().map(|folders| location_in(&folders))
}

fn location_in(folders: &Folders) -> PathBuf {
    folders.data.join(DEFAULT_SOURCE_DIR)
}

/// Makes the default source's folder at first start (and any missing folder above it), and makes
/// sure, at every start, that it and Asya Connect's own folder above it (where the vault lives too)
/// are for the user alone: new folders are made so, and existing ones lose the rights others have to
/// them. Rights are only ever taken away, never given, and no other folder is touched. `location` is
/// the one [`default_location`] gives.
///
/// Where the folder belongs to another user, or others could put another one in its place, it is
/// refused ([`FsError::Unsafe`]). A disk that keeps no rights at all (FAT, which
/// Windows and macOS say) is taken as it is: a source holds no secrets, and the vault, which does,
/// refuses such a disk itself.
pub fn create_default_source(location: &Path) -> Result<(), FsError> {
    create(location, Folders::of_user().map(|folders| folders.data))
}

/// [`create_default_source`], where Asya Connect's own data folder is `data`.
fn create(location: &Path, data: Option<PathBuf>) -> Result<(), FsError> {
    let own = location
        .parent()
        .filter(|above| data.as_deref() == Some(above));
    for folder in own.into_iter().chain([location]) {
        match Folder::claim(folder) {
            Ok(_) => {}
            Err(FsError::NoRights) => drop(Folder::create(folder, Privacy::AsTheFolder)?),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(unix, path = "unix.rs")]
    #[cfg_attr(windows, path = "windows.rs")]
    mod sys;

    #[test]
    fn the_default_source_is_in_the_data_folder() {
        let home = tempfile::tempdir().unwrap();
        let folders = Folders::below(home.path());
        let location = location_in(&folders);
        assert_eq!(location.parent(), Some(folders.data.as_path()));
        assert!(location.ends_with("connections") && location.is_absolute());
    }

    /// Made at the first start and found at the next, for the user alone.
    #[test]
    fn the_default_source_is_made_private_and_kept() {
        let home = tempfile::tempdir().unwrap();
        let folders = Folders::below(home.path());
        let location = location_in(&folders);
        create(&location, Some(folders.data.clone())).unwrap();
        std::fs::write(location.join("web.toml"), b"x").unwrap();
        create(&location, Some(folders.data.clone())).unwrap();
        assert!(location.join("web.toml").exists());
        for folder in [&location, &folders.data] {
            Folder::open(folder, Privacy::Private).unwrap();
        }
    }
}
