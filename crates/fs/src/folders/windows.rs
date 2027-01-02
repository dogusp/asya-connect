//! The known folders of Windows (`SHGetKnownFolderPath`).

use std::path::{Path, PathBuf};

use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_Profile, FOLDERID_ProgramData,
};

use super::Folders;
use crate::raw;

const NAME: &str = "Asya Connect";

pub(super) fn of_user() -> Option<Folders> {
    raw::known_folder(&FOLDERID_LocalAppData)
        .filter(|folder| folder.is_absolute())
        .map(|folder| layout(&folder))
}

impl Folders {
    /// Where programs keep what is for every user of the computer: `C:\ProgramData`. Only on Windows;
    /// what there is of it elsewhere has a fixed place (`/etc`).
    ///
    /// The system is asked, and not the variable `ProgramData`, which whoever starts the program can
    /// set. Every user may add to this folder, so what is found in it is to be checked:
    /// [`crate::Folder::open`] with [`crate::Privacy::Private`].
    pub fn program_data() -> Option<PathBuf> {
        raw::known_folder(&FOLDERID_ProgramData).filter(|folder| folder.is_absolute())
    }
}

pub(super) fn below(root: &Path) -> Folders {
    layout(&root.join("AppData").join("Local"))
}

pub(super) fn home() -> Option<PathBuf> {
    raw::known_folder(&FOLDERID_Profile).filter(|home| home.is_absolute())
}

fn layout(local: &Path) -> Folders {
    let data = local.join(NAME);
    let state = data.join("State");
    Folders {
        settings: data.clone(),
        logs: state.join("Logs"),
        state,
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_for_every_user_is_there() {
        assert!(Folders::program_data().unwrap().is_dir());
    }

    #[test]
    fn folders_are_in_the_local_data_of_the_user() {
        let folders = layout(Path::new(r"C:\Users\someone\AppData\Local"));
        let data = Path::new(r"C:\Users\someone\AppData\Local\Asya Connect");
        assert_eq!(folders.data, data);
        assert_eq!(folders.settings, data);
        assert_eq!(folders.state, data.join("State"));
        assert_eq!(folders.logs, data.join("State").join("Logs"));
    }
}
