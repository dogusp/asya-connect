//! The known folders of Windows (`SHGetKnownFolderPath`).

use std::path::{Path, PathBuf};

use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_Profile};

use super::Folders;
use crate::raw;

const NAME: &str = "Asya Connect";

pub(super) fn of_user() -> Option<Folders> {
    raw::known_folder(&FOLDERID_LocalAppData)
        .filter(|folder| folder.is_absolute())
        .map(|folder| layout(&folder))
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
    fn folders_are_in_the_local_data_of_the_user() {
        let folders = layout(Path::new(r"C:\Users\someone\AppData\Local"));
        let data = Path::new(r"C:\Users\someone\AppData\Local\Asya Connect");
        assert_eq!(folders.data, data);
        assert_eq!(folders.settings, data);
        assert_eq!(folders.state, data.join("State"));
        assert_eq!(folders.logs, data.join("State").join("Logs"));
    }
}
