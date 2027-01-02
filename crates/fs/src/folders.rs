//! Where Asya Connect keeps its own files on each system.

use std::path::{Path, PathBuf};

#[cfg_attr(target_os = "linux", path = "folders/linux.rs")]
#[cfg_attr(target_os = "macos", path = "folders/macos.rs")]
#[cfg_attr(windows, path = "folders/windows.rs")]
mod sys;

/// The folders of Asya Connect for one user. Nothing here makes them: that is
/// [`crate::Folder::create`].
///
/// | | Linux | Windows | macOS |
/// |---|---|---|---|
/// | `data` | `$XDG_DATA_HOME/asya-connect` (`~/.local/share`) | `%LOCALAPPDATA%\Asya Connect` | `~/Library/Application Support/Asya Connect` |
/// | `settings` | `$XDG_CONFIG_HOME/asya-connect` (`~/.config`) | as `data` | as `data` |
/// | `state` | `$XDG_STATE_HOME/asya-connect` (`~/.local/state`) | `State` in `data` | `State` in `data` |
/// | `logs` | `logs` in `state` | `Logs` in `state` | `~/Library/Logs/Asya Connect` |
///
/// On Windows `%LOCALAPPDATA%` and not the roaming folder: what is copied to a server of the user's
/// company at sign-out does not belong to one person any more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folders {
    /// The vault, the connections, the keys of known servers.
    pub data: PathBuf,
    /// What the user set.
    pub settings: PathBuf,
    /// What this computer remembers: recent connections, windows.
    pub state: PathBuf,
    /// Logs.
    pub logs: PathBuf,
}

impl Folders {
    /// The folders of the user who runs this; `None` when the system does not say where their home
    /// is.
    ///
    /// On Linux and macOS `HOME` counts if it is an absolute path, and the `XDG_*` variables on
    /// Linux likewise (an empty or relative one is ignored, as the XDG Base Directory Specification
    /// asks). On Windows the system is asked and no variable counts.
    pub fn of_user() -> Option<Self> {
        sys::of_user()
    }

    /// The same folders, laid out as on this system, below another one: for tests, and for a copy of
    /// the program that is to leave the user's own alone.
    pub fn below(root: &Path) -> Self {
        sys::below(root)
    }
}

/// The user's home folder.
pub fn home() -> Option<PathBuf> {
    sys::home()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_is_below_the_given_folder() {
        let root = std::env::temp_dir();
        let folders = Folders::below(&root);
        for folder in [
            &folders.data,
            &folders.settings,
            &folders.state,
            &folders.logs,
        ] {
            assert!(folder.starts_with(&root) && *folder != root, "{folder:?}");
        }
    }

    #[test]
    fn the_user_has_a_home_and_folders() {
        assert!(home().unwrap().is_absolute());
        assert!(Folders::of_user().unwrap().data.is_absolute());
    }
}
