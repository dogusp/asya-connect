//! The XDG Base Directory Specification.

use std::env::{home_dir, var_os};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::Folders;

/// What a folder of ours is called in one that all programs share.
const NAME: &str = "asya-connect";

pub(super) fn of_user() -> Option<Folders> {
    Some(from(&home()?, |name| var_os(name)))
}

pub(super) fn below(root: &Path) -> Folders {
    layout(
        &root.join(".local/share"),
        &root.join(".config"),
        &root.join(".local/state"),
    )
}

/// `HOME`, else what the system has for the user (`getpwuid_r`): the standard library asks in that
/// order.
pub(super) fn home() -> Option<PathBuf> {
    home_dir().filter(|home| home.is_absolute())
}

fn from(home: &Path, variable: impl Fn(&str) -> Option<OsString>) -> Folders {
    let folder = |name: &str, default: &str| {
        variable(name)
            .map(PathBuf::from)
            .filter(|folder| folder.is_absolute())
            .unwrap_or_else(|| home.join(default))
    };
    layout(
        &folder("XDG_DATA_HOME", ".local/share"),
        &folder("XDG_CONFIG_HOME", ".config"),
        &folder("XDG_STATE_HOME", ".local/state"),
    )
}

fn layout(data: &Path, settings: &Path, state: &Path) -> Folders {
    let state = state.join(NAME);
    Folders {
        data: data.join(NAME),
        settings: settings.join(NAME),
        logs: state.join("logs"),
        state,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables_count_only_when_they_are_absolute() {
        let home = Path::new("/home/someone");
        let folders = from(home, |_| None);
        assert_eq!(folders, below(home));
        assert_eq!(
            folders.data,
            Path::new("/home/someone/.local/share/asya-connect")
        );
        assert_eq!(
            folders.logs,
            Path::new("/home/someone/.local/state/asya-connect/logs")
        );
        let folders = from(home, |name| {
            Some(OsString::from(match name {
                "XDG_DATA_HOME" => "/data",
                "XDG_CONFIG_HOME" => "",
                _ => "relative",
            }))
        });
        assert_eq!(folders.data, Path::new("/data/asya-connect"));
        assert_eq!(
            folders.settings,
            Path::new("/home/someone/.config/asya-connect")
        );
        assert_eq!(
            folders.state,
            Path::new("/home/someone/.local/state/asya-connect")
        );
    }
}
