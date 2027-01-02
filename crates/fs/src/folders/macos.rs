//! `~/Library`, as Apple's File System Programming Guide lays it out.

use std::env::var_os;
use std::path::{Path, PathBuf};

use super::Folders;
use crate::raw;

const NAME: &str = "Asya Connect";

pub(super) fn of_user() -> Option<Folders> {
    Some(below(&home()?))
}

pub(super) fn below(root: &Path) -> Folders {
    let library = root.join("Library");
    let data = library.join("Application Support").join(NAME);
    Folders {
        settings: data.clone(),
        state: data.join("State"),
        logs: library.join("Logs").join(NAME),
        data,
    }
}

/// `HOME` if it is an absolute path, else what the system has for the user.
pub(super) fn home() -> Option<PathBuf> {
    var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .or_else(|| raw::home_of_user().filter(|home| home.is_absolute()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_are_where_apple_wants_them() {
        let folders = below(Path::new("/Users/someone"));
        let data = Path::new("/Users/someone/Library/Application Support/Asya Connect");
        assert_eq!(folders.data, data);
        assert_eq!(folders.settings, data);
        assert_eq!(folders.state, data.join("State"));
        assert_eq!(
            folders.logs,
            Path::new("/Users/someone/Library/Logs/Asya Connect")
        );
    }

    #[test]
    fn the_system_knows_the_home_without_the_variable() {
        assert!(raw::home_of_user().unwrap().is_absolute());
    }
}
