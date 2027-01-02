//! A folder of the user's own, as a program that was installed for one user lies in: nothing on its access
//! list names a container.

use std::path::{Path, PathBuf};

use crate::fixtures::powershell;

/// Fixed, so that `cleanup` finds it.
const NAME: &str = "asya-measure-w1";

pub struct UserFolder(PathBuf);

fn place() -> std::result::Result<PathBuf, String> {
    let base = std::env::var("LOCALAPPDATA").map_err(|_| "no LOCALAPPDATA here")?;
    Ok(PathBuf::from(base).join(NAME))
}

impl UserFolder {
    pub fn new() -> std::result::Result<Self, String> {
        let folder = place()?;
        std::fs::create_dir_all(&folder).map_err(|error| error.to_string())?;
        Ok(Self(folder))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Whether the access list of a file in it names a container: one of ours, or all of them.
    pub fn names_a_container(file: &Path) -> std::result::Result<bool, String> {
        let path = file.display().to_string().replace('\'', "''");
        let list = powershell(&format!("(Get-Acl -LiteralPath '{path}').Sddl"))?;
        Ok(list.contains(";AC)") || list.contains("S-1-15-"))
    }
}

impl Drop for UserFolder {
    fn drop(&mut self) {
        for error in clean() {
            println!("  (not cleaned up: {error})");
        }
    }
}

pub fn clean() -> Option<String> {
    let folder = place().ok().filter(|folder| folder.exists())?;
    std::fs::remove_dir_all(&folder)
        .err()
        .map(|error| format!("{}: {error}", folder.display()))
}
