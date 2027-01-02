//! Windows: the installer puts all our programs into one folder (docs/PORT.md 3.2).

use std::path::{Path, PathBuf};

use crate::error::LocateError;

/// The program that shows the file chooser and opens links, as both load code of other programs.
const DIALOGS: &str = "asya-connect-dialogs.exe";

/// Finds the dialogs program for the running one, where [`locate_worker`](crate::locate_worker) looks
/// for the worker and by the same rules; call it once at start, or from a blocking context. Open what
/// it gives with `asya_connect_sandbox::UnconfinedProgram::open`, which checks it as the worker is.
pub fn locate_dialogs() -> Result<PathBuf, LocateError> {
    super::locate(DIALOGS)
}

/// The place the package named, then next to the program.
pub(super) fn candidates(packaged: Option<&str>, program: &Path, name: &str) -> Vec<PathBuf> {
    let packaged = packaged
        .map(Path::new)
        .filter(|folder| folder.is_absolute());
    packaged
        .into_iter()
        .chain(program.parent())
        .map(|folder| folder.join(name))
        .collect()
}

/// Whether `path` is a file. Windows has no mark for a program but its name, which is ours.
pub(super) fn is_program(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

#[cfg(test)]
mod tests {
    use asya_connect_worker::EXECUTABLE_NAME;

    use super::super::locate_with;
    use super::*;

    #[test]
    fn the_only_place_is_next_to_the_program() {
        let program = Path::new(r"C:\Program Files\Asya Connect\asya-connect.exe");
        let next = PathBuf::from(r"C:\Program Files\Asya Connect\asya-connect-worker.exe");
        assert_eq!(candidates(None, program, EXECUTABLE_NAME), [next.clone()]);
        // A folder that depends on the current one or the current disk is not taken.
        for packaged in ["lib", r"\lib", "C:lib", ""] {
            assert_eq!(
                candidates(Some(packaged), program, EXECUTABLE_NAME),
                [next.clone()]
            );
        }
        assert_eq!(
            candidates(Some(r"D:\worker"), program, EXECUTABLE_NAME),
            [PathBuf::from(r"D:\worker\asya-connect-worker.exe"), next]
        );
    }

    /// The one is never found in place of the other.
    #[test]
    fn each_program_is_found_by_its_own_name() -> Result<(), Box<dyn std::error::Error>> {
        for (name, other) in [(EXECUTABLE_NAME, DIALOGS), (DIALOGS, EXECUTABLE_NAME)] {
            let root = tempfile::tempdir()?;
            let program = root.path().join("asya-connect.exe");
            std::fs::write(root.path().join(other), b"MZ")?;
            assert!(matches!(
                locate_with(None, &program, name),
                Err(LocateError::NotFound { program, tried }) if program == name && tried.len() == 1
            ));
            let wanted = root.path().join(name);
            std::fs::write(&wanted, b"MZ")?;
            assert_eq!(locate_with(None, &program, name)?, wanted);
        }
        Ok(())
    }

    #[test]
    fn a_folder_of_the_dialogs_name_is_not_the_program() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join(DIALOGS))?;
        assert!(matches!(
            locate_with(None, &root.path().join("asya-connect.exe"), DIALOGS),
            Err(LocateError::NotFound { .. })
        ));
        Ok(())
    }
}
