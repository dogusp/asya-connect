//! Windows: the installer puts both programs into one folder (docs/PORT.md 3.2).

use std::path::{Path, PathBuf};

use asya_connect_worker::EXECUTABLE_NAME;

/// The place the package named, then next to the program.
pub(super) fn candidates(packaged: Option<&str>, program: &Path) -> Vec<PathBuf> {
    let packaged = packaged
        .map(Path::new)
        .filter(|folder| folder.is_absolute());
    packaged
        .into_iter()
        .chain(program.parent())
        .map(|folder| folder.join(EXECUTABLE_NAME))
        .collect()
}

/// Whether `path` is a file. Windows has no mark for a program but its name, which is ours.
pub(super) fn is_program(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

#[cfg(test)]
mod tests {
    use super::super::locate_with;
    use super::*;
    use crate::error::LocateError;

    #[test]
    fn the_only_place_is_next_to_the_program() {
        let program = Path::new(r"C:\Program Files\Asya Connect\asya-connect.exe");
        let next = PathBuf::from(r"C:\Program Files\Asya Connect\asya-connect-worker.exe");
        assert_eq!(candidates(None, program), [next.clone()]);
        // A folder that depends on the current one or the current disk is not taken.
        for packaged in ["lib", r"\lib", "C:lib", ""] {
            assert_eq!(candidates(Some(packaged), program), [next.clone()]);
        }
        assert_eq!(
            candidates(Some(r"D:\worker"), program),
            [PathBuf::from(r"D:\worker\asya-connect-worker.exe"), next]
        );
    }

    #[test]
    fn a_file_of_that_name_is_found() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let program = root.path().join("asya-connect.exe");
        assert!(matches!(
            locate_with(None, &program),
            Err(LocateError::NotFound { tried }) if tried.len() == 1
        ));
        let worker = root.path().join(EXECUTABLE_NAME);
        std::fs::write(&worker, b"MZ")?;
        assert_eq!(locate_with(None, &program)?, worker);
        Ok(())
    }
}
