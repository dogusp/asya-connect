//! Linux and macOS: where packages put the worker.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The place the package named, next to the program, then in `libexec` beside its folder.
pub(super) fn candidates(packaged: Option<&str>, program: &Path, name: &str) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(folder) = packaged
        .map(Path::new)
        .filter(|folder| folder.is_absolute())
    {
        candidates.push(folder.join(name));
    }
    if let Some(folder) = program.parent() {
        candidates.push(folder.join(name));
        if let Some(prefix) = folder.parent() {
            candidates.push(prefix.join("libexec").join("asya-connect").join(name));
        }
    }
    candidates
}

/// Whether `path` is a file somebody may run.
pub(super) fn is_program(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use asya_connect_worker::EXECUTABLE_NAME;

    use super::super::locate_with as locate;
    use super::*;
    use crate::error::LocateError;

    fn candidates(packaged: Option<&str>, program: &Path) -> Vec<PathBuf> {
        super::candidates(packaged, program, EXECUTABLE_NAME)
    }

    fn locate_with(packaged: Option<&str>, program: &Path) -> Result<PathBuf, LocateError> {
        locate(packaged, program, EXECUTABLE_NAME)
    }

    #[test]
    fn candidates_are_next_to_the_program_then_in_libexec() {
        assert_eq!(
            candidates(None, Path::new("/usr/bin/asya-connect")),
            vec![
                PathBuf::from("/usr/bin/asya-connect-worker"),
                PathBuf::from("/usr/libexec/asya-connect/asya-connect-worker"),
            ]
        );
        assert_eq!(
            candidates(None, Path::new("/asya-connect")),
            vec![PathBuf::from("/asya-connect-worker")]
        );
        assert!(candidates(None, Path::new("/")).is_empty());
    }

    /// Both programs of the bundle are in one folder (docs/PORT.md 5.6), wherever it was put.
    #[test]
    fn in_a_bundle_the_worker_is_next_to_the_program() {
        let program = Path::new("/Applications/Asya Connect.app/Contents/MacOS/asya-connect");
        assert_eq!(
            candidates(None, program)[0],
            PathBuf::from("/Applications/Asya Connect.app/Contents/MacOS/asya-connect-worker")
        );
    }

    #[test]
    fn a_packaged_folder_comes_first_when_absolute() {
        let program = Path::new("/usr/bin/asya-connect");
        assert_eq!(
            candidates(Some("/usr/lib/asya-connect"), program),
            vec![
                PathBuf::from("/usr/lib/asya-connect/asya-connect-worker"),
                PathBuf::from("/usr/bin/asya-connect-worker"),
                PathBuf::from("/usr/libexec/asya-connect/asya-connect-worker"),
            ]
        );
        assert_eq!(
            candidates(Some("lib/asya-connect"), program),
            candidates(None, program)
        );
        assert_eq!(candidates(Some(""), program), candidates(None, program));
    }

    #[test]
    fn a_replaced_program_still_finds_its_folder() {
        assert_eq!(
            candidates(None, Path::new("/usr/bin/asya-connect (deleted)"))[0],
            PathBuf::from("/usr/bin/asya-connect-worker")
        );
    }

    fn write_file(path: &Path, mode: u32) -> std::io::Result<()> {
        fs::write(path, b"#!/bin/false\n")?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    #[test]
    fn the_first_executable_candidate_wins() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let bin = root.path().join("bin");
        let libexec = root.path().join("libexec").join("asya-connect");
        fs::create_dir_all(&bin)?;
        fs::create_dir_all(&libexec)?;
        let program = bin.join("asya-connect");

        assert!(matches!(
            locate_with(None, &program),
            Err(LocateError::NotFound { tried, .. }) if tried.len() == 2
        ));

        write_file(&libexec.join(EXECUTABLE_NAME), 0o755)?;
        assert_eq!(locate_with(None, &program)?, libexec.join(EXECUTABLE_NAME));

        // Not executable: skipped.
        write_file(&bin.join(EXECUTABLE_NAME), 0o644)?;
        assert_eq!(locate_with(None, &program)?, libexec.join(EXECUTABLE_NAME));

        fs::set_permissions(bin.join(EXECUTABLE_NAME), fs::Permissions::from_mode(0o755))?;
        assert_eq!(locate_with(None, &program)?, bin.join(EXECUTABLE_NAME));
        Ok(())
    }
}
