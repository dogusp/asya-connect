//! Finding the worker's program, `asya-connect-worker` (`asya-connect-worker.exe` on Windows), and on
//! Windows the dialogs program, `asya-connect-dialogs.exe`, by the same rules.
//!
//! The worker is looked for **only** where the package put it, never through `PATH` or the
//! working folder, so no other program of the same name can be started in its place. In order:
//!
//! 0. `<ASYA_CONNECT_LIBEXECDIR>`, when the package was built with that environment variable set to an
//!    absolute folder (read when compiling, `option_env!`): a distribution package names its own
//!    place;
//! 1. the folder of Asya Connect itself, by the absolute path the system reports for the running
//!    program: development builds (`target/debug`), Flatpak (`/app/bin`), AppImage, the bundle on
//!    macOS (`Asya Connect.app/Contents/MacOS`), the installation on Windows;
//! 2. on Linux and macOS, `<folder of Asya Connect>/../libexec/asya-connect`: the Filesystem
//!    Hierarchy Standard place for programs only other programs run, used by distribution packages
//!    (`/usr/bin/asya-connect` and `/usr/libexec/asya-connect/asya-connect-worker`).
//!
//! The first that is a regular file, executable where a system marks that, wins. The caller opens it
//! once at start-up with `asya_connect_sandbox::WorkerProgram::open`, which checks who may change it
//! and its folders and holds the file: every worker runs that very file, so a worker installed by an
//! update while Asya Connect runs is used after a restart, and the two programs always share one
//! protocol version. (If Asya Connect itself was replaced on Linux, the kernel's path ends in
//! ` (deleted)`; its folder is still right.)

use std::path::{Path, PathBuf};

use asya_connect_worker::EXECUTABLE_NAME;

use crate::error::LocateError;

#[cfg_attr(unix, path = "locate/unix.rs")]
#[cfg_attr(windows, path = "locate/windows.rs")]
mod sys;

#[cfg(windows)]
pub use sys::locate_dialogs;

/// The folder a package put our other programs in, set when compiling; ignored unless absolute.
const PACKAGED_LIBEXECDIR: Option<&str> = option_env!("ASYA_CONNECT_LIBEXECDIR");

/// The places the worker is looked for, in order, for a running program at `program` (an
/// absolute path).
pub fn worker_candidates(program: &Path) -> Vec<PathBuf> {
    sys::candidates(PACKAGED_LIBEXECDIR, program, EXECUTABLE_NAME)
}

/// Finds the worker executable for the running program. It asks for that program's path and looks at
/// up to three files: call it once at start, or from a blocking context.
pub fn locate_worker() -> Result<PathBuf, LocateError> {
    locate(EXECUTABLE_NAME)
}

/// Finds our program of this file name for the running one.
fn locate(name: &'static str) -> Result<PathBuf, LocateError> {
    let program = std::env::current_exe().map_err(LocateError::OwnPath)?;
    locate_with(PACKAGED_LIBEXECDIR, &program, name)
}

fn locate_with(
    packaged: Option<&str>,
    program: &Path,
    name: &'static str,
) -> Result<PathBuf, LocateError> {
    if !program.is_absolute() {
        return Err(LocateError::NotAbsolute);
    }
    let tried = sys::candidates(packaged, program, name);
    match tried.iter().find(|candidate| sys::is_program(candidate)) {
        Some(found) => Ok(found.clone()),
        None => Err(LocateError::NotFound {
            program: name,
            tried,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_of_that_name_is_not_a_worker() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join(EXECUTABLE_NAME))?;
        assert!(matches!(
            locate_with(None, &root.path().join("asya-connect"), EXECUTABLE_NAME),
            Err(LocateError::NotFound { .. })
        ));
        Ok(())
    }

    #[test]
    fn the_error_names_the_program_that_is_missing() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let program = root.path().join("asya-connect");
        let missing = locate_with(None, &program, "asya-connect-something");
        let text = missing.map_or_else(|error| error.to_string(), |_| String::new());
        assert!(
            text.starts_with("asya-connect-something is not installed"),
            "{text:?}"
        );
        Ok(())
    }

    #[test]
    fn a_relative_program_path_is_refused() {
        assert!(matches!(
            locate_with(None, Path::new("bin/asya-connect"), EXECUTABLE_NAME),
            Err(LocateError::NotAbsolute)
        ));
    }
}
