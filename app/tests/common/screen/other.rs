//! Windows and macOS: no display can be nested in another there, so a shown test opens its windows among
//! the user's. They type nothing by themselves; what Qt's tests send goes to their own window inside the
//! process and not through the system.
//!
//! Only on a Mac is a program under test kept to these folders by its environment. Windows names the
//! user's folders itself, so no test there starts Asya Connect as a user would.

use std::path::PathBuf;
use std::process::Command;

use super::{AnyResult, SWITCH, only_these, wanted};

/// What a program under test takes over from the environment of the tests: where programs, libraries,
/// Qt's parts and temporary files are, what Windows itself needs, and what a panic says.
const KEPT: [&str; 15] = [
    "PATH",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SystemRoot",
    "SystemDrive",
    "ComSpec",
    "PATHEXT",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "QT_PLUGIN_PATH",
    "QML_IMPORT_PATH",
    "QML2_IMPORT_PATH",
    "RUST_BACKTRACE",
    "LLVM_PROFILE_FILE",
];

/// Where a test's windows open.
pub struct Screen {
    shown: bool,
    /// The folders of the programs under test.
    home: tempfile::TempDir,
}

impl Screen {
    /// The screen that [`SWITCH`] asks for.
    pub fn open() -> AnyResult<Self> {
        let mut home = tempfile::Builder::new();
        home.prefix("asyc-");
        // A Mac's own temporary folder has a name so long that no socket fits below it (103 bytes).
        let home = if cfg!(target_os = "macos") {
            home.tempdir_in("/private/tmp")?
        } else {
            home.tempdir()?
        };
        Ok(Self {
            shown: wanted(std::env::var_os(SWITCH).as_deref())?,
            home,
        })
    }

    /// Makes `command` open its windows here, in an environment of its own.
    pub fn place(&self, command: &mut Command) -> AnyResult<()> {
        only_these(command, &KEPT);
        let folder = |name: &str| -> std::io::Result<PathBuf> {
            let path = self.home.path().join(name);
            std::fs::create_dir_all(&path)?;
            Ok(path)
        };
        let home = folder("home")?;
        command
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("APPDATA", folder("home/AppData/Roaming")?)
            .env("LOCALAPPDATA", folder("home/AppData/Local")?)
            .env("LANG", "en_US.UTF-8");
        if !self.shown {
            command.env("QT_QPA_PLATFORM", "offscreen");
        }
        Ok(())
    }
}
