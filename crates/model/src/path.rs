//! Paths of files on the user's own computer that a connection names: a private key, files of
//! host keys, certificate authorities.
//!
//! A connection file is read on any of the three systems, whichever wrote it, so a path is kept as
//! it is written and only then asked, on the computer that is to open it, whether it means
//! something there ([`PathSystem`]). Nothing in the file says which system it is for.
//!
//! What no system may open is refused when the file is read: a path with two separators at its
//! start (`\\server\share`, `//server/share`, `\\?\…`, `\\.\…`). Windows signs in to the named
//! server with the user's own account to open it, so a shared source could have that sign-in sent
//! to a server of its writer's. It is refused on Linux and macOS too, where `//` is only an odd way
//! to write `/`: the same file goes to a Windows computer next.

use crate::error::FieldProblem;
use crate::text::{CertificateFile, HostKeyFile, KeyPath};

/// The two ways systems write the paths of their files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathSystem {
    /// Linux and macOS: `/…`.
    Unix,
    /// Windows: `C:\…` or `C:/…`.
    Windows,
}

impl PathSystem {
    /// The one of the computer this runs on.
    pub const HERE: Self = if cfg!(windows) {
        Self::Windows
    } else {
        Self::Unix
    };
}

fn separator(c: char) -> bool {
    matches!(c, '/' | '\\')
}

/// What follows the drive of a full Windows path (`C:\` or `C:/`).
fn after_drive(text: &str) -> Option<&str> {
    let rest = text.strip_prefix(|c: char| c.is_ascii_alphabetic())?;
    rest.strip_prefix(':')?.strip_prefix(separator)
}

/// What follows `~/`.
fn below_home(text: &str) -> Option<&str> {
    text.strip_prefix("~/")
}

/// The check every path type makes when it is made: a full path of some system, or one below the
/// home folder, and never one of another computer or a device.
pub(crate) fn check(text: &str) -> Result<(), FieldProblem> {
    // Joined to the home folder on Windows, a rest that starts with a separator replaces it.
    let start = below_home(text).unwrap_or(text);
    let mut two = start.chars().take(2);
    let first = two.next().is_some_and(separator);
    let second = two.next().is_some_and(separator);
    if first && (second || start.len() != text.len()) {
        return Err(FieldProblem::NetworkPath);
    }
    if let Some(rest) = after_drive(text) {
        // After the drive, Windows reads a colon as a stream of the file or a device.
        return if rest.contains(':') {
            Err(FieldProblem::InvalidCharacter {
                allowed: "one colon in a Windows path, after the drive letter",
            })
        } else {
            Ok(())
        };
    }
    if text.starts_with('/') || below_home(text).is_some() {
        Ok(())
    } else {
        Err(FieldProblem::NotAbsolutePath)
    }
}

/// Whether a path that passed [`check`] means something on `system`.
fn usable_on(text: &str, system: PathSystem) -> Result<(), FieldProblem> {
    match system {
        PathSystem::Unix if after_drive(text).is_some() => Err(FieldProblem::WindowsPath),
        PathSystem::Windows => match below_home(text) {
            // `~/C:\…` would leave the home folder, `~/key:x` name a stream.
            Some(rest) if rest.contains(':') => Err(FieldProblem::UnixPath),
            Some(_) => Ok(()),
            // `/etc/key` is no full path there: which drive it is on depends on where the
            // program was started.
            None if after_drive(text).is_none() => Err(FieldProblem::UnixPath),
            None => Ok(()),
        },
        PathSystem::Unix => Ok(()),
    }
}

macro_rules! usable_on {
    ($($name:ident),+) => {$(
        impl $name {
            /// Whether the path means something on `system`, for whoever is about to open it
            /// ([`PathSystem::HERE`]): a full path of Windows does not on Linux or macOS, nor one
            /// of theirs on Windows; one that starts with `~/` does on all three. The error says
            /// so in words for the user.
            pub fn usable_on(&self, system: PathSystem) -> Result<(), FieldProblem> {
                usable_on(self.as_str(), system)
            }
        }
    )+};
}

usable_on!(KeyPath, HostKeyFile, CertificateFile);

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn full_paths_of_every_system_are_kept_as_written() {
        for text in [
            "/home/alice/.ssh/id_ed25519",
            "/etc//ssh/key",
            "/",
            "/srv/a:b",
            "/srv/a\\b",
            "~/.ssh/id_ed25519",
            r"C:\Users\alice\.ssh\id_ed25519",
            "C:/Users/alice/.ssh/id_ed25519",
            r"z:\keys/id",
            r"C:\\keys\id",
        ] {
            assert_eq!(KeyPath::new(text).unwrap().as_str(), text);
            assert_eq!(HostKeyFile::new(text).unwrap().as_str(), text);
            assert_eq!(CertificateFile::new(text).unwrap().as_str(), text);
        }
    }

    #[test]
    fn paths_of_other_computers_and_devices_are_refused_everywhere() {
        for text in [
            r"\\server.example.com\share\id",
            "//server.example.com/share/id",
            r"\/server.example.com\share\id",
            r"/\server.example.com\share\id",
            r"\\?\C:\Users\alice\id",
            r"\\?\UNC\server.example.com\share\id",
            r"\\.\pipe\x",
            "//./pipe/x",
            "//?/C:/id",
            r"\\",
            r"~/\\server.example.com\share\id",
            "~///server.example.com/share/id",
            "~//id",
            r"~/\id",
        ] {
            assert_eq!(KeyPath::new(text), Err(FieldProblem::NetworkPath), "{text}");
            assert_eq!(
                HostKeyFile::new(text),
                Err(FieldProblem::NetworkPath),
                "{text}"
            );
            assert_eq!(
                CertificateFile::new(text),
                Err(FieldProblem::NetworkPath),
                "{text}"
            );
        }
    }

    #[test]
    fn what_is_no_full_path_is_refused() {
        for text in [
            "id",
            "C:",
            "C:id",
            r"\Users\alice\id",
            r"\??\C:\id",
            r"CC:\id",
            r"1:\id",
            "\u{e7}:\\id",
            r"~\.ssh\id",
            "~",
            "~alice/id",
            r".\id",
            "file:///C:/id",
        ] {
            assert_eq!(
                KeyPath::new(text),
                Err(FieldProblem::NotAbsolutePath),
                "{text}"
            );
        }
        for text in [r"C:\id:stream", r"C:\x\D:\id"] {
            assert!(
                matches!(
                    KeyPath::new(text),
                    Err(FieldProblem::InvalidCharacter { .. })
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn a_path_is_used_only_where_it_means_something() {
        let on = |text: &str, system| KeyPath::new(text).unwrap().usable_on(system);
        for (text, unix, windows) in [
            ("~/.ssh/id", Ok(()), Ok(())),
            ("/home/alice/id", Ok(()), Err(FieldProblem::UnixPath)),
            (r"C:\id", Err(FieldProblem::WindowsPath), Ok(())),
            ("C:/id", Err(FieldProblem::WindowsPath), Ok(())),
            (r"~/C:\id", Ok(()), Err(FieldProblem::UnixPath)),
            ("~/id:x", Ok(()), Err(FieldProblem::UnixPath)),
        ] {
            assert_eq!(on(text, PathSystem::Unix), unix, "{text}");
            assert_eq!(on(text, PathSystem::Windows), windows, "{text}");
        }
        assert_eq!(
            FieldProblem::WindowsPath.to_string(),
            "This is a path on a Windows computer; it means nothing on this one."
        );
    }

    proptest! {
        /// Whatever is accepted never starts as a network or device path does, on its own or below
        /// the home folder, and every system either takes it or says why not.
        #[test]
        fn no_accepted_path_leaves_the_computer(text in "(~/|[a-c]:)?[/\\\\?.:a-c]{0,8}") {
            if let Ok(path) = KeyPath::new(text.clone()) {
                let text = text.replace('\\', "/");
                prop_assert!(!text.starts_with("//") && !text.starts_with("~//"));
                let unix = path.usable_on(PathSystem::Unix).is_ok();
                let windows = path.usable_on(PathSystem::Windows).is_ok();
                prop_assert!(unix || windows);
            }
        }
    }
}
