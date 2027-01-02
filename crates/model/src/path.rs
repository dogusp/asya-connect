//! Paths of files on the user's own computer that a connection names: a private key, files of
//! host keys, certificate authorities.
//!
//! A connection file is read on any of the three systems, whichever wrote it, so a path is kept as
//! it is written and only then asked, on the computer that is to open it, whether it means
//! something there. Nothing in the file says which system it is for. **The path to open is had only
//! from `to_open`** ([`KeyPath::to_open`] and its like), which asks that.
//!
//! What no system may open is refused when the file is read:
//!
//! - a path with two separators at its start (`\\server\share`, `//server/share`, `\\?\…`,
//!   `\\.\…`). Windows signs in to the named server with the user's own account to open it, so a
//!   shared source could have that sign-in sent to a server of its writer's. It is refused on Linux
//!   and macOS too, where `//` is only an odd way to write `/`: the same file goes to a Windows
//!   computer next;
//! - a path with a `..` part, below the home folder and in a full one. The user approves the path
//!   as it is shown: `~/keys/../../bob/id` is not below the home folder it seems to be in, and
//!   `/srv/team/../../etc/x` is not below `/srv`. Where such a path leads also depends on the system:
//!   Linux and macOS go up from where a link leads to, Windows from where the link is. Nobody needs
//!   one, since the same file has a path without it.
//!
//! An ssh-agent's place ([`AgentPath`]) is such a path too, or a named pipe of Windows: the one thing
//! that may start with two separators, and only as `\\.\pipe\` with a name that stays there.
//!
//! What only Windows reads as something else than a file's name is refused there, in any part of
//! the path: the names it keeps for devices (`CON`, `NUL.txt`), which would be read or waited for
//! instead of a file, and a dot or a space at the end of a part, which it drops, so that another
//! file than the one shown would be opened.

use std::path::{Path, PathBuf};

use crate::error::FieldProblem;
use crate::text::{AgentPath, CertificateFile, HostKeyFile, KeyPath};

/// The two ways systems write the paths of their files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathSystem {
    /// Linux and macOS: `/…`.
    Unix,
    /// Windows: `C:\…` or `C:/…`.
    Windows,
}

impl PathSystem {
    /// The one of the computer this runs on.
    const HERE: Self = if cfg!(windows) {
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
/// home folder, never one of another computer or a device, and never one that goes up with `..`.
pub(crate) fn check(text: &str) -> Result<(), FieldProblem> {
    // Joined to the home folder on Windows, a rest that starts with a separator replaces it.
    let start = below_home(text).unwrap_or(text);
    let mut two = start.chars().take(2);
    let first = two.next().is_some_and(separator);
    let second = two.next().is_some_and(separator);
    if first && (second || start.len() != text.len()) {
        return Err(FieldProblem::NetworkPath);
    }
    // By both separators, whatever the path starts with: one below the home folder goes to every
    // system.
    if text.split(separator).any(|part| part == "..") {
        return Err(FieldProblem::ParentFolder);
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

/// What follows `\\.\pipe\`, with either separator and in any case, as Windows reads it.
fn after_pipes(text: &str) -> Option<&str> {
    let rest = text.strip_prefix(separator)?.strip_prefix(separator)?;
    let rest = rest.strip_prefix('.')?.strip_prefix(separator)?;
    let (folder, rest) = rest.split_at_checked(4)?;
    if folder.eq_ignore_ascii_case("pipe") {
        rest.strip_prefix(separator)
    } else {
        None
    }
}

/// The check of an [`AgentPath`]: a pipe of this computer, or a path like any other.
pub(crate) fn check_agent(text: &str) -> Result<(), FieldProblem> {
    let Some(name) = after_pipes(text) else {
        return check(text);
    };
    // Windows drops dots and spaces at the end of a part, so `.. ` may be `..` to it.
    let leads_away = |part: &str| part.trim_end_matches(['.', ' ']).is_empty();
    if name.split(separator).any(leads_away) {
        Err(FieldProblem::PipeName)
    } else {
        Ok(())
    }
}

/// What to open on `system` for an agent's place that passed [`check_agent`].
fn agent_to_open(text: &str, home: &Path, system: PathSystem) -> Result<PathBuf, FieldProblem> {
    match (after_pipes(text), system) {
        (None, _) => to_open(text, home, system),
        (Some(_), PathSystem::Unix) => Err(FieldProblem::WindowsPath),
        // In one way, whatever way it was written in.
        (Some(name), PathSystem::Windows) => {
            let name = name.replace('/', r"\");
            Ok(PathBuf::from(format!(r"\\.\pipe\{name}")))
        }
    }
}

impl AgentPath {
    /// The socket or pipe to open on this computer, whose user's home folder is `home`: the only way
    /// to get one. A pipe is given as `\\.\pipe\…`, whichever way it was written.
    ///
    /// # Errors
    /// In words for the user, when it means nothing here: a pipe on Linux or macOS, and what
    /// [`KeyPath::to_open`] refuses.
    pub fn to_open(&self, home: &Path) -> Result<PathBuf, FieldProblem> {
        agent_to_open(self.as_str(), home, PathSystem::HERE)
    }
}

/// The names Windows keeps for devices, whatever their extension and in every folder; also with the
/// superscript digits it takes for 1, 2 and 3. The same list as `FileName::portable`'s in
/// `crates/fs` (`name.rs`), which the model does not depend on.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let stem = stem.trim_end_matches(' ').to_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let Some(number) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut digits = number.chars();
    let digit = digits.next();
    let is_digit = digit.is_some_and(|c| matches!(c, '0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'));
    is_digit && digits.next().is_none()
}

/// Whether Windows takes every part of a path as the name of a file or folder, as it is written.
fn names_files_on_windows(parts: &str) -> bool {
    parts
        .split(separator)
        .all(|part| part == "." || !(part.ends_with(['.', ' ']) || is_device(part)))
}

/// The path to open on `system` for one that passed [`check`], or why it means nothing there.
fn to_open(text: &str, home: &Path, system: PathSystem) -> Result<PathBuf, FieldProblem> {
    let below = below_home(text);
    match system {
        PathSystem::Unix if after_drive(text).is_some() => return Err(FieldProblem::WindowsPath),
        PathSystem::Unix => {}
        PathSystem::Windows => {
            let parts = match below {
                // `~/C:\…` would leave the home folder, `~/key:x` name a stream.
                Some(rest) if rest.contains(':') => return Err(FieldProblem::UnixPath),
                Some(rest) => rest,
                // `/etc/key` is no full path there: which drive it is on depends on where the
                // program was started.
                None => after_drive(text).ok_or(FieldProblem::UnixPath)?,
            };
            if !names_files_on_windows(parts) {
                return Err(FieldProblem::WindowsName);
            }
        }
    }
    let Some(rest) = below else {
        return Ok(PathBuf::from(text));
    };
    // Joined to nothing it would be looked for where the program was started.
    if !home.is_absolute() {
        return Err(FieldProblem::NoHomeFolder);
    }
    // Part by part: a home folder written as `\\?\C:\…` takes no `/` between its parts.
    let separates = |c: char| c == '/' || (c == '\\' && system == PathSystem::Windows);
    let parts = rest
        .split(separates)
        .filter(|part| !matches!(*part, "" | "."));
    let mut path = home.to_path_buf();
    path.extend(parts);
    Ok(path)
}

macro_rules! to_open {
    ($($name:ident),+) => {$(
        impl $name {
            /// The path to open on this computer, whose user's home folder is `home`: the only way
            /// to get one. The text itself is for showing, and for the file it is kept in.
            ///
            /// # Errors
            /// In words for the user, when the path means nothing here: a full path of Windows on
            /// Linux or macOS, or one of theirs on Windows; on Windows also a part it does not take
            /// as the name of a file (`NUL`, `id.`); one below the home folder when `home` is not a
            /// full path.
            pub fn to_open(&self, home: &Path) -> Result<PathBuf, FieldProblem> {
                to_open(self.as_str(), home, PathSystem::HERE)
            }
        }
    )+};
}

to_open!(KeyPath, HostKeyFile, CertificateFile);

#[cfg(test)]
mod tests {
    use std::path::Component;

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
    fn a_path_that_goes_up_is_refused_everywhere() {
        for text in [
            "~/..",
            "~/../bob/.ssh/id",
            "~/.ssh/../../bob/id",
            r"~/.ssh\..\..\bob\id",
            "/srv/team/../../etc/x",
            "/..",
            r"C:\keys\..\x",
            "C:/../x",
        ] {
            assert_eq!(
                KeyPath::new(text),
                Err(FieldProblem::ParentFolder),
                "{text}"
            );
            assert_eq!(
                HostKeyFile::new(text),
                Err(FieldProblem::ParentFolder),
                "{text}"
            );
            assert_eq!(
                CertificateFile::new(text),
                Err(FieldProblem::ParentFolder),
                "{text}"
            );
        }
        for text in ["~/..ssh/id", "/srv/a..b", "~/./id", "/srv/.../id"] {
            assert!(KeyPath::new(text).is_ok(), "{text}");
        }
    }

    /// A home folder that is a full path on the system the tests run on.
    fn home() -> &'static Path {
        Path::new(if cfg!(windows) {
            r"C:\Users\alice"
        } else {
            "/home/alice"
        })
    }

    #[test]
    fn a_path_is_opened_only_where_it_means_something() {
        let on = |text: &str, system| to_open(KeyPath::new(text).unwrap().as_str(), home(), system);
        let id = || Ok(home().join(".ssh").join("id"));
        let written = |text: &str| Ok(PathBuf::from(text));
        for (text, unix, windows) in [
            ("~/.ssh/id", id(), id()),
            ("~/./.ssh//id", id(), id()),
            (r"~/.ssh\id", Ok(home().join(r".ssh\id")), id()),
            (
                "/home/alice/id",
                written("/home/alice/id"),
                Err(FieldProblem::UnixPath),
            ),
            (r"C:\id", Err(FieldProblem::WindowsPath), written(r"C:\id")),
            ("C:/id", Err(FieldProblem::WindowsPath), written("C:/id")),
            (
                "~/id:x",
                Ok(home().join("id:x")),
                Err(FieldProblem::UnixPath),
            ),
        ] {
            assert_eq!(on(text, PathSystem::Unix), unix, "{text}");
            assert_eq!(on(text, PathSystem::Windows), windows, "{text}");
        }
        assert_eq!(
            on(r"~/C:\id", PathSystem::Windows),
            Err(FieldProblem::UnixPath)
        );
        assert_eq!(
            FieldProblem::WindowsPath.to_string(),
            "This is a path on a Windows computer; it means nothing on this one."
        );
        // What the public call does is the same, for the system it runs on.
        let path = KeyPath::new("~/.ssh/id").unwrap();
        assert_eq!(path.to_open(home()), id());
        let path = HostKeyFile::new("~/.ssh/id").unwrap();
        assert_eq!(path.to_open(home()), id());
        let path = CertificateFile::new("~/.ssh/id").unwrap();
        assert_eq!(path.to_open(home()), id());
    }

    #[test]
    fn a_home_folder_that_is_not_known_is_not_the_one_the_program_runs_in() {
        for home in ["", "alice"] {
            let below = KeyPath::new("~/.ssh/id").unwrap();
            assert_eq!(
                below.to_open(Path::new(home)),
                Err(FieldProblem::NoHomeFolder)
            );
            let full = to_open("/srv/id", Path::new(home), PathSystem::Unix);
            assert_eq!(full, Ok(PathBuf::from("/srv/id")));
        }
    }

    #[test]
    fn names_windows_does_not_take_for_a_file_are_refused_there_in_every_part() {
        for text in [
            "~/NUL",
            "~/nul.txt",
            "~/.ssh/con/id",
            r"C:\keys\AUX\id",
            "C:/keys/Com1.pem",
            "~/LPT\u{b9}",
            "~/COM0",
            "~/conin$",
            "~/PRN .x",
            "~/.ssh/id.",
            "~/.ssh./id",
            r"C:\keys \id",
            "~/.../id",
        ] {
            let path = KeyPath::new(text).unwrap();
            assert_eq!(
                to_open(path.as_str(), home(), PathSystem::Windows),
                Err(FieldProblem::WindowsName),
                "{text}"
            );
        }
        for text in [
            "~/console",
            "~/COM10",
            "~/xCON",
            "~/COM",
            "~/.nul",
            "~/id.con",
        ] {
            let path = KeyPath::new(text).unwrap();
            assert!(
                to_open(path.as_str(), home(), PathSystem::Windows).is_ok(),
                "{text}"
            );
        }
        // Elsewhere they are names like any other.
        assert_eq!(
            to_open("~/NUL", home(), PathSystem::Unix),
            Ok(home().join("NUL"))
        );
    }

    #[test]
    fn an_agent_is_at_a_path_or_at_a_pipe_of_this_computer() {
        for (text, unix, windows) in [
            (
                r"\\.\pipe\openssh-ssh-agent",
                Err(FieldProblem::WindowsPath),
                Ok(PathBuf::from(r"\\.\pipe\openssh-ssh-agent")),
            ),
            (
                "//./PIPE/pageant.alice.0a1b",
                Err(FieldProblem::WindowsPath),
                Ok(PathBuf::from(r"\\.\pipe\pageant.alice.0a1b")),
            ),
            (
                r"\\.\pipe\team/agent",
                Err(FieldProblem::WindowsPath),
                Ok(PathBuf::from(r"\\.\pipe\team\agent")),
            ),
            (
                "/run/user/1000/agent",
                Ok(PathBuf::from("/run/user/1000/agent")),
                Err(FieldProblem::UnixPath),
            ),
            (
                "~/.ssh/agent",
                Ok(home().join(".ssh").join("agent")),
                Ok(home().join(".ssh").join("agent")),
            ),
        ] {
            let agent = AgentPath::new(text).unwrap();
            assert_eq!(agent.as_str(), text);
            let on = |system| agent_to_open(text, home(), system);
            assert_eq!(on(PathSystem::Unix), unix, "{text}");
            assert_eq!(on(PathSystem::Windows), windows, "{text}");
            let here = if cfg!(windows) { windows } else { unix };
            assert_eq!(agent.to_open(home()), here, "{text}");
        }
    }

    #[test]
    fn an_agent_of_another_computer_is_refused_everywhere() {
        for (text, problem) in [
            (r"\\server.example.com\pipe\x", FieldProblem::NetworkPath),
            ("//server.example.com/pipe/x", FieldProblem::NetworkPath),
            (r"\\?\pipe\x", FieldProblem::NetworkPath),
            (
                r"\\.\UNC\server.example.com\pipe\x",
                FieldProblem::NetworkPath,
            ),
            (r"\\.\C:\x", FieldProblem::NetworkPath),
            (r"\\.\pipe", FieldProblem::NetworkPath),
            (r"\\.\pipes\x", FieldProblem::NetworkPath),
            (r"\\..\pipe\x", FieldProblem::NetworkPath),
            (r"\\.\\pipe\x", FieldProblem::NetworkPath),
            (r"~/\\.\pipe\x", FieldProblem::NetworkPath),
            (
                r"\\.\pipe\..\UNC\server.example.com\pipe\x",
                FieldProblem::PipeName,
            ),
            (
                "//./pipe/../UNC/server.example.com/pipe/x",
                FieldProblem::PipeName,
            ),
            (r"\\.\pipe\a/..\..\UNC\x", FieldProblem::PipeName),
            (r"\\.\pipe\.. \UNC\x", FieldProblem::PipeName),
            (r"\\.\pipe\...\x", FieldProblem::PipeName),
            (r"\\.\pipe\.\x", FieldProblem::PipeName),
            (r"\\.\pipe\", FieldProblem::PipeName),
            (r"\\.\pipe\\x", FieldProblem::PipeName),
            (r"\\.\pipe\x\", FieldProblem::PipeName),
            ("/run/../x", FieldProblem::ParentFolder),
            ("agent", FieldProblem::NotAbsolutePath),
            (r"\.\pipe\x", FieldProblem::NotAbsolutePath),
        ] {
            assert_eq!(AgentPath::new(text), Err(problem), "{text}");
        }
    }

    proptest! {
        /// Whatever agent is accepted, what Windows is given to open is a pipe of this computer with
        /// a name, or a path that does not start as one of another computer does.
        #[test]
        fn no_accepted_agent_is_of_another_computer(
            text in "([/\\\\]{2}\\.[/\\\\](pipe|PIPE)[/\\\\])?[/\\\\?. :a-c]{0,8}"
        ) {
            if let Ok(agent) = AgentPath::new(text)
                && let Ok(opened) = agent_to_open(agent.as_str(), home(), PathSystem::Windows)
            {
                let opened = opened.to_str().unwrap().replace('/', r"\");
                match opened.strip_prefix(r"\\.\pipe\") {
                    Some(name) => prop_assert!(
                        name.split('\\').all(|part| !part.trim_end_matches(['.', ' ']).is_empty())
                    ),
                    None => prop_assert!(!opened.starts_with(r"\\")),
                }
            }
        }
    }

    proptest! {
        /// Whatever is accepted never starts as a network or device path does, on its own or below
        /// the home folder, and one below the home folder stays there on every system.
        #[test]
        fn no_accepted_path_leaves_the_computer_or_the_home_folder(
            text in "(~/|[a-c]:)?[/\\\\?.:a-c]{0,8}"
        ) {
            if let Ok(path) = KeyPath::new(text.clone()) {
                let slashes = text.replace('\\', "/");
                prop_assert!(!slashes.starts_with("//") && !slashes.starts_with("~//"));
                for system in [PathSystem::Unix, PathSystem::Windows] {
                    let Ok(opened) = to_open(path.as_str(), home(), system) else {
                        continue;
                    };
                    prop_assert!(!opened.components().any(|c| c == Component::ParentDir));
                    prop_assert!(!text.starts_with("~/") || opened.starts_with(home()));
                }
            }
        }
    }
}
