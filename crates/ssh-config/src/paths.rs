//! How the paths in a configuration are written: which characters divide them, where a full one
//! starts, and what a path that is not full stands under.
//!
//! The user's own files follow the system they are on, as the `ssh` there reads them. A
//! configuration somebody else wrote may come from any system and is read alike on all of them
//! ([`Paths::AnySystem`]).

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// What OpenSSH for Windows puts at the start of a path for `%ProgramData%`
/// (`w32_programdir`), in any case.
const PROGRAM_DATA: &str = "__PROGRAMDATA__";

/// The rules paths are read by. Plain values, so that each is tested on every system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Paths {
    /// Linux and macOS: `/` divides, `\` quotes the next character of a pattern.
    Unix,
    /// OpenSSH for Windows: `/` and `\` both divide (`readconf.c` there turns every `\` of an
    /// `Include` into `/` before it looks for files, so nothing can be quoted), and a path
    /// may start with a drive or `__PROGRAMDATA__`.
    Windows {
        /// `%ProgramData%`, if the system said where it is.
        program_data: Option<String>,
    },
    /// A configuration of an unknown system: both characters divide, as its writer may have used
    /// either, and names are compared as they are written. Its files are held in memory, so a
    /// path of a drive or another computer only names nothing.
    AnySystem,
}

/// Where the files of an `Include` path are looked for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Root<'p> {
    /// From this folder on, by the rest of the path.
    Folder(OsString, &'p str),
    /// Nowhere: a place that a configuration held in memory has nothing at.
    Nowhere,
    /// The path cannot be used.
    Refused,
}

impl Paths {
    /// Whether `c` divides the parts of a path.
    pub(crate) fn divides(&self, c: char) -> bool {
        c == '/' || (c == '\\' && *self != Self::Unix)
    }

    /// The folder of OpenSSH's own files for the whole computer (`SSHDIR`), where it is known.
    pub(crate) fn system_folder(&self) -> Option<String> {
        match self {
            Self::Unix => Some("/etc/ssh".to_owned()),
            Self::Windows { program_data } => {
                program_data.as_ref().map(|folder| format!(r"{folder}\ssh"))
            }
            Self::AnySystem => None,
        }
    }

    /// A file of [`Paths::system_folder`].
    pub(crate) fn system_file(&self, name: &str) -> Option<String> {
        let divider = self.divider();
        self.system_folder()
            .map(|folder| format!("{folder}{divider}{name}"))
    }

    /// Whether `ssh` checks who could have written the system's own configuration too. On Windows it
    /// does (`ssh.c` there reads it with `SSHCONF_CHECKPERM`), since every user may make a folder in
    /// `%ProgramData%`; `/etc/ssh` is the administrator's.
    pub(crate) fn system_file_is_checked(&self) -> bool {
        matches!(self, Self::Windows { .. })
    }

    fn divider(&self) -> &'static str {
        match self {
            Self::Windows { .. } => r"\",
            Self::Unix | Self::AnySystem => "/",
        }
    }

    /// Whether a path stands on its own (`path_absolute` in `misc.c`, and OpenSSH for Windows'
    /// `is_absolute_path`), rather than under `~/.ssh` or [`Paths::system_folder`].
    pub(crate) fn is_full(&self, path: &str) -> bool {
        match self {
            Self::Unix => path.starts_with('/'),
            Self::Windows { .. } | Self::AnySystem => {
                path.starts_with(['/', '\\'])
                    || after_drive_letter(path).is_some()
                    || after_program_data(path).is_some()
            }
        }
    }

    /// What follows `~/` (or `~`), or `None` for the home folder of another user.
    pub(crate) fn below_home<'p>(&self, after_tilde: &'p str) -> Option<&'p str> {
        if after_tilde.is_empty() {
            return Some("");
        }
        after_tilde
            .strip_prefix(|c: char| self.divides(c))
            .map(|rest| rest.trim_start_matches(|c: char| self.divides(c)))
    }

    /// Where an `Include` path that stands on its own, or starts with `~`, is looked for; `home` is
    /// what `~` stands for.
    ///
    /// On Windows a path of another computer (`\\server\share`) and of a device (`\\.\…`) is
    /// refused: looking there signs in to that computer with the user's account. So is `C:name`,
    /// which hangs on the folder a program was started in. One that starts with a single `\` or `/`
    /// is on the drive of the home folder.
    pub(crate) fn root<'p>(&self, path: &'p str, home: &Path) -> Root<'p> {
        if let Some(after) = path.strip_prefix('~') {
            return match self.below_home(after) {
                Some(rest) if self.is_home(home) => Root::Folder(home.into(), rest),
                _ => Root::Refused,
            };
        }
        if *self == Self::Unix {
            return match path.strip_prefix('/') {
                Some(rest) => Root::Folder("/".into(), rest),
                None => Root::Refused,
            };
        }
        // Nothing is looked for outside what came with the configuration.
        let elsewhere = match self {
            Self::AnySystem => Root::Nowhere,
            _ => Root::Refused,
        };
        if let Some(rest) = after_program_data(path) {
            return match self {
                Self::Windows {
                    program_data: Some(folder),
                } => Root::Folder(folder.into(), rest),
                _ => elsewhere,
            };
        }
        if let Some(rest) = path.strip_prefix(|c: char| self.divides(c)) {
            if rest.starts_with(|c: char| self.divides(c)) {
                return elsewhere;
            }
            return match self {
                Self::AnySystem => Root::Folder("/".into(), rest),
                _ => match drive_of(home) {
                    Some(drive) => Root::Folder(format!(r"{drive}\").into(), rest),
                    None => Root::Refused,
                },
            };
        }
        match after_drive_letter(path) {
            Some(after) => match after.strip_prefix(|c: char| self.divides(c)) {
                Some(rest) => {
                    let drive = &path[..path.len() - after.len()];
                    Root::Folder(format!("{drive}{}", self.divider()).into(), rest)
                }
                None => elsewhere,
            },
            None => Root::Refused,
        }
    }

    /// Whether `home` is a full path: joined to anything else, a name would be looked for where
    /// the program was started. A home folder may be on another computer, where the system put it.
    fn is_home(&self, home: &Path) -> bool {
        let home = home.to_string_lossy();
        match self {
            Self::Unix => home.starts_with('/'),
            Self::Windows { .. } => {
                home.starts_with(r"\\") || drive_of(Path::new(&*home)).is_some()
            }
            Self::AnySystem => home.starts_with(['/', '\\']) || after_drive_letter(&home).is_some(),
        }
    }

    /// `name` in the folder `folder`, written as this system writes it. By text and not with
    /// [`Path::join`], which goes by the system the program runs on and lets a name with a drive
    /// replace the folder.
    pub(crate) fn join(&self, folder: &Path, name: &OsStr) -> PathBuf {
        let mut path = folder.as_os_str().to_owned();
        let ends = path
            .as_encoded_bytes()
            .last()
            .is_some_and(|&last| self.divides(char::from(last)));
        if !ends {
            path.push(self.divider());
        }
        path.push(name);
        path.into()
    }

    /// A path of a setting with `__PROGRAMDATA__` at its start replaced, on Windows, where every
    /// file `ssh` opens may be written so.
    pub(crate) fn with_program_data<'p>(&self, path: &'p str) -> Cow<'p, str> {
        if let Self::Windows {
            program_data: Some(folder),
        } = self
            && let Some(rest) = after_program_data(path)
        {
            return Cow::Owned(format!("{folder}{rest}"));
        }
        Cow::Borrowed(path)
    }
}

/// What follows `C:`.
fn after_drive_letter(path: &str) -> Option<&str> {
    path.strip_prefix(|c: char| c.is_ascii_alphabetic())?
        .strip_prefix(':')
}

fn after_program_data(path: &str) -> Option<&str> {
    let (start, rest) = path.split_at_checked(PROGRAM_DATA.len())?;
    start.eq_ignore_ascii_case(PROGRAM_DATA).then_some(rest)
}

/// `C:` of a full path on that drive, also of one written `\\?\C:\…`.
fn drive_of(path: &Path) -> Option<String> {
    let path = path.to_string_lossy();
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    after_drive_letter(path)?
        .starts_with(['/', '\\'])
        .then(|| path.chars().take(2).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn windows() -> Paths {
        Paths::Windows {
            program_data: Some(r"C:\ProgramData".to_owned()),
        }
    }

    fn folder<'p>(folder: &str, rest: &'p str) -> Root<'p> {
        Root::Folder(folder.into(), rest)
    }

    #[test]
    fn linux_and_macos_know_only_the_slash() {
        let root = |path| Paths::Unix.root(path, Path::new("/home/alice"));
        assert_eq!(root("/etc/x"), folder("/", "etc/x"));
        assert_eq!(root("//etc/x"), folder("/", "/etc/x"));
        assert_eq!(root("~/x"), folder("/home/alice", "x"));
        assert_eq!(root("~"), folder("/home/alice", ""));
        for refused in [r"~\x", "~bob/x", "x", r"C:\x", "__PROGRAMDATA__/x"] {
            assert_eq!(root(refused), Root::Refused, "{refused}");
        }
        assert!(!Paths::Unix.is_full(r"\x") && !Paths::Unix.is_full("C:/x"));
        // `~` is nothing without a full path to put in its place.
        assert_eq!(Paths::Unix.root("~/x", Path::new("alice")), Root::Refused);
    }

    #[test]
    fn windows_knows_drives_both_separators_and_program_data() {
        let home = Path::new(r"D:\Users\alice");
        let windows = windows();
        for (path, expected) in [
            (r"C:\conf\x", folder(r"C:\", r"conf\x")),
            ("c:/conf/x", folder(r"c:\", "conf/x")),
            (r"\conf\x", folder(r"D:\", r"conf\x")),
            ("/conf/x", folder(r"D:\", "conf/x")),
            (r"~\x", folder(r"D:\Users\alice", "x")),
            ("~/x", folder(r"D:\Users\alice", "x")),
            (r"~\\x", folder(r"D:\Users\alice", "x")),
            ("__PROGRAMDATA__/ssh/x", folder(r"C:\ProgramData", "/ssh/x")),
            (r"__ProgramData__\x", folder(r"C:\ProgramData", r"\x")),
        ] {
            assert_eq!(windows.root(path, home), expected, "{path}");
            assert!(path.starts_with('~') || windows.is_full(path), "{path}");
        }
        for path in [r"conf.d\x", "x", "1:/x", "\u{e7}:/x"] {
            assert!(!windows.is_full(path), "{path}");
        }
        let unknown = Paths::Windows { program_data: None };
        assert_eq!(unknown.root("__PROGRAMDATA__/x", home), Root::Refused);
        assert_eq!(unknown.system_file("ssh_config"), None);
        assert_eq!(
            windows.system_file("ssh_config").unwrap(),
            r"C:\ProgramData\ssh\ssh_config"
        );
    }

    #[test]
    fn a_path_of_another_computer_is_never_looked_at_on_windows() {
        for home in [r"C:\Users\alice", r"\\?\C:\Users\alice"] {
            for path in [
                r"\\server.example.com\share\x",
                "//server.example.com/share/x",
                r"\/server.example.com\x",
                r"\\?\UNC\server.example.com\share\x",
                r"\\.\pipe\x",
                "C:x",
                "C:",
            ] {
                assert!(windows().is_full(path), "{path}");
                assert_eq!(
                    windows().root(path, Path::new(home)),
                    Root::Refused,
                    "{path}"
                );
                assert_eq!(
                    Paths::AnySystem.root(path, Path::new(home)),
                    Root::Nowhere,
                    "{path}"
                );
            }
            // Below the home folder nothing starts anew.
            assert_eq!(
                windows().root(r"~\\\server.example.com\x", Path::new(home)),
                folder(home, r"server.example.com\x")
            );
            assert_eq!(
                windows().root("/x", Path::new(home)),
                folder(r"C:\", "x"),
                "{home}"
            );
        }
        // Where the system put the home folder on a server, its files are there.
        let home = Path::new(r"\\server.example.com\home\alice");
        assert_eq!(
            windows().root("~/x", home),
            folder(r"\\server.example.com\home\alice", "x")
        );
        assert_eq!(windows().root("/x", home), Root::Refused);
    }

    #[test]
    fn names_are_joined_as_text() {
        let join = |paths: &Paths, folder: &str, name: &str| {
            let path = paths.join(Path::new(folder), OsStr::new(name));
            path.to_str().unwrap().to_owned()
        };
        assert_eq!(join(&Paths::Unix, "/", "etc"), "/etc");
        assert_eq!(join(&Paths::Unix, "/etc", "a"), "/etc/a");
        assert_eq!(join(&Paths::Unix, r"/a\", "b"), r"/a\/b");
        assert_eq!(join(&windows(), r"C:\", "x"), r"C:\x");
        assert_eq!(join(&windows(), r"C:\x", "D:y"), r"C:\x\D:y");
        assert_eq!(join(&Paths::AnySystem, r"C:\x", "y"), r"C:\x/y");
    }

    #[test]
    fn program_data_is_put_into_settings_only_on_windows() {
        let path = "__PROGRAMDATA__/ssh/keys";
        assert_eq!(
            windows().with_program_data(path),
            r"C:\ProgramData/ssh/keys"
        );
        assert_eq!(windows().with_program_data("x"), "x");
        assert_eq!(Paths::Unix.with_program_data(path), path);
        assert_eq!(Paths::AnySystem.with_program_data(path), path);
    }
}
