//! Names of files: one name at a time, never a path.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::Path;

use crate::error::FsError;

#[cfg_attr(unix, path = "name/unix.rs")]
#[cfg_attr(windows, path = "name/windows.rs")]
mod sys;

/// The longest name a [`FileName::portable`] name may be, in bytes of UTF-8. Every system takes as
/// much.
const MAX_PORTABLE: usize = 255;
/// How much of a name its temporary file's name repeats, in bytes of UTF-8.
const MAX_REPEATED: usize = 200;
/// The random part of a temporary file's name: 8 bytes in hexadecimal.
const RANDOM_DIGITS: usize = 16;
/// The end of a temporary file's name.
const TEMPORARY_SUFFIX: &str = ".tmp";

/// Why a name cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NameProblem {
    /// There is no name.
    #[error("the name is empty")]
    Empty,
    /// `.` or `..`, which stand for folders.
    #[error("the name stands for a folder (. or ..)")]
    Dots,
    /// A `/`, or a character this system does not take in a name.
    #[error("the name has a character that cannot be in a file name")]
    Character,
    /// Longer than a name may be.
    #[error("the name is too long")]
    TooLong,
    /// Not Unicode (only asked of a [`FileName::portable`] name).
    #[error("the name is not Unicode text")]
    NotText,
    /// Ends in a dot or a space, which Windows drops (only asked of a portable name).
    #[error("the name ends in a dot or a space, which Windows does not keep")]
    End,
    /// Windows keeps the name for a device: `CON`, `NUL`, `COM1`… (only asked of a portable name).
    #[error("Windows keeps this name for a device")]
    Reserved,
}

/// The name of one file or folder, checked: it can only ever be inside the folder it is used in.
///
/// - Every system: not empty, not `.` or `..`, no `/`, no NUL, at most what the system takes (255
///   bytes; on Windows 255 UTF-16 units).
/// - Windows also: no `\`, no `:` (it would name another stream of a file), none of `* ? " < > |`
///   and no control characters.
///
/// A name that is already there is taken as it is, also where it would be a bad choice for a new
/// one; for new names in a folder that other systems may see, ask [`FileName::portable`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileName(OsString);

impl FileName {
    /// Checks a name.
    pub fn new(name: impl AsRef<OsStr>) -> Result<Self, NameProblem> {
        let name = name.as_ref();
        if name.is_empty() {
            return Err(NameProblem::Empty);
        }
        if name == "." || name == ".." {
            return Err(NameProblem::Dots);
        }
        sys::check(name)?;
        Ok(Self(name.to_owned()))
    }

    /// The name, for the system.
    pub fn as_os_str(&self) -> &OsStr {
        &self.0
    }

    /// The name as text, if it is Unicode.
    pub fn to_str(&self) -> Option<&str> {
        self.0.to_str()
    }

    /// This name with something before and after it: `vault.asyc` → `.vault.asyc.lock`.
    pub fn with(&self, before: &str, after: &str) -> Result<Self, NameProblem> {
        let mut name = OsString::from(before);
        name.push(&self.0);
        name.push(after);
        Self::new(name)
    }

    /// Whether a **new** file may be called this in a folder that Linux, Windows and macOS may all
    /// see: Unicode, at most 255 bytes, none of Windows' forbidden characters, no dot or space at the
    /// end, and not one of Windows' device names, with or without an ending (`NUL`, `con.toml`).
    ///
    /// Two names that differ only in case are the same file on Windows and usually on macOS. That
    /// needs the other names, so it is asked elsewhere (`asya_connect_model::same_name`).
    pub fn portable(&self) -> Result<(), NameProblem> {
        let name = self.to_str().ok_or(NameProblem::NotText)?;
        if name.len() > MAX_PORTABLE {
            return Err(NameProblem::TooLong);
        }
        if name.chars().any(is_forbidden_on_windows) {
            return Err(NameProblem::Character);
        }
        if name.ends_with(['.', ' ']) {
            return Err(NameProblem::End);
        }
        if is_device(name) {
            return Err(NameProblem::Reserved);
        }
        Ok(())
    }

    /// A new hidden name for the file this one will be replaced by:
    /// `.<this name>.<16 hexadecimal digits>.tmp`, the digits from the system's random source. Of a
    /// very long name only the beginning is repeated.
    pub fn temporary(&self) -> Result<Self, FsError> {
        let mut random = [0_u8; RANDOM_DIGITS / 2];
        getrandom::fill(&mut random).map_err(|error| FsError::Io(error.into()))?;
        let random = u64::from_ne_bytes(random);
        let name = format!("{}{random:016x}{TEMPORARY_SUFFIX}", self.temporary_prefix());
        Ok(Self::new(name)?)
    }

    /// Whether this is a name [`FileName::temporary`] makes for `target`: a leftover of a program
    /// that stopped between making the file and renaming it. Only the holder of the lock that
    /// keeps others from writing `target` may take it for one.
    pub fn is_temporary_of(&self, target: &Self) -> bool {
        self.to_str()
            .and_then(|name| name.strip_prefix(target.temporary_prefix().as_str()))
            .and_then(|rest| rest.strip_suffix(TEMPORARY_SUFFIX))
            .is_some_and(|random| {
                random.len() == RANDOM_DIGITS
                    && random
                        .bytes()
                        .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
            })
    }

    fn temporary_prefix(&self) -> String {
        let shown = self.0.to_string_lossy();
        let mut end = shown.len().min(MAX_REPEATED);
        while !shown.is_char_boundary(end) {
            end -= 1;
        }
        format!(".{}.", shown.get(..end).unwrap_or_default())
    }
}

impl AsRef<OsStr> for FileName {
    fn as_ref(&self) -> &OsStr {
        &self.0
    }
}

impl AsRef<Path> for FileName {
    fn as_ref(&self) -> &Path {
        Path::new(&self.0)
    }
}

fn is_forbidden_on_windows(c: char) -> bool {
    c < ' ' || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
}

/// Whether Windows takes the name for a device. The part before the first dot counts, without
/// spaces at its end, in any case (Microsoft, "Naming Files, Paths, and Namespaces").
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    stem.strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|number| {
            let mut number = number.chars();
            // The superscript digits are of Windows' old code page and count as digits there.
            matches!(
                (number.next(), number.next()),
                (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
            )
        })
}

/// A name as a folder holds it, which may be anything: bytes on Linux and macOS, 16-bit units on
/// Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawName<'a>(pub(crate) sys::Raw<'a>);

impl<'a> RawName<'a> {
    /// The name, for the system.
    pub fn to_os_string(self) -> OsString {
        sys::to_os_string(self.0)
    }

    /// The name as text, if it is Unicode.
    pub fn to_str(self) -> Option<Cow<'a, str>> {
        sys::to_str(self.0)
    }

    /// The name to look at, what is not Unicode replaced by U+FFFD. It may still hold anything
    /// else: whoever shows it makes it safe to show.
    pub fn to_lossy(self) -> String {
        self.to_os_string().to_string_lossy().into_owned()
    }

    /// The name to use with [`crate::Folder`].
    pub fn to_file_name(self) -> Result<FileName, NameProblem> {
        FileName::new(self.to_os_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn portable(name: &str) -> Result<(), NameProblem> {
        FileName::new(name).and_then(|name| name.portable())
    }

    #[test]
    fn a_name_is_one_name() {
        assert_eq!(FileName::new(""), Err(NameProblem::Empty));
        assert_eq!(FileName::new("."), Err(NameProblem::Dots));
        assert_eq!(FileName::new(".."), Err(NameProblem::Dots));
        for path in ["a/b", "/a", "a/", "../a", "a\0b"] {
            assert_eq!(FileName::new(path), Err(NameProblem::Character), "{path:?}");
        }
        assert_eq!(FileName::new("x".repeat(256)), Err(NameProblem::TooLong));
        for name in [
            "a",
            "...",
            ".hidden",
            "ünlü",
            "a b",
            "x".repeat(255).as_str(),
        ] {
            assert!(FileName::new(name).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn portable_names_work_on_all_three_systems() {
        for good in [
            "web-01.toml",
            "Console",
            "com.toml",
            "COM10",
            "com1x.toml",
            "lpt",
            "nul-1",
            ".con",
            "ünlü.toml",
            "a.b.c",
        ] {
            assert_eq!(portable(good), Ok(()), "{good:?}");
        }
        for device in [
            "CON",
            "con.toml",
            "NUL.tar.gz",
            "Aux",
            "prn .txt",
            "com1",
            "COM0.toml",
            "lpt9.toml",
            "COM\u{b2}",
            "conin$",
        ] {
            assert_eq!(portable(device), Err(NameProblem::Reserved), "{device:?}");
        }
        for end in ["a.", "a ", "...", "con."] {
            assert_eq!(portable(end), Err(NameProblem::End), "{end:?}");
        }
        for character in [
            "a:b", "a\\b", "a*", "what?", "\"a\"", "<a", "a>", "a|b", "a\nb",
        ] {
            assert_eq!(
                portable(character),
                Err(NameProblem::Character),
                "{character:?}"
            );
        }
    }

    #[test]
    fn temporary_names_are_known_again_and_nothing_else_is() {
        let target = FileName::new("known_hosts").unwrap();
        let first = target.temporary().unwrap();
        let second = target.temporary().unwrap();
        assert_ne!(first, second);
        assert!(first.is_temporary_of(&target) && second.is_temporary_of(&target));
        assert_eq!(first.portable(), Ok(()));
        assert!(!first.is_temporary_of(&FileName::new("known_host").unwrap()));
        for other in [
            "known_hosts",
            ".known_hosts.lock",
            ".known_hosts.tmp",
            ".known_hosts.0123456789abcde.tmp",
            ".known_hosts.0123456789abcdefa.tmp",
            ".known_hosts.0123456789abcdeg.tmp",
            ".known_hosts.0123456789ABCDEF.tmp",
            "known_hosts.0123456789abcdef.tmp",
        ] {
            let other = FileName::new(other).unwrap();
            assert!(!other.is_temporary_of(&target), "{other:?}");
        }
        // The longest names have temporary ones too, cut at a whole character.
        for long in ["x".repeat(255), "ü".repeat(127), "語".repeat(85)] {
            let long = FileName::new(long).unwrap();
            assert!(long.temporary().unwrap().is_temporary_of(&long));
        }
    }

    #[test]
    fn names_beside_a_name() {
        let vault = FileName::new("vault.asyc").unwrap();
        assert_eq!(vault.with("", ".lock"), FileName::new("vault.asyc.lock"));
        assert_eq!(vault.with(".", ".gate"), FileName::new(".vault.asyc.gate"));
        assert_eq!(vault.with("../", ""), Err(NameProblem::Character));
        let long = FileName::new("x".repeat(250)).unwrap();
        assert_eq!(long.with("", ".backup"), Err(NameProblem::TooLong));
    }
}
