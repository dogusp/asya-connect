//! What an absolute, normal path is, and what a file name is, on each system.
//!
//! Both rules are pure and tested everywhere; this system's is chosen once, below. Length and plain
//! text are checked before either is asked.

use super::ValueProblem;

#[cfg(not(windows))]
pub(super) use unix::{check, is_file_name};
#[cfg(windows)]
pub(super) use windows::{check, is_file_name};

/// Linux and macOS: `/`, or names after it with one `/` before each.
#[cfg(any(not(windows), test))]
mod unix {
    use super::ValueProblem;

    pub(in super::super) fn check(text: &str) -> Result<(), ValueProblem> {
        let rest = text.strip_prefix('/').ok_or(ValueProblem::NotAbsolute)?;
        // `Path::components` hides empty and `.` components, so the text is split by hand.
        if rest.is_empty() || rest.split('/').all(is_file_name) {
            Ok(())
        } else {
            Err(ValueProblem::NotNormal)
        }
    }

    pub(in super::super) fn is_file_name(name: &str) -> bool {
        !name.is_empty() && !name.contains('/') && name != "." && name != ".."
    }
}

/// Windows: `C:\`, or `\\server\share`, or names after one of them with one `\` before each.
///
/// Paths that switch off Windows' own reading of a path (`\\?\`) or name a device (`\\.\`) are
/// refused, and so is every name that Windows reads as something else than it says: with `:` (a data
/// stream), with a dot or a space at its end (which it drops), or one of the old device names
/// (`NUL`, `COM1.txt`), which older versions open as the device wherever they stand.
#[cfg(any(windows, test))]
mod windows {
    use super::ValueProblem;

    pub(in super::super) fn check(text: &str) -> Result<(), ValueProblem> {
        let names = if let Some(share) = text.strip_prefix(r"\\") {
            if share.starts_with(r"?\") || share.starts_with(r".\") {
                return Err(ValueProblem::NotAFile);
            }
            // The server and the share are names too, and both are needed.
            if share.split('\\').count() < 2 {
                return Err(ValueProblem::NotAbsolute);
            }
            share
        } else {
            let mut chars = text.chars();
            let drive = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
            let rest = chars.as_str().strip_prefix(r":\").filter(|_| drive);
            match rest.ok_or(ValueProblem::NotAbsolute)? {
                "" => return Ok(()),
                rest => rest,
            }
        };
        for name in names.split('\\') {
            if is_device(name) {
                return Err(ValueProblem::NotAFile);
            }
            if !is_file_name(name) {
                return Err(ValueProblem::NotNormal);
            }
        }
        Ok(())
    }

    pub(in super::super) fn is_file_name(name: &str) -> bool {
        !name.is_empty()
            && !name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
            && !name.ends_with(['.', ' '])
            && !is_device(name)
    }

    /// Whether the name, without what follows its first dot or colon, is an old device's.
    fn is_device(name: &str) -> bool {
        let stem = name.split(['.', ':']).next().unwrap_or_default();
        let stem = stem.trim_end_matches(' ');
        if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
            .iter()
            .any(|device| stem.eq_ignore_ascii_case(device))
        {
            return true;
        }
        let mut chars = stem.chars();
        let number = chars.next_back();
        // The three superscripts count as digits here.
        number.is_some_and(|c| matches!(c, '1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'))
            && ["COM", "LPT"]
                .iter()
                .any(|device| chars.as_str().eq_ignore_ascii_case(device))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_paths_start_at_the_root_and_are_normal() {
        for good in ["/", "/home/user/import.rdp", "/a b/ü/c.d", "/x", "/..."] {
            assert_eq!(unix::check(good), Ok(()), "{good:?}");
        }
        for bad in ["relative/path", "./x", "~/x", r"C:\x"] {
            assert_eq!(unix::check(bad), Err(ValueProblem::NotAbsolute), "{bad:?}");
        }
        for bad in ["/a//b", "/a/./b", "/a/../etc/shadow", "/a/", "//", "/.."] {
            assert_eq!(unix::check(bad), Err(ValueProblem::NotNormal), "{bad:?}");
        }
    }

    #[test]
    fn windows_paths_start_at_a_drive_or_a_share() {
        for good in [
            r"C:\",
            r"c:\Users\user\import.rdp",
            r"Z:\a b\ü\c.d",
            r"\\server\share",
            r"\\server\share\folder\x.csv",
            r"C:\Common\COM10.txt",
            r"C:\console.log",
        ] {
            assert_eq!(windows::check(good), Ok(()), "{good:?}");
        }
        for bad in [
            "/etc/passwd",
            r"relative\x",
            r"\rooted",
            "C:",
            "C:x",
            "C:/x",
            r"1:\x",
            r"\\server",
        ] {
            assert_eq!(
                windows::check(bad),
                Err(ValueProblem::NotAbsolute),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn windows_names_mean_what_they_say() {
        for bad in [
            r"C:\a\\b",
            r"C:\a\.\b",
            r"C:\a\..\b",
            r"C:\a\",
            r"C:\a/b",
            r"C:\a.",
            r"C:\a \b",
            r"C:\a.txt:stream",
            r"C:\a*",
            r"C:\a?b",
            r"\\server\",
            r"\\\share",
            r"\\server\share\",
        ] {
            assert_eq!(windows::check(bad), Err(ValueProblem::NotNormal), "{bad:?}");
        }
        for bad in [
            r"\\?\C:\x",
            r"\\.\PhysicalDrive0",
            r"\\.\pipe\x",
            r"C:\nul",
            r"C:\x\CON.txt",
            r"C:\COM1",
            r"C:\lpt9.log",
            "C:\\com\u{b9}",
            r"C:\aux .txt",
            r"C:\NUL:x",
        ] {
            assert_eq!(windows::check(bad), Err(ValueProblem::NotAFile), "{bad:?}");
        }
        assert!(windows::is_file_name("export.csv"));
        for bad in ["", ".", "..", "a/b", r"a\b", "a:b", "prn", "x."] {
            assert!(!windows::is_file_name(bad), "{bad:?}");
        }
    }
}
