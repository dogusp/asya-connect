//! The text of the sandbox profile (docs/PORT.md 5.1).

use std::ffi::{CString, NulError};
use std::fmt::Write;
use std::os::unix::ffi::OsStrExt;

use crate::{DirAccess, GrantedFolder};

/// Everything is denied but two numbers that the system's memory allocator asks for.
///
/// Socket options are denied in words of their own. They need it: Chromium's profile for its network
/// process begins with the same `(deny default)`, allows no option, and sets them all the same. The
/// rule is written as in WebKit's profile for web pages; `defined?` is for a macOS that does not know
/// the operation. An option belongs to the socket, which the main process has too until the worker
/// took it: with `SO_LINGER` a worker could make the main process's `close` wait (`soclose` in XNU).
/// A worker sets none, on Linux neither; the main process does, before it hands a connection over.
/// Clearing the non-blocking flag cannot be refused, as the worker sets it with the same call; without
/// `SO_LINGER` a `close` waits for nothing.
const NOTHING: &str = "(version 1)
(deny default)
(allow sysctl-read (sysctl-name \"hw.ncpu\" \"hw.pagesize\"))
(when (defined? 'socket-option-set) (deny socket-option-set))
";

/// The mark of what was downloaded.
const MARK: &str = "com.apple.quarantine";

/// A profile and the values of its parameters.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Profile {
    pub(crate) text: CString,
    /// Names and values. A folder's path is only ever here, never in the text: its name may hold
    /// quotes and brackets.
    pub(crate) parameters: Vec<(CString, CString)>,
}

/// The profile for a process that may use `folders` and nothing else.
///
/// In a folder that may be written, files and folders can be made, changed, renamed and removed;
/// never links, devices or pipes, and modes stay as they are. Of the extended attributes one can be
/// written, [`MARK`], by which a worker says that a file came from a server. The system has one right
/// for setting an attribute and for removing it, so a worker could also take that mark off again.
///
/// **Rests on M1**: that the rules for a folder mean what they say, for every name a folder can
/// have, that the one about the attribute lets in this attribute and no other (the filters for an
/// attribute's name are documented nowhere; WebKit's profile for web pages uses `xattr-prefix`), and that
/// the system takes the rule about socket options. The rest of the part without a
/// folder is measured.
pub(crate) fn m1_profile(folders: &[GrantedFolder]) -> Result<Profile, NulError> {
    let mut text = NOTHING.to_owned();
    let mut parameters = Vec::with_capacity(folders.len());
    for (number, folder) in folders.iter().enumerate() {
        let name = format!("FOLDER_{number}");
        let place = format!("(subpath (param \"{name}\"))");
        // Writing to a `String` cannot fail.
        let _ = writeln!(text, "(allow file-read* {place})");
        if folder.access == DirAccess::ReadWrite {
            let _ = writeln!(
                text,
                "(allow file-write-data file-write-unlink file-write-times {place})"
            );
            let _ = writeln!(
                text,
                "(allow file-write-create (require-all {place} (vnode-type REGULAR-FILE DIRECTORY)))"
            );
            let _ = writeln!(
                text,
                "(allow file-write-xattr (require-all {place} (xattr \"{MARK}\")))"
            );
        }
        parameters.push((
            CString::new(name)?,
            CString::new(folder.path.as_os_str().as_bytes())?,
        ));
    }
    Ok(Profile {
        text: CString::new(text)?,
        parameters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::path::PathBuf;

    fn folder(path: &str, access: DirAccess) -> GrantedFolder {
        GrantedFolder {
            handle: std::fs::File::open("/dev/null").unwrap().into(),
            path: PathBuf::from(path),
            access,
        }
    }

    #[test]
    fn without_a_folder_it_is_the_measured_profile_and_no_socket_options() {
        let profile = m1_profile(&[]).unwrap();
        assert_eq!(
            profile.text.to_str().unwrap(),
            "(version 1)\n(deny default)\n\
             (allow sysctl-read (sysctl-name \"hw.ncpu\" \"hw.pagesize\"))\n\
             (when (defined? 'socket-option-set) (deny socket-option-set))\n"
        );
        assert!(profile.parameters.is_empty());
    }

    #[test]
    fn each_folder_gets_the_rules_of_its_access() {
        let folders = [
            folder("/Users/someone/read", DirAccess::ReadOnly),
            folder("/Users/someone/write", DirAccess::ReadWrite),
        ];
        let profile = m1_profile(&folders).unwrap();
        let text = profile.text.to_str().unwrap();
        let rules = text.strip_prefix(NOTHING).unwrap();
        assert_eq!(
            rules,
            "(allow file-read* (subpath (param \"FOLDER_0\")))\n\
             (allow file-read* (subpath (param \"FOLDER_1\")))\n\
             (allow file-write-data file-write-unlink file-write-times (subpath (param \"FOLDER_1\")))\n\
             (allow file-write-create (require-all (subpath (param \"FOLDER_1\")) (vnode-type REGULAR-FILE DIRECTORY)))\n\
             (allow file-write-xattr (require-all (subpath (param \"FOLDER_1\")) (xattr \"com.apple.quarantine\")))\n"
        );
        assert_eq!(
            profile.parameters,
            [
                (c"FOLDER_0".to_owned(), c"/Users/someone/read".to_owned()),
                (c"FOLDER_1".to_owned(), c"/Users/someone/write".to_owned()),
            ]
        );
    }

    proptest! {
        /// The name of a folder never changes the profile's text.
        #[test]
        fn a_path_is_never_in_the_text(path in "/[^\0]{0,60}", other in "/[^\0]{0,60}") {
            let one = m1_profile(&[folder(&path, DirAccess::ReadWrite)]).unwrap();
            let two = m1_profile(&[folder(&other, DirAccess::ReadWrite)]).unwrap();
            prop_assert_eq!(one.text, two.text);
            prop_assert_eq!(one.parameters[0].1.as_bytes(), path.as_bytes());
        }
    }
}
