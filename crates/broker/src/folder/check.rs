//! What of a request is allowed, before anything is opened. A worker that was taken over writes
//! whatever it likes into one; what leaves this module names things inside the session's folder only.

use asya_connect_fs::{FileName, NameProblem};
use asya_connect_ipc::{FolderOp, FolderPath, FolderProblem, FolderRequest};

/// The longest name Windows' file systems take, in UTF-16 units.
const MAX_UNITS: usize = 255;

/// The longest name [`FileName::portable`] looks at, in bytes.
const PORTABLE_BYTES: usize = 255;

/// How much of a longer name it is asked about at once, in characters of at most 4 bytes.
const PIECE: usize = 32;

/// A name that was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Name(String);

impl Name {
    /// One name in a folder, as Windows keeps it: not empty, `.` or `..`; no control character and
    /// none of `\ / : * ? " < > |` (a colon would name another stream of a file); at most 255 UTF-16
    /// units; no dot or space at its end; and not a device (`CON`, `nul.txt`).
    fn check(name: &str) -> Result<Self, FolderProblem> {
        let units = name.encode_utf16().count();
        if units > MAX_UNITS || !is_kept_by_windows(name) {
            return Err(FolderProblem::NotAllowed);
        }
        Ok(Self(name.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether `asya_connect_fs` allows the name on all three systems, apart from its length. That crate
/// allows 255 bytes, as Linux does; 255 units can be three times as many, and a name of 90 Japanese
/// characters is an ordinary one. So a longer name is asked about in pieces, each of its rules with a
/// name that breaks it in the same way.
fn is_kept_by_windows(name: &str) -> bool {
    let is_portable = |name: &str| FileName::new(name).and_then(|name| name.portable()) == Ok(());
    if name.len() <= PORTABLE_BYTES {
        return is_portable(name);
    }
    // Its characters, between two that are harmless at a beginning and an end.
    let characters: Vec<char> = name.chars().collect();
    let allowed = characters.chunks(PIECE).all(|piece| {
        let piece: String = piece.iter().collect();
        is_portable(&format!("x{piece}x"))
    });
    // Its end.
    let end = characters
        .last()
        .is_some_and(|last| is_portable(&format!("x{last}")));
    // What stands for a device: the part before the first dot, without spaces at its end.
    let stem = name.split('.').next().unwrap_or_default();
    let stem = stem.trim_end_matches(' ');
    let device = stem.len() <= PORTABLE_BYTES
        && FileName::new(stem).and_then(|stem| stem.portable()) == Err(NameProblem::Reserved);
    allowed && end && !device
}

/// What a session may do in one of its folders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grant {
    pub(crate) read_only: bool,
}

/// A place in a folder; the folder itself when there is no name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// Which folder. There is one of this number.
    pub(crate) folder: usize,
    /// The way from it.
    pub(crate) names: Vec<Name>,
}

/// Something in a folder, never the folder itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The folder it is in.
    pub(crate) parent: Place,
    /// Its name there.
    pub(crate) name: Name,
}

/// How a file is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct How {
    /// For writing too.
    pub(crate) write: bool,
    /// What if it is there, or not.
    pub(crate) make: Make,
}

/// Whether a file is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Make {
    /// It must be there.
    Never,
    /// If it is missing.
    IfMissing,
    /// It must be missing.
    Always,
}

/// A request that may be done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Asked {
    Open {
        file: Entry,
        how: How,
    },
    List {
        place: Place,
        after: u32,
    },
    Look {
        place: Place,
    },
    MakeFolder {
        entry: Entry,
    },
    Rename {
        from: Entry,
        to: Entry,
        replace: bool,
    },
    Remove {
        entry: Entry,
    },
}

/// Checks a request against the session's folders.
pub(crate) fn check(request: &FolderRequest, grants: &[Grant]) -> Result<Asked, FolderProblem> {
    let folder = usize::from(request.folder);
    let grant = grants.get(folder).ok_or(FolderProblem::NotAllowed)?;
    let changes = match &request.what {
        // Making an empty file is a change too, and `new` means to make one.
        FolderOp::Open { write, create, new } => *write || *create || *new,
        FolderOp::List { .. } | FolderOp::Look => false,
        FolderOp::MakeFolder | FolderOp::Rename { .. } | FolderOp::Remove => true,
    };
    if changes && grant.read_only {
        return Err(FolderProblem::ReadOnly);
    }
    let place = place(folder, &request.path)?;
    Ok(match &request.what {
        FolderOp::Open { write, create, new } => Asked::Open {
            file: entry(place, FolderProblem::IsAFolder)?,
            how: How {
                write: *write,
                make: match (new, create) {
                    (true, _) => Make::Always,
                    (false, true) => Make::IfMissing,
                    (false, false) => Make::Never,
                },
            },
        },
        FolderOp::List { after } => Asked::List {
            place,
            after: *after,
        },
        FolderOp::Look => Asked::Look { place },
        FolderOp::MakeFolder => Asked::MakeFolder {
            entry: entry(place, FolderProblem::Exists)?,
        },
        FolderOp::Rename { to, replace } => Asked::Rename {
            from: entry(place, FolderProblem::NotAllowed)?,
            to: entry(self::place(folder, to)?, FolderProblem::NotAllowed)?,
            replace: *replace,
        },
        FolderOp::Remove => Asked::Remove {
            entry: entry(place, FolderProblem::NotAllowed)?,
        },
    })
}

fn place(folder: usize, path: &FolderPath) -> Result<Place, FolderProblem> {
    let names = path
        .iter()
        .map(|name| Name::check(name.as_str()))
        .collect::<Result<_, _>>()?;
    Ok(Place { folder, names })
}

/// The last name of a path and the folder it is in; `itself` when the path is the shared folder.
fn entry(mut place: Place, itself: FolderProblem) -> Result<Entry, FolderProblem> {
    let name = place.names.pop().ok_or(itself)?;
    Ok(Entry {
        parent: place,
        name,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use asya_connect_ipc::{FolderName, MAX_FOLDER_DEPTH};
    use proptest::prelude::*;

    use super::*;

    const WRITABLE: &[Grant] = &[Grant { read_only: false }];
    const READ_ONLY: &[Grant] = &[Grant { read_only: true }];

    pub(crate) fn path(names: &[&str]) -> FolderPath {
        let names = names
            .iter()
            .map(|name| FolderName::new(*name).unwrap())
            .collect();
        FolderPath::new(names).unwrap()
    }

    pub(crate) fn request(names: &[&str], what: FolderOp) -> FolderRequest {
        FolderRequest {
            id: 1,
            folder: 0,
            path: path(names),
            what,
        }
    }

    fn look(names: &[&str]) -> Result<Asked, FolderProblem> {
        check(&request(names, FolderOp::Look), WRITABLE)
    }

    /// Names that are refused wherever they are in a path.
    pub(crate) const REFUSED: &[&str] = &[
        "",
        ".",
        "..",
        "a/b",
        "../a",
        "a\\b",
        "..\\a",
        "C:",
        "C:\\Windows",
        "\\\\server\\share",
        "\\??\\C:",
        "file:stream",
        "file::$DATA",
        ":Zone.Identifier",
        "a\0b",
        "a\nb",
        "a*",
        "a?",
        "\"a\"",
        "<a",
        "a>",
        "a|b",
        "a.",
        "a ",
        "...",
        "CON",
        "con.txt",
        "NUL",
        "nul.tar.gz",
        "nul .txt",
        "AUX",
        "PRN",
        "COM1",
        "com9.log",
        "COM\u{b9}",
        "LPT1",
        "CONIN$",
        "conout$",
    ];

    #[test]
    fn a_name_that_leads_elsewhere_is_refused_anywhere_in_a_path() {
        for name in REFUSED {
            for names in [
                vec![*name],
                vec![*name, "file"],
                vec!["folder", *name],
                vec!["folder", *name, "file"],
            ] {
                assert_eq!(look(&names), Err(FolderProblem::NotAllowed), "{names:?}");
                // As the new name too.
                let rename = FolderOp::Rename {
                    to: path(&names),
                    replace: true,
                };
                assert_eq!(
                    check(&request(&["file"], rename), WRITABLE),
                    Err(FolderProblem::NotAllowed),
                    "{names:?}"
                );
            }
        }
    }

    #[test]
    fn ordinary_names_are_allowed() {
        for name in [
            "file",
            "file.txt",
            ".hidden",
            "a b.c",
            "ünlü",
            "日本語",
            "😀",
            "COM10",
            "console",
            "nul-1",
            "PROGRA~1",
        ] {
            let asked = look(&["folder", name]).unwrap();
            let Asked::Look { place } = asked else {
                panic!("{asked:?}");
            };
            let names: Vec<&str> = place.names.iter().map(Name::as_str).collect();
            assert_eq!(names, ["folder", name]);
        }
    }

    #[test]
    fn a_name_has_255_units_and_keeps_its_rules_when_it_is_long() {
        // One byte, three bytes, and two units with four bytes each.
        for long in ["x".repeat(255), "語".repeat(255), "😀".repeat(127)] {
            assert!(look(&[&long]).is_ok());
            let longer = format!("{long}語");
            assert!(longer.encode_utf16().count() <= 256);
            if longer.encode_utf16().count() == 256 {
                assert_eq!(look(&[&longer]), Err(FolderProblem::NotAllowed));
            }
        }
        assert_eq!(look(&[&"x".repeat(256)]), Err(FolderProblem::NotAllowed));
        assert_eq!(look(&[&"😀".repeat(128)]), Err(FolderProblem::NotAllowed));
        let long = "語".repeat(200);
        for refused in [
            format!("{long}."),
            format!("{long} "),
            format!("{long}:stream"),
            format!("a\\{long}"),
            format!("{long}\u{1}{long}"),
            format!("NUL.{long}"),
            format!("con   .{long}"),
            format!("CON{}.{long}", " ".repeat(40)),
        ] {
            assert_eq!(
                look(&[&refused]),
                Err(FolderProblem::NotAllowed),
                "{refused}"
            );
        }
        for allowed in [
            format!("NULL.{long}"),
            format!("a .{long}"),
            format!("{long}.txt"),
        ] {
            assert!(look(&[&allowed]).is_ok(), "{allowed}");
        }
    }

    #[test]
    fn a_folder_that_is_not_there_is_not_allowed() {
        let mut request = request(&["file"], FolderOp::Look);
        request.folder = 1;
        assert_eq!(check(&request, WRITABLE), Err(FolderProblem::NotAllowed));
        request.folder = u8::MAX;
        assert_eq!(check(&request, WRITABLE), Err(FolderProblem::NotAllowed));
        assert_eq!(check(&request, &[]), Err(FolderProblem::NotAllowed));
    }

    #[test]
    fn a_read_only_folder_allows_only_reading() {
        let open = |write, create, new| FolderOp::Open { write, create, new };
        for what in [
            open(true, false, false),
            open(false, true, false),
            open(false, false, true),
            open(true, true, true),
            FolderOp::MakeFolder,
            FolderOp::Remove,
            FolderOp::Rename {
                to: path(&["other"]),
                replace: false,
            },
        ] {
            assert_eq!(
                check(&request(&["file"], what.clone()), READ_ONLY),
                Err(FolderProblem::ReadOnly)
            );
            assert!(check(&request(&["file"], what), WRITABLE).is_ok());
        }
        for what in [
            open(false, false, false),
            FolderOp::Look,
            FolderOp::List { after: 0 },
        ] {
            assert!(check(&request(&["file"], what), READ_ONLY).is_ok());
        }
    }

    #[test]
    fn the_shared_folder_itself_is_looked_at_and_listed_and_nothing_else() {
        let of = |what| check(&request(&[], what), WRITABLE);
        assert!(of(FolderOp::Look).is_ok());
        assert!(of(FolderOp::List { after: 0 }).is_ok());
        assert_eq!(
            of(FolderOp::Open {
                write: true,
                create: true,
                new: false
            }),
            Err(FolderProblem::IsAFolder)
        );
        assert_eq!(of(FolderOp::MakeFolder), Err(FolderProblem::Exists));
        assert_eq!(of(FolderOp::Remove), Err(FolderProblem::NotAllowed));
        let to = |to: &[&str]| FolderOp::Rename {
            to: path(to),
            replace: true,
        };
        assert_eq!(of(to(&["a"])), Err(FolderProblem::NotAllowed));
        assert_eq!(
            check(&request(&["a"], to(&[])), WRITABLE),
            Err(FolderProblem::NotAllowed)
        );
    }

    #[test]
    fn new_wins_over_create() {
        for (create, new, expected) in [
            (false, false, Make::Never),
            (true, false, Make::IfMissing),
            (false, true, Make::Always),
            (true, true, Make::Always),
        ] {
            let what = FolderOp::Open {
                write: false,
                create,
                new,
            };
            let asked = check(&request(&["file"], what), WRITABLE).unwrap();
            assert!(matches!(asked, Asked::Open { how, .. } if how.make == expected));
        }
    }

    proptest! {
        /// Whatever a worker writes: a name that is allowed is one name, and comes out as it went in.
        #[test]
        fn what_is_allowed_stays_in_the_folder(
            names in proptest::collection::vec("(\\PC|[./\\\\: \u{1}]|CON|nul){0,90}", 0..5),
        ) {
            let names: Vec<&str> = names
                .iter()
                .map(String::as_str)
                .filter(|name| name.len() <= FolderName::MAX)
                .collect();
            prop_assume!(names.len() <= MAX_FOLDER_DEPTH);
            if let Ok(Asked::Look { place }) = look(&names) {
                let kept: Vec<&str> = place.names.iter().map(Name::as_str).collect();
                prop_assert_eq!(&kept, &names);
                for name in kept {
                    prop_assert!(!name.is_empty() && !name.ends_with(['.', ' ']));
                    prop_assert!(!name.contains(['/', '\\', ':', '\u{1}']));
                }
            }
        }

        /// A long name is judged as a short one with the same beginning and end.
        #[test]
        fn the_length_changes_nothing_but_itself(
            start in "(CON|nul|a|COM1)[ ]{0,3}[.x]?",
            end in "[a. :]{0,3}",
        ) {
            let short = format!("{start}語{end}");
            let long = format!("{start}{}{end}", "語".repeat(100));
            prop_assert_eq!(look(&[&short]).is_ok(), look(&[&long]).is_ok());
        }
    }
}
