//! Names of every kind, and any order of writes, renames and removals against a map.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "the helpers of a test fail it by panicking"
)]

mod common;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

use asya_connect_fs::{FileName, FsError, Replace};
use common::{MAX, name, names, private};
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum Change {
    Write(usize, Vec<u8>, bool),
    Rename(usize, usize, bool),
    Remove(usize),
}

const NAMES: [&str; 4] = ["one", "two.toml", ".three", "four und fünf"];

fn change() -> impl Strategy<Value = Change> {
    let at = 0..NAMES.len();
    let contents = prop::collection::vec(any::<u8>(), 0..2000);
    prop_oneof![
        (at.clone(), contents, any::<bool>())
            .prop_map(|(at, contents, new)| { Change::Write(at, contents, new) }),
        (at.clone(), at.clone(), any::<bool>())
            .prop_map(|(from, to, new)| Change::Rename(from, to, new)),
        at.prop_map(Change::Remove),
    ]
}

proptest! {
    /// Whatever is taken as a name stays in the folder.
    #[test]
    fn a_name_never_leaves_its_folder(text in any::<String>()) {
        if let Ok(name) = FileName::new(&text) {
            let folder = Path::new("folder");
            let path = folder.join(&name);
            prop_assert_eq!(path.parent(), Some(folder));
            prop_assert_eq!(path.file_name(), Some(OsStr::new(&text)));
            prop_assert!(name.temporary().unwrap().is_temporary_of(&name));
        }
    }

    /// What is called portable is taken by this system, and found again under the same name.
    #[test]
    fn a_portable_name_can_be_used(text in "[ -~üşİ語.]{1,60}") {
        let Ok(name) = FileName::new(&text) else { return Ok(()) };
        prop_assume!(name.portable().is_ok());
        let root = tempfile::tempdir().unwrap();
        let folder = private(root.path());
        let _ = folder.write(&name, text.as_bytes(), Replace::New).unwrap();
        prop_assert_eq!(names(&folder), [text.clone()]);
        // Other programs, which go by the path, find it there too.
        prop_assert_eq!(std::fs::read(root.path().join(&name)).unwrap(), text.as_bytes());
    }

    #[test]
    fn a_folder_is_what_was_done_to_it(changes in prop::collection::vec(change(), 1..12)) {
        let root = tempfile::tempdir().unwrap();
        let folder = private(root.path());
        let mut expected = BTreeMap::<&str, Vec<u8>>::new();
        for change in changes {
            match change {
                Change::Write(at, contents, new) => {
                    let replace = if new { Replace::New } else { Replace::Existing };
                    let taken = new && expected.contains_key(NAMES[at]);
                    match folder.write(&name(NAMES[at]), &contents, replace) {
                        Ok(_) => {
                            prop_assert!(!taken);
                            expected.insert(NAMES[at], contents);
                        }
                        Err(FsError::AlreadyExists) => prop_assert!(taken),
                        Err(error) => panic!("{error}"),
                    }
                }
                Change::Rename(from, to, _) if from == to => {}
                Change::Rename(from, to, new) => {
                    let (old, other) = (name(NAMES[from]), name(NAMES[to]));
                    let result = if new {
                        folder.rename_new(&old, &folder, &other)
                    } else {
                        folder.replace(&old, &other)
                    };
                    match result {
                        Ok(()) => {
                            prop_assert!(!(new && expected.contains_key(NAMES[to])));
                            let moved = expected.remove(NAMES[from]).unwrap();
                            expected.insert(NAMES[to], moved);
                        }
                        // With neither there, either error is right.
                        Err(FsError::NotFound) => {
                            prop_assert!(!expected.contains_key(NAMES[from]));
                        }
                        Err(FsError::AlreadyExists) => {
                            prop_assert!(new && expected.contains_key(NAMES[to]));
                        }
                        Err(error) => panic!("{error}"),
                    }
                }
                Change::Remove(at) => {
                    let was_there = folder.remove_file(&name(NAMES[at])).unwrap();
                    prop_assert_eq!(was_there, expected.remove(NAMES[at]).is_some());
                }
            }
            let mut there = BTreeMap::new();
            for found in names(&folder) {
                let (bytes, _) = folder.read(&name(&found), MAX).unwrap().unwrap();
                there.insert(found, bytes);
            }
            let expected: BTreeMap<String, Vec<u8>> = expected
                .iter()
                .map(|(name, contents)| ((*name).to_owned(), contents.clone()))
                .collect();
            prop_assert_eq!(there, expected);
        }
    }
}
