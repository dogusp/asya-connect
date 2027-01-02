//! Hostile import files (`tests/corpus/`), each written by hand to fool a reader: routes that
//! cannot be kept, jump hosts that cannot be told apart, commands, credentials slipped in,
//! addresses with passwords in them, names that hide or fake something, and documents that
//! expand or nest without end. Every name, address and password in them is made up.
//!
//! The names in the files say what has to come of them: a connection `never-…` may not be
//! imported, since it would go another way than its file says, and one named `ok-…` must be.
//! Files in a `refused` folder fail as a whole. The fuzz targets start from the same files.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    reason = "the helpers stop the test at the file that failed"
)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use asya_connect_import::{
    Import, ImportError, InputFile, NameSet, NotCarriedReason, Note, SkipReason, csv, mremoteng,
    rdm, rdp, remmina, ssh_config,
};
use asya_connect_model::{Connection, ConnectionIndex, SourceConnections, SourceId};
use asya_connect_ssh_config::{LocalContext, SshConfig};

type Read = fn(&str, &[u8]) -> Result<Import, ImportError>;

fn read_ssh_config(_: &str, bytes: &[u8]) -> Result<Import, ImportError> {
    let local = LocalContext::new("alice", 1000, PathBuf::from("/home/alice"), "laptop");
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::NotText)?;
    let config = SshConfig::from_text(text, local.clone()).unwrap();
    Ok(ssh_config::import(&config, &local))
}

const FORMATS: [(&str, Read); 6] = [
    ("csv", |_, bytes| csv::import(bytes)),
    ("mremoteng", |_, bytes| mremoteng::import(bytes, None)),
    ("rdm", |_, bytes| rdm::import(bytes)),
    ("rdp", |name, bytes| {
        rdp::import(&[InputFile { name, bytes }])
    }),
    ("remmina", |name, bytes| {
        remmina::import(&[InputFile { name, bytes }], None)
    }),
    ("ssh_config", read_ssh_config),
];

/// The files directly in a folder of the corpus, by name.
fn files(folder: &Path) -> Vec<(String, Vec<u8>)> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut files: Vec<(String, Vec<u8>)> = entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .map(|path| {
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            (name, std::fs::read(&path).unwrap())
        })
        .collect();
    files.sort();
    files
}

fn corpus(format: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus")
        .join(format)
}

/// How many times `ok-` names a connection in the file's own text.
fn expected(name: &str, bytes: &[u8]) -> bool {
    name.starts_with("ok-") || String::from_utf8_lossy(bytes).contains("ok-")
}

#[test]
fn a_route_that_cannot_be_kept_is_never_imported_as_another() {
    for (format, read) in FORMATS {
        let files = files(&corpus(format));
        assert!(!files.is_empty(), "no corpus for {format}");
        for (name, bytes) in files {
            let import =
                read(&name, &bytes).unwrap_or_else(|e| panic!("{format}/{name} is refused: {e}"));
            assert_eq!(import.check(), Ok(()), "{format}/{name}");
            let taken: Vec<&str> = import
                .connections
                .iter()
                .map(|c| c.connection.name.as_str())
                .collect();
            assert!(
                !taken.iter().any(|name| name.starts_with("never")),
                "{format}/{name}: {taken:?}"
            );
            let lost: Vec<&str> = import
                .skipped
                .iter()
                .map(|s| s.item.as_str())
                .filter(|name| name.starts_with("ok"))
                .collect();
            assert!(lost.is_empty(), "{format}/{name}: {:?}", import.skipped);
            assert_eq!(
                taken.iter().any(|name| name.starts_with("ok")),
                expected(&name, &bytes),
                "{format}/{name}: {taken:?}"
            );
        }
    }
}

#[test]
fn no_password_of_a_file_is_printed() {
    for (format, read) in FORMATS {
        for (name, bytes) in files(&corpus(format)) {
            let shown = format!("{:?}", read(&name, &bytes).unwrap());
            // The one place a file's own text is kept as it is: a command the user is shown and
            // asked about, with a note that it seems to hold a password.
            let shown = shown.replace("sshpass -p hunter2-14", "");
            assert!(!shown.contains("hunter2"), "{format}/{name}");
        }
    }
}

#[test]
fn what_is_quoted_cannot_hide_anything() {
    for (format, read) in FORMATS {
        for (name, bytes) in files(&corpus(format)) {
            let import = read(&name, &bytes).unwrap();
            let names = import
                .connections
                .iter()
                .map(|c| c.connection.name.as_str())
                .chain(import.folders.iter().map(|f| f.folder.name.as_str()))
                .chain(import.skipped.iter().map(|s| s.item.as_str()));
            for shown in names {
                assert!(
                    !shown.contains(['\u{202e}', '\u{200b}', '\u{7}', '\n']),
                    "{format}/{name}: {shown:?}"
                );
            }
        }
    }
}

#[test]
fn any_part_of_an_import_holds_together() {
    for (format, read) in FORMATS {
        for (name, bytes) in files(&corpus(format)) {
            let count = read(&name, &bytes).unwrap().connections.len();
            for ticked in 0..count {
                let mut import = read(&name, &bytes).unwrap();
                let way = import.connections[ticked].connection.jump.named().is_some();
                let along = import.take_only(&HashSet::from([ticked]));
                assert_eq!(way, along > 0, "{format}/{name}: {ticked}");
                assert_eq!(import.connections.len(), 1 + along);
                import.place_into(&NameSet::from_names(["Prod", "Office"]));
                assert_eq!(import.check(), Ok(()), "{format}/{name}: {ticked}");
            }
        }
    }
}

#[test]
fn every_agent_of_another_computer_is_told_of() {
    let bytes = std::fs::read(corpus("ssh_config").join("agents")).unwrap();
    let import = read_ssh_config("agents", &bytes).unwrap();
    assert_eq!(import.connections.len(), 9);
    for imported in &import.connections {
        assert!(
            imported.notes.iter().any(|note| matches!(
                note,
                Note::NotCarried {
                    reason: NotCarriedReason::NotHere,
                    ..
                }
            )),
            "{}: {:?}",
            imported.connection.name.as_str(),
            imported.notes
        );
    }
}

#[test]
fn a_file_imported_twice_adds_nothing() {
    for (format, read) in FORMATS {
        for (name, bytes) in files(&corpus(format)) {
            let source = SourceId::generate();
            let first: Vec<Connection> = read(&name, &bytes)
                .unwrap()
                .connections
                .into_iter()
                .map(|c| c.connection)
                .collect();
            let mut again = read(&name, &bytes).unwrap();
            let count = again.connections.len();
            let held: SourceConnections<'_> = first.iter().map(|c| c.effective(&[])).collect();
            let known = ConnectionIndex::new([(source, held)]);
            let present = again.skip_present(source, &[], &known);
            assert_eq!(present, count, "{format}/{name}");
            assert!(again.connections.is_empty() && again.secrets.is_empty());
            let listed = again
                .skipped
                .iter()
                .filter(|s| matches!(s.reason, SkipReason::AlreadyPresent { .. }))
                .count();
            assert_eq!(listed, count);
        }
    }
}

#[test]
fn documents_that_are_no_lists_of_connections_are_refused() {
    let mut count = 0;
    for (format, read) in FORMATS {
        for (name, bytes) in files(&corpus(format).join("refused")) {
            let error = match read(&name, &bytes) {
                Err(error) => error,
                Ok(import) => panic!("{format}/{name} is read: {import:?}"),
            };
            assert!(
                !format!("{error} {error:?}").contains("hunter2"),
                "{format}/{name}"
            );
            count += 1;
        }
    }
    assert_eq!(count, 11, "every refused file is read");
}
