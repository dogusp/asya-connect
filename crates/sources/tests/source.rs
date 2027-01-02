//! A source in real temporary folders: loading with bounds, atomic writes that keep what they do
//! not know, conflicts with someone else's save, delete with undo, offline and read-only
//! sources.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use asya_connect_model::{
    ApprovalsError, Connection, ConnectionIndex, ConnectionRef, CurrentError, Folder,
    FolderDefaults, Host, JumpError, Name, NotCurrent, NotLoaded, OrFolder, Origin, Permission,
    Port, PowersDigest, Protocol, Settings, SourceId, Standing, TypedChange, TypedFolder, Unread,
    UnreadPart, UserName,
};
use asya_connect_sources::{
    Change, Conflict, FileError, FileWarning, Item, ItemPath, Limits, MAX_PATH_BYTES, MAX_PROBLEMS,
    OfflineReason, ProblemKind, Source, SourceState, Swept, Synced, WriteError, parse_connection,
    render_connection,
};

// What a system does in its own way: links, rights, and the tests only it has.
#[cfg_attr(unix, path = "source/unix.rs")]
#[cfg_attr(windows, path = "source/windows.rs")]
mod sys;

fn connection(name: &str) -> Connection {
    Connection::new(
        Name::new(name).unwrap(),
        Host::parse("web-01.example.org").unwrap(),
        Protocol::Ssh,
    )
}

fn write_connection(dir: &Path, file: &str, connection: &Connection) {
    fs::write(dir.join(file), render_connection(connection, None)).unwrap();
}

fn path(text: &str) -> ItemPath {
    ItemPath::parse(text).unwrap()
}

fn connections(source: &Source) -> Vec<String> {
    source
        .items()
        .filter_map(|item| match item {
            Item::Connection(c) => Some(c.path.to_string()),
            Item::Folder(_) => None,
        })
        .collect()
}

fn hidden_entries(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with('.'))
        .collect()
}

fn problem_kinds(source: &Source) -> Vec<(String, ProblemKind)> {
    source
        .problems()
        .iter()
        .map(|p| (p.path.clone(), p.kind.clone()))
        .collect()
}

#[test]
fn folders_and_connections_load_and_other_files_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    write_connection(dir.path(), "web-01.toml", &connection("web-01"));
    fs::create_dir(dir.path().join("production")).unwrap();
    let folder = Folder::new(Name::new("Production").unwrap());
    fs::write(
        dir.path().join("production/folder.toml"),
        asya_connect_sources::render_folder(&folder, None),
    )
    .unwrap();
    write_connection(&dir.path().join("production"), "db.toml", &connection("db"));
    fs::create_dir(dir.path().join("Home lab")).unwrap();
    fs::write(dir.path().join("README.md"), "not a connection").unwrap();
    fs::write(dir.path().join(".hidden.toml"), "not loaded").unwrap();
    fs::write(dir.path().join("folder.toml"), "reserved at the top").unwrap();

    let source = Source::open(dir.path());
    assert_eq!(source.state(), &SourceState::Online { writable: true });
    assert_eq!(source.problems(), []);
    assert_eq!(connections(&source), ["production/db.toml", "web-01.toml"]);
    let Some(Item::Folder(production)) = source.item(&path("production")) else {
        panic!("no folder");
    };
    assert_eq!(production.name(), "Production");
    assert_eq!(production.folder.as_ref().map(|f| f.id), Some(folder.id));
    let Some(Item::Folder(home)) = source.item(&path("Home lab")) else {
        panic!("no folder");
    };
    assert_eq!((home.name(), home.folder.as_ref()), ("Home lab", None));
    assert_eq!(
        source.directories(),
        [path(""), path("Home lab"), path("production")]
    );
}

#[test]
fn a_bad_file_is_reported_and_the_rest_loads() {
    let dir = tempfile::tempdir().unwrap();
    write_connection(dir.path(), "good.toml", &connection("good"));
    fs::write(dir.path().join("broken.toml"), "format = 1\nname = \n").unwrap();
    fs::write(dir.path().join("newer.toml"), "format = 2\n").unwrap();
    fs::write(dir.path().join("binary.toml"), b"\xff\xfe\x00").unwrap();

    let source = Source::open(dir.path());
    assert_eq!(connections(&source), ["good.toml"]);
    let problems = problem_kinds(&source);
    assert_eq!(problems.len(), 3, "{problems:?}");
    assert_eq!(
        problems[0],
        ("binary.toml".into(), ProblemKind::File(FileError::NotUtf8))
    );
    assert!(matches!(
        &problems[1],
        (p, ProblemKind::File(FileError::Syntax { line: 2, .. })) if p == "broken.toml"
    ));
    assert_eq!(
        problems[2],
        (
            "newer.toml".into(),
            ProblemKind::File(FileError::UnsupportedFormat { found: 2 })
        )
    );
}

#[test]
fn a_huge_file_is_refused_without_reading_it_whole() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = render_connection(&connection("big"), None);
    text.push_str(&format!("padding = \"{}\"\n", "x".repeat(70 * 1024)));
    fs::write(dir.path().join("big.toml"), text).unwrap();
    let source = Source::open(dir.path());
    assert_eq!(connections(&source), Vec::<String>::new());
    assert_eq!(
        problem_kinds(&source),
        [(
            "big.toml".into(),
            ProblemKind::File(FileError::TooLarge { max: 64 * 1024 })
        )]
    );
}

#[test]
fn symbolic_links_are_never_followed() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    write_connection(outside.path(), "secret.toml", &connection("outside"));
    sys::link(outside.path(), &dir.path().join("escape"));
    sys::link(outside.path(), &dir.path().join("link.toml"));
    sys::link(&outside.path().join("gone"), &dir.path().join("nowhere"));

    let mut source = Source::open(dir.path());
    assert_eq!(source.items().count(), 0);
    let kinds: Vec<_> = problem_kinds(&source).into_iter().map(|p| p.1).collect();
    assert_eq!(kinds, vec![ProblemKind::SymbolicLink; 3]);
    // Nothing is written through one either.
    for at in ["escape", "link.toml"] {
        let error = source
            .create_connection(&path(at), &connection("x"))
            .unwrap_err();
        assert!(!error.may_have_happened(), "{error:?}");
    }
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
}

#[test]
fn nesting_and_item_count_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("a/b/c")).unwrap();
    write_connection(&dir.path().join("a/b/c"), "deep.toml", &connection("deep"));
    let limits = Limits {
        max_depth: 2,
        ..Limits::default()
    };
    let source = Source::with_limits(dir.path(), limits);
    assert_eq!(
        problem_kinds(&source),
        [("a/b/c".into(), ProblemKind::TooDeep { max: 2 })]
    );
    assert!(source.item(&path("a/b")).is_some());
    assert!(source.item(&path("a/b/c")).is_none());

    let dir = tempfile::tempdir().unwrap();
    for n in 0..5 {
        write_connection(
            dir.path(),
            &format!("c{n}.toml"),
            &connection(&format!("c{n}")),
        );
    }
    let limits = Limits {
        max_items: 3,
        ..Limits::default()
    };
    let source = Source::with_limits(dir.path(), limits);
    assert_eq!(source.items().count(), 3);
    assert_eq!(
        problem_kinds(&source),
        [("".into(), ProblemKind::TooManyItems { max: 3 })]
    );
}

#[test]
fn a_copy_never_takes_the_place_of_the_original() {
    let dir = tempfile::tempdir().unwrap();
    let c = connection("web-01");
    write_connection(dir.path(), "web.toml", &c);
    let mut source = Source::open(dir.path());
    assert_eq!(connections(&source), ["web.toml"]);
    // A copy appears, under a name that sorts first: the original keeps the id.
    let mut copy = c.clone();
    copy.host = Host::parse("192.0.2.66").unwrap();
    write_connection(dir.path(), "0-copy.toml", &copy);
    assert_eq!(source.refresh(), []);
    assert_eq!(connections(&source), ["web.toml"]);
    assert_eq!(
        problem_kinds(&source),
        [(
            "0-copy.toml".into(),
            ProblemKind::DuplicateId {
                kept: path("web.toml")
            }
        )]
    );
    // It stays so at every refresh.
    assert_eq!(source.refresh(), []);
    assert_eq!(connections(&source), ["web.toml"]);
}

#[test]
fn the_original_keeps_its_id_when_asya_connect_moves_it_or_its_folder() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let web = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    let lab = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Lab").unwrap()))
        .unwrap()
        .path;
    let saved = source.create_connection(&web, &connection("web")).unwrap();
    source.refresh();
    // A copy turns up next to it.
    fs::copy(
        dir.path().join("web/web.toml"),
        dir.path().join("web/copy.toml"),
    )
    .unwrap();
    source.refresh();
    assert_eq!(connections(&source), ["web/web.toml"]);
    // Moved by Asya Connect, the original is still the one that holds the id.
    let moved = source.move_item(&saved.path, &lab).unwrap().path;
    assert_eq!(connections(&source), [moved.to_string()]);
    // And so when its folder is renamed.
    let Some(Item::Folder(item)) = source.item(&lab) else {
        panic!("no folder");
    };
    let mut folder = item.folder.clone().unwrap();
    folder.name = Name::new("Home lab").unwrap();
    let revision = item.revision;
    let renamed = source
        .save_folder(&lab, revision.as_ref(), &folder)
        .unwrap()
        .path;
    assert_eq!(connections(&source), [format!("{renamed}/web.toml")]);
    // The folder with the ignored copy in it holds what was read; the copy is not shown, so
    // the user is asked first.
    let Err(WriteError::Conflict(Conflict::UnshownEntries(unshown))) =
        source.delete_folder(&web, None)
    else {
        panic!("not asked");
    };
    assert_eq!(unshown.entries(), ["web/copy.toml"]);
    assert!(source.delete_folder(&web, Some(&unshown)).is_ok());
}

#[test]
fn files_that_appear_with_one_id_are_none_of_them_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let c = connection("web-01");
    write_connection(dir.path(), "a.toml", &c);
    write_connection(dir.path(), "b.toml", &c);
    let mut source = Source::open(dir.path());
    assert_eq!(connections(&source), Vec::<String>::new());
    assert_eq!(
        problem_kinds(&source),
        [
            (
                "a.toml".into(),
                ProblemKind::IdConflict {
                    other: path("b.toml")
                }
            ),
            (
                "b.toml".into(),
                ProblemKind::IdConflict {
                    other: path("a.toml")
                }
            )
        ]
    );
    // Once one is gone the other loads.
    fs::remove_file(dir.path().join("a.toml")).unwrap();
    assert_eq!(source.refresh(), [Change::Added(path("b.toml"))]);
    assert_eq!(source.problems(), []);

    // Folders: the copy keeps its place but not the properties.
    let folder = Folder::new(Name::new("Production").unwrap());
    for name in ["prod", "prod-copy"] {
        fs::create_dir(dir.path().join(name)).unwrap();
        fs::write(
            dir.path().join(name).join("folder.toml"),
            asya_connect_sources::render_folder(&folder, None),
        )
        .unwrap();
    }
    source.refresh();
    for name in ["prod", "prod-copy"] {
        let Some(Item::Folder(f)) = source.item(&path(name)) else {
            panic!("no folder");
        };
        assert_eq!(f.folder, None);
    }
    fs::remove_dir_all(dir.path().join("prod-copy")).unwrap();
    source.refresh();
    let Some(Item::Folder(f)) = source.item(&path("prod")) else {
        panic!("no folder");
    };
    assert_eq!(f.folder.as_ref().map(|f| f.id), Some(folder.id));
    fs::create_dir(dir.path().join("a-copy")).unwrap();
    fs::write(
        dir.path().join("a-copy/folder.toml"),
        asya_connect_sources::render_folder(&folder, None),
    )
    .unwrap();
    source.refresh();
    assert_eq!(
        problem_kinds(&source),
        [(
            "a-copy/folder.toml".into(),
            ProblemKind::DuplicateId {
                kept: path("prod/folder.toml")
            }
        )]
    );
}

#[test]
fn problems_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    for n in 0..MAX_PROBLEMS + 500 {
        fs::write(dir.path().join(format!("l{n:05}.toml")), "").unwrap();
    }
    let source = Source::open(dir.path());
    assert_eq!(source.problems().len(), MAX_PROBLEMS);
    assert_eq!(source.problems_not_listed(), 500);
}

#[test]
fn paths_longer_than_path_max_are_not_read() {
    let dir = tempfile::tempdir().unwrap();
    // 20 levels of 250-byte names: about 5,000 bytes, more than the 4,096 a path may have.
    let names: Vec<String> = (0..20)
        .map(|n| format!("{n:02}{}", "x".repeat(248)))
        .collect();
    sys::make_nested(dir.path(), &names);
    let mut length = 0;
    let mut depth_read = 0;
    for (n, name) in names.iter().enumerate() {
        length += name.len() + usize::from(n > 0);
        if length <= MAX_PATH_BYTES {
            depth_read += 1;
        }
    }
    let limits = Limits {
        max_depth: 64,
        ..Limits::default()
    };
    let source = Source::with_limits(dir.path(), limits);
    assert_eq!(source.items().count(), depth_read);
    assert!(
        source
            .items()
            .all(|i| i.path().as_str().len() <= MAX_PATH_BYTES)
    );
    let kinds: Vec<_> = problem_kinds(&source).into_iter().map(|p| p.1).collect();
    assert_eq!(kinds, [ProblemKind::PathTooLong]);
}

#[test]
fn a_secret_left_in_a_file_is_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let text = render_connection(&connection("web-01"), None).replacen(
        "[ssh]",
        "password = \"hunter2\"\n\n[ssh]",
        1,
    );
    fs::write(dir.path().join("web-01.toml"), text).unwrap();
    let source = Source::open(dir.path());
    let Some(Item::Connection(item)) = source.item(&path("web-01.toml")) else {
        panic!("not loaded");
    };
    assert_eq!(
        item.warnings,
        [FileWarning::SecretLikeKey("password".into())]
    );
}

#[test]
fn create_and_save_are_atomic_and_keep_unknown_keys_and_comments() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let mut c = connection("Web 01");
    let saved = source.create_connection(&ItemPath::root(), &c).unwrap();
    assert_eq!(saved.path, path("web-01.toml"));
    assert_eq!(hidden_entries(dir.path()), Vec::<String>::new());

    // Someone with a newer Asya Connect adds a key and a comment.
    let file = dir.path().join("web-01.toml");
    let text = fs::read_to_string(&file).unwrap();
    let text = format!(
        "# Kept by the web team\n{}",
        text.replacen(
            "[ssh]",
            "colour = \"blue\" # newer Asya Connect\n\n[ssh]",
            1
        )
    );
    fs::write(&file, &text).unwrap();
    assert_eq!(source.refresh(), [Change::Changed(path("web-01.toml"))]);
    let Some(Item::Connection(item)) = source.item(&path("web-01.toml")) else {
        panic!("not loaded");
    };
    assert_eq!(item.unknown_keys, ["colour"]);

    // A save with no change writes nothing.
    let revision = item.revision;
    let before = fs::metadata(&file).unwrap().modified().unwrap();
    let unchanged = source
        .save_connection(&path("web-01.toml"), &revision, &c)
        .unwrap();
    assert_eq!(unchanged.revision, revision);
    assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), before);

    c.port = Some(Port::new(2222).unwrap());
    let saved = source
        .save_connection(&path("web-01.toml"), &revision, &c)
        .unwrap();
    let written = fs::read_to_string(&file).unwrap();
    assert!(written.starts_with("# Kept by the web team\n"), "{written}");
    assert!(
        written.contains("colour = \"blue\" # newer Asya Connect"),
        "{written}"
    );
    assert!(written.contains("port = 2222"));
    assert_eq!(
        parse_connection(written.as_bytes(), 65536).unwrap().value,
        c
    );
    assert_eq!(hidden_entries(dir.path()), Vec::<String>::new());
    assert_eq!(source.refresh(), []);
    let Some(Item::Connection(item)) = source.item(&saved.path) else {
        panic!("not loaded");
    };
    assert_eq!(item.revision, saved.revision);
}

#[test]
fn a_new_name_renames_the_file_and_a_taken_file_name_gets_a_suffix() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    source
        .create_connection(&ItemPath::root(), &connection("db"))
        .unwrap();
    let mut c = connection("web");
    let saved = source.create_connection(&ItemPath::root(), &c).unwrap();
    // Another name that gives the same file name.
    c.name = Name::new("DB!").unwrap();
    let renamed = source
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap();
    assert_eq!(renamed.path, path("db-2.toml"));
    assert!(!dir.path().join("web.toml").exists());
    assert_eq!(connections(&source), ["db-2.toml", "db.toml"]);
    assert_eq!(source.refresh(), []);
    assert!(source.same_names().is_empty());
}

fn folder(name: &str) -> Folder {
    Folder::new(Name::new(name).unwrap())
}

/// The path that has the name a write was refused for; stops when it was not refused so.
fn taken_by<T>(result: Result<T, WriteError>) -> String {
    match result {
        Err(WriteError::NameTaken { by }) => Some(by.to_string()),
        _ => None,
    }
    .unwrap()
}

/// Every file and folder under `dir` with its bytes, to show that a refusal wrote nothing.
fn tree(dir: &Path) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.push((path.clone(), None));
            found.extend(tree(&path));
        } else {
            let bytes = fs::read(&path).unwrap();
            found.push((path, Some(bytes)));
        }
    }
    found.sort();
    found
}

#[test]
fn a_name_is_used_once_per_folder_by_connections_and_folders_alike() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let top = ItemPath::root();
    let lab = source.create_folder(&top, &folder("Lab")).unwrap().path;
    let cafe = source
        .create_connection(&top, &connection("Caf\u{e9}"))
        .unwrap();
    // A folder somebody made by hand has its directory's name.
    fs::create_dir(dir.path().join("by-hand")).unwrap();
    source.refresh();
    // The same name is free in another folder.
    let inner = source.create_connection(&lab, &connection("LAB")).unwrap();
    let other = source
        .create_connection(&top, &connection("other"))
        .unwrap();
    let before = tree(dir.path());

    // New: in another case, written another way, held by a folder or by a connection.
    for (name, by) in [
        ("lab", "lab"),
        ("CAFE\u{301}", cafe.path.as_str()),
        ("By-Hand", "by-hand"),
    ] {
        assert_eq!(
            taken_by(source.create_connection(&top, &connection(name))),
            by
        );
        assert_eq!(taken_by(source.create_folder(&top, &folder(name))), by);
    }
    // Rename, of a connection and of a folder.
    let mut renamed = connection("LAB");
    renamed.id = match source.item(&other.path) {
        Some(Item::Connection(c)) => c.connection.id,
        _ => panic!("no connection"),
    };
    assert_eq!(
        taken_by(source.save_connection(&other.path, &other.revision, &renamed)),
        "lab"
    );
    let Some(Item::Folder(item)) = source.item(&lab) else {
        panic!("no folder");
    };
    let (mut properties, revision) = (item.folder.clone().unwrap(), item.revision);
    properties.name = Name::new("OTHER").unwrap();
    assert_eq!(
        taken_by(source.save_folder(&lab, revision.as_ref(), &properties)),
        other.path.as_str()
    );
    // Move.
    assert_eq!(taken_by(source.move_item(&inner.path, &top)), "lab");
    assert_eq!(tree(dir.path()), before, "a refusal writes nothing");
    assert!(source.same_names().is_empty());

    // What a copy and the editor ask.
    let mut names = source.names_in(&top);
    assert_eq!(names.len(), 4);
    assert!(names.contains("LAB") && !source.names_in(&lab).contains("other"));
    let copy = asya_connect_model::copy_name(&Name::new("other").unwrap(), &mut names).unwrap();
    source
        .create_connection(&top, &connection(copy.as_str()))
        .unwrap();
}

#[test]
fn an_item_keeps_its_own_name_in_another_case() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let top = ItemPath::root();
    let mut c = connection("web");
    let saved = source.create_connection(&top, &c).unwrap();
    c.name = Name::new("WEB").unwrap();
    let saved = source
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap();
    assert_eq!(saved.path, path("web.toml"));
    let lab = source.create_folder(&top, &folder("lab")).unwrap().path;
    let Some(Item::Folder(item)) = source.item(&lab) else {
        panic!("no folder");
    };
    let (mut properties, revision) = (item.folder.clone().unwrap(), item.revision);
    properties.name = Name::new("Lab").unwrap();
    assert_eq!(
        source
            .save_folder(&lab, revision.as_ref(), &properties)
            .unwrap()
            .path,
        lab
    );
    // Moved to where it is: nothing happens.
    assert_eq!(
        source.move_item(&saved.path, &top).unwrap().path,
        saved.path
    );
    assert_eq!(connections(&source), ["web.toml"]);
}

#[test]
fn names_are_written_in_nfc_and_others_are_shown_as_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let decomposed = "Cafe\u{301}";
    let mut theirs = connection(decomposed);
    write_connection(dir.path(), "theirs.toml", &theirs);
    let mut source = Source::open(dir.path());
    let name_of = |source: &Source, at: &ItemPath| source.item(at).unwrap().name().to_owned();
    let at = path("theirs.toml");
    assert_eq!(name_of(&source, &at), decomposed);
    let Some(Item::Connection(item)) = source.item(&at) else {
        panic!("no connection");
    };
    let revision = item.revision;
    // Saved without a change: not a byte is written.
    let bytes = fs::read(dir.path().join("theirs.toml")).unwrap();
    source.save_connection(&at, &revision, &theirs).unwrap();
    assert_eq!(fs::read(dir.path().join("theirs.toml")).unwrap(), bytes);
    // Saved with one: the name is written in NFC, and the file keeps its name.
    theirs.port = Some(Port::new(2222).unwrap());
    let saved = source.save_connection(&at, &revision, &theirs).unwrap();
    assert_eq!(saved.path, at);
    assert_eq!(name_of(&source, &at), "Caf\u{e9}");
    // New items.
    let top = ItemPath::root();
    let new = source
        .create_connection(&top, &connection("U\u{308}nlu\u{308}"))
        .unwrap();
    assert_eq!(name_of(&source, &new.path), "\u{dc}nl\u{fc}");
    let made = source
        .create_folder(&top, &folder("o\u{308}rnek"))
        .unwrap()
        .path;
    assert_eq!(name_of(&source, &made), "\u{f6}rnek");
}

#[test]
fn a_duplicate_on_a_share_is_loaded_marked_and_can_be_edited() {
    let dir = tempfile::tempdir().unwrap();
    // Written by others: two connections and a folder of one name, another pair in a folder, and
    // the Turkish letters, which are two names under the default folding.
    write_connection(dir.path(), "a.toml", &connection("db-replica"));
    write_connection(dir.path(), "b.toml", &connection("DB-Replica"));
    fs::create_dir(dir.path().join("db-replica")).unwrap();
    let inner = dir.path().join("db-replica");
    write_connection(&inner, "x.toml", &connection("caf\u{e9}"));
    write_connection(&inner, "y.toml", &connection("cafe\u{301}"));
    write_connection(&inner, "z.toml", &connection("db-replica"));
    write_connection(dir.path(), "i1.toml", &connection("I"));
    write_connection(dir.path(), "i2.toml", &connection("\u{131}"));
    let mut source = Source::open(dir.path());
    assert!(source.problems().is_empty(), "{:?}", source.problems());
    assert_eq!(source.items().count(), 8, "every one is loaded");
    let marked = |source: &Source| -> Vec<String> {
        source
            .same_names()
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    assert_eq!(
        marked(&source),
        [
            "a.toml",
            "b.toml",
            "db-replica",
            "db-replica/x.toml",
            "db-replica/y.toml"
        ]
    );

    // One of them can be saved while it keeps its name.
    let (mut b, revision) = match source.item(&path("b.toml")) {
        Some(Item::Connection(c)) => (c.connection.clone(), c.revision),
        _ => panic!("no connection"),
    };
    b.port = Some(Port::new(2222).unwrap());
    let saved = source
        .save_connection(&path("b.toml"), &revision, &b)
        .unwrap();
    assert_eq!(saved.path, path("b.toml"));
    // A third one is refused; renaming takes the mark away.
    assert_eq!(
        taken_by(source.create_connection(&ItemPath::root(), &connection("db-replica"))),
        "a.toml"
    );
    b.name = Name::new("db-replica-2").unwrap();
    source
        .save_connection(&saved.path, &saved.revision, &b)
        .unwrap();
    assert_eq!(
        marked(&source),
        [
            "a.toml",
            "db-replica",
            "db-replica/x.toml",
            "db-replica/y.toml"
        ]
    );
}

#[test]
fn a_jump_host_is_found_across_sources() {
    let (mine_dir, team_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let bastion = connection("bastion-01");
    write_connection(team_dir.path(), "bastion.toml", &bastion);
    let mut web = connection("web");
    web.jump = OrFolder::some(bastion.id);
    write_connection(mine_dir.path(), "web.toml", &web);
    let mine = Source::open(mine_dir.path());
    let mut team = Source::open(team_dir.path());
    let (mine_id, team_id) = (SourceId::generate(), SourceId::generate());
    let at = ConnectionRef {
        source: team_id,
        id: bastion.id,
    };
    {
        let index =
            ConnectionIndex::new([(mine_id, mine.connections()), (team_id, team.connections())]);
        assert_eq!(index.resolve(mine_id, bastion.id).unwrap().at, at);
        let dependents = index.dependents(at);
        assert_eq!(dependents.len(), 1);
        assert_eq!((dependents[0].source, dependents[0].id), (mine_id, web.id));
    }
    // Deleted by someone: not found, and nothing else is taken for it.
    fs::remove_file(team_dir.path().join("bastion.toml")).unwrap();
    write_connection(team_dir.path(), "bastion.toml", &connection("bastion-01"));
    team.refresh();
    let index =
        ConnectionIndex::new([(mine_id, mine.connections()), (team_id, team.connections())]);
    assert_eq!(
        index.resolve(mine_id, bastion.id),
        Err(JumpError::Missing(bastion.id))
    );
}

/// Whether the folder at `at` has a file that could not be used.
fn unreadable(source: &Source, at: &str) -> bool {
    match source.item(&path(at)) {
        Some(Item::Folder(folder)) => {
            assert!(!folder.unreadable || folder.folder.is_none());
            folder.unreadable
        }
        _ => panic!("no folder"),
    }
}

/// A source with a jump host in another source, for what the own source does not load.
fn resolves(mine: &Source, jump: &Connection) -> Result<(), JumpError> {
    let team_dir = tempfile::tempdir().unwrap();
    write_connection(team_dir.path(), "copy.toml", jump);
    let team = Source::open(team_dir.path());
    let (mine_id, team_id) = (SourceId::generate(), SourceId::generate());
    let index =
        ConnectionIndex::new([(mine_id, mine.connections()), (team_id, team.connections())]);
    index.resolve(mine_id, jump.id).map(|hop| {
        assert_eq!(hop.at.source, team_id);
    })
}

#[test]
fn a_jump_host_with_a_mistake_in_its_file_is_not_replaced_by_a_copy_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let bastion = connection("bastion");
    let mut source = Source::open(dir.path());
    assert_eq!(source.not_loaded(), &NotLoaded::default());
    assert_eq!(resolves(&source, &bastion), Ok(()), "it is only elsewhere");

    // A mistake in the file: its id can still be read.
    let text = render_connection(&bastion, None);
    let broken = text.replacen("protocol = \"ssh\"", "protocol = \"telnet\"", 1);
    assert_ne!(text, broken);
    fs::write(dir.path().join("bastion.toml"), &broken).unwrap();
    // The second refresh takes the failure from the one before, with the same id.
    for _ in 0..2 {
        source.refresh();
        assert!(source.not_loaded().ids.contains(&bastion.id));
        assert!(!source.not_loaded().unknown);
        assert_eq!(
            resolves(&source, &bastion),
            Err(JumpError::NotLoaded(bastion.id))
        );
        assert!(
            matches!(
                source.create_connection(&ItemPath::root(), &bastion),
                Err(WriteError::DuplicateId)
            ),
            "nor is its id given to another one"
        );
    }

    // Not even TOML: nobody knows whose it is.
    fs::write(dir.path().join("bastion.toml"), "id = ").unwrap();
    source.refresh();
    assert!(source.not_loaded().ids.is_empty() && source.not_loaded().unknown);
    assert_eq!(
        resolves(&source, &bastion),
        Err(JumpError::NotAllRead(bastion.id))
    );

    // Two files with one id: both left out.
    write_connection(dir.path(), "bastion.toml", &bastion);
    write_connection(dir.path(), "second.toml", &bastion);
    source.refresh();
    assert_eq!(
        resolves(&source, &bastion),
        Err(JumpError::NotLoaded(bastion.id))
    );

    // Gone: only the other source has it.
    for file in ["bastion.toml", "second.toml"] {
        fs::remove_file(dir.path().join(file)).unwrap();
    }
    source.refresh();
    assert_eq!(source.not_loaded(), &NotLoaded::default());
    assert_eq!(resolves(&source, &bastion), Ok(()));
}

#[test]
fn whatever_may_hold_connections_and_was_not_read_is_said() {
    let unknown = |make: &dyn Fn(&Path), limits: Limits| {
        let dir = tempfile::tempdir().unwrap();
        make(dir.path());
        let source = Source::with_limits(dir.path(), limits);
        source.not_loaded().unknown
    };
    let limits = Limits::default();
    for name in ["x.toml", "team"] {
        let link = |dir: &Path| sys::link(&dir.join("nowhere"), &dir.join(name));
        assert!(unknown(&link, limits));
    }
    assert!(unknown(
        &|dir| fs::create_dir(dir.join("bad\u{200B}name")).unwrap(),
        limits
    ));
    assert!(unknown(
        &|dir| fs::write(dir.join("big.toml"), vec![b'#'; 70 * 1024]).unwrap(),
        limits
    ));
    let shallow = Limits {
        max_depth: 1,
        ..limits
    };
    let deep = |dir: &Path| fs::create_dir_all(dir.join("a/b")).unwrap();
    assert!(unknown(&deep, shallow));
    assert!(!unknown(&deep, limits));
    let few = Limits {
        max_items: 1,
        ..limits
    };
    let two = |dir: &Path| {
        for name in ["a.toml", "b.toml"] {
            write_connection(dir, name, &connection(name));
        }
    };
    assert!(unknown(&two, few));
    // Nothing of these can be a connection.
    let harmless = |dir: &Path| {
        fs::write(dir.join("README.md"), "text").unwrap();
        fs::write(dir.join(".hidden.toml"), "text").unwrap();
        fs::write(dir.join("folder.toml"), "text").unwrap();
        fs::create_dir(dir.join("lab")).unwrap();
        fs::write(dir.join("lab/folder.toml"), "text").unwrap();
    };
    assert!(!unknown(&harmless, limits));
}

/// A folder's file with defaults, written by somebody else.
fn write_defaults(dir: &Path, name: &str, defaults: FolderDefaults) -> Folder {
    let folder = Folder {
        defaults,
        ..folder(name)
    };
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("folder.toml"),
        asya_connect_sources::render_folder(&folder, None),
    )
    .unwrap();
    folder
}

fn user(name: &str) -> OrFolder<Option<UserName>> {
    OrFolder::some(UserName::new(name).unwrap())
}

#[test]
fn a_connection_takes_what_the_folders_above_it_say() {
    let dir = tempfile::tempdir().unwrap();
    let bastion = connection("bastion");
    let (prod, web) = (dir.path().join("prod"), dir.path().join("prod/by-hand/web"));
    let production = write_defaults(
        &prod,
        "Production",
        FolderDefaults {
            user: user("deploy"),
            jump: OrFolder::some(bastion.id),
            ..FolderDefaults::default()
        },
    );
    let inner = write_defaults(
        &web,
        "Web",
        FolderDefaults {
            user: user("www"),
            ..FolderDefaults::default()
        },
    );
    write_connection(&prod, "bastion.toml", &bastion);
    let (a, b) = (connection("a"), connection("b"));
    write_connection(&web, "a.toml", &a);
    write_connection(dir.path(), "b.toml", &b);
    let mut source = Source::open(dir.path());

    let found = source.effective(a.id).unwrap();
    assert_eq!(found.user().value.unwrap().as_str(), "www");
    assert_eq!(found.user().from, Origin::Folder(&inner));
    assert_eq!(found.jump().value, Some(bastion.id));
    assert_eq!(found.jump().from, Origin::Folder(&production));
    assert_eq!(source.effective(b.id).unwrap().jump().from, Origin::Nobody);
    // The same through the list the index is made of.
    let all = source.connections();
    let listed = |id| *all.connections.iter().find(|c| c.saved().id == id).unwrap();
    for id in [a.id, b.id, bastion.id] {
        assert_eq!(listed(id), source.effective(id).unwrap());
    }
    assert_eq!(listed(bastion.id).jump().value, None, "not through itself");

    // What the folder's page would change, before it is saved.
    let edited = Folder {
        defaults: FolderDefaults::default(),
        ..production.clone()
    };
    let preview = source.connections_with(&path("prod"), &edited);
    assert!(preview.connections.iter().all(|c| !c.takes_from(edited.id)));
    assert_eq!(
        all.connections
            .iter()
            .filter(|c| c.takes_from(production.id))
            .count(),
        2
    );

    // A mistake in the inner folder's file: what it says is not known, and nobody connects past
    // it. It stays so at the next refresh, and goes with the mistake.
    let good = fs::read(web.join("folder.toml")).unwrap();
    fs::write(web.join("folder.toml"), "format = 1\nid = \n").unwrap();
    for _ in 0..2 {
        source.refresh();
        assert!(unreadable(&source, "prod/by-hand/web"));
        assert!(!unreadable(&source, "prod/by-hand"), "it has no file");
        assert_eq!(source.problems().len(), 1);
        let id = SourceId::generate();
        let index = ConnectionIndex::new([(id, source.connections())]);
        assert_eq!(
            index.route(id, &source.effective(a.id).unwrap()),
            Err(JumpError::FolderNotRead(a.id))
        );
    }
    fs::write(web.join("folder.toml"), good).unwrap();
    source.refresh();
    assert!(!unreadable(&source, "prod/by-hand/web"));
    assert_eq!(
        source.effective(a.id).unwrap().user().from,
        Origin::Folder(&inner)
    );
}

#[test]
fn a_folder_that_is_a_copy_says_nothing_until_the_other_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    write_defaults(
        &dir.path().join("prod"),
        "Production",
        FolderDefaults::default(),
    );
    fs::create_dir(dir.path().join("copy")).unwrap();
    fs::copy(
        dir.path().join("prod/folder.toml"),
        dir.path().join("copy/folder.toml"),
    )
    .unwrap();
    let mut source = Source::open(dir.path());
    for _ in 0..2 {
        assert!(unreadable(&source, "prod") && unreadable(&source, "copy"));
        assert_eq!(source.problems().len(), 2);
        source.refresh();
    }
    fs::remove_dir_all(dir.path().join("copy")).unwrap();
    source.refresh();
    assert!(!unreadable(&source, "prod"));
}

#[test]
fn the_original_can_be_edited_while_a_copy_of_it_is_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let mut web = connection("web");
    let saved = source.create_connection(&ItemPath::root(), &web).unwrap();
    fs::copy(dir.path().join("web.toml"), dir.path().join("a-copy.toml")).unwrap();
    source.refresh();
    assert_eq!(connections(&source), ["web.toml"]);
    web.port = Some(Port::new(2222).unwrap());
    source
        .save_connection(&saved.path, &saved.revision, &web)
        .unwrap();
    source.refresh();
    assert_eq!(connections(&source), ["web.toml"]);
    assert_eq!(source.connection(web.id).unwrap().connection, web);
}

#[test]
fn an_item_moves_under_a_new_name_in_one_call() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let top = ItemPath::root();
    let lab = source.create_folder(&top, &folder("Lab")).unwrap().path;
    source.create_connection(&lab, &connection("web")).unwrap();
    let web = connection("web");
    let saved = source.create_connection(&top, &web).unwrap();
    // A comment by hand, which a save keeps.
    let file = dir.path().join("web.toml");
    let text = fs::read_to_string(&file).unwrap() + "# by hand\n";
    fs::write(&file, &text).unwrap();
    let new = Name::new("web-2").unwrap();
    let before = tree(dir.path());

    // Every refusal leaves everything as it was.
    assert!(matches!(
        source.move_item_as(&saved.path, Some(&saved.revision), &lab, &new),
        Err(WriteError::Conflict(Conflict::Changed { .. }))
    ));
    source.refresh();
    let revision = asya_connect_sources::Revision::of(text.as_bytes());
    assert_eq!(
        taken_by(source.move_item_as(
            &saved.path,
            Some(&revision),
            &lab,
            &Name::new("WEB").unwrap()
        )),
        "lab/web.toml"
    );
    assert!(matches!(
        source.move_item_as(&saved.path, Some(&revision), &path("nowhere"), &new),
        Err(WriteError::NotFound)
    ));
    assert!(matches!(
        source.move_item_as(&path("x.toml"), Some(&revision), &lab, &new),
        Err(WriteError::NotFound)
    ));
    assert_eq!(tree(dir.path()), before);

    let moved = source
        .move_item_as(&saved.path, Some(&revision), &lab, &new)
        .unwrap();
    assert_eq!(moved.path, path("lab/web-2.toml"));
    assert!(!file.exists());
    let item = source.connection(web.id).unwrap();
    assert_eq!((&item.path, item.revision), (&moved.path, moved.revision));
    assert_eq!(item.connection, Connection { name: new, ..web });
    let text = fs::read_to_string(dir.path().join("lab/web-2.toml")).unwrap();
    assert!(text.ends_with("# by hand\n"), "{text}");

    // Into the folder it is in: only renamed.
    let again = source
        .move_item_as(
            &moved.path,
            Some(&moved.revision),
            &lab,
            &Name::new("web-3").unwrap(),
        )
        .unwrap();
    assert_eq!(again.path, path("lab/web-3.toml"));
    assert_eq!(connections(&source), ["lab/web-3.toml", "lab/web.toml"]);
    assert!(hidden_entries(&dir.path().join("lab")).is_empty());
}

#[test]
fn a_folder_moves_under_a_new_name_with_everything_in_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let top = ItemPath::root();
    let lab = source.create_folder(&top, &folder("Lab")).unwrap().path;
    source.create_folder(&lab, &folder("Web")).unwrap();
    let web = source.create_folder(&top, &folder("Web")).unwrap().path;
    let inside = connection("inside");
    source.create_connection(&web, &inside).unwrap();
    fs::create_dir(dir.path().join("by-hand")).unwrap();
    source.refresh();
    let item = |source: &Source, at: &ItemPath| match source.item(at) {
        Some(Item::Folder(folder)) => folder.clone(),
        _ => panic!("no folder"),
    };
    let before = item(&source, &web);
    let name = Name::new("Web 2").unwrap();
    assert!(matches!(
        source.move_item_as(&web, before.revision.as_ref(), &web, &name),
        Err(WriteError::IntoItself)
    ));
    assert!(matches!(
        source.move_item_as(&web, None, &lab, &name),
        Err(WriteError::Conflict(Conflict::FolderChanged {
            revision: Some(_)
        }))
    ));
    let moved = source
        .move_item_as(&web, before.revision.as_ref(), &lab, &name)
        .unwrap();
    assert_eq!(moved.path, path("lab/web-2"));
    let after = item(&source, &moved.path);
    assert_eq!(after.revision, Some(moved.revision));
    assert_eq!(after.folder.as_ref().unwrap().name, name);
    assert_eq!(
        after.folder.as_ref().unwrap().id,
        before.folder.as_ref().unwrap().id
    );
    assert_eq!(
        source.connection(inside.id).unwrap().path,
        path("lab/web-2/inside.toml")
    );

    // One made by hand gets a file, for its name.
    let moved = source
        .move_item_as(&path("by-hand"), None, &lab, &Name::new("Örnek").unwrap())
        .unwrap();
    assert_eq!(item(&source, &moved.path).name(), "Örnek");
    assert!(
        dir.path()
            .join(moved.path.as_str())
            .join("folder.toml")
            .exists()
    );
    assert!(!dir.path().join("by-hand").exists());
}

#[test]
fn a_change_by_someone_else_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let mine = connection("web-01");
    let saved = source.create_connection(&ItemPath::root(), &mine).unwrap();

    // Someone saves the same connection with another port.
    let mut theirs = mine.clone();
    theirs.port = Some(Port::new(2222).unwrap());
    let file = dir.path().join("web-01.toml");
    fs::write(&file, render_connection(&theirs, None)).unwrap();
    let their_text = fs::read(&file).unwrap();

    let mut edited = mine.clone();
    edited.user = Some(asya_connect_model::UserName::new("deploy").unwrap());
    let error = source
        .save_connection(&saved.path, &saved.revision, &edited)
        .unwrap_err();
    let WriteError::Conflict(Conflict::Changed {
        theirs: found,
        revision,
        modified,
    }) = error
    else {
        panic!("not a conflict: {error:?}");
    };
    assert_eq!(*found, Ok(theirs.clone()));
    assert!(modified.is_some());
    assert_eq!(
        fs::read(&file).unwrap(),
        their_text,
        "nothing was overwritten"
    );

    // Resolved on the conflict screen: saved over their version.
    let mut merged = edited.clone();
    merged.take(asya_connect_model::Field::Port, &theirs);
    source
        .save_connection(&saved.path, &revision, &merged)
        .unwrap();
    let written = parse_connection(&fs::read(&file).unwrap(), 65536)
        .unwrap()
        .value;
    assert_eq!(written, merged);

    // Deleted by someone else.
    let current = source.connection(mine.id).unwrap().revision;
    fs::remove_file(&file).unwrap();
    let error = source
        .save_connection(&saved.path, &current, &merged)
        .unwrap_err();
    assert!(
        matches!(error, WriteError::Conflict(Conflict::Deleted)),
        "{error:?}"
    );
    assert!(!file.exists());
}

#[test]
fn delete_keeps_the_file_hidden_until_undo_or_finish() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web-02"))
        .unwrap();
    let original = fs::read(dir.path().join("web-02.toml")).unwrap();

    let deleted = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    assert_eq!(deleted.path(), saved.path);
    assert!(!dir.path().join("web-02.toml").exists());
    assert_eq!(source.items().count(), 0);
    assert_eq!(hidden_entries(dir.path()).len(), 1);
    // Others (and a refresh) do not see it.
    assert_eq!(source.refresh(), []);
    assert_eq!(source.items().count(), 0);

    let restored = source.undo_delete(&deleted).unwrap().path;
    assert_eq!(restored, saved.path);
    assert_eq!(fs::read(dir.path().join("web-02.toml")).unwrap(), original);
    assert_eq!(connections(&source), ["web-02.toml"]);

    let deleted = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    source.finish_delete(deleted).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn undo_after_the_name_was_taken_uses_a_free_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web"))
        .unwrap();
    let deleted = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    source
        .create_connection(&ItemPath::root(), &connection("web"))
        .unwrap();
    assert_eq!(
        source.undo_delete(&deleted).unwrap().path,
        path("web-2.toml")
    );
    assert_eq!(source.items().count(), 2);
    // Undo loses nothing and renames nothing: the two are marked.
    assert_eq!(source.same_names().len(), 2);
}

/// An Undo that cannot be done (the folder is read-only now) loses nothing: the item is still
/// held, it is kept under a name the sweep never removes, and it comes back once the folder can
/// be written again.
#[test]
fn an_undo_that_fails_keeps_the_item_until_it_can_come_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    source
        .create_connection(&folder, &connection("web-01"))
        .unwrap();
    let saved = source
        .create_connection(&ItemPath::root(), &connection("db"))
        .unwrap();
    let file = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    let folder_deleted = source.delete_folder(&folder, None).unwrap();

    let read_only = sys::read_only(dir.path());
    source.refresh();
    assert!(source.undo_delete(&file).is_err(), "a read-only folder");
    assert!(source.keep_for_restore(&file).is_err());
    drop(read_only);
    source.refresh();

    let kept = source.keep_for_restore(&file).unwrap();
    let kept_folder = source.keep_for_restore(&folder_deleted).unwrap();
    assert_eq!(kept.path(), saved.path);
    assert_eq!(source.keep_for_restore(&kept).unwrap(), kept, "kept once");
    let names = hidden_entries(dir.path());
    assert_eq!(names.len(), 2);
    assert!(
        names
            .iter()
            .all(|n| n.starts_with(".asya-connect-restore.")),
        "{names:?}"
    );
    assert_eq!(source.items().count(), 0);
    // The sweep leaves them, whatever their age.
    source.sweep_leftovers().unwrap();
    assert_eq!(hidden_entries(dir.path()).len(), 2);
    drop(kept_folder);

    // A new start of Asya Connect brings them back.
    let mut later = Source::open(dir.path());
    let restored = later.restore_kept().unwrap();
    assert_eq!(restored.failed, 0);
    let mut back = restored.restored.clone();
    back.sort();
    assert_eq!(back, [path("db.toml"), path("web")]);
    assert_eq!(connections(&later), ["db.toml", "web/web-01.toml"]);
    assert!(hidden_entries(dir.path()).is_empty());

    // A name made by someone else to bring back something under a name no item may have is
    // left alone.
    let odd = ".asya-connect-restore.0193b2c4-5d6e-7f80-9a1b-2c3d4e5f6a7b...";
    fs::write(dir.path().join(odd), "x").unwrap();
    let restored = later.restore_kept().unwrap();
    assert!(restored.restored.is_empty());
    assert_eq!(hidden_entries(dir.path()), [odd]);
}

/// A deleted item can be brought back by its hidden name alone, by a later run of Asya Connect that
/// kept that name (outside the source) when it could not write the source.
#[test]
fn a_deleted_item_comes_back_by_its_hidden_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    source
        .create_connection(&folder, &connection("web-01"))
        .unwrap();
    let deleted = source.delete_folder(&folder, None).unwrap();
    let (parent, hidden) = deleted.hidden();
    let (parent, hidden) = (parent.clone(), hidden.to_owned());
    drop(deleted);

    let mut later = Source::open(dir.path());
    assert!(matches!(
        later.undo_hidden(&parent, ".not-ours"),
        Err(WriteError::NotFound)
    ));
    assert!(matches!(
        later.undo_hidden(&parent, "web"),
        Err(WriteError::NotFound)
    ));
    assert_eq!(
        later.undo_hidden(&parent, &hidden).unwrap().path,
        path("web")
    );
    assert_eq!(connections(&later), ["web/web-01.toml"]);
    assert!(matches!(
        later.undo_hidden(&parent, &hidden),
        Err(WriteError::NotFound)
    ));
}

/// A folder is deleted right after an item in it: the item's own hidden name is not an entry
/// the user did not see. Undoing the folder, then the item, brings both back.
#[test]
fn a_folder_holding_an_item_just_deleted_is_deleted_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    let saved = source
        .create_connection(&folder, &connection("web-01"))
        .unwrap();
    source
        .create_connection(&folder, &connection("web-02"))
        .unwrap();
    let item = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    // Anyone else's hidden entry is still one the user did not see.
    assert!(matches!(
        source.delete_folder(&folder, None),
        Err(WriteError::Conflict(Conflict::UnshownEntries(_)))
    ));
    let deleted = source
        .delete_folder_holding(&folder, None, std::slice::from_ref(&item))
        .unwrap();
    assert_eq!(source.items().count(), 0);

    // Newest first: the folder, then the item in it.
    source.undo_delete(&deleted).unwrap();
    let (parent, hidden) = item.hidden();
    source.undo_hidden(parent, hidden).unwrap();
    assert_eq!(connections(&source), ["web/web-01.toml", "web/web-02.toml"]);
}

/// Someone renamed the folder above a deleted item: its Undo finds it by its unique name.
#[test]
fn undo_finds_an_item_whose_folder_was_renamed() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    let saved = source
        .create_connection(&folder, &connection("web-01"))
        .unwrap();
    let item = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    fs::rename(dir.path().join("web"), dir.path().join("frontend")).unwrap();
    // Not read since: the folder is found by reading the source again.
    assert_eq!(
        source.undo_delete(&item).unwrap().path,
        path("frontend/web-01.toml")
    );
    assert!(matches!(
        source.undo_delete(&item),
        Err(WriteError::NotFound)
    ));

    // The same for an Undo kept by its name.
    let saved = source
        .item(&path("frontend/web-01.toml"))
        .and_then(|item| match item {
            Item::Connection(c) => Some(c.revision),
            Item::Folder(_) => None,
        })
        .unwrap();
    let item = source
        .delete_connection(&path("frontend/web-01.toml"), &saved)
        .unwrap();
    fs::rename(dir.path().join("frontend"), dir.path().join("web")).unwrap();
    let (parent, hidden) = item.hidden();
    assert_eq!(
        source.undo_hidden(parent, hidden).unwrap().path,
        path("web/web-01.toml")
    );
    assert!(matches!(
        source.undo_hidden(parent, hidden),
        Err(WriteError::NotFound)
    ));
}

#[test]
fn a_folder_is_deleted_with_everything_in_it_and_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(
            &ItemPath::root(),
            &Folder::new(Name::new("Production").unwrap()),
        )
        .unwrap()
        .path;
    assert_eq!(folder, path("production"));
    source
        .create_connection(&folder, &connection("db"))
        .unwrap();
    assert_eq!(source.items().count(), 2);

    let deleted = source.delete_folder(&folder, None).unwrap();
    assert_eq!(source.items().count(), 0);
    source.undo_delete(&deleted).unwrap();
    assert_eq!(connections(&source), ["production/db.toml"]);

    let deleted = source.delete_folder(&folder, None).unwrap();
    source.finish_delete(deleted).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_folder_that_changed_since_it_was_read_is_not_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    let saved = source
        .create_connection(&folder, &connection("web"))
        .unwrap();
    source.refresh();
    let conflict = |source: &mut Source| {
        matches!(
            source.delete_folder(&folder, None),
            Err(WriteError::Conflict(Conflict::FolderContentsChanged))
        )
    };
    // Someone adds a connection.
    write_connection(&dir.path().join("web"), "new.toml", &connection("new"));
    assert!(conflict(&mut source));
    fs::remove_file(dir.path().join("web/new.toml")).unwrap();
    // Someone changes one.
    let mut changed = connection("web");
    changed.port = Some(Port::new(2222).unwrap());
    let text = fs::read_to_string(dir.path().join("web/web.toml"))
        .unwrap()
        .replace("name = \"web\"", "name = \"web\"\nport = 2222");
    fs::write(dir.path().join("web/web.toml"), text).unwrap();
    assert!(conflict(&mut source));
    // Someone adds a file that cannot be read.
    source.refresh();
    fs::write(dir.path().join("web/broken.toml"), "not toml [").unwrap();
    assert!(conflict(&mut source));
    // Once read, it is still not shown in the tree, so the user is asked.
    source.refresh();
    let Err(WriteError::Conflict(Conflict::UnshownEntries(unshown))) =
        source.delete_folder(&folder, None)
    else {
        panic!("not asked");
    };
    assert_eq!(unshown.entries(), ["web/broken.toml"]);
    assert!(source.delete_folder(&folder, Some(&unshown)).is_ok());
    assert!(source.item(&saved.path).is_none());
}

#[test]
fn a_folder_with_entries_the_tree_does_not_show_is_deleted_only_when_agreed() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("prod")).unwrap();
    write_connection(&dir.path().join("prod"), "web.toml", &connection("web"));
    let mut source = Source::open(dir.path());
    let prod = path("prod");
    // After the user's refresh, a peer adds things the tree never shows.
    fs::write(dir.path().join("prod/README.md"), b"team notes").unwrap();
    write_connection(
        &dir.path().join("prod"),
        "bad\u{200B}name.toml",
        &connection("w"),
    );
    fs::create_dir(dir.path().join("prod/.hidden")).unwrap();
    sys::link(
        &dir.path().join("nowhere"),
        &dir.path().join("prod/link.toml"),
    );
    let Err(WriteError::Conflict(Conflict::UnshownEntries(unshown))) =
        source.delete_folder(&prod, None)
    else {
        panic!("not asked");
    };
    assert_eq!(
        unshown.entries(),
        [
            "prod/.hidden",
            "prod/README.md",
            "prod/bad\u{FFFD}name.toml",
            "prod/link.toml"
        ]
    );
    assert_eq!(unshown.more(), 0);
    // Something else turns up meanwhile: what the user agreed to is not what is there.
    fs::write(dir.path().join("prod/notes.txt"), b"more").unwrap();
    let Err(WriteError::Conflict(Conflict::UnshownEntries(again))) =
        source.delete_folder(&prod, Some(&unshown))
    else {
        panic!("deleted what was not agreed");
    };
    assert!(dir.path().join("prod/README.md").exists());
    assert_eq!(again.entries().len(), 5);
    let deleted = source.delete_folder(&prod, Some(&again)).unwrap();
    source.finish_delete(deleted).unwrap();
    assert!(!dir.path().join("prod").exists());
}

#[test]
fn a_new_connection_cannot_take_the_id_of_a_left_out_copy() {
    let dir = tempfile::tempdir().unwrap();
    let c = connection("web");
    write_connection(dir.path(), "a.toml", &c);
    write_connection(dir.path(), "b.toml", &c);
    let mut source = Source::open(dir.path());
    assert_eq!(source.items().count(), 0);
    assert!(matches!(
        source.create_connection(&ItemPath::root(), &c),
        Err(WriteError::DuplicateId)
    ));
}

#[test]
fn items_are_saved_and_deleted_only_as_what_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web-01"))
        .unwrap();
    assert!(matches!(
        source.save_connection(&folder, &saved.revision, &connection("x")),
        Err(WriteError::NotFound)
    ));
    assert!(matches!(
        source.delete_connection(&folder, &saved.revision),
        Err(WriteError::NotFound)
    ));
    assert!(matches!(
        source.delete_folder(&saved.path, None),
        Err(WriteError::NotFound)
    ));
    assert!(matches!(
        source.delete_folder(&ItemPath::root(), None),
        Err(WriteError::NotFound)
    ));
    // A stale revision does not delete.
    let other = asya_connect_sources::Revision::of(b"something else");
    assert!(matches!(
        source.delete_connection(&saved.path, &other),
        Err(WriteError::Conflict(Conflict::Changed { .. }))
    ));
    assert!(source.item(&saved.path).is_some());
}

#[test]
fn a_folder_file_that_is_not_a_file_is_not_written_over() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("web/folder.toml")).unwrap();
    let mut source = Source::open(dir.path());
    let folder = Folder::new(Name::new("Web").unwrap());
    assert!(matches!(
        source.save_folder(&path("web"), None, &folder),
        Err(WriteError::Unreadable(FileError::NotAFile))
    ));
    assert!(unreadable(&source, "web"));
    assert_eq!(
        problem_kinds(&source),
        [(
            "web/folder.toml".into(),
            ProblemKind::File(FileError::NotAFile)
        )]
    );
    // A folder file that appeared since the folder was read is a conflict.
    fs::create_dir(dir.path().join("lab")).unwrap();
    source.refresh();
    fs::write(
        dir.path().join("lab/folder.toml"),
        asya_connect_sources::render_folder(&Folder::new(Name::new("Lab").unwrap()), None),
    )
    .unwrap();
    assert!(matches!(
        source.save_folder(&path("lab"), None, &folder),
        Err(WriteError::Conflict(Conflict::FolderChanged {
            revision: Some(_)
        }))
    ));
}

#[test]
fn a_replaced_source_folder_is_reported_and_not_written() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("share");
    fs::create_dir(&root).unwrap();
    write_connection(&root, "web.toml", &connection("web"));
    let mut source = Source::open(&root);
    // The share is unmounted: an empty folder is at its path now.
    fs::rename(&root, parent.path().join("away")).unwrap();
    fs::create_dir(&root).unwrap();
    assert!(matches!(
        source.create_connection(&ItemPath::root(), &connection("x")),
        Err(WriteError::SourceReplaced)
    ));
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    assert_eq!(
        source.refresh(),
        [Change::SourceReplaced, Change::Removed(path("web.toml"))]
    );
    // Read again, it is the source now.
    assert!(
        source
            .create_connection(&ItemPath::root(), &connection("x"))
            .is_ok()
    );
}

#[test]
fn leftovers_of_a_crash_are_swept() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web"))
        .unwrap();
    // Deleted, and Asya Connect stopped before Undo ran out: too new to sweep.
    let _ = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    fs::write(dir.path().join(".someone-elses-file"), "kept").unwrap();
    assert_eq!(source.sweep_leftovers().unwrap(), Swept::default());
    assert_eq!(hidden_entries(dir.path()).len(), 2);

    // Leftovers from long ago (their UUID v7 says 1970): one cannot be removed, the other can,
    // and the one does not stop the other.
    let old = "00000000-0001-7000-8000-000000000001";
    fs::create_dir(dir.path().join("a")).unwrap();
    let planted = dir.path().join(format!("a/.asya-connect-deleted.{old}.x"));
    fs::create_dir_all(planted.join("locked")).unwrap();
    fs::write(planted.join("locked/f"), b"x").unwrap();
    let kept = sys::not_removable(&planted.join("locked"), "f");
    fs::create_dir(dir.path().join("z")).unwrap();
    let genuine = dir
        .path()
        .join(format!("z/.asya-connect-tmp.{old}.web.toml"));
    fs::write(&genuine, b"x").unwrap();
    source.refresh();
    let swept = source.sweep_leftovers().unwrap();
    drop(kept);
    assert_eq!(
        swept,
        Swept {
            removed: 1,
            failed: 1
        }
    );
    assert!(!genuine.exists());
    assert_eq!(hidden_entries(dir.path()).len(), 2);
}

#[test]
fn folders_are_made_renamed_and_moved() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let web = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web-01"))
        .unwrap();
    let moved = source.move_item(&saved.path, &web).unwrap().path;
    assert_eq!(moved, path("web/web-01.toml"));
    assert_eq!(connections(&source), ["web/web-01.toml"]);
    assert!(matches!(
        source.move_item(&web, &web),
        Err(WriteError::IntoItself)
    ));

    let Some(Item::Folder(item)) = source.item(&web) else {
        panic!("no folder");
    };
    let mut folder = item.folder.clone().unwrap();
    let revision = item.revision;
    folder.name = Name::new("Front end").unwrap();
    let renamed = source
        .save_folder(&web, revision.as_ref(), &folder)
        .unwrap()
        .path;
    assert_eq!(renamed, path("front-end"));
    assert_eq!(connections(&source), ["front-end/web-01.toml"]);
    let Some(Item::Folder(item)) = source.item(&renamed) else {
        panic!("no folder");
    };
    assert_eq!(item.name(), "Front end");
    // A stale revision is a conflict.
    assert!(matches!(
        source.save_folder(&renamed, revision.as_ref(), &folder),
        Err(WriteError::Conflict(Conflict::FolderChanged { .. }))
    ));
}

#[test]
fn changes_by_others_are_found_by_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let c = connection("a");
    write_connection(dir.path(), "a.toml", &c);
    assert_eq!(source.refresh(), [Change::Added(path("a.toml"))]);
    assert_eq!(source.refresh(), []);
    let mut changed = c.clone();
    changed.port = Some(Port::new(2200).unwrap());
    write_connection(dir.path(), "a.toml", &changed);
    assert_eq!(source.refresh(), [Change::Changed(path("a.toml"))]);
    fs::rename(dir.path().join("a.toml"), dir.path().join("b.toml")).unwrap();
    assert_eq!(
        source.refresh(),
        [
            Change::Added(path("b.toml")),
            Change::Removed(path("a.toml"))
        ]
    );
    fs::remove_file(dir.path().join("b.toml")).unwrap();
    assert_eq!(source.refresh(), [Change::Removed(path("b.toml"))]);
}

#[test]
fn a_missing_folder_is_offline_and_keeps_its_last_read() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("share");
    let mut source = Source::open(&root);
    assert!(matches!(
        source.state(),
        SourceState::Offline {
            reason: OfflineReason::Missing,
            ..
        }
    ));
    let error = source
        .create_connection(&ItemPath::root(), &connection("x"))
        .unwrap_err();
    assert!(matches!(error, WriteError::Offline(OfflineReason::Missing)));

    fs::create_dir(&root).unwrap();
    write_connection(&root, "web.toml", &connection("web"));
    assert_eq!(source.refresh(), [Change::Added(path("web.toml"))]);
    assert!(source.state().is_writable());

    // The share goes away: the connection stays, marked offline.
    fs::rename(&root, parent.path().join("elsewhere")).unwrap();
    assert_eq!(source.refresh(), []);
    assert!(matches!(source.state(), SourceState::Offline { .. }));
    assert_eq!(connections(&source), ["web.toml"]);

    fs::write(&root, "a file, not a folder").unwrap();
    source.refresh();
    assert!(matches!(
        source.state(),
        SourceState::Offline {
            reason: OfflineReason::NotAFolder,
            ..
        }
    ));
}

#[test]
fn a_read_only_folder_is_read_but_never_written() {
    let dir = tempfile::tempdir().unwrap();
    write_connection(dir.path(), "web.toml", &connection("web"));
    let read_only = sys::read_only(dir.path());
    let mut source = Source::open(dir.path());
    assert_eq!(source.state(), &SourceState::Online { writable: false });
    assert_eq!(connections(&source), ["web.toml"]);
    let error = source
        .create_connection(&ItemPath::root(), &connection("x"))
        .unwrap_err();
    assert!(matches!(error, WriteError::ReadOnly), "{error:?}");
    drop(read_only);
    source.refresh();
    assert!(source.state().is_writable());
}

/// A folder file whose value, not its form, is wrong.
const MISTAKEN_FOLDER: &str = "format = 1\nid = \"not an id\"\nname = \"Production\"\n";

fn folder_revision(source: &Source, at: &str) -> Option<asya_connect_sources::Revision> {
    match source.item(&path(at)) {
        Some(Item::Folder(folder)) => folder.revision,
        _ => panic!("no folder {at}"),
    }
}

#[test]
fn a_folder_file_that_could_not_be_used_is_replaced_only_by_the_call_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("prod/folder.toml");
    fs::create_dir(dir.path().join("prod")).unwrap();
    fs::write(&file, MISTAKEN_FOLDER).unwrap();
    let mut source = Source::open(dir.path());
    assert!(unreadable(&source, "prod"));
    let revision = folder_revision(&source, "prod");
    let folder = folder("Production");
    assert!(matches!(
        source.save_folder(&path("prod"), revision.as_ref(), &folder),
        Err(WriteError::Unreadable(_))
    ));
    assert_eq!(fs::read_to_string(&file).unwrap(), MISTAKEN_FOLDER);
    let at = source
        .replace_unreadable_folder_file(&path("prod"), revision.as_ref(), &folder)
        .unwrap()
        .path;
    assert!(!unreadable(&source, at.as_str()));

    // What may be a newer version's is not written over by either.
    fs::create_dir(dir.path().join("newer")).unwrap();
    let file = dir.path().join("newer/folder.toml");
    fs::write(&file, "format = 2\n").unwrap();
    source.refresh();
    let revision = folder_revision(&source, "newer");
    let other = Folder::new(Name::new("Newer").unwrap());
    assert!(matches!(
        source.replace_unreadable_folder_file(&path("newer"), revision.as_ref(), &other),
        Err(WriteError::Unreadable(FileError::UnsupportedFormat {
            found: 2
        }))
    ));
    assert_eq!(fs::read_to_string(&file).unwrap(), "format = 2\n");
}

#[test]
fn a_folder_left_out_for_its_id_is_replaced_only_under_another_id() {
    let dir = tempfile::tempdir().unwrap();
    let text = asya_connect_sources::render_folder(&folder("Production"), None);
    for name in ["copy", "prod"] {
        fs::create_dir(dir.path().join(name)).unwrap();
        fs::write(dir.path().join(name).join("folder.toml"), &text).unwrap();
    }
    let mut source = Source::open(dir.path());
    assert!(unreadable(&source, "copy") && unreadable(&source, "prod"));
    let same = asya_connect_sources::parse_folder(text.as_bytes(), 64 * 1024, "copy")
        .unwrap()
        .value;
    let revision = folder_revision(&source, "copy");
    assert!(matches!(
        source.save_folder(&path("copy"), revision.as_ref(), &same),
        Err(WriteError::DuplicateId)
    ));
    assert!(matches!(
        source.replace_unreadable_folder_file(&path("copy"), revision.as_ref(), &same),
        Err(WriteError::DuplicateId)
    ));
    let renewed = folder("Copy");
    source
        .replace_unreadable_folder_file(&path("copy"), revision.as_ref(), &renewed)
        .unwrap();
    assert!(!unreadable(&source, "copy") && !unreadable(&source, "prod"));
}

/// Another program holds the file, or the user may not read it for a moment: it stays what it was, and a
/// copy does not become the connection in its place.
#[test]
fn a_file_that_cannot_be_read_now_keeps_its_place() {
    let dir = tempfile::tempdir().unwrap();
    let web = connection("web");
    write_connection(dir.path(), "web.toml", &web);
    let mut source = Source::open(dir.path());
    assert!(source.is_readable_now(&path("web.toml")) && !source.looks_again());
    // Another length, so that the file is read again whatever its times say.
    let changed = Connection {
        port: Some(Port::new(2222).unwrap()),
        ..web.clone()
    };
    write_connection(dir.path(), "web.toml", &changed);
    let held = sys::not_readable(&dir.path().join("web.toml"));
    assert_eq!(source.refresh(), [Change::Changed(path("web.toml"))]);
    write_connection(dir.path(), "a-copy.toml", &web);
    for _ in 0..2 {
        assert_eq!(source.refresh(), []);
        assert_eq!(connections(&source), ["web.toml"]);
        assert_eq!(source.connection(web.id).unwrap().connection, web);
        assert!(!source.is_readable_now(&path("web.toml")) && source.looks_again());
        assert!(!source.not_loaded().unknown, "its id is known");
        assert!(source.unread(&path("web.toml")).unwrap().changed);
        let problems = problem_kinds(&source);
        assert!(
            problems
                .iter()
                .any(|(at, kind)| at == "web.toml" && matches!(kind, ProblemKind::Unreadable(_)))
        );
        assert!(problems.contains(&(
            "a-copy.toml".into(),
            ProblemKind::DuplicateId {
                kept: path("web.toml")
            }
        )));
    }
    drop(held);
    assert_eq!(source.refresh(), [Change::Changed(path("web.toml"))]);
    assert_eq!(connections(&source), ["web.toml"]);
    assert_eq!(source.connection(web.id).unwrap().connection, changed);
    assert!(source.is_readable_now(&path("web.toml")) && !source.looks_again());
}

/// What `of` is told when it is connected with and `source` is the only one: the parts that cannot be
/// read and did not change, or the one that did.
fn told(source: &Source, of: &Connection) -> Result<Vec<UnreadPart>, Unread> {
    let id = SourceId::generate();
    let index = ConnectionIndex::new([(id, source.connections())]);
    let connection = source.effective(of.id).unwrap();
    // What is approved before every connect says the same.
    let approvals = connection.approvals(id, &index, None);
    match index.current(id, &connection) {
        Ok(told) => {
            assert!(approvals.is_ok());
            Ok(told.iter().map(|(_, unread)| unread.part.clone()).collect())
        }
        Err(CurrentError::NotCurrent(NotCurrent(unread))) => {
            let refused = ApprovalsError::NotCurrent(NotCurrent(unread.clone()));
            assert_eq!(approvals.unwrap_err(), refused);
            assert!(unread.changed);
            Err(unread)
        }
        Err(error) => panic!("{error:?}"),
    }
}

/// Long enough for the disk's clock to give another time to the next change.
fn a_moment() {
    std::thread::sleep(Duration::from_millis(50));
}

/// Who may read a shared source can hold a file, and would keep everybody on the old jump host: what is
/// only held is used and told, what is known to have changed is not used until it can be read.
#[test]
fn a_connection_is_not_made_with_what_was_changed_and_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let bastion = connection("bastion");
    let mut web = connection("web");
    web.jump = OrFolder::some(bastion.id);
    let other = connection("other");
    write_connection(dir.path(), "bastion.toml", &bastion);
    write_connection(dir.path(), "web.toml", &web);
    write_connection(dir.path(), "other.toml", &other);
    let mut source = Source::open(dir.path());
    assert_eq!(told(&source, &web), Ok(vec![]));
    assert_eq!(source.unread(&path("web.toml")), None);
    let part = |c: &Connection| UnreadPart::Connection(c.name.as_str().to_owned());

    for (file, held_one) in [("bastion.toml", &bastion), ("web.toml", &web)] {
        let at = dir.path().join(file);
        let held = sys::not_readable(&at);
        let started = SystemTime::now();
        assert_eq!(source.refresh(), [Change::Changed(path(file))]);
        assert_eq!(told(&source, &web), Ok(vec![part(held_one)]));
        let since = source.unread(&path(file)).unwrap().since;
        assert!(since >= started && since <= SystemTime::now());
        drop(held);

        // Somebody moves it to another server, and it is held before this computer read it.
        a_moment();
        let moved = Connection {
            port: Some(Port::new(2222).unwrap()),
            ..held_one.clone()
        };
        write_connection(dir.path(), file, &moved);
        let held = sys::not_readable(&at);
        assert_eq!(
            source.refresh(),
            [Change::Changed(path(file))],
            "the mark is another one"
        );
        for _ in 0..2 {
            let unread = told(&source, &web).unwrap_err();
            assert_eq!((&unread.part, unread.since), (&part(held_one), since));
            assert_eq!(told(&source, &other), Ok(vec![]), "it does not use it");
            assert_eq!(source.refresh(), []);
        }
        drop(held);
        source.refresh();
        assert_eq!(told(&source, &web), Ok(vec![]));
        assert_eq!(source.connection(held_one.id).unwrap().connection, moved);
    }
}

/// The same for what a folder above says, and for what is in it.
#[test]
fn a_folder_that_was_changed_and_cannot_be_read_holds_its_connections_back() {
    let dir = tempfile::tempdir().unwrap();
    let prod = dir.path().join("prod");
    write_defaults(&prod, "Production", FolderDefaults::default());
    let inner = prod.join("inner");
    fs::create_dir(&inner).unwrap();
    let (db, web) = (connection("db"), connection("web"));
    write_connection(&inner, "db.toml", &db);
    write_connection(dir.path(), "web.toml", &web);
    let mut source = Source::open(dir.path());
    let settings = UnreadPart::FolderSettings("Production".into());
    let contents = UnreadPart::FolderContents("Production".into());

    // Its settings.
    let file = prod.join("folder.toml");
    let held = sys::not_readable(&file);
    source.refresh();
    assert_eq!(told(&source, &db), Ok(vec![settings.clone()]));
    drop(held);
    a_moment();
    write_defaults(
        &prod,
        "Production",
        FolderDefaults {
            user: OrFolder::some(UserName::new("deploy").unwrap()),
            ..FolderDefaults::default()
        },
    );
    let held = sys::not_readable(&file);
    source.refresh();
    assert_eq!(told(&source, &db).unwrap_err().part, settings);
    assert_eq!(told(&source, &web), Ok(vec![]));
    drop(held);
    source.refresh();
    assert_eq!(told(&source, &db), Ok(vec![]));

    // A file where there was none.
    write_defaults(&inner, "Inner", FolderDefaults::default());
    let held = sys::not_readable(&inner.join("folder.toml"));
    for _ in 0..2 {
        source.refresh();
        assert_eq!(
            source.unread(&path("prod/inner/db.toml")).unwrap(),
            Unread {
                part: UnreadPart::FolderSettings("inner".into()),
                since: source.unread(&path("prod/inner")).unwrap().since,
                changed: true,
            }
        );
    }
    drop(held);
    source.refresh();
    assert_eq!(told(&source, &db), Ok(vec![]));

    // What is in it: only held, then a name in it is another one.
    let held = sys::not_readable(&prod);
    source.refresh();
    assert_eq!(told(&source, &db).unwrap().len(), 1);
    drop(held);
    a_moment();
    write_connection(&prod, "new.toml", &connection("new"));
    let held = sys::not_readable(&prod);
    assert!(source.refresh().contains(&Change::Changed(path("prod"))));
    for _ in 0..2 {
        assert_eq!(told(&source, &db).unwrap_err().part, contents);
        assert_eq!(told(&source, &web), Ok(vec![]));
        assert_eq!(source.refresh(), []);
    }
    drop(held);
    source.refresh();
    assert_eq!(told(&source, &db), Ok(vec![]));
    assert_eq!(connections(&source).len(), 3);
}

/// What is kept is within the limits as well: a source that is made unreadable piece by piece, with
/// something new beside it each time, does not grow without an end.
#[test]
fn what_is_kept_counts_as_what_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let many = dir.path().join("b-many");
    fs::create_dir(&many).unwrap();
    for n in 0..4 {
        let name = format!("c{n}");
        write_connection(&many, &format!("{name}.toml"), &connection(&name));
    }
    for (max_items, max_entries) in [(6, 1000), (1000, 6)] {
        let limits = Limits {
            max_items,
            max_entries,
            ..Limits::default()
        };
        let mut source = Source::with_limits(dir.path(), limits);
        let held = sys::not_readable(&many);
        source.refresh();
        assert_eq!(connections(&source).len(), 4, "there is room for all");
        let new = dir.path().join("a-new");
        fs::create_dir(&new).unwrap();
        for name in ["one", "two"] {
            write_connection(&new, &format!("{name}.toml"), &connection(name));
        }
        source.refresh();
        // Four of the six are `a-new`, what is in it, and `b-many`.
        assert_eq!(
            connections(&source),
            [
                "a-new/one.toml",
                "a-new/two.toml",
                "b-many/c0.toml",
                "b-many/c1.toml"
            ]
        );
        assert!(source.not_loaded().unknown);
        let too_many = (String::new(), ProblemKind::TooManyItems { max: 6 });
        assert_eq!(
            problem_kinds(&source)
                .iter()
                .filter(|problem| **problem == too_many)
                .count(),
            1
        );
        drop(held);
        fs::remove_dir_all(&new).unwrap();
        source.refresh();
        assert_eq!(connections(&source).len(), 4);
        assert!(!source.not_loaded().unknown);
    }
}

/// What a folder's own file says for its connections stays too, and what was not known stays unknown.
#[test]
fn a_folders_file_that_cannot_be_read_now_keeps_what_it_says() {
    let dir = tempfile::tempdir().unwrap();
    let prod = dir.path().join("prod");
    let defaults = FolderDefaults::default();
    let settings = write_defaults(&prod, "Production", defaults);
    write_connection(&prod, "db.toml", &connection("db"));
    fs::create_dir(dir.path().join("lab")).unwrap();
    let mut source = Source::open(dir.path());
    let held = sys::not_readable(&prod.join("folder.toml"));
    // It had no file before, and nobody knows what this one says.
    write_defaults(&dir.path().join("lab"), "Lab", FolderDefaults::default());
    let other = sys::not_readable(&dir.path().join("lab/folder.toml"));
    source.refresh();
    let Some(Item::Folder(item)) = source.item(&path("prod")) else {
        panic!("no folder");
    };
    assert_eq!(item.folder.as_ref(), Some(&settings));
    assert!(!source.is_readable_now(&path("prod")));
    assert!(source.is_readable_now(&path("prod/db.toml")));
    assert!(unreadable(&source, "lab"));
    drop((held, other));
    source.refresh();
    assert!(source.is_readable_now(&path("prod")) && !unreadable(&source, "lab"));
}

/// Nothing of the old folder is taken for what the new one at its path holds.
#[test]
fn nothing_is_kept_where_the_sources_folder_was_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("share");
    fs::create_dir(&root).unwrap();
    write_connection(&root, "web.toml", &connection("web"));
    let mut source = Source::open(&root);
    fs::rename(&root, dir.path().join("old")).unwrap();
    fs::create_dir(&root).unwrap();
    write_connection(&root, "web.toml", &connection("another"));
    let _held = sys::not_readable(&root.join("web.toml"));
    assert_eq!(
        source.refresh(),
        [Change::SourceReplaced, Change::Removed(path("web.toml"))]
    );
    assert_eq!(source.items().count(), 0);
    assert!(source.not_loaded().unknown);
}

/// The user is asked before something goes that nobody could read.
#[test]
fn a_folder_with_a_file_that_cannot_be_read_is_deleted_when_the_user_agrees() {
    let dir = tempfile::tempdir().unwrap();
    let prod = dir.path().join("prod");
    fs::create_dir(&prod).unwrap();
    write_connection(&prod, "db.toml", &connection("db"));
    let mut source = Source::open(dir.path());
    let held = sys::not_readable(&prod.join("db.toml"));
    for refreshed in [false, true] {
        if refreshed {
            source.refresh();
        }
        let error = source.delete_folder(&path("prod"), None).unwrap_err();
        let WriteError::Conflict(Conflict::UnshownEntries(unshown)) = error else {
            panic!("{error:?}");
        };
        assert_eq!(unshown.entries(), ["prod/db.toml"]);
        if refreshed {
            let deleted = source.delete_folder(&path("prod"), Some(&unshown));
            // Windows renames no folder while anything in it is open.
            assert_eq!(deleted.is_ok(), cfg!(unix), "{deleted:?}");
            assert_eq!(source.item(&path("prod")).is_some(), cfg!(windows));
            if let Ok(deleted) = deleted {
                source.undo_delete(&deleted).unwrap();
            }
        }
    }
    drop(held);
}

#[test]
fn a_new_folder_has_nothing_of_the_one_that_was_at_its_path() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("lab-a/inner")).unwrap();
    let old = connection("old");
    write_connection(&dir.path().join("lab-a"), "old.toml", &old);
    fs::write(dir.path().join("lab-a/inner/bad.toml"), "format = \n").unwrap();
    let mut source = Source::open(dir.path());
    assert!(source.connection(old.id).is_some());
    assert!(source.not_loaded().unknown);
    // Somebody deletes it, and the same directory name is made again before the next refresh.
    fs::remove_dir_all(dir.path().join("lab-a")).unwrap();
    let made = source
        .create_folder(&ItemPath::root(), &folder("Lab A"))
        .unwrap()
        .path;
    assert_eq!(made, path("lab-a"));
    assert!(source.connection(old.id).is_none());
    assert_eq!(source.not_loaded(), &NotLoaded::default());
    assert_eq!(source.directories(), [path(""), path("lab-a")]);
}

fn this_source() -> SourceId {
    SourceId::parse("0193b2c4-0000-7000-8000-000000000001").unwrap()
}

/// The digests of the powers one connect of `connection` uses that `kept` does not approve.
fn not_approved(
    source: &Source,
    connection: &Connection,
    kept: &[(ConnectionRef, PowersDigest)],
) -> Vec<(ConnectionRef, PowersDigest)> {
    let index = ConnectionIndex::new([(this_source(), source.connections())]);
    let standing = |at| {
        let found = kept.iter().find(|(of, _)| *of == at);
        let found = found.map(|(_, digest)| Standing::Approved(*digest));
        Ok::<_, std::convert::Infallible>(found.unwrap_or(Standing::Never))
    };
    let now = source
        .effective(connection.id)
        .unwrap()
        .approvals(this_source(), &index, None)
        .unwrap();
    let missing = now
        .missing(standing, |_| Ok(Permission::NotNeeded), |_| Ok(true))
        .unwrap();
    missing
        .powers
        .iter()
        .map(|needed| (needed.connection, needed.digest))
        .collect()
}

#[test]
fn a_connection_whose_folder_file_is_deleted_is_asked_about_before_it_goes_directly() {
    let dir = tempfile::tempdir().unwrap();
    let bastion = connection("bastion");
    write_connection(dir.path(), "bastion.toml", &bastion);
    write_defaults(
        &dir.path().join("prod"),
        "Production",
        FolderDefaults {
            jump: OrFolder::some(bastion.id),
            ..FolderDefaults::default()
        },
    );
    let web = connection("web");
    write_connection(&dir.path().join("prod"), "web.toml", &web);
    let mut source = Source::open(dir.path());
    let kept = not_approved(&source, &web, &[]);
    assert_eq!(kept.len(), 1, "the folder's jump host");
    assert!(not_approved(&source, &web, &kept).is_empty());

    fs::remove_file(dir.path().join("prod/folder.toml")).unwrap();
    source.refresh();
    assert_eq!(source.effective(web.id).unwrap().jump().value, None);
    let asked = not_approved(&source, &web, &kept);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, kept[0].0);
}

/// The digest saving approved, when `approved` was before.
fn approved_by_saving(
    source: &Source,
    change: &TypedChange,
    approved: Option<PowersDigest>,
) -> Option<PowersDigest> {
    let index = ConnectionIndex::new([(this_source(), source.connections())]);
    change
        .allowed(
            this_source(),
            &index,
            approved.map_or(Standing::Never, Standing::Approved),
            None,
            |_| Ok::<_, std::convert::Infallible>(Permission::NotNeeded),
            |_| Ok(false),
        )
        .unwrap()
        .powers
        .map(|powers| powers.digest())
}

#[test]
fn saving_sees_the_folders_as_they_are_then_and_not_as_they_were_read() {
    let dir = tempfile::tempdir().unwrap();
    let (bastion, other) = (connection("bastion"), connection("other"));
    write_connection(dir.path(), "bastion.toml", &bastion);
    write_connection(dir.path(), "other.toml", &other);
    let prod = dir.path().join("prod");
    let through = |jump: &Connection| FolderDefaults {
        jump: OrFolder::some(jump.id),
        ..FolderDefaults::default()
    };
    write_defaults(&prod, "Production", through(&bastion));
    let mut source = Source::open(dir.path());

    // Made in the folder: its jump host was not typed.
    let mut web = connection("web");
    if let Settings::Ssh(ssh) = &mut web.settings {
        ssh.forward_agent = true;
    }
    let (saved, change) = source.create_typed_connection(&path("prod"), &web).unwrap();
    assert_eq!(approved_by_saving(&source, &change, None), None);
    let asked = not_approved(&source, &web, &[]);
    let approved = Some(asked[0].1);

    // Edited with the folder as it was approved: what was typed is approved with it.
    if let Settings::Ssh(ssh) = &mut web.settings {
        ssh.forward_x11 = true;
    }
    let (saved, change) = source
        .save_typed_connection(&saved.path, &saved.revision, &web)
        .unwrap();
    let now = approved_by_saving(&source, &change, approved);
    assert_eq!(now, Some(not_approved(&source, &web, &[])[0].1));

    // The folder changes while the editor is open; the source has not read it again yet.
    write_defaults(&prod, "Production", through(&other));
    if let Settings::Ssh(ssh) = &mut web.settings {
        ssh.forward_x11 = false;
    }
    let (saved, change) = source
        .save_typed_connection(&saved.path, &saved.revision, &web)
        .unwrap();
    assert_eq!(approved_by_saving(&source, &change, now), None);

    // And so for a file somebody wrote over the user's: kept over it, nothing of it is approved.
    write_defaults(&prod, "Production", FolderDefaults::default());
    let mut direct = connection("web");
    direct.id = web.id;
    let (_, change) = source
        .save_typed_connection(&saved.path, &saved.revision, &direct)
        .unwrap();
    assert_eq!(
        approved_by_saving(&source, &change, now),
        None,
        "what was there was not what had been approved"
    );
}

#[test]
fn typing_a_folder_keeps_the_approved_connections_below_it_approved() {
    let dir = tempfile::tempdir().unwrap();
    let bastion = connection("bastion");
    write_connection(dir.path(), "bastion.toml", &bastion);
    let prod = dir.path().join("prod");
    let old = write_defaults(&prod, "Production", FolderDefaults::default());
    let with_agent = |name: &str| {
        let mut connection = connection(name);
        if let Settings::Ssh(ssh) = &mut connection.settings {
            ssh.forward_agent = true;
        }
        connection
    };
    let (known, unknown, plain) = (
        with_agent("known"),
        with_agent("unknown"),
        connection("plain"),
    );
    fs::create_dir(prod.join("web")).unwrap();
    write_connection(&prod.join("web"), "known.toml", &known);
    write_connection(&prod, "unknown.toml", &unknown);
    write_connection(&prod, "plain.toml", &plain);
    // Beside the folder, under a name that begins like it.
    let beside = dir.path().join("prod-2");
    fs::create_dir(&beside).unwrap();
    write_connection(&beside, "other.toml", &with_agent("other"));
    let mut source = Source::open(dir.path());
    let kept = not_approved(&source, &known, &[])[0].1;
    let standing = |id| {
        let approved = (id == known.id).then_some(Standing::Approved(kept));
        Ok::<_, std::convert::Infallible>(approved.unwrap_or(Standing::Never))
    };

    let typed = Folder {
        name: Name::new("Live").unwrap(),
        defaults: FolderDefaults {
            jump: OrFolder::some(bastion.id),
            user: user("deploy"),
            ..FolderDefaults::default()
        },
        ..old.clone()
    };
    // Before it is saved: how many will ask.
    let change = TypedFolder::edited(Some(old), typed.clone());
    let asks = [plain.id, unknown.id];
    {
        let index = ConnectionIndex::new([(
            this_source(),
            source.connections_with(&path("prod"), &typed),
        )]);
        let shown = source
            .by_typed_folder(&path("prod"), &change, this_source(), &index, standing)
            .unwrap();
        assert_eq!(shown.asks, asks);
    }

    let Some(Item::Folder(item)) = source.item(&path("prod")) else {
        panic!("no folder");
    };
    let base = item.revision;
    let (placed, change) = source
        .save_typed_folder(&path("prod"), base.as_ref(), &typed)
        .unwrap();
    assert_eq!(placed.path, path("live"));
    let index = ConnectionIndex::new([(this_source(), source.connections())]);
    let allowed = source
        .by_typed_folder(&placed.path, &change, this_source(), &index, standing)
        .unwrap();
    assert_eq!(allowed.asks, asks);
    let [stays] = allowed.approved.as_slice() else {
        panic!("one connection was approved before");
    };
    assert_eq!((stays.connection, stays.was), (known.id, kept));
    let (powers, at) = (
        &stays.powers,
        ConnectionRef {
            source: this_source(),
            id: known.id,
        },
    );
    // It opens without a question; the others do not.
    assert!(not_approved(&source, &known, &[(at, powers.digest())]).is_empty());
    assert!(!not_approved(&source, &known, &[(at, kept)]).is_empty());
    assert!(!not_approved(&source, &plain, &[]).is_empty());
}

/// Whether the disk takes `A` and `a` for one name, as those of Windows and macOS usually do.
fn folds_case(dir: &Path) -> bool {
    fs::write(dir.join("Case"), "").unwrap();
    let folds = dir.join("case").exists();
    fs::remove_file(dir.join("Case")).unwrap();
    folds
}

/// A file called `web.toml` and one called `WEB.toml` are two on Linux and one elsewhere: Asya Connect
/// makes no such pair, and says so of one that is there.
#[test]
fn names_that_differ_in_case_alone_are_never_made_and_are_told() {
    let dir = tempfile::tempdir().unwrap();
    let top = ItemPath::root();
    write_connection(dir.path(), "WEB.TOML", &connection("first"));
    let mut source = Source::open(dir.path());
    assert_eq!(connections(&source), ["WEB.TOML"]);
    assert_eq!(source.problems(), []);
    let mut c = connection("web");
    let saved = source.create_connection(&top, &c).unwrap();
    assert_eq!(saved.path, path("web-2.toml"));
    let other = source.create_connection(&top, &connection("db")).unwrap();
    // Nor by a rename, nor by a move.
    c.name = Name::new("Db").unwrap();
    source
        .delete_connection(&other.path, &other.revision)
        .unwrap();
    write_connection(dir.path(), "DB.toml", &connection("second"));
    source.refresh();
    let saved = source
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap();
    assert_eq!(saved.path, path("db-2.toml"));
    let lab = source.create_folder(&top, &folder("lab")).unwrap().path;
    let inner = source.create_connection(&lab, &connection("x")).unwrap();
    write_connection(dir.path(), "X.toml", &connection("third"));
    source.refresh();
    let moved = source.move_item(&inner.path, &top).unwrap();
    assert_eq!(moved.path, path("x-2.toml"));
    assert_eq!(source.problems(), []);

    // Written by others.
    let dir = tempfile::tempdir().unwrap();
    let folds = folds_case(dir.path());
    write_connection(dir.path(), "Web.toml", &connection("one"));
    write_connection(dir.path(), "web.toml", &connection("two"));
    let source = Source::open(dir.path());
    if folds {
        assert_eq!(source.items().count(), 1);
        assert_eq!(source.problems(), []);
    } else {
        assert_eq!(connections(&source), ["Web.toml", "web.toml"], "both load");
        assert_eq!(
            problem_kinds(&source),
            [(
                "web.toml".into(),
                ProblemKind::SameFileName {
                    other: path("Web.toml")
                }
            )]
        );
    }
}

/// `Folder.toml` is a folder's own file on one system and not on another: nobody connects by what
/// is not known here.
#[test]
fn a_folder_s_file_spelled_otherwise_is_told_and_never_passed_over() {
    let dir = tempfile::tempdir().unwrap();
    let folds = folds_case(dir.path());
    let prod = dir.path().join("prod");
    fs::create_dir(&prod).unwrap();
    let text = asya_connect_sources::render_folder(&folder("Production"), None);
    fs::write(prod.join("Folder.toml"), &text).unwrap();
    let mut source = Source::open(dir.path());
    let told = ProblemKind::File(FileError::FolderFileName);
    assert_eq!(
        problem_kinds(&source),
        [("prod/Folder.toml".into(), told.clone())]
    );
    assert_eq!(unreadable(&source, "prod"), !folds);
    if folds {
        assert_eq!(source.item(&path("prod")).unwrap().name(), "Production");
        return;
    }
    assert!(matches!(
        source.save_folder(&path("prod"), None, &folder("Prod")),
        Err(WriteError::Unreadable(FileError::FolderFileName))
    ));
    assert!(!prod.join("folder.toml").exists());
    source
        .replace_unreadable_folder_file(&path("prod"), None, &folder("Prod"))
        .unwrap();
    assert!(!unreadable(&source, "prod"));
    // Theirs is still there, and still told.
    assert_eq!(fs::read_to_string(prod.join("Folder.toml")).unwrap(), text);
    assert_eq!(problem_kinds(&source), [("prod/Folder.toml".into(), told)]);
}

/// What the disk confirms is passed on: a save that a power cut could undo says so.
#[test]
fn every_change_says_whether_it_is_on_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let top = ItemPath::root();
    let lab = source.create_folder(&top, &folder("lab")).unwrap();
    assert_eq!(lab.synced, sys::SYNCED);
    let mut c = connection("web");
    let saved = source.create_connection(&top, &c).unwrap();
    assert_eq!(saved.synced, sys::SYNCED);
    c.name = Name::new("db").unwrap();
    let saved = source
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap();
    assert_eq!(saved.synced, sys::SYNCED);
    let same = source
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap();
    assert_eq!(same.synced, Synced::Done, "nothing was written");
    let moved = source.move_item(&saved.path, &lab.path).unwrap();
    assert_eq!(moved.synced, sys::SYNCED);
    let deleted = source
        .delete_connection(&moved.path, &saved.revision)
        .unwrap();
    assert_eq!(deleted.synced(), sys::SYNCED);
    assert_eq!(source.undo_delete(&deleted).unwrap().synced, sys::SYNCED);
}

/// Two computers with the same share open.
#[test]
fn two_that_have_one_source_open_never_lose_each_other_s_work() {
    let dir = tempfile::tempdir().unwrap();
    let top = ItemPath::root();
    let mut c = connection("web");
    let mut mine = Source::open(dir.path());
    let saved = mine.create_connection(&top, &c).unwrap();
    let mut theirs = Source::open(dir.path());

    c.port = Some(Port::new(2201).unwrap());
    let first = theirs
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap();
    let mut other = c.clone();
    other.port = Some(Port::new(2202).unwrap());
    let error = mine
        .save_connection(&saved.path, &saved.revision, &other)
        .unwrap_err();
    assert!(!error.may_have_happened());
    let WriteError::Conflict(Conflict::Changed {
        theirs: found,
        revision,
        ..
    }) = error
    else {
        panic!("not a conflict");
    };
    assert_eq!((found.unwrap(), revision), (c, first.revision));
    assert!(matches!(
        mine.delete_connection(&saved.path, &saved.revision),
        Err(WriteError::Conflict(Conflict::Changed { .. }))
    ));

    // Both make a connection of one name, neither having seen the other's.
    let a = mine.create_connection(&top, &connection("db")).unwrap();
    let b = theirs.create_connection(&top, &connection("db")).unwrap();
    assert_eq!((a.path, b.path), (path("db.toml"), path("db-2.toml")));
    for source in [&mut mine, &mut theirs] {
        source.refresh();
        assert_eq!(connections(source), ["db-2.toml", "db.toml", "web.toml"]);
        assert_eq!(source.same_names().len(), 2, "and they are marked");
    }

    // Moved away by one, edited by the other.
    let lab = theirs.create_folder(&top, &folder("lab")).unwrap().path;
    theirs.move_item(&saved.path, &lab).unwrap();
    assert!(matches!(
        mine.save_connection(&saved.path, &first.revision, &other),
        Err(WriteError::Conflict(Conflict::Deleted))
    ));
}

/// Windows takes 260 characters in one path unless it is asked differently; a source may have 4,096.
#[test]
fn long_paths_are_worked_in_as_short_ones() {
    let dir = tempfile::tempdir().unwrap();
    let names: Vec<String> = (0..6).map(|n| format!("{n}{}", "x".repeat(79))).collect();
    sys::make_nested(dir.path(), &names);
    let mut source = Source::open(dir.path());
    assert_eq!(source.problems(), []);
    let deep = path(&names.join("/"));
    let mut c = connection("web");
    let saved = source.create_connection(&deep, &c).unwrap();
    assert!(saved.path.as_str().len() > 260);
    c.name = Name::new("db").unwrap();
    let saved = source
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap();
    let made = source.create_folder(&deep, &folder("inner")).unwrap().path;
    let moved = source.move_item(&saved.path, &made).unwrap();
    assert_eq!(moved.path.as_str(), format!("{deep}/inner/db.toml"));
    assert_eq!(source.refresh(), []);
    let deleted = source.delete_folder(&made, None).unwrap();
    source.undo_delete(&deleted).unwrap();
    assert_eq!(connections(&source), [moved.path.to_string()]);
    let deleted = source.delete_folder(&path(&names[0]), None).unwrap();
    source.finish_delete(deleted).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// A name no system of this source has is not made, whatever the connection is called.
#[test]
fn a_name_reserved_on_windows_is_made_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let top = ItemPath::root();
    for name in ["con", "NUL", "COM1", "lpt9", "aux"] {
        let saved = source.create_connection(&top, &connection(name)).unwrap();
        let made = source
            .create_folder(&top, &folder(&format!("{name}.d")))
            .unwrap();
        for path in [&saved.path, &made.path] {
            let name = asya_connect_fs::FileName::new(path.as_str()).unwrap();
            assert_eq!(name.portable(), Ok(()), "{path}");
        }
    }
    source.refresh();
    assert_eq!(source.items().count(), 10);
    assert_eq!(source.problems(), []);
}
