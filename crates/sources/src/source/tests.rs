//! What only the inside of a source can show: somebody else acting between the two steps of a move
//! under a new name ([`Source::move_item_as`]).

use std::cell::RefCell;
use std::fs;

use asya_connect_model::{Host, Protocol};

use super::*;

thread_local! {
    /// What happens between the two steps, once.
    static BETWEEN: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// Called by [`Source::move_item_as`] after the new name is written and before the item is moved.
pub(super) fn between_the_steps() {
    if let Some(act) = BETWEEN.take() {
        act();
    }
}

fn path(text: &str) -> ItemPath {
    ItemPath::parse(text).unwrap()
}

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

fn connection(text: &str) -> Connection {
    Connection::new(
        name(text),
        Host::parse("web-01.example.org").unwrap(),
        Protocol::Ssh,
    )
}

/// Moves `item` of a source that has `web.toml`, the folder `prod` without a file and the empty
/// folder `lab` into `lab` as "Moved". The move always fails, as `lab` is deleted between the
/// steps; `act` is what else somebody does then.
fn fail_to_move(root: &Path, item: &str, act: impl FnOnce(&Path) + 'static) -> WriteError {
    fs::write(
        root.join("web.toml"),
        render_connection(&connection("Web"), None),
    )
    .unwrap();
    fs::create_dir(root.join("prod")).unwrap();
    fs::create_dir(root.join("lab")).unwrap();
    let mut source = Source::open(root);
    let base = match source.item(&path(item)).unwrap() {
        Item::Connection(c) => Some(c.revision),
        Item::Folder(f) => f.revision,
    };
    let at = root.to_path_buf();
    BETWEEN.set(Some(Box::new(move || {
        fs::remove_dir(at.join("lab")).unwrap();
        act(&at);
    })));
    source
        .move_item_as(&path(item), base.as_ref(), &path("lab"), &name("Moved"))
        .unwrap_err()
}

/// Whether `error` is what comes of a move into a folder that is gone. Windows keeps a folder that
/// was removed while it is open as one being removed, and says that.
fn is_deleted(error: &WriteError) -> bool {
    matches!(error, WriteError::Conflict(Conflict::Deleted))
        || cfg!(windows) && matches!(error, WriteError::InUse(_) | WriteError::Io(_))
}

/// The names in `dir`, hidden ones too.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_failed_move_puts_back_what_it_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let error = fail_to_move(dir.path(), "web.toml", |_| {});
    assert!(is_deleted(&error), "{error:?}");
    let bytes = fs::read(dir.path().join("web.toml")).unwrap();
    let back = parse_connection(&bytes, 64 * 1024).unwrap().value;
    assert_eq!(back.name, name("Web"));

    let dir = tempfile::tempdir().unwrap();
    fail_to_move(dir.path(), "prod", |_| {});
    assert!(names(&dir.path().join("prod")).is_empty(), "no file before");
}

#[test]
fn a_connection_deleted_between_the_steps_does_not_come_back() {
    let dir = tempfile::tempdir().unwrap();
    let error = fail_to_move(dir.path(), "web.toml", |root| {
        fs::remove_file(root.join("web.toml")).unwrap();
    });
    assert!(is_deleted(&error), "{error:?}");
    assert_eq!(names(dir.path()), ["prod"]);

    // Nor does one that was moved exist twice.
    let dir = tempfile::tempdir().unwrap();
    let error = fail_to_move(dir.path(), "web.toml", |root| {
        fs::rename(root.join("web.toml"), root.join("prod/web.toml")).unwrap();
    });
    assert!(is_deleted(&error), "{error:?}");
    assert_eq!(names(dir.path()), ["prod"]);
}

#[test]
fn a_connection_saved_by_somebody_between_the_steps_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let theirs = connection("Theirs");
    let text = render_connection(&theirs, None);
    let written = text.clone();
    let error = fail_to_move(dir.path(), "web.toml", move |root| {
        fs::write(root.join("web.toml"), written).unwrap();
    });
    let (found, revision) = match error {
        WriteError::Conflict(Conflict::Changed {
            theirs, revision, ..
        }) => (*theirs, revision),
        other => panic!("{other:?}"),
    };
    assert_eq!(found.unwrap(), theirs);
    assert_eq!(revision, Revision::of(text.as_bytes()));
    assert_eq!(
        fs::read_to_string(dir.path().join("web.toml")).unwrap(),
        text
    );
}

#[test]
fn a_folder_s_file_written_by_somebody_between_the_steps_is_not_removed() {
    let dir = tempfile::tempdir().unwrap();
    let text = render_folder(&Folder::new(name("Theirs")), None);
    let written = text.clone();
    let error = fail_to_move(dir.path(), "prod", move |root| {
        fs::write(root.join("prod/folder.toml"), written).unwrap();
    });
    assert!(
        matches!(
            &error,
            WriteError::Conflict(Conflict::FolderChanged { revision: Some(r) })
                if *r == Revision::of(text.as_bytes())
        ),
        "{error:?}"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("prod/folder.toml")).unwrap(),
        text
    );
}

#[test]
fn nothing_is_put_back_where_a_folder_s_file_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let handle = open_root(dir.path()).unwrap();
    for old in [None, Some(b"old".as_slice())] {
        let result = put_back(&handle, FOLDER_FILE, 1024, b"new", old, true);
        assert!(
            matches!(
                result,
                Err(WriteError::Conflict(Conflict::FolderChanged {
                    revision: None
                }))
            ),
            "{result:?}"
        );
        assert!(names(dir.path()).is_empty());
    }
}

/// A server that stopped answering may have done what it was asked: what is there is looked at again,
/// and the error says that it is not known.
#[test]
fn after_a_change_nobody_confirmed_the_source_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("share");
    fs::create_dir(&root).unwrap();
    let mut source = Source::open(&root);
    let gone = || FsError::Unreachable(io::Error::other("no answer"));
    // It was done.
    let text = render_connection(&connection("Web"), None);
    fs::write(root.join("web.toml"), text).unwrap();
    let error = source.change_failed(gone());
    assert!(matches!(error, WriteError::NotKnown(_)) && error.may_have_happened());
    assert!(source.item(&path("web.toml")).is_some());
    // A rename that stopped half-way.
    fs::hard_link(root.join("web.toml"), root.join("db.toml")).unwrap();
    let error = source.change_failed(FsError::TwoNames(io::Error::other("no answer")));
    assert!(matches!(error, WriteError::TwoNames(_)) && error.may_have_happened());
    assert!(
        source.problems().iter().any(|p| p.path == "db.toml"),
        "told as a copy"
    );
    // It still does not answer.
    fs::rename(&root, dir.path().join("away")).unwrap();
    assert!(source.change_failed(gone()).may_have_happened());
    assert!(matches!(source.state(), SourceState::Offline { .. }));
    // A change that failed for another reason was not made.
    let error = source.change_failed(FsError::InUse(io::Error::other("open")));
    assert!(matches!(error, WriteError::InUse(_)) && !error.may_have_happened());
}

/// A name the disk does not keep apart from one that is there, known only from the last listing.
#[test]
fn another_spelling_is_not_free() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("LAB")).unwrap();
    let mut source = Source::open(dir.path());
    let root = open_root(dir.path()).unwrap();
    let top = ItemPath::root();
    for (name, free) in [
        ("lab", false),
        ("Lab", false),
        ("LAB", false),
        ("lab2", true),
    ] {
        assert_eq!(source.is_free(&root, &top, name).unwrap(), free, "{name}");
    }
    fs::remove_dir(dir.path().join("LAB")).unwrap();
    source.forget(&path("LAB"));
    assert!(source.is_free(&root, &top, "lab").unwrap());
}
