//! What only the inside of a source can show: somebody else acting between the two steps of a move
//! under a new name ([`Source::move_item_as`]), and a server whose answer to a change gets lost.

use std::cell::RefCell;
use std::fs;

use asya_connect_model::{Host, Protocol};

use super::*;
use crate::fsops::lost::{self, Step};

thread_local! {
    /// What happens between the two steps, once.
    static BETWEEN: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    /// What happens after a delete whose answer got lost, when the source was read again and before
    /// the item is looked for under the hidden name it is given, once.
    static BEFORE_THE_LOOK: RefCell<Option<Box<dyn FnOnce(&str)>>> = const { RefCell::new(None) };
}

/// Called by [`Source::after_lost_answer`] with the hidden name.
pub(super) fn before_the_look(hidden: &str) {
    if let Some(act) = BEFORE_THE_LOOK.take() {
        act(hidden);
    }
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

fn no_answer() -> FsError {
    FsError::Unreachable(io::Error::other("no answer"))
}

/// A source with `web.toml` and `lab`, the revision of the first, and its folder.
fn source_with_web(dir: &tempfile::TempDir) -> (Source, Revision, PathBuf) {
    let root = dir.path().join("share");
    fs::create_dir(&root).unwrap();
    let text = render_connection(&connection("Web"), None);
    fs::write(root.join("web.toml"), &text).unwrap();
    fs::create_dir(root.join("lab")).unwrap();
    (Source::open(&root), Revision::of(text.as_bytes()), root)
}

/// The answer to creating something gets lost, whether it was done or not: the error says so, the
/// source shows what is there, and nothing is there twice.
#[test]
fn a_lost_answer_while_creating_is_told_and_looked_after() {
    for done in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (mut source, _, _) = source_with_web(&dir);
        let top = ItemPath::root();
        let db = connection("Db");
        lost::next(Step::Write, done, no_answer(), || {});
        let error = source.create_connection(&top, &db).unwrap_err();
        assert!(matches!(error, WriteError::NotKnown(_)), "{error:?}");
        assert!(!lost::is_waiting());
        assert_eq!(source.connection(db.id).is_some(), done);

        // A folder gets its file first, then its name.
        for step in [Step::Write, Step::Rename] {
            let folder = Folder::new(name(if step == Step::Write { "One" } else { "Two" }));
            lost::next(step, done, no_answer(), || {});
            let error = source.create_folder(&top, &folder).unwrap_err();
            assert!(matches!(error, WriteError::NotKnown(_)), "{error:?}");
            assert!(!lost::is_waiting());
            let made = done && step == Step::Rename;
            assert_eq!(source.entries.folder(folder.id).is_some(), made);
        }
    }
}

#[test]
fn a_lost_answer_while_saving_is_told_and_looked_after() {
    for done in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (mut source, revision, _) = source_with_web(&dir);
        let Some(Item::Connection(item)) = source.item(&path("web.toml")) else {
            panic!("no connection");
        };
        let mut edited = item.connection.clone();
        edited.host = Host::parse("web-02.example.org").unwrap();
        lost::next(Step::Write, done, no_answer(), || {});
        let error = source
            .save_connection(&path("web.toml"), &revision, &edited)
            .unwrap_err();
        assert!(matches!(error, WriteError::NotKnown(_)), "{error:?}");
        let shown = &source.connection(edited.id).unwrap().connection;
        assert_eq!(*shown == edited, done);

        let folder = Folder::new(name("Lab"));
        lost::next(Step::Write, done, no_answer(), || {});
        let error = source.save_folder(&path("lab"), None, &folder).unwrap_err();
        assert!(matches!(error, WriteError::NotKnown(_)), "{error:?}");
        assert_eq!(source.entries.folder(folder.id).is_some(), done);
    }
}

#[test]
fn a_lost_answer_while_moving_is_told_and_looked_after() {
    for (done, as_moved) in [(true, false), (false, false), (true, true), (false, true)] {
        let dir = tempfile::tempdir().unwrap();
        let (mut source, revision, _) = source_with_web(&dir);
        lost::next(Step::Rename, done, no_answer(), || {});
        let (from, lab) = (path("web.toml"), path("lab"));
        let (error, to) = if as_moved {
            let moved = source.move_item_as(&from, Some(&revision), &lab, &name("Moved"));
            (moved.unwrap_err(), path("lab/moved.toml"))
        } else {
            let moved = source.move_item(&from, &lab);
            (moved.unwrap_err(), path("lab/web.toml"))
        };
        assert!(matches!(error, WriteError::NotKnown(_)), "{error:?}");
        assert!(!lost::is_waiting());
        let (here, gone) = if done { (to, from) } else { (from, to) };
        // Whole, in one of the two places.
        assert!(source.item(&here).is_some() && source.item(&gone).is_none());
        let shown = source.item(&here).unwrap().name();
        assert_eq!(shown, if as_moved { "Moved" } else { "Web" });
    }
}

/// Without what a delete returns nobody could undo it, and the sweep would take the item.
#[test]
fn a_lost_answer_while_deleting_leaves_an_undo() {
    for (at, is_folder) in [("web.toml", false), ("lab", true)] {
        let at = path(at);
        let delete = |source: &mut Source, revision: &Revision| {
            if is_folder {
                source.delete_folder(&at, None)
            } else {
                source.delete_connection(&at, revision)
            }
        };
        // It was done, and the server answers again.
        let dir = tempfile::tempdir().unwrap();
        let (mut source, revision, _) = source_with_web(&dir);
        lost::next(Step::Rename, true, no_answer(), || {});
        let deleted = delete(&mut source, &revision).unwrap();
        assert!(!lost::is_waiting());
        assert!(source.item(&at).is_none());
        assert_eq!(source.undo_delete(&deleted).unwrap().path, at);
        assert!(source.item(&at).is_some());

        // It was not: the item is there, and there is nothing to undo.
        lost::next(Step::Rename, false, no_answer(), || {});
        let error = delete(&mut source, &revision).unwrap_err();
        let WriteError::DeletedNotKnown { deleted, .. } = error else {
            panic!("{error:?}");
        };
        assert!(source.item(&at).is_some());
        assert!(matches!(
            source.undo_delete(&deleted),
            Err(WriteError::NotFound)
        ));

        // It was, and the server stays away: what is given back undoes it later.
        let (root, away) = (dir.path().join("share"), dir.path().join("away"));
        let (from, to) = (root.clone(), away.clone());
        lost::next(Step::Rename, true, no_answer(), move || {
            fs::rename(from, to).unwrap();
        });
        let error = delete(&mut source, &revision).unwrap_err();
        assert!(error.may_have_happened());
        let WriteError::DeletedNotKnown { deleted, .. } = error else {
            panic!("{error:?}");
        };
        assert!(matches!(source.state(), SourceState::Offline { .. }));
        fs::rename(&away, &root).unwrap();
        source.refresh();
        assert!(source.item(&at).is_none());
        let (parent, hidden) = deleted.hidden();
        assert_eq!(source.undo_hidden(parent, hidden).unwrap().path, at);
        assert!(source.item(&at).is_some());
    }
}

/// The server does what it was asked only after the source was read again: what was deleted is not shown
/// any more, and somebody else's item that has its name by then is.
#[test]
fn a_delete_that_is_done_late_leaves_nothing_in_the_tree() {
    for (at, is_folder) in [("web.toml", false), ("lab", true)] {
        for taken in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (mut source, revision, root) = source_with_web(&dir);
            let other = connection("Other");
            let text = render_connection(&other, None);
            let old = root.join(at);
            lost::next(Step::Rename, false, no_answer(), || {});
            BEFORE_THE_LOOK.set(Some(Box::new(move |hidden: &str| {
                fs::rename(&old, old.with_file_name(hidden)).unwrap();
                match (taken, is_folder) {
                    (false, _) => {}
                    (true, false) => fs::write(&old, text).unwrap(),
                    (true, true) => {
                        fs::create_dir(&old).unwrap();
                        fs::write(old.join("other.toml"), text).unwrap();
                    }
                }
            })));
            let at = path(at);
            let deleted = if is_folder {
                source.delete_folder(&at, None)
            } else {
                source.delete_connection(&at, &revision)
            }
            .unwrap();
            assert!(!lost::is_waiting() && BEFORE_THE_LOOK.take().is_none());
            assert_eq!(source.item(&at).is_some(), taken);
            assert_eq!(source.connection(other.id).is_some(), taken);
            assert_eq!(source.refresh(), [], "it is shown as it is");
            let placed = source.undo_delete(&deleted).unwrap();
            assert_eq!(placed.path == at, !taken);
            assert!(source.item(&placed.path).is_some());
        }
    }
}

/// A disk that renames by giving a second name and taking the first away stopped in between. The item
/// can still be seen, so it is not deleted; and it does not come back as two.
#[test]
fn a_delete_that_stopped_half_way_is_undone_to_one_item() {
    let dir = tempfile::tempdir().unwrap();
    let (mut source, revision, root) = source_with_web(&dir);
    let at = root.clone();
    let two = FsError::TwoNames(io::Error::other("no answer"));
    lost::next(Step::Rename, true, two, move || {
        let hidden = names(&at).into_iter().find(|n| n.starts_with('.')).unwrap();
        fs::hard_link(at.join(hidden), at.join("web.toml")).unwrap();
    });
    let error = source
        .delete_connection(&path("web.toml"), &revision)
        .unwrap_err();
    let WriteError::DeletedNotKnown { deleted, .. } = error else {
        panic!("{error:?}");
    };
    assert!(source.item(&path("web.toml")).is_some());
    let placed = source.undo_delete(&deleted).unwrap();
    assert_eq!(placed.path, path("web.toml"));
    assert_eq!(names(&root), ["lab", "web.toml"]);
    assert!(source.item(&path("web.toml")).is_some());
}

/// The item is under one of its two hidden names, and an Undo finds it under either.
#[test]
fn a_lost_answer_while_keeping_for_undo_loses_nothing() {
    for done in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (mut source, revision, root) = source_with_web(&dir);
        let at = path("web.toml");
        let deleted = source.delete_connection(&at, &revision).unwrap();
        lost::next(Step::Rename, done, no_answer(), || {});
        let kept = match source.keep_for_restore(&deleted) {
            Ok(kept) => {
                assert!(done);
                kept
            }
            Err(WriteError::DeletedNotKnown { deleted, .. }) => {
                assert!(!done);
                *deleted
            }
            Err(error) => panic!("{error:?}"),
        };
        assert!(!lost::is_waiting());
        assert_ne!(kept.hidden(), deleted.hidden());
        // By the name that is not the one it has.
        let other = if done { &deleted } else { &kept };
        assert_eq!(source.undo_delete(other).unwrap().path, at);
        assert_eq!(names(&root), ["lab", "web.toml"]);
    }
}
