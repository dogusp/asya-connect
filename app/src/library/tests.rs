//! The library against real folders: first read, changes by another writer noticed, delete with
//! Undo, a delete made final, rename and duplicate, and closing.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use asya_connect_model::{Connection, Folder, Host, Name, Protocol};
use asya_connect_sources::{ItemPath, Source};
use tokio::sync::mpsc;

use super::rights::{read_only, unreadable};
use super::*;
use crate::view::snapshot::Availability;

/// Long enough for a notice of the system and a refresh on a busy machine; the tests wait for events, never
/// for this long when things work.
const WAIT: Duration = Duration::from_secs(20);

fn source(name: &str, root: &Path) -> SourceConfig {
    SourceConfig {
        id: SourceId::generate(),
        name: name.to_owned(),
        root: root.to_path_buf(),
        default: false,
    }
}

struct Harness {
    library: Option<Library>,
    events: mpsc::UnboundedReceiver<Event>,
    snapshot: Option<SourceSnapshot>,
    /// Holds the file of Undos kept for later.
    _state: tempfile::TempDir,
}

impl Harness {
    fn start(root: &Path, default: bool) -> Self {
        Self::start_keeping(root, default, tempfile::tempdir().unwrap())
    }

    /// Starts with the Undos kept for later in `state` (a later start of Asya Connect finds them).
    fn start_keeping(root: &Path, default: bool, state: tempfile::TempDir) -> Self {
        let (sender, events) = mpsc::unbounded_channel();
        let sink: Sink = Arc::new(move |event| sender.send(event).is_ok());
        let library = Library::start(
            &tokio::runtime::Handle::current(),
            vec![SourceConfig {
                default,
                ..source("My connections", root)
            }],
            Some(Kept::new(state.path().to_owned())),
            sink,
        );
        Self {
            library: Some(library),
            events,
            snapshot: None,
            _state: state,
        }
    }

    /// Closes Asya Connect and hands back the folder of Undos kept for later.
    async fn shutdown_keeping(mut self) -> tempfile::TempDir {
        self.shutdown().await;
        self._state
    }

    fn client(&self) -> Client {
        self.library.as_ref().unwrap().client()
    }

    /// The next event; snapshots are remembered.
    async fn next(&mut self) -> Event {
        let event = tokio::time::timeout(WAIT, self.events.recv())
            .await
            .expect("an event in time")
            .expect("the library is running");
        if let Event::Snapshot { snapshot, .. } = &event {
            self.snapshot = Some(snapshot.clone());
        }
        event
    }

    /// Waits for a snapshot that satisfies `check`.
    async fn snapshot_where(&mut self, check: impl Fn(&SourceSnapshot) -> bool) -> SourceSnapshot {
        loop {
            if let Some(snapshot) = &self.snapshot
                && check(snapshot)
            {
                return snapshot.clone();
            }
            self.next().await;
        }
    }

    /// The next outcome, skipping snapshots.
    async fn outcome(&mut self) -> Outcome {
        loop {
            if let Event::Outcome { outcome, .. } = self.next().await {
                return outcome;
            }
        }
    }

    async fn shutdown(&mut self) {
        let library = self.library.take().unwrap();
        assert!(library.shutdown(WAIT).await, "the tasks end in time");
    }

    /// Asya Connect is killed (a crash, SIGKILL, a power loss): the tasks stop where they are, with
    /// no closing; hands back the folder of Undos kept for later.
    async fn crash(mut self) -> tempfile::TempDir {
        let library = self.library.take().unwrap();
        for source in library.running.into_values() {
            source.task.abort();
            let _ = source.task.await;
        }
        self._state
    }
}

fn names(snapshot: &SourceSnapshot) -> Vec<String> {
    let mut names: Vec<String> = snapshot
        .connections
        .iter()
        .map(|c| c.name.clone())
        .chain(snapshot.folders.iter().map(|f| format!("{}/", f.name)))
        .collect();
    names.sort();
    names
}

/// Another writer (another computer sharing the folder) adds a connection.
fn add_connection(root: &Path, folder: &str, name: &str) -> ItemPath {
    let mut other = Source::open(root);
    let connection = Connection::new(
        Name::new(name).unwrap(),
        Host::parse("web-01.example.org").unwrap(),
        Protocol::Ssh,
    );
    other
        .create_connection(&ItemPath::parse(folder).unwrap(), &connection)
        .unwrap()
        .path
}

/// Hidden entries Asya Connect leaves in a folder (deleted items while Undo is offered).
fn hidden_entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with('.'))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_source_is_made_and_read() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("asya-connect").join("connections");
    let mut harness = Harness::start(&root, true);
    let snapshot = harness.snapshot_where(|_| true).await;
    assert_eq!(snapshot.name, "My connections");
    assert_eq!(snapshot.availability, Availability::Writable);
    assert!(snapshot.connections.is_empty());
    assert!(root.is_dir());
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_folder_is_offline_and_comes_online_when_it_appears() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("share");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|_| true).await;
    assert!(matches!(snapshot.availability, Availability::Offline(_)));
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    // Picked up by the watcher's retry timer, or at once by a refresh the window asks for.
    assert!(harness.client().send(0, Request::Refresh));
    let snapshot = harness
        .snapshot_where(|s| s.availability == Availability::Writable)
        .await;
    assert_eq!(names(&snapshot), ["web-01"]);
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_by_another_writer_are_noticed() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut harness = Harness::start(&root, false);
    harness.snapshot_where(|_| true).await;
    add_connection(&root, "", "web-01");
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    // A folder made by another writer, then a connection in it: the new folder is watched too.
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(
            &ItemPath::root(),
            &Folder::new(Name::new("Production").unwrap()),
        )
        .unwrap();
    harness
        .snapshot_where(|s| names(s) == ["Production/", "web-01"])
        .await;
    add_connection(&root, folder.as_str(), "db-primary");
    harness
        .snapshot_where(|s| names(s) == ["Production/", "db-primary", "web-01"])
        .await;
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_is_undone_or_made_final() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    add_connection(&root, "", "web-02");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 2).await;
    let target = snapshot
        .connections
        .iter()
        .find(|c| c.name == "web-02")
        .unwrap()
        .clone();
    let delete = Request::Delete(delete_of(&target));

    assert!(harness.client().send(0, delete.clone()));
    let Outcome::Deleted { ticket, name, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    assert_eq!(name, "web-02");
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    assert_eq!(hidden_entries(&root).len(), 1, "kept for Undo");

    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            ticket,
            path: target.path.clone()
        }
    );
    harness
        .snapshot_where(|s| names(s) == ["web-01", "web-02"])
        .await;
    assert!(hidden_entries(&root).is_empty());

    // Deleted again (the restored file has the same version), then made final.
    assert!(harness.client().send(0, delete));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    assert!(harness.client().send(0, Request::Finish(ticket.number)));
    // An Undo after that has nothing to undo.
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert!(matches!(
        harness.outcome().await,
        Outcome::UndoOver { ticket: over, .. } if over == ticket
    ));
    assert!(harness.client().send(0, Request::Refresh));
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    harness.shutdown().await;
    assert!(hidden_entries(&root).is_empty(), "removed for good");
    assert!(!root.join(target.path.as_str()).exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_makes_a_pending_delete_final() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = snapshot.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    assert!(matches!(harness.outcome().await, Outcome::Deleted { .. }));
    assert_eq!(hidden_entries(&root).len(), 1);
    harness.shutdown().await;
    assert!(hidden_entries(&root).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_over_someone_elses_change_is_refused() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let shown = snapshot.connections[0].clone();
    // The version shown is not the one on disk any more.
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: shown.path.clone(),
            name: shown.name.clone(),
            revision: Some(asya_connect_sources::Revision::of(b"an older version")),
            contents: Vec::new(),
        }),
    );
    let Outcome::NotDeleted { path, message } = harness.outcome().await else {
        panic!("refused");
    };
    assert_eq!(path, shown.path);
    assert_eq!(
        message,
        "\u{2068}web-01\u{2069} was not deleted: someone else changed it meanwhile. The list \
         now shows their version; try again."
    );
    assert!(root.join(shown.path.as_str()).exists());
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_and_duplicate_save_to_the_source() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let mut other = Source::open(&root);
    other
        .create_folder(
            &ItemPath::root(),
            &Folder::new(Name::new("Production").unwrap()),
        )
        .unwrap();
    // A folder made by hand, without a folder.toml.
    std::fs::create_dir(root.join("by-hand")).unwrap();
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.folders.len() == 2).await;
    let web = snapshot.connections[0].clone();

    harness.client().send(
        0,
        Request::Duplicate(DuplicateRequest {
            source: 0,
            path: web.path.clone(),
            name: web.name.clone(),
            revision: web.revision,
        }),
    );
    let Outcome::Duplicated { path } = harness.outcome().await else {
        panic!("duplicated");
    };
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 2).await;
    let copy = snapshot
        .connections
        .iter()
        .find(|c| c.path == path)
        .unwrap();
    assert_eq!(copy.name, "web-01 (copy)");
    assert_ne!(copy.id, web.id);

    harness.client().send(
        0,
        Request::Rename(RenameRequest {
            source: 0,
            path: web.path.clone(),
            name: Name::new("web-01a").unwrap(),
            old_name: web.name.clone(),
            target: RenameTarget::Connection(web.revision),
        }),
    );
    let Outcome::Renamed { path } = harness.outcome().await else {
        panic!("renamed");
    };
    assert_eq!(path.as_str(), "web-01a.toml");

    for folder in snapshot.folders.clone() {
        harness.client().send(
            0,
            Request::Rename(RenameRequest {
                source: 0,
                path: folder.path.clone(),
                name: Name::new(format!("{} renamed", folder.name)).unwrap(),
                old_name: folder.name.clone(),
                target: RenameTarget::Folder {
                    folder: folder.folder.clone(),
                    revision: folder.revision,
                },
            }),
        );
        assert!(matches!(harness.outcome().await, Outcome::Renamed { .. }));
    }
    let snapshot = harness
        .snapshot_where(|s| s.folders.iter().all(|f| f.name.ends_with(" renamed")))
        .await;
    assert_eq!(
        names(&snapshot),
        [
            "Production renamed/",
            "by-hand renamed/",
            "web-01 (copy)",
            "web-01a"
        ]
    );
    harness.shutdown().await;
}

/// Renaming writes a folder's `folder.toml`. One that could not be used may still say something
/// for the connections in the folder, so it is never replaced by a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_whose_file_cannot_be_used_is_not_renamed() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    // A copy made in a file manager has the id of its original: neither of the two is used.
    let text = "format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c12\"\nname = \"Site\"\n\n\
                [defaults]\nuser = \"deploy\"\n";
    // And one with a mistake in it.
    let broken = "format = 1\nname = ";
    for (folder, text) in [("one", text), ("two", text), ("three", broken)] {
        std::fs::create_dir(root.join(folder)).unwrap();
        std::fs::write(root.join(folder).join("folder.toml"), text).unwrap();
    }
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.folders.len() == 3).await;
    for folder in snapshot.folders.clone() {
        assert!(folder.folder.is_none(), "{}", folder.name);
        harness.client().send(
            0,
            Request::Rename(RenameRequest {
                source: 0,
                path: folder.path.clone(),
                name: Name::new("New name").unwrap(),
                old_name: folder.name.clone(),
                target: RenameTarget::Folder {
                    folder: folder.folder.clone(),
                    revision: folder.revision,
                },
            }),
        );
        let Outcome::Failed { message } = harness.outcome().await else {
            panic!("{} was renamed", folder.name);
        };
        assert!(message.contains("folder.toml"), "{message}");
    }
    for (folder, text) in [("one", text), ("two", text), ("three", broken)] {
        let now = std::fs::read_to_string(root.join(folder).join("folder.toml")).unwrap();
        assert_eq!(now, text, "{folder}");
    }
    harness.shutdown().await;
}

/// What the tree sends to delete `connection`.
fn delete_of(connection: &crate::view::snapshot::ConnectionNode) -> DeleteRequest {
    DeleteRequest {
        source: 0,
        path: connection.path.clone(),
        name: connection.name.clone(),
        revision: Some(connection.revision),
        contents: Vec::new(),
    }
}

/// A change by another writer that comes while the task handles a request, inside the
/// watcher's quiet wait, is still shown (the review's probe, 2026-12-22: the wait was dropped
/// with its notice).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_during_the_quiet_wait_loses_no_change() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    let mut harness = Harness::start(&root, false);
    harness
        .snapshot_where(|s| s.availability == Availability::Writable)
        .await;
    // Let the watcher settle.
    tokio::time::sleep(Duration::from_millis(300)).await;
    add_connection(&root, "", "web-07");
    // Inside the watcher's 200 ms quiet wait, a request that changes nothing arrives.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(harness.client().send(0, Request::Finish(999)));
    let seen = tokio::time::timeout(
        Duration::from_secs(5),
        harness.snapshot_where(|s| s.connections.iter().any(|c| c.name == "web-07")),
    )
    .await;
    assert!(seen.is_ok(), "the change by another writer was never shown");
    harness.shutdown().await;
}

/// An Undo that cannot be done (the folder went away) keeps its item and its Undo; a Finish for
/// it is ignored; once the folder is back, the Undo is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_undo_keeps_the_item_until_it_can_be_done() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    let away = data.path().join("away");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = snapshot.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };

    std::fs::rename(&root, &away).unwrap();
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    let Outcome::UndoFailed {
        ticket: again,
        name,
        ..
    } = harness.outcome().await
    else {
        panic!("the Undo fails");
    };
    assert_eq!((again, name.as_str()), (ticket, "web-01"));
    // The message's time ending must not make it final now.
    assert!(harness.client().send(0, Request::Finish(ticket.number)));
    assert_eq!(hidden_entries(&away).len(), 1, "still kept");

    std::fs::rename(&away, &root).unwrap();
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            ticket,
            path: target.path.clone()
        }
    );
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    assert!(hidden_entries(&root).is_empty());
    harness.shutdown().await;
}

/// An Undo that failed is tried again once the folder is back. Both ways it can end then are told with
/// its ticket, so that the message that it failed goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_tried_again_by_itself_says_how_it_ended() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    let away = data.path().join("away");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = snapshot.connections[0].clone();

    for removed_meanwhile in [false, true] {
        harness
            .client()
            .send(0, Request::Delete(delete_of(&target)));
        let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
            panic!("deleted");
        };
        std::fs::rename(&root, &away).unwrap();
        harness.client().send(0, Request::Undo(ticket.number));
        assert!(matches!(
            harness.outcome().await,
            Outcome::UndoFailed { ticket: failed, .. } if failed == ticket
        ));
        if removed_meanwhile {
            for hidden in hidden_entries(&away) {
                std::fs::remove_file(away.join(hidden)).unwrap();
            }
        }
        std::fs::rename(&away, &root).unwrap();
        harness.client().send(0, Request::Refresh);
        if removed_meanwhile {
            let Outcome::UndoOver {
                ticket: over,
                message,
            } = harness.outcome().await
            else {
                panic!("there is nothing to bring back");
            };
            assert_eq!(over, ticket);
            assert!(message.contains("web-01"), "{message}");
        } else {
            let restored = Outcome::Restored {
                ticket,
                path: target.path.clone(),
            };
            assert_eq!(harness.outcome().await, restored);
            // The user pressed Undo before the window knew: the same answer, not a failure.
            harness.client().send(0, Request::Undo(ticket.number));
            assert_eq!(harness.outcome().await, restored);
            harness.snapshot_where(|s| names(s) == ["web-01"]).await;
        }
    }
    harness.shutdown().await;
}

/// Closing with an Undo asked for and not done: with the folder back but read-only, the item
/// is kept on this computer and brought back at the next start; with the folder writable, it
/// is brought back at closing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_never_makes_an_undo_asked_for_final() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = snapshot.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    let denied = read_only(&root);
    assert!(harness.client().send(0, Request::Refresh));
    harness
        .snapshot_where(|s| s.availability == Availability::ReadOnly)
        .await;
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert!(matches!(
        harness.outcome().await,
        Outcome::UndoFailed { .. }
    ));
    let state = harness.shutdown_keeping().await;
    assert_eq!(hidden_entries(&root).len(), 1, "not removed at closing");
    assert!(state.path().join(KEPT_FILE_NAME).exists(), "kept for later");

    // The next start, while it is still read-only: nothing is lost, nothing swept.
    let mut harness = Harness::start_keeping(&root, false, state);
    harness.snapshot_where(|_| true).await;
    let state = harness.shutdown_keeping().await;
    assert_eq!(hidden_entries(&root).len(), 1);

    // Writable again: the next start brings it back and forgets it.
    drop(denied);
    let mut harness = Harness::start_keeping(&root, false, state);
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    let state = harness.shutdown_keeping().await;
    assert!(hidden_entries(&root).is_empty());
    assert!(!state.path().join(KEPT_FILE_NAME).exists());
}

/// A folder is deleted only if it holds what the tree showed: a connection added by someone
/// else that the tree had not shown yet keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_is_deleted_only_as_it_was_shown() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    add_connection(&root, folder.as_str(), "web-01");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let mut contents = shown.contents_of(&folder);
    // What the tree showed lacks one connection the task has read.
    contents.retain(|(path, _)| path.depth() == 1);
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents,
        }),
    );
    let Outcome::NotDeleted { message, .. } = harness.outcome().await else {
        panic!("refused");
    };
    assert_eq!(
        message,
        "\u{2068}Web\u{2069} was not deleted: what is in it changed meanwhile. Look at it again, \
         then try again."
    );
    assert!(root.join(folder.as_str()).is_dir());

    // As shown: deleted.
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    assert!(matches!(harness.outcome().await, Outcome::Deleted { .. }));
    harness.shutdown().await;
}

/// A folder holding files Asya Connect does not show is not deleted; the message says how many.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_with_unshown_files_is_not_deleted() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    std::fs::write(root.join(folder.as_str()).join("README"), "notes").unwrap();
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.folders.len() == 1).await;
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    let Outcome::NotDeleted { message, .. } = harness.outcome().await else {
        panic!("refused");
    };
    assert_eq!(
        message,
        "\u{2068}Web\u{2069} was not deleted: it holds 1 file Asya Connect does not show or cannot \
         read. Look at it in a file manager first."
    );
    harness.shutdown().await;
}

/// A second Delete of an item already deleted (the key pressed twice before the list changed)
/// deletes nothing, and is answered: the first delete keeps its Undo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_delete_of_the_same_item_deletes_nothing() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = snapshot.connections[0].clone();
    let client = harness.client();
    client.send(0, Request::Delete(delete_of(&target)));
    client.send(0, Request::Delete(delete_of(&target)));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    assert_eq!(
        harness.outcome().await,
        Outcome::AlreadyDeleted {
            path: target.path.clone()
        }
    );
    client.send(0, Request::Undo(ticket.number));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            ticket,
            path: target.path.clone()
        }
    );
    harness.shutdown().await;
}

#[test]
fn the_polling_fallback_sticks_and_the_system_is_asked_again_rarely() {
    let start = Instant::now();
    let (first, warn) = Fallback::failed(None, start);
    assert!(warn, "the first failure is worth a warning");
    assert_eq!(first.retry_after, WATCH_RETRY);
    let poll = WatchMethod::Poll(POLL_INTERVAL);
    assert_eq!(
        Fallback::method(Some(first), WatchMethod::System, start),
        poll
    );
    assert_eq!(
        Fallback::method(
            Some(first),
            WatchMethod::System,
            start + WATCH_RETRY - Duration::from_secs(1)
        ),
        poll,
        "polled until the retry"
    );
    assert_eq!(
        Fallback::method(Some(first), WatchMethod::System, start + WATCH_RETRY),
        WatchMethod::System,
        "the system is asked again"
    );
    // A file system that is polled anyway stays polled.
    assert_eq!(Fallback::method(Some(first), poll, start), poll);
    assert_eq!(
        Fallback::method(None, WatchMethod::System, start),
        WatchMethod::System
    );

    // Failing again doubles the wait, up to the longest, without another warning.
    let mut fallback = first;
    for _ in 0..10 {
        let (next, warn) = Fallback::failed(Some(fallback), start);
        assert!(!warn);
        assert!(next.retry_after >= fallback.retry_after);
        fallback = next;
    }
    assert_eq!(fallback.retry_after, WATCH_RETRY_MAX);
}

/// A deleted item that cannot be removed for good now (the folder became read-only) stays
/// hidden in its folder, for a later sweep; nothing else changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finish_that_fails_leaves_the_item_hidden() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    add_connection(&root, "", "web-02");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 2).await;
    let target = snapshot.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    let denied = read_only(&root);
    assert!(harness.client().send(0, Request::Finish(ticket.number)));
    assert!(harness.client().send(0, Request::Refresh));
    let snapshot = harness
        .snapshot_where(|s| s.availability == Availability::ReadOnly)
        .await;
    assert_eq!(snapshot.connections.len(), 1);
    harness.shutdown().await;
    drop(denied);
    assert_eq!(hidden_entries(&root).len(), 1, "kept hidden for the sweep");
}

/// The window coming to the front again and again reads a source once, not each time.
#[test]
fn activations_in_a_row_read_a_source_once() {
    let now = Instant::now();
    assert!(read_on_activation(None, now), "never read yet");
    assert!(!read_on_activation(Some(now), now));
    assert!(!read_on_activation(
        Some(now),
        now + REFRESH_COALESCE - Duration::from_millis(1)
    ));
    assert!(read_on_activation(Some(now), now + REFRESH_COALESCE));
}

/// An Undo asked for is kept on this computer before it is tried: if Asya Connect is killed while
/// it cannot be done (no closing at all), the next start brings the item back, and nothing sweeps
/// it meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_asked_for_survives_a_crash() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&snapshot.connections[0])));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    let denied = read_only(&root);
    assert!(harness.client().send(0, Request::Refresh));
    harness
        .snapshot_where(|s| s.availability == Availability::ReadOnly)
        .await;
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert!(matches!(
        harness.outcome().await,
        Outcome::UndoFailed { .. }
    ));
    let state = harness.crash().await;
    assert!(
        state.path().join(KEPT_FILE_NAME).exists(),
        "kept before it was tried"
    );
    assert_eq!(hidden_entries(&root).len(), 1);

    drop(denied);
    let mut harness = Harness::start_keeping(&root, false, state);
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    let state = harness.shutdown_keeping().await;
    assert!(hidden_entries(&root).is_empty());
    assert!(
        !state.path().join(KEPT_FILE_NAME).exists(),
        "forgotten once done"
    );
}

/// An Undo that is done forgets what was kept for it: nothing is left in the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_done_is_not_kept() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&snapshot.connections[0])));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    harness.client().send(0, Request::Undo(ticket.number));
    assert!(matches!(harness.outcome().await, Outcome::Restored { .. }));
    let state = harness.crash().await;
    assert!(!state.path().join(KEPT_FILE_NAME).exists());
}

/// A folder deleted right after an item in it is deleted (the item is this task's own, not a
/// file the user did not see); Undo of both, newest first as the message sends them, brings
/// both back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_deleted_after_an_item_in_it_comes_back_with_it() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    add_connection(&root, folder.as_str(), "web-01");
    add_connection(&root, folder.as_str(), "web-02");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 2).await;
    let item = shown
        .connections
        .iter()
        .find(|c| c.name == "web-01")
        .unwrap()
        .clone();
    harness.client().send(0, Request::Delete(delete_of(&item)));
    let Outcome::Deleted { ticket: first, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    let Outcome::Deleted { ticket: second, .. } = harness.outcome().await else {
        panic!("the folder is deleted");
    };
    harness.snapshot_where(|s| s.folders.is_empty()).await;

    let mut messages = crate::view::message::Messages::new();
    messages.deleted("web-01", first);
    messages.deleted("Web", second);
    for ticket in messages.take_undo() {
        harness.client().send(0, Request::Undo(ticket.number));
    }
    assert!(matches!(harness.outcome().await, Outcome::Restored { .. }));
    assert!(matches!(harness.outcome().await, Outcome::Restored { .. }));
    harness
        .snapshot_where(|s| names(s) == ["Web/", "web-01", "web-02"])
        .await;
    assert!(hidden_entries(&root.join(folder.as_str())).is_empty());
    harness.shutdown().await;
}

/// The child's Undo alone, while the folder it was in is deleted after it: the folder comes
/// back first, then the child.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_items_undo_brings_back_the_folder_deleted_after_it() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    add_connection(&root, folder.as_str(), "web-01");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&shown.connections[0])));
    let Outcome::Deleted { ticket: first, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    let shown = harness.snapshot_where(|s| s.connections.is_empty()).await;
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("the folder is deleted");
    };
    harness.client().send(0, Request::Undo(first.number));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            ticket,
            path: folder.clone()
        }
    );
    assert!(matches!(
        harness.outcome().await,
        Outcome::Restored { ticket, .. } if ticket == first
    ));
    harness
        .snapshot_where(|s| names(s) == ["Web/", "web-01"])
        .await;
    harness.shutdown().await;
}

/// Someone renamed the folder of a deleted item meanwhile: its Undo finds it there, by its
/// unique hidden name, instead of saying it is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_finds_its_item_after_its_folder_was_renamed() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    add_connection(&root, folder.as_str(), "web-01");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&shown.connections[0])));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    std::fs::rename(root.join(folder.as_str()), root.join("frontend")).unwrap();
    harness.client().send(0, Request::Undo(ticket.number));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            ticket,
            path: ItemPath::parse("frontend/web-01.toml").unwrap()
        }
    );
    harness.shutdown().await;
}

/// A file of kept Undos that cannot be read: nothing is swept (an old leftover stays), and the
/// file is not rewritten when an Undo is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_file_of_kept_undos_stops_the_sweep() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    // A deleted item from long ago (its UUID v7 says 1970), its Undo perhaps kept in a file
    // this run cannot read.
    let leftover =
        ".asya-connect-deleted.00000000-0001-7000-8000-000000000001.web-01.toml".to_owned();
    std::fs::write(root.join(&leftover), "").unwrap();
    let state = tempfile::tempdir().unwrap();
    let file = state.path().join(KEPT_FILE_NAME);
    std::fs::write(&file, "kept\n").unwrap();
    let denied = unreadable(&file);
    add_connection(&root, "", "web-02");

    let mut harness = Harness::start_keeping(&root, false, state);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&shown.connections[0])));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    harness.client().send(0, Request::Undo(ticket.number));
    assert!(matches!(harness.outcome().await, Outcome::Restored { .. }));
    let state = harness.shutdown_keeping().await;
    assert_eq!(hidden_entries(&root), [leftover], "not swept");
    drop(denied);
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "kept\n",
        "not rewritten"
    );

    // Readable again: the sweep runs.
    std::fs::remove_file(&file).unwrap();
    let mut harness = Harness::start_keeping(&root, false, state);
    harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness.shutdown().await;
    assert!(hidden_entries(&root).is_empty(), "swept");
}

/// An item made again under the name of one just deleted, with the same bytes, is deleted
/// too; a Delete for a path with nothing there any more is answered, so the tree lets go of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_item_made_again_identically_is_deleted_again() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let bytes = std::fs::read(root.join("web-01.toml")).unwrap();
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = shown.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    assert!(matches!(harness.outcome().await, Outcome::Deleted { .. }));
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    assert_eq!(
        harness.outcome().await,
        Outcome::AlreadyDeleted {
            path: target.path.clone()
        }
    );
    harness.snapshot_where(|s| s.connections.is_empty()).await;
    std::fs::write(root.join("web-01.toml"), &bytes).unwrap();
    let again = harness.snapshot_where(|s| s.connections.len() == 1).await;
    assert_eq!(
        again.connections[0].revision, target.revision,
        "the same bytes"
    );
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    assert!(matches!(harness.outcome().await, Outcome::Deleted { .. }));
    harness.snapshot_where(|s| s.connections.is_empty()).await;
    harness.shutdown().await;
}

/// Undo of an item and of the folder deleted after it, both failing (read-only), then closing:
/// the item is not taken as removed for not being found inside the hidden folder; the next
/// start brings back the folder, then the item in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_and_an_item_in_it_both_waiting_come_back_at_the_next_start() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    add_connection(&root, folder.as_str(), "web-01");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&shown.connections[0])));
    let Outcome::Deleted { ticket: first, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    let shown = harness.snapshot_where(|s| s.connections.is_empty()).await;
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    let Outcome::Deleted { ticket: second, .. } = harness.outcome().await else {
        panic!("the folder is deleted");
    };
    let denied = read_only(&root);
    assert!(harness.client().send(0, Request::Refresh));
    harness
        .snapshot_where(|s| s.availability == Availability::ReadOnly)
        .await;
    // Each is answered with the item that was asked for, also the one that only waits for its folder.
    for (asked, its_name) in [(second, "Web"), (first, "web-01")] {
        harness.client().send(0, Request::Undo(asked.number));
        let Outcome::UndoFailed { ticket, name, .. } = harness.outcome().await else {
            panic!("the Undo fails");
        };
        assert_eq!((ticket, name.as_str()), (asked, its_name));
    }
    let state = harness.shutdown_keeping().await;

    drop(denied);
    let mut harness = Harness::start_keeping(&root, false, state);
    harness
        .snapshot_where(|s| names(s) == ["Web/", "web-01"])
        .await;
    let state = harness.shutdown_keeping().await;
    assert!(hidden_entries(&root).is_empty());
    assert!(hidden_entries(&root.join(folder.as_str())).is_empty());
    assert!(!state.path().join(KEPT_FILE_NAME).exists());
}

/// A server that stopped answering may have done it: the message does not say that it was not done,
/// and one that was refused does.
#[test]
fn what_nobody_knows_is_not_called_undone() {
    let lost = || std::io::Error::from(std::io::ErrorKind::TimedOut);
    let text = not_done("web-01", "renamed", &WriteError::NotKnown(lost()));
    assert!(text.starts_with("It is not known whether \u{2068}web-01\u{2069} was renamed:"));
    assert!(!text.contains("not renamed"), "{text}");
    let text = not_done("web-01", "renamed", &WriteError::TwoNames(lost()));
    assert!(text.contains("may be there twice"), "{text}");
    let text = not_done("web-01", "renamed", &WriteError::NotFound);
    assert!(
        text.starts_with("\u{2068}web-01\u{2069} was not renamed."),
        "{text}"
    );
}

/// A folder whose settings another program holds is not renamed over them, and the message does not
/// speak of a mistake in the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_that_cannot_be_read_now_is_not_renamed() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let folder = Source::open(&root)
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap()
        .path;
    let file = root.join(folder.as_str()).join("folder.toml");
    let before = std::fs::read(&file).unwrap();
    let denied = unreadable(&file);
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.folders.len() == 1).await;
    harness.client().send(
        0,
        Request::Rename(RenameRequest {
            source: 0,
            path: folder.clone(),
            name: Name::new("Frontend").unwrap(),
            old_name: shown.folders[0].name.clone(),
            target: RenameTarget::Folder {
                folder: None,
                revision: None,
            },
        }),
    );
    let Outcome::Failed { message } = harness.outcome().await else {
        panic!("not renamed");
    };
    assert!(message.contains("cannot be read now"), "{message}");
    harness.shutdown().await;
    drop(denied);
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

/// What a changing list shows and sends, with the sources' numbers.
struct Listing {
    library: Library,
    events: mpsc::UnboundedReceiver<Event>,
    _state: tempfile::TempDir,
}

impl Listing {
    fn new() -> Self {
        let state = tempfile::tempdir().unwrap();
        let (sender, events) = mpsc::unbounded_channel();
        let sink: Sink = Arc::new(move |event| sender.send(event).is_ok());
        let runtime = tokio::runtime::Handle::current();
        let kept = Kept::new(state.path().to_owned());
        Self {
            library: Library::start(&runtime, Vec::new(), Some(kept), sink),
            events,
            _state: state,
        }
    }

    /// Sets the list, and returns what the tree is told to show.
    fn set(&mut self, sources: &[&SourceConfig], whole: bool) -> Vec<(usize, String)> {
        let mut shown = Vec::new();
        let sources = sources.iter().map(|&source| source.clone()).collect();
        self.library.set_sources(sources, whole, |sections| {
            shown = sections.into_iter().map(|s| (s.source, s.name)).collect();
        });
        shown
    }

    /// Waits until source `number` shows `wanted`.
    async fn shows(
        &mut self,
        number: usize,
        wanted: impl Fn(&SourceSnapshot) -> bool,
    ) -> SourceSnapshot {
        let shown = async {
            loop {
                if let Event::Snapshot { source, snapshot } = self.events.recv().await.unwrap()
                    && source == number
                    && wanted(&snapshot)
                {
                    return snapshot;
                }
            }
        };
        tokio::time::timeout(WAIT, shown).await.unwrap()
    }

    async fn outcome(&mut self) -> (usize, Outcome) {
        let outcome = async {
            loop {
                if let Event::Outcome { source, outcome } = self.events.recv().await.unwrap() {
                    return (source, outcome);
                }
            }
        };
        tokio::time::timeout(WAIT, outcome).await.unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_that_changes_begins_and_ends_only_what_is_different() {
    let dir = tempfile::tempdir().unwrap();
    let roots = ["mine", "team", "other"].map(|name| dir.path().join(name));
    for root in &roots {
        std::fs::create_dir(root).unwrap();
    }
    let [mine, team] = [0, 1].map(|n| source(["Mine", "Team"][n], &roots[n]));
    add_connection(&mine.root, "", "nas");
    let mut list = Listing::new();
    assert!(list.library.is_empty());
    assert_eq!(list.set(&[&mine], true), [(0, "Mine".to_owned())]);
    list.shows(0, |s| names(s) == ["nas"]).await;

    // One more, before it; the other goes on with its number.
    let shown = list.set(&[&team, &mine], true);
    assert_eq!(shown, [(1, "Team".to_owned()), (0, "Mine".to_owned())]);
    list.shows(1, |s| s.availability == Availability::Writable)
        .await;

    let renamed = SourceConfig {
        name: "My own".to_owned(),
        ..mine.clone()
    };
    let shown = list.set(&[&team, &renamed], true);
    assert_eq!(shown, [(1, "Team".to_owned()), (0, "My own".to_owned())]);
    list.shows(0, |s| s.name == "My own" && names(s) == ["nas"])
        .await;

    // Moved: another folder is never shown under the old number, whose Undos are of the old folder.
    let moved = SourceConfig {
        root: roots[2].clone(),
        ..team.clone()
    };
    add_connection(&moved.root, "", "db");
    let shown = list.set(&[&moved], true);
    assert_eq!(shown, [(2, "Team".to_owned())]);
    list.shows(2, |s| names(s) == ["db"]).await;
    let client = list.library.client();
    assert!(!client.send(0, Request::Refresh) && !client.send(1, Request::Refresh));
    assert!(client.send(2, Request::Refresh));
    assert!(list.library.shutdown(WAIT).await);
}

/// A part of the settings cannot be read, as while somebody writes them by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_missing_from_a_list_that_is_not_whole_stays() {
    let dir = tempfile::tempdir().unwrap();
    let roots = ["mine", "team", "other"].map(|name| dir.path().join(name));
    let [mine, team] = [0, 1].map(|n| source(["Mine", "Team"][n], &roots[n]));
    let mut list = Listing::new();
    list.set(&[&mine, &team], true);
    let shown = list.set(&[&team], false);
    assert_eq!(shown, [(1, "Team".to_owned()), (0, "Mine".to_owned())]);
    // But one that is known to be elsewhere now is not shown twice.
    let moved = SourceConfig {
        root: roots[2].clone(),
        ..team.clone()
    };
    let shown = list.set(&[&moved], false);
    assert_eq!(shown, [(2, "Team".to_owned()), (0, "Mine".to_owned())]);
    assert!(list.set(&[], true).is_empty());
    assert!(list.library.is_empty());
    assert!(list.library.shutdown(WAIT).await);
}

/// It could not be entered in the settings at the first start, and was entered later with another id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_folder_is_the_same_source() {
    let dir = tempfile::tempdir().unwrap();
    let mine = source("Mine", dir.path());
    let entered = source("Mine", dir.path());
    assert_ne!(mine.id, entered.id);
    let mut list = Listing::new();
    list.set(&[&mine], true);
    assert_eq!(list.set(&[&entered], true), [(0, "Mine".to_owned())]);
    assert!(list.library.shutdown(WAIT).await);
}

/// What was asked for before is done, and nothing of it is left behind in the folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_that_is_taken_out_ends_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let path = add_connection(dir.path(), "", "web");
    add_connection(dir.path(), "", "db");
    let mine = source("Mine", dir.path());
    let mut list = Listing::new();
    list.set(&[&mine], true);
    let shown = list.shows(0, |s| names(s) == ["db", "web"]).await;
    let of = |name: &str| delete_of(shown.connections.iter().find(|c| c.name == name).unwrap());
    let client = list.library.client();
    assert!(client.send(0, Request::Delete(of("web"))));
    let (_, deleted) = list.outcome().await;
    let Outcome::Deleted { ticket, .. } = deleted else {
        panic!("{deleted:?}");
    };
    // Both are asked for, and then it is taken out at once.
    assert!(client.send(0, Request::Undo(ticket.number)));
    assert!(client.send(0, Request::Delete(of("db"))));
    list.set(&[], true);

    // It comes back before anything was waited for: the new one begins when the old one has ended.
    assert_eq!(list.set(&[&mine], true), [(1, "Mine".to_owned())]);
    let (source, restored) = list.outcome().await;
    assert_eq!((source, restored), (0, Outcome::Restored { ticket, path }));
    assert!(matches!(list.outcome().await, (0, Outcome::Deleted { .. })));
    list.shows(1, |s| s.availability == Availability::Writable)
        .await;
    assert!(list.library.shutdown(WAIT).await);
    assert_eq!(hidden_entries(dir.path()), Vec::<String>::new());
    let left = Source::open(dir.path().to_path_buf());
    let left = SourceSnapshot::of("Mine".to_owned(), &left);
    assert_eq!(names(&left), ["web"]);
}
