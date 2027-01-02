//! Folders made, things renamed, removed and changed.

use asya_connect_sftp::wire::status;
use asya_connect_sftp::{FileError, Renamed};

use crate::fake::{Act, Disk, EXTENDED, Manner, Node, RENAME, SETSTAT, connect, file};

const NOTHING_LEFT: Renamed = Renamed { left_behind: None };

#[tokio::test(start_paused = true)]
async fn a_folder_is_made_once() {
    let session = connect(Disk::new([]), Manner::default()).await;
    let files = &session.files;
    assert_eq!(files.make_folder(b"/srv/new", 0o40_700).await, Ok(()));
    assert_eq!(session.disk().mode("/srv/new"), 0o700);
    let again = files.make_folder(b"/srv/new", 0o755).await;
    assert_eq!(again, Err(FileError::Exists));
}

#[tokio::test(start_paused = true)]
async fn things_are_removed_by_their_kind() {
    let session = connect(
        Disk::new([
            ("/srv/a", file(b"a")),
            ("/srv/d", Node::Folder { mode: 0o755 }),
            ("/srv/d/x", file(b"x")),
        ]),
        Manner::default(),
    )
    .await;
    let files = &session.files;
    assert_eq!(files.remove(b"/srv/a", false).await, Ok(()));
    assert_eq!(
        files.remove(b"/srv/a", false).await,
        Err(FileError::NotFound)
    );
    // It holds something.
    assert!(matches!(
        files.remove(b"/srv/d", true).await,
        Err(FileError::Server { code: 4, .. })
    ));
    assert_eq!(files.remove(b"/srv/d/x", false).await, Ok(()));
    assert_eq!(files.remove(b"/srv/d", true).await, Ok(()));
}

#[tokio::test(start_paused = true)]
async fn only_what_is_given_is_changed() {
    let session = connect(Disk::new([("/srv/a", file(b"a"))]), Manner::default()).await;
    let files = &session.files;
    assert_eq!(files.set(b"/srv/a", None, None).await, Ok(()));
    assert_eq!(session.disk().count(SETSTAT), 0);
    assert_eq!(files.set(b"/srv/a", Some(0o100_640), None).await, Ok(()));
    assert_eq!(files.set(b"/srv/a", None, Some(77)).await, Ok(()));
    let expected = Node::File {
        data: b"a".to_vec(),
        mode: 0o640,
        modified: 77,
    };
    assert_eq!(session.disk().nodes.get(&b"/srv/a"[..]), Some(&expected));
}

fn two_files() -> Disk {
    Disk::new([
        ("/srv/new", file(b"new")),
        ("/srv/a", file(b"old")),
        ("/srv/d", Node::Folder { mode: 0o755 }),
    ])
}

#[tokio::test(start_paused = true)]
async fn renaming_replaces_only_when_told() {
    for manner in [Manner::default(), Manner::plain()] {
        let session = connect(two_files(), manner).await;
        let files = &session.files;
        let taken = files.rename(b"/srv/new", b"/srv/a", false).await;
        assert_eq!(taken, Err(FileError::Exists));
        let gone = files.rename(b"/srv/none", b"/srv/b", false).await;
        assert_eq!(gone, Err(FileError::NotFound));
        assert_eq!(session.disk().data("/srv/a"), b"old");

        let replaced = files.rename(b"/srv/new", b"/srv/a", true).await;
        assert_eq!(replaced, Ok(NOTHING_LEFT));
        assert_eq!(session.disk().data("/srv/a"), b"new");
        // And where there is nothing to replace.
        let moved = files.rename(b"/srv/a", b"/srv/b", true).await;
        assert_eq!(moved, Ok(NOTHING_LEFT));
        let missing = files.rename(b"/srv/none", b"/srv/b", true).await;
        assert_eq!(missing, Err(FileError::NotFound));
        let disk = session.disk();
        assert_eq!(disk.data("/srv/b"), b"new");
        let names: Vec<&[u8]> = disk.nodes.keys().map(|path| &path[..]).collect();
        assert_eq!(
            names,
            [
                &b"/"[..],
                b"/home",
                b"/home/deploy",
                b"/srv",
                b"/srv/b",
                b"/srv/d"
            ]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_folder_is_never_replaced() {
    let session = connect(two_files(), Manner::plain()).await;
    let onto = session.files.rename(b"/srv/new", b"/srv/d", true).await;
    assert_eq!(onto, Err(FileError::Exists));
    assert_eq!(session.disk().count(RENAME), 0);
}

#[tokio::test(start_paused = true)]
async fn one_step_is_used_where_there_is_one() {
    let session = connect(two_files(), Manner::default()).await;
    let replaced = session.files.rename(b"/srv/new", b"/srv/a", true).await;
    assert_eq!(replaced, Ok(NOTHING_LEFT));
    let disk = session.disk();
    let asked = disk.seen.iter().filter(|seen| seen.kind == EXTENDED);
    assert_eq!(asked.count(), 2); // limits, and this
    assert_eq!(disk.count(RENAME), 0);
}

#[tokio::test(start_paused = true)]
async fn a_replacement_that_fails_is_undone() {
    let session = connect(
        two_files(),
        Manner {
            fault: Box::new(|seen, _| {
                if seen.kind == RENAME && seen.path == b"/srv/new" {
                    Act::Refuse(status::PERMISSION_DENIED)
                } else {
                    Act::AsItShould
                }
            }),
            ..Manner::plain()
        },
    )
    .await;
    let refused = session.files.rename(b"/srv/new", b"/srv/a", true).await;
    assert_eq!(refused, Err(FileError::Denied));
    assert_eq!(session.disk().data("/srv/a"), b"old");
    assert_eq!(session.disk().data("/srv/new"), b"new");
    assert!(!session.disk().has("/srv/.a.0.old"));
}

#[tokio::test(start_paused = true)]
async fn what_cannot_be_undone_is_told_with_its_place() {
    let session = connect(
        two_files(),
        Manner {
            fault: Box::new(|seen, _| {
                // The first step works, and none after it.
                if seen.kind == RENAME && seen.path != b"/srv/a" {
                    Act::Refuse(status::PERMISSION_DENIED)
                } else {
                    Act::AsItShould
                }
            }),
            ..Manner::plain()
        },
    )
    .await;
    let lost = session.files.rename(b"/srv/new", b"/srv/a", true).await;
    assert_eq!(
        lost,
        Err(FileError::Displaced {
            at: b"/srv/.a.0.old".to_vec(),
            why: Box::new(FileError::Denied),
        })
    );
    assert_eq!(session.disk().data("/srv/.a.0.old"), b"old");
}

#[tokio::test(start_paused = true)]
async fn a_name_aside_that_is_taken_is_passed_over() {
    let mut disk = two_files();
    disk.nodes
        .insert(b"/srv/.a.0.old".to_vec(), file(b"somebody's"));
    let session = connect(
        disk,
        Manner {
            // The old one cannot be removed in the end.
            fault: Box::new(|seen, _| match seen.kind {
                crate::fake::REMOVE => Act::Refuse(status::PERMISSION_DENIED),
                _ => Act::AsItShould,
            }),
            ..Manner::plain()
        },
    )
    .await;
    let replaced = session.files.rename(b"/srv/new", b"/srv/a", true).await;
    assert_eq!(
        replaced,
        Ok(Renamed {
            left_behind: Some(b"/srv/.a.1.old".to_vec()),
        })
    );
    let disk = session.disk();
    assert_eq!(disk.data("/srv/a"), b"new");
    assert_eq!(disk.data("/srv/.a.0.old"), b"somebody's");
    assert_eq!(disk.data("/srv/.a.1.old"), b"old");
}

#[tokio::test(start_paused = true)]
async fn what_is_no_path_is_never_sent() {
    let session = connect(Disk::new([]), Manner::plain()).await;
    let files = &session.files;
    for path in [&b""[..], b"/srv/a\0b", &[b'a'; 4097]] {
        let bad = Some(FileError::BadPath);
        assert_eq!(files.list(path).await.err(), bad);
        assert_eq!(files.look(path, false).await.err(), bad);
        assert_eq!(files.real_path(path).await.err(), bad);
        assert_eq!(files.make_folder(path, 0).await.err(), bad);
        assert_eq!(files.rename(path, b"/a", false).await.err(), bad);
        assert_eq!(files.rename(b"/a", path, true).await.err(), bad);
        assert_eq!(files.remove(path, false).await.err(), bad);
        assert_eq!(files.set(path, Some(0), None).await.err(), bad);
        assert_eq!(files.get(path, 0, None).await.err(), bad);
        assert_eq!(files.put(path, 0).await.err(), bad);
    }
    assert!(session.disk().seen.is_empty());
}
