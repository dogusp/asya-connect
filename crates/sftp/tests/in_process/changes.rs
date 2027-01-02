//! Folders made, things renamed, removed and changed.

use asya_connect_sftp::wire::status;
use asya_connect_sftp::{FileError, Renamed};

use crate::fake::{
    Act, CLOSE, Disk, EXTENDED, FSETSTAT, LSETSTAT, LSTAT, Manner, NOW, Node, RENAME, SETSTAT,
    Seen, Session, connect, file,
};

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
    assert_eq!(files.set(b"/srv/a", false, None, None).await, Ok(()));
    assert_eq!(session.disk().count(SETSTAT), 0);
    assert_eq!(
        files.set(b"/srv/a", false, Some(0o100_640), None).await,
        Ok(())
    );
    assert_eq!(files.set(b"/srv/a", false, None, Some(77)).await, Ok(()));
    let expected = Node::File {
        data: b"a".to_vec(),
        mode: 0o640,
        modified: 77,
    };
    assert_eq!(session.disk().nodes.get(&b"/srv/a"[..]), Some(&expected));
}

#[tokio::test(start_paused = true)]
async fn what_a_link_leads_to_is_changed_only_when_told() {
    let session = connect(
        Disk::new([
            ("/home/deploy/key", file(b"private")),
            ("/srv/a", Node::Link(b"/home/deploy/key".to_vec())),
            ("/srv/d", Node::Folder { mode: 0o700 }),
        ]),
        Manner::default(),
    )
    .await;
    let files = &session.files;
    let put_there = files.set(b"/srv/a", false, Some(0o666), None).await;
    assert_eq!(put_there, Err(FileError::Changed));
    let gone = files.set(b"/srv/none", false, Some(0o666), None).await;
    assert_eq!(gone, Err(FileError::NotFound));
    assert_eq!(session.disk().count(SETSTAT), 0);
    assert_eq!(session.disk().mode("/home/deploy/key"), 0o644);
    // Anything else is changed, and so is the link's file when it was the link that was chosen.
    assert_eq!(files.set(b"/srv/d", false, Some(0o750), None).await, Ok(()));
    assert_eq!(session.disk().mode("/srv/d"), 0o750);
    assert_eq!(files.set(b"/srv/a", true, Some(0o600), None).await, Ok(()));
    assert_eq!(session.disk().mode("/home/deploy/key"), 0o600);
}

#[tokio::test(start_paused = true)]
async fn a_server_that_follows_no_link_is_told_not_to() {
    let session = connect(Disk::new([("/srv/a", file(b"a"))]), Manner::default()).await;
    let changed = session.files.set(b"/srv/a", false, Some(0o600), Some(77));
    assert_eq!(changed.await, Ok(()));
    {
        let disk = session.disk();
        assert_eq!((disk.asked(LSETSTAT), disk.count(SETSTAT)), (1, 0));
        assert_eq!((disk.mode("/srv/a"), disk.modified("/srv/a")), (0o600, 77));
    }
    // One that cannot, is asked as before.
    let session = connect(Disk::new([("/srv/a", file(b"a"))]), Manner::plain()).await;
    let changed = session.files.set(b"/srv/a", false, Some(0o600), Some(77));
    assert_eq!(changed.await, Ok(()));
    let disk = session.disk();
    assert_eq!((disk.asked(LSETSTAT), disk.count(SETSTAT)), (0, 1));
    assert_eq!((disk.mode("/srv/a"), disk.modified("/srv/a")), (0o600, 77));
}

#[tokio::test(start_paused = true)]
async fn a_link_that_comes_after_the_look_is_not_followed() {
    for (mode, modified, expected) in [
        (Some(0o666), None, Err(FileError::Changed)),
        (Some(0o666), Some(77), Err(FileError::Changed)),
        // That is the link's own time then.
        (None, Some(77), Ok(())),
    ] {
        let session = connect(
            Disk::new([
                ("/home/deploy/key", file(b"private")),
                ("/srv/a", file(b"a")),
            ]),
            Manner::with_fault(|seen, disk| {
                if seen.name == LSETSTAT.as_bytes() {
                    let link = Node::Link(b"/home/deploy/key".to_vec());
                    disk.nodes.insert(b"/srv/a".to_vec(), link);
                }
                Act::AsItShould
            }),
        )
        .await;
        let changed = session.files.set(b"/srv/a", false, mode, modified).await;
        assert_eq!(changed, expected);
        let disk = session.disk();
        assert_eq!(disk.count(SETSTAT), 0);
        let key = disk.nodes.get(&b"/home/deploy/key"[..]);
        assert_eq!(key, Some(&file(b"private")));
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_only_says_it_follows_no_link_is_asked_as_before() {
    // glibc before 2.32 fails with `ENOTSUP`, which OpenSSH calls a failure.
    for (code, again) in [
        (status::FAILURE, true),
        (status::OP_UNSUPPORTED, true),
        (status::PERMISSION_DENIED, false),
        (status::NO_SUCH_FILE, false),
    ] {
        let session = connect(
            Disk::new([("/srv/a", file(b"a"))]),
            Manner::with_fault(move |seen, _| {
                if seen.name == LSETSTAT.as_bytes() {
                    Act::Refuse(code)
                } else {
                    Act::AsItShould
                }
            }),
        )
        .await;
        let changed = session.files.set(b"/srv/a", false, Some(0o600), None).await;
        assert_eq!(changed.is_ok(), again, "{code}");
        let disk = session.disk();
        assert_eq!(disk.count(SETSTAT), usize::from(again), "{code}");
        // Looked at before each.
        assert_eq!(disk.count(LSTAT), 1 + usize::from(again), "{code}");
        let mode = if again { 0o600 } else { 0o644 };
        assert_eq!(disk.mode("/srv/a"), mode, "{code}");
    }
}

/// What has the rights and the time an upload is to end with, or not.
async fn completed(manner: Manner) -> (Session, [bool; 2]) {
    let session = connect(Disk::new([("/home/deploy/key", file(b"private"))]), manner).await;
    let mut upload = session.files.put(b"/srv/a", None).await.unwrap();
    upload.write(b"7 bytes").await.unwrap();
    let finished = upload.finish(Some(0o640), Some(77)).await.unwrap();
    assert_eq!(finished.length, 7);
    session.is_clean().await;
    let refused = [finished.mode_refused, finished.modified_refused];
    (session, refused)
}

#[tokio::test(start_paused = true)]
async fn what_an_open_file_does_not_take_goes_by_its_path() {
    for code in [
        status::OP_UNSUPPORTED,
        status::FAILURE,
        status::PERMISSION_DENIED,
    ] {
        for extensions in [true, false] {
            let mut manner = Manner::with_fault(move |seen, _| match seen.kind {
                FSETSTAT => Act::Refuse(code),
                _ => Act::AsItShould,
            });
            if !extensions {
                manner.extensions.clear();
            }
            let (session, refused) = completed(manner).await;
            assert_eq!(refused, [false; 2], "{code}");
            let disk = session.disk();
            assert_eq!((disk.mode("/srv/a"), disk.modified("/srv/a")), (0o640, 77));
            // Only when it was closed: closing it can still change its time.
            let at = |found: &dyn Fn(&Seen) -> bool| disk.seen.iter().position(found).unwrap();
            let closed = at(&|seen| seen.kind == CLOSE);
            let changed = at(&|seen| seen.kind == SETSTAT || seen.name == LSETSTAT.as_bytes());
            assert!(closed < changed);
            let ways = (disk.asked(LSETSTAT), disk.count(SETSTAT));
            assert_eq!(ways, if extensions { (2, 0) } else { (0, 2) });
        }
    }
}

#[tokio::test(start_paused = true)]
async fn only_what_was_refused_goes_by_the_path() {
    // The second is the time.
    let mut sets = 0;
    let (session, refused) = completed(Manner {
        fault: Box::new(move |seen, _| {
            sets += usize::from(seen.kind == FSETSTAT);
            if seen.kind == FSETSTAT && sets == 2 {
                Act::Refuse(status::OP_UNSUPPORTED)
            } else {
                Act::AsItShould
            }
        }),
        ..Manner::default()
    })
    .await;
    assert_eq!(refused, [false; 2]);
    let disk = session.disk();
    assert_eq!((disk.mode("/srv/a"), disk.modified("/srv/a")), (0o640, 77));
    assert_eq!(disk.asked(LSETSTAT), 1);
}

#[tokio::test(start_paused = true)]
async fn another_file_at_the_path_gets_nothing() {
    let others = [
        Some(Node::Link(b"/home/deploy/key".to_vec())),
        // Of another length.
        Some(file(b"8 bytes.")),
        Some(Node::Folder { mode: 0o700 }),
        None,
    ];
    for other in others {
        let put_there = other.clone();
        let (session, refused) = completed(Manner::with_fault(move |seen, disk| {
            match (seen.kind, &put_there) {
                (FSETSTAT, _) => return Act::Refuse(status::OP_UNSUPPORTED),
                (CLOSE, Some(other)) => {
                    disk.nodes.insert(b"/srv/a".to_vec(), other.clone());
                }
                (CLOSE, None) => {
                    disk.nodes.remove(&b"/srv/a"[..]);
                }
                _ => {}
            }
            Act::AsItShould
        }))
        .await;
        assert_eq!(refused, [true; 2], "{other:?}");
        let disk = session.disk();
        assert_eq!((disk.asked(LSETSTAT), disk.count(SETSTAT)), (0, 0));
        assert_eq!(disk.nodes.get(&b"/srv/a"[..]), other.as_ref());
        let key = disk.nodes.get(&b"/home/deploy/key"[..]);
        assert_eq!(key, Some(&file(b"private")));
    }
}

#[tokio::test(start_paused = true)]
async fn what_is_refused_in_both_ways_is_told() {
    let (session, refused) = completed(Manner::with_fault(|seen, _| {
        if matches!(seen.kind, FSETSTAT | SETSTAT) || seen.name == LSETSTAT.as_bytes() {
            Act::Refuse(status::PERMISSION_DENIED)
        } else {
            Act::AsItShould
        }
    }))
    .await;
    assert_eq!(refused, [true; 2]);
    let disk = session.disk();
    assert_eq!((disk.mode("/srv/a"), disk.modified("/srv/a")), (0o600, NOW));
}

#[tokio::test(start_paused = true)]
async fn a_replacement_moves_links_and_never_what_they_lead_to() {
    let session = connect(
        Disk::new([
            ("/home/deploy/key", file(b"private")),
            ("/srv/new", file(b"new")),
            ("/srv/a", Node::Link(b"/home/deploy/key".to_vec())),
        ]),
        Manner::plain(),
    )
    .await;
    let replaced = session.files.rename(b"/srv/new", b"/srv/a", true).await;
    assert_eq!(replaced, Ok(NOTHING_LEFT));
    let disk = session.disk();
    assert_eq!(disk.data("/srv/a"), b"new");
    assert_eq!(disk.data("/home/deploy/key"), b"private");
    assert!(!disk.has("/srv/.a.0.old"));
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
        assert_eq!(files.set(path, false, Some(0), None).await.err(), bad);
        assert_eq!(files.get(path, 0, None).await.err(), bad);
        assert_eq!(files.put(path, None).await.err(), bad);
    }
    assert!(session.disk().seen.is_empty());
}
