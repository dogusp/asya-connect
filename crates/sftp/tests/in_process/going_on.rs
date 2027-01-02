//! Uploads that go on with what an earlier one left, in a folder where somebody else may write too.

use asya_connect_sftp::wire::status;
use asya_connect_sftp::{FileError, Partial};

use crate::fake::{
    Act, Disk, EXTENDED, FSETSTAT, FSTAT, LSTAT, Manner, NOW, Node, OPEN, STAT, WRITE, connect,
    says_file,
};
use crate::transfers::{content, write_all};

const PART: &str = "/srv/.a.0123abcd.part";
/// A file of the user's that somebody else would like to see written over.
const OWN: &str = "/home/deploy/.bashrc";
/// When the partial file was last changed, as far as is known.
const THEN: u32 = 1_700_000_000;

/// What an upload left that sent 60,000 bytes, of which 20,000 arrived.
fn left() -> Partial {
    Partial {
        offset: 20_000,
        sent: 60_000,
        owner: Some((1000, 100)),
        modified: Some(THEN),
    }
}

fn changed_at(length: usize, modified: u32) -> Node {
    Node::File {
        data: content(length),
        mode: 0o600,
        modified,
    }
}

fn link_to_own() -> Node {
    Node::Link(OWN.as_bytes().to_vec())
}

#[tokio::test(start_paused = true)]
async fn an_interrupted_upload_gives_what_the_next_one_wants() {
    let data = content(100_000);
    let mut writes = 0;
    let session = connect(
        Disk::new([]),
        Manner {
            fault: Box::new(move |seen, _| {
                writes += usize::from(seen.kind == WRITE);
                if seen.kind == WRITE && writes == 2 {
                    Act::Refuse(status::FAILURE)
                } else {
                    Act::AsItShould
                }
            }),
            ..Manner::plain()
        },
    )
    .await;
    let mut upload = session.files.put(PART.as_bytes(), None).await.unwrap();
    assert_eq!(upload.partial(), None);
    let mut written = write_all(&mut upload, &data).await;
    if written.is_ok() {
        written = upload.finish(None, None).await.map(|_| ());
    }
    assert!(matches!(written, Err(FileError::Server { code: 4, .. })));
    let partial = upload.partial().unwrap();
    let expected = Partial {
        offset: 32_768,
        sent: upload.position(),
        owner: Some((1000, 100)),
        modified: Some(NOW),
    };
    assert_eq!(partial, expected);
    session.is_clean().await;

    let again = session.files.put(PART.as_bytes(), Some(partial)).await;
    let mut upload = again.unwrap();
    upload.write(&data[32_768..]).await.unwrap();
    // It can be interrupted again, and what it found counts too.
    let partial = upload.partial().unwrap();
    assert!(partial.offset >= 32_768 && partial.sent == 100_000);
    let _ = upload.finish(Some(0o644), None).await.unwrap();
    // What is complete is not gone on with.
    assert_eq!(upload.partial(), None);
    assert!(session.disk().data(PART) == data);
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn an_upload_that_was_lost_after_it_got_its_time_goes_on() {
    let data = content(50_000);
    let mut flushes = 0;
    let session = connect(
        Disk::new([]),
        Manner {
            fault: Box::new(move |seen, _| {
                let flush = seen.kind == EXTENDED && seen.name == b"fsync@openssh.com";
                flushes += usize::from(flush);
                if flush && flushes == 1 {
                    Act::Refuse(status::FAILURE)
                } else {
                    Act::AsItShould
                }
            }),
            ..Manner::default()
        },
    )
    .await;
    let mut upload = session.files.put(PART.as_bytes(), None).await.unwrap();
    upload.write(&data).await.unwrap();
    assert!(upload.finish(Some(0o644), Some(THEN)).await.is_err());
    session.is_clean().await;
    // It is older now than it was when it was made.
    assert_eq!(session.disk().modified(PART), THEN);
    let partial = upload.partial().unwrap();
    assert_eq!((partial.offset, partial.modified), (50_000, Some(THEN)));
    let again = session.files.put(PART.as_bytes(), Some(partial)).await;
    let finished = again.unwrap().finish(Some(0o644), Some(THEN)).await;
    assert_eq!(finished.unwrap().length, 50_000);
    assert!(session.disk().data(PART) == data);
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn a_link_in_the_place_of_a_partial_file_is_not_followed() {
    // The file it leads to is what the partial one should be, in everything.
    let session = connect(
        Disk::new([(OWN, changed_at(40_000, THEN)), (PART, link_to_own())]),
        Manner::default(),
    )
    .await;
    let through = session.files.put(PART.as_bytes(), Some(left())).await;
    assert_eq!(through.err(), Some(FileError::Changed));
    session.is_clean().await;
    let disk = session.disk();
    assert_eq!((disk.count(OPEN), disk.count(STAT)), (0, 0));
    assert!(disk.data(OWN) == content(40_000));
}

#[tokio::test(start_paused = true)]
async fn a_link_that_comes_after_the_look_gets_nothing() {
    for own in [
        changed_at(300, THEN),
        changed_at(40_001, THEN),
        changed_at(40_000, THEN - 1),
        changed_at(40_000, THEN + 1),
    ] {
        let session = connect(
            Disk::new([(OWN, own.clone()), (PART, changed_at(40_000, THEN))]),
            Manner::with_fault(|seen, disk| {
                if seen.kind == OPEN {
                    disk.nodes.insert(PART.into(), link_to_own());
                }
                Act::AsItShould
            }),
        )
        .await;
        let through = session.files.put(PART.as_bytes(), Some(left())).await;
        assert_eq!(through.err(), Some(FileError::Changed));
        session.is_clean().await;
        let disk = session.disk();
        // It was opened, and that was all.
        assert_eq!(disk.count(OPEN), 1);
        assert_eq!((disk.count(WRITE), disk.count(FSETSTAT)), (0, 0));
        assert_eq!(disk.nodes.get(OWN.as_bytes()), Some(&own));
    }
}

#[tokio::test(start_paused = true)]
async fn what_is_not_the_partial_file_is_not_even_opened() {
    let others = [
        // It lost something, or has more than was ever sent.
        Some(changed_at(19_999, THEN)),
        Some(changed_at(60_001, THEN)),
        // It was there before the upload began.
        Some(changed_at(40_000, THEN - 1)),
        Some(Node::Folder { mode: 0o700 }),
        // The fake server stops the test when it is opened.
        Some(Node::Pipe),
        None,
    ];
    for other in others {
        let mut disk = Disk::new([]);
        if let Some(other) = &other {
            disk.nodes.insert(PART.into(), other.clone());
        }
        let session = connect(disk, Manner::default()).await;
        let refused = session.files.put(PART.as_bytes(), Some(left())).await;
        assert_eq!(refused.err(), Some(FileError::Changed), "{other:?}");
        let disk = session.disk();
        assert_eq!(disk.count(OPEN), 0);
        assert_eq!(disk.nodes.get(PART.as_bytes()), other.as_ref());
    }
    // What came after the last answer is no difference.
    for (length, modified) in [(20_000, THEN), (60_000, THEN + 500)] {
        let disk = Disk::new([(PART, changed_at(length, modified))]);
        let session = connect(disk, Manner::default()).await;
        let upload = session.files.put(PART.as_bytes(), Some(left())).await;
        assert_eq!(upload.unwrap().position(), 20_000);
        session.is_clean().await;
    }
}

#[tokio::test(start_paused = true)]
async fn another_owner_is_another_file() {
    for kind in [LSTAT, FSTAT] {
        let session = connect(
            Disk::new([(PART, changed_at(40_000, THEN))]),
            Manner::with_fault(move |seen, _| {
                if seen.kind == kind {
                    Act::Say(says_file(seen.id, 40_000, 1001, THEN))
                } else {
                    Act::AsItShould
                }
            }),
        )
        .await;
        let refused = session.files.put(PART.as_bytes(), Some(left())).await;
        assert_eq!(refused.err(), Some(FileError::Changed), "{kind}");
        session.is_clean().await;
        assert_eq!(session.disk().count(WRITE), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_cannot_say_what_a_file_is_goes_on_with_none() {
    for kind in [LSTAT, FSTAT] {
        let session = connect(
            Disk::new([(PART, changed_at(40_000, THEN))]),
            Manner::with_fault(move |seen, _| {
                if seen.kind == kind {
                    Act::Refuse(status::OP_UNSUPPORTED)
                } else {
                    Act::AsItShould
                }
            }),
        )
        .await;
        let refused = session.files.put(PART.as_bytes(), Some(left())).await;
        assert_eq!(refused.err(), Some(FileError::Changed), "{kind}");
        // The path is never asked in its place: that would follow a link.
        assert_eq!(session.disk().count(STAT), 0);
        session.is_clean().await;
    }

    // A new file arrives all the same; only an interrupted one is begun again.
    let mut writes = 0;
    let session = connect(
        Disk::new([]),
        Manner {
            fault: Box::new(move |seen, _| {
                writes += usize::from(seen.kind == WRITE);
                match seen.kind {
                    FSTAT => Act::Refuse(status::OP_UNSUPPORTED),
                    WRITE if writes == 3 => Act::Refuse(status::FAILURE),
                    _ => Act::AsItShould,
                }
            }),
            ..Manner::plain()
        },
    )
    .await;
    let mut upload = session.files.put(b"/srv/a", None).await.unwrap();
    upload.write(b"abc").await.unwrap();
    let _ = upload.finish(None, None).await.unwrap();
    assert_eq!(session.disk().data("/srv/a"), b"abc");
    let mut upload = session.files.put(PART.as_bytes(), None).await.unwrap();
    let mut written = upload.write(&content(65_536)).await;
    if written.is_ok() {
        written = upload.finish(None, None).await.map(|_| ());
    }
    assert!(written.is_err() && upload.arrived() > 0);
    assert_eq!(upload.partial(), None);
    session.is_clean().await;
}
