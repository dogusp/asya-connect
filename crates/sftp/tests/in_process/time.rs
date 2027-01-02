//! Servers that are slow, and servers that are gone.

use std::time::Duration;

use asya_connect_sftp::{Client, ClientLimits, FileError, SftpError};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::Instant;

use crate::fake::{
    Act, Disk, EXTENDED, LSTAT, Manner, READ, REALPATH, connect, file, status, version,
};
use crate::transfers::{content, get, read_to_end, write_all};

const PATIENCE: Duration = Duration::from_secs(30);

#[tokio::test(start_paused = true)]
async fn a_request_without_an_answer_fails_after_30_seconds_and_the_rest_goes_on() {
    let session = connect(
        Disk::new([]),
        Manner::with_fault(|seen, _| match seen.kind {
            LSTAT => Act::Silence,
            _ => Act::AsItShould,
        }),
    )
    .await;
    let begun = Instant::now();
    let silent = session.files.look(b"/srv", false).await;
    assert_eq!(silent, Err(FileError::Timeout));
    let waited = begun.elapsed();
    assert!(waited >= PATIENCE && waited < PATIENCE * 2, "{waited:?}");
    assert!(session.files.real_path(b".").await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_late_answer_is_no_lie() {
    let mut first = None;
    let session = connect(
        Disk::new([]),
        Manner::with_fault(move |seen, _| match (seen.kind, first) {
            (REALPATH, None) => {
                first = Some(seen.id);
                Act::Silence
            }
            // Both at once: the late one, and this one.
            (LSTAT, Some(late)) => Act::Say([status(late, 2), status(seen.id, 3)].concat()),
            _ => Act::AsItShould,
        }),
    )
    .await;
    let files = &session.files;
    assert_eq!(files.real_path(b".").await, Err(FileError::Timeout));
    assert_eq!(files.look(b"/srv", false).await, Err(FileError::Denied));
    assert!(files.real_path(b".").await.is_ok());
    assert!(!session.end.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_slow_transfer_goes_on_for_as_long_as_answers_come() {
    // 20 seconds for each of 40 requests: the last of a window waits for minutes.
    let data = content(40 * 32 * 1024);
    let slow = || Manner {
        pause: Duration::from_secs(20),
        ..Manner::plain()
    };
    let session = connect(Disk::new([("/srv/a", file(&data))]), slow()).await;
    assert!(get(&session.files, "/srv/a").await.as_ref() == Ok(&data));
    let mut upload = session.files.put(b"/srv/b", None).await.unwrap();
    write_all(&mut upload, &data).await.unwrap();
    let _ = upload.finish(Some(0o644), None).await.unwrap();
    assert!(session.disk().data("/srv/b") == data);
}

#[tokio::test(start_paused = true)]
async fn a_flush_has_five_minutes_and_others_go_on_beside_it() {
    let session = connect(
        Disk::new([]),
        Manner {
            pause: Duration::from_secs(1),
            ..Manner::with_fault(|seen, _| match (seen.kind, &seen.name[..]) {
                (EXTENDED, b"fsync@openssh.com") => Act::Silence,
                _ => Act::AsItShould,
            })
        },
    )
    .await;
    let files = session.files.clone();
    let begun = Instant::now();
    let upload = tokio::spawn(async move {
        let mut upload = files.put(b"/srv/a", None).await?;
        upload.write(b"a").await?;
        upload.finish(None, None).await
    });
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(session.files.look(b"/srv", false).await.is_ok());
    assert_eq!(upload.await.unwrap(), Err(FileError::Timeout));
    assert!(begun.elapsed() >= Duration::from_secs(300));
}

#[tokio::test(start_paused = true)]
async fn a_transfer_ends_when_the_answers_do() {
    let mut reads = 0;
    let session = connect(
        Disk::new([("/srv/a", file(&content(4_000_000)))]),
        Manner {
            fault: Box::new(move |seen, _| {
                reads += usize::from(seen.kind == READ);
                if reads > 20 {
                    Act::Silence
                } else {
                    Act::AsItShould
                }
            }),
            ..Manner::plain()
        },
    )
    .await;
    let mut download = session.files.get(b"/srv/a", 0, None).await.unwrap();
    assert_eq!(read_to_end(&mut download).await, Err(FileError::Timeout));
    assert_eq!(download.position(), 20 * 32 * 1024);
}

#[tokio::test(start_paused = true)]
async fn a_server_that_takes_nothing_is_given_up() {
    // It says what it is and never reads again. The pipe holds 1 KiB.
    let (ours, mut theirs) = duplex(1024);
    theirs.write_all(&version(&Manner::plain())).await.unwrap();
    let (client, _) = Client::start(ours, ClientLimits::default()).await.unwrap();
    let (files, requests) = client.files();
    let run = tokio::spawn(client.run(requests));
    let begun = Instant::now();
    let path = [b'a'; 2000];
    assert_eq!(files.real_path(&path).await, Err(FileError::Ended));
    assert_eq!(run.await.unwrap(), SftpError::NoAnswer);
    assert!(begun.elapsed() >= PATIENCE && begun.elapsed() < PATIENCE * 2);
    drop(theirs);
}

#[tokio::test(start_paused = true)]
async fn requests_that_are_never_answered_do_not_pile_up() {
    let (ours, mut theirs) = duplex(64 * 1024);
    theirs.write_all(&version(&Manner::plain())).await.unwrap();
    let (client, _) = Client::start(ours, ClientLimits::default()).await.unwrap();
    let (files, requests) = client.files();
    let run = tokio::spawn(client.run(requests));
    // It reads everything and says nothing.
    let reads = tokio::spawn(async move {
        let mut total = 0;
        let mut buffer = [0; 4096];
        while let Ok(count @ 1..) = theirs.read(&mut buffer).await {
            total += count;
        }
        total
    });
    let mut asked = Vec::new();
    for _ in 0..1000 {
        let files = files.clone();
        asked.push(tokio::spawn(async move { files.real_path(b".").await }));
    }
    assert_eq!(run.await.unwrap(), SftpError::NoAnswer);
    for asked in asked {
        let answer = asked.await.unwrap();
        assert!(matches!(answer, Err(FileError::Timeout | FileError::Ended)));
    }
    // 14 bytes each, and never more than 256 without an answer; the first packet has 9.
    let total = reads.await.unwrap();
    assert!(total <= 9 + 256 * 14, "{total}");
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_server_is_told_to_all() {
    let session = connect(
        Disk::new([]),
        Manner::with_fault(|seen, _| match seen.kind {
            LSTAT => Act::LastOne,
            _ => Act::AsItShould,
        }),
    )
    .await;
    assert!(session.files.look(b"/srv", false).await.is_ok());
    assert_eq!(session.files.real_path(b".").await, Err(FileError::Ended));
    assert_eq!(session.end.await.unwrap(), SftpError::Ended);
}
