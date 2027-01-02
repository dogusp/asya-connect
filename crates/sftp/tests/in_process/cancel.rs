//! Everything can be dropped at any moment, and no handle stays open for it.

use std::time::Duration;

use asya_connect_sftp::SftpError;
use tokio::time::timeout;

use crate::fake::{CLOSE, Disk, Manner, OPEN, Order, READ, WRITE, connect, file};
use crate::transfers::{content, get};

/// A server that takes a second for each thing.
fn slow() -> Manner {
    Manner {
        pause: Duration::from_secs(1),
        ..Manner::plain()
    }
}

#[tokio::test(start_paused = true)]
async fn a_dropped_download_is_closed_and_asks_for_nothing_more() {
    let session = connect(
        Disk::new([
            ("/srv/a", file(&content(5_000_000))),
            ("/srv/b", file(b"b")),
        ]),
        Manner {
            order: Order::Shuffled(2),
            ..Manner::plain()
        },
    )
    .await;
    let mut download = session.files.get(b"/srv/a", 0, None).await.unwrap();
    for _ in 0..30 {
        download.next().await.unwrap();
    }
    drop(download);
    session.is_clean().await;
    let asked = session.disk().count(READ);
    assert_eq!(get(&session.files, "/srv/b").await, Ok(b"b".to_vec()));
    assert_eq!(session.disk().count(READ), asked + 1);
}

#[tokio::test(start_paused = true)]
async fn nothing_is_lost_when_waiting_is_given_up() {
    let data = content(400_000);
    let session = connect(Disk::new([("/srv/a", file(&data))]), slow()).await;
    let mut download = session.files.get(b"/srv/a", 0, None).await.unwrap();
    let mut all = Vec::new();
    let mut given_up = 0;
    loop {
        // Shorter than an answer takes.
        match timeout(Duration::from_millis(300), download.next()).await {
            Ok(Ok(Some(piece))) => all.extend(piece),
            Ok(Ok(None)) => break,
            Ok(Err(error)) => panic!("{error}"),
            Err(_) => given_up += 1,
        }
    }
    assert!(all == data && given_up > 5);

    let mut listing = session.files.list(b"/srv").await.unwrap();
    let page = loop {
        if let Ok(page) = timeout(Duration::from_millis(300), listing.next(10)).await {
            break page.unwrap();
        }
    };
    assert_eq!(page.entries.len(), 1);
    session.settle().await;
}

#[tokio::test(start_paused = true)]
async fn a_dropped_upload_writes_into_no_other_file() {
    // OpenSSH's server gives the number of a closed handle to the next file.
    let session = connect(Disk::new([]), slow()).await;
    let mut upload = session.files.put(b"/srv/a", None).await.unwrap();
    let data = vec![1; 3_000_000];
    let write = upload.write(&data);
    assert!(timeout(Duration::from_millis(1500), write).await.is_err());
    drop(upload);
    let mut other = session.files.put(b"/srv/b", None).await.unwrap();
    other.write(b"mine").await.unwrap();
    let _ = other.finish(None, None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    session.is_clean().await;
    let disk = session.disk();
    assert_eq!(disk.data("/srv/b"), b"mine");
    // What was not sent when it was dropped never was.
    assert!(disk.count(WRITE) < 20);
    assert!(disk.data("/srv/a").len() < 3_000_000);
}

#[tokio::test(start_paused = true)]
async fn a_handle_that_comes_too_late_is_closed() {
    let session = connect(Disk::new([("/srv/a", file(b"a"))]), slow()).await;
    // The first answer comes after one second, the one with the handle after two.
    let get = session.files.get(b"/srv/a", 0, None);
    assert!(timeout(Duration::from_millis(1500), get).await.is_err());
    let list = session.files.list(b"/srv");
    assert!(timeout(Duration::from_millis(10), list).await.is_err());
    tokio::time::sleep(Duration::from_secs(60)).await;
    session.is_clean().await;
    let disk = session.disk();
    assert_eq!((disk.count(OPEN), disk.count(CLOSE)), (1, 2));
}

#[tokio::test(start_paused = true)]
async fn a_replacement_in_steps_is_finished_by_itself() {
    let session = connect(
        Disk::new([("/srv/new", file(b"new")), ("/srv/a", file(b"old"))]),
        slow(),
    )
    .await;
    // In the middle: the old one is aside, and nothing is in its place.
    let rename = session.files.rename(b"/srv/new", b"/srv/a", true);
    assert!(timeout(Duration::from_millis(2500), rename).await.is_err());
    assert!(!session.disk().has("/srv/a"));
    tokio::time::sleep(Duration::from_secs(60)).await;
    let disk = session.disk();
    assert_eq!(disk.data("/srv/a"), b"new");
    assert!(!disk.has("/srv/new") && !disk.has("/srv/.a.0.old"));
}

#[tokio::test(start_paused = true)]
async fn the_client_ends_when_nobody_needs_it() {
    let session = connect(Disk::new([("/srv/a", file(b"a"))]), Manner::default()).await;
    let download = session.files.get(b"/srv/a", 0, None).await.unwrap();
    let crate::fake::Session { files, end, .. } = session;
    drop(files);
    tokio::time::sleep(Duration::from_secs(1)).await;
    // A download needs it too.
    assert!(!end.is_finished());
    drop(download);
    assert_eq!(end.await.unwrap(), SftpError::Unneeded);
}
