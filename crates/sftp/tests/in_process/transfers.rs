//! Downloads and uploads against a server that keeps the protocol.

use std::time::Duration;

use asya_connect_sftp::wire::status;
use asya_connect_sftp::{Download, FileError, Files, Finished, Mark, Partial, Upload};

use crate::fake::{
    ATTRS, Act, CLOSE, DATA, Disk, EXTENDED, FSETSTAT, FSTAT, LSETSTAT, Manner, Node, OPEN, Order,
    READ, SETSTAT, STAT, WRITE, connect, file, frame, string,
};

/// Bytes that differ from place to place, so that none can stand for another.
pub fn content(length: usize) -> Vec<u8> {
    (0..length)
        .map(|place| (place.wrapping_mul(2_654_435_761) >> 7) as u8)
        .collect()
}

pub async fn read_to_end(download: &mut Download) -> Result<Vec<u8>, FileError> {
    let mut all = Vec::new();
    while let Some(data) = download.next().await? {
        assert!(!data.is_empty());
        all.extend(data);
    }
    Ok(all)
}

pub async fn get(files: &Files, path: &str) -> Result<Vec<u8>, FileError> {
    read_to_end(&mut files.get(path.as_bytes(), 0, None).await?).await
}

pub async fn write_all(upload: &mut Upload, data: &[u8]) -> Result<(), FileError> {
    for piece in data.chunks(upload.piece()) {
        upload.write(piece).await?;
    }
    Ok(())
}

fn shuffled(seed: u64) -> Manner {
    Manner {
        order: Order::Shuffled(seed),
        ..Manner::default()
    }
}

#[tokio::test(start_paused = true)]
async fn a_file_arrives_whole_and_in_order() {
    let data = content(3_000_000);
    let session = connect(Disk::new([("/srv/a", file(&data))]), shuffled(1)).await;
    let mut download = session.files.get(b"/srv/a", 0, None).await.unwrap();
    assert_eq!(download.attributes().size, Some(3_000_000));
    assert!(read_to_end(&mut download).await == Ok(data));
    assert_eq!(download.position(), 3_000_000);
    // The end stays the end.
    assert_eq!(download.next().await, Ok(None));
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn a_small_file_is_asked_for_once() {
    let session = connect(Disk::new([("/srv/a", file(b"hello"))]), Manner::default()).await;
    assert_eq!(get(&session.files, "/srv/a").await, Ok(b"hello".to_vec()));
    session.is_clean().await;
    let disk = session.disk();
    let counts = [STAT, OPEN, FSTAT, READ, CLOSE].map(|kind| disk.count(kind));
    assert_eq!(counts, [1; 5]);
}

#[tokio::test(start_paused = true)]
async fn an_empty_file_is_empty() {
    let session = connect(Disk::new([("/srv/a", file(b""))]), Manner::default()).await;
    assert_eq!(get(&session.files, "/srv/a").await, Ok(Vec::new()));
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn no_more_than_64_requests_or_4_mib_are_under_way() {
    let data = content(12 * 1024 * 1024);
    for (manner, most) in [(Manner::plain(), 64), (Manner::default(), 16)] {
        let manner = Manner {
            order: Order::Shuffled(7),
            ..manner
        };
        let session = connect(Disk::new([("/srv/a", file(&data))]), manner).await;
        assert!(get(&session.files, "/srv/a").await.as_ref() == Ok(&data));
        assert_eq!(session.disk().most_waiting, most, "reading");

        session.disk().most_waiting = 0;
        let mut upload = session.files.put(b"/srv/b", None).await.unwrap();
        write_all(&mut upload, &data).await.unwrap();
        let _ = upload.finish(None, None).await.unwrap();
        assert_eq!(session.disk().most_waiting, most, "writing");
        assert!(session.disk().data("/srv/b") == data);
        session.is_clean().await;
    }
}

#[tokio::test(start_paused = true)]
async fn whoever_reads_nothing_holds_the_server_back() {
    let data = content(12 * 1024 * 1024);
    let session = connect(
        Disk::new([("/srv/a", file(&data))]),
        Manner {
            extensions: Vec::new(),
            ..Manner::default()
        },
    )
    .await;
    let mut download = session.files.get(b"/srv/a", 0, None).await.unwrap();
    for _ in 0..100 {
        download.next().await.unwrap().unwrap();
    }
    session.settle().await;
    let asked = session.disk().count(READ);
    assert!(asked <= 100 + 64, "{asked}");
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(session.disk().count(READ), asked);
    // An hour later it goes on.
    let rest = read_to_end(&mut download).await.unwrap();
    assert!(rest == data[100 * 32 * 1024..]);
}

#[tokio::test(start_paused = true)]
async fn a_server_that_gives_less_than_asked_is_asked_for_the_rest() {
    let data = content(700_000);
    let session = connect(
        Disk::new([("/srv/a", file(&data))]),
        Manner {
            most_read: 10_000,
            ..shuffled(3)
        },
    )
    .await;
    assert!(get(&session.files, "/srv/a").await == Ok(data));
    session.is_clean().await;
    // 70 pieces, a few of them asked for in vain.
    assert!(session.disk().count(READ) < 200);
}

#[tokio::test(start_paused = true)]
async fn the_stated_size_is_not_believed() {
    for stated in [0_u64, 10, 99_999, 100_000] {
        let data = content(100_000);
        let session = connect(Disk::new([("/proc/a", file(&data))]), states(stated)).await;
        assert!(get(&session.files, "/proc/a").await == Ok(data), "{stated}");
        session.is_clean().await;
    }
}

/// A server that says this size of every file.
fn states(size: u64) -> Manner {
    Manner::with_fault(move |seen, _| match seen.kind {
        STAT | FSTAT => Act::Say(frame(
            ATTRS,
            seen.id,
            &[&1_u32.to_be_bytes(), &size.to_be_bytes()],
        )),
        _ => Act::AsItShould,
    })
}

/// Everything a download gives, and how it ended.
async fn all_of(download: &mut Download) -> (Vec<u8>, Option<FileError>) {
    let mut all = Vec::new();
    loop {
        match download.next().await {
            Ok(Some(data)) => all.extend(data),
            Ok(None) => return (all, None),
            Err(error) => return (all, Some(error)),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_file_that_ends_too_early_does_not_end_like_a_whole_one() {
    let data = content(100_000);
    for (stated, has) in [
        (100_001, 100_000),
        (u64::MAX, 100_000),
        (4096, 2),
        (1, 0),
        // Just at the end of a part.
        (600_000, 261_120),
    ] {
        let data = content(has);
        let session = connect(Disk::new([("/sys/a", file(&data))]), states(stated)).await;
        let mut download = session.files.get(b"/sys/a", 0, None).await.unwrap();
        let (found, end) = all_of(&mut download).await;
        let short = FileError::Short {
            stated,
            arrived: has as u64,
        };
        assert!(found == data, "{stated}");
        assert_eq!(end, Some(short.clone()));
        // It stays so.
        assert_eq!(download.next().await, Err(short));
        assert_eq!(download.position(), has as u64);
        session.is_clean().await;
    }

    // And one that is cut while it is read.
    let mut reads = 0;
    let session = connect(
        Disk::new([("/srv/log", file(&data))]),
        Manner {
            fault: Box::new(move |seen, disk| {
                reads += usize::from(seen.kind == READ);
                if reads == 2
                    && let Some(Node::File { data: here, .. }) =
                        disk.nodes.get_mut(&b"/srv/log"[..])
                {
                    here.truncate(40_000);
                }
                Act::AsItShould
            }),
            ..Manner::plain()
        },
    )
    .await;
    let mut download = session.files.get(b"/srv/log", 0, None).await.unwrap();
    let (found, end) = all_of(&mut download).await;
    assert!(found == data[..40_000]);
    let short = FileError::Short {
        stated: 100_000,
        arrived: 40_000,
    };
    assert_eq!(end, Some(short));
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn a_file_that_grows_meanwhile_gives_what_it_had_or_more() {
    let data = content(600_000);
    let session = connect(
        Disk::new([("/srv/log", file(&data[..300_000]))]),
        Manner::with_fault({
            let data = data.clone();
            move |seen, disk| {
                if seen.kind == READ
                    && let Some(Node::File { data: here, .. }) =
                        disk.nodes.get_mut(&b"/srv/log"[..])
                {
                    let end = (here.len() + 50_000).min(data.len());
                    *here = data[..end].to_vec();
                }
                Act::AsItShould
            }
        }),
    )
    .await;
    let found = get(&session.files, "/srv/log").await.unwrap();
    assert!(found.len() >= 300_000 && data.starts_with(&found));
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn a_file_without_an_end_is_stopped() {
    // The server says no size, so 16 TiB is the most; this begins just before.
    let most = asya_connect_sftp::MAX_FILE;
    let session = connect(
        Disk::new([("/dev/zero", file(b""))]),
        Manner::with_fault(|seen, _| match seen.kind {
            STAT | FSTAT => Act::Say(frame(ATTRS, seen.id, &[&[0; 4]])),
            READ => Act::Say(frame(DATA, seen.id, &[&string(&vec![0; seen.length])])),
            _ => Act::AsItShould,
        }),
    )
    .await;
    let path = b"/dev/zero";
    let mut download = session.files.get(path, most - 600_000, None).await.unwrap();
    let too_large = FileError::TooLarge { most };
    assert_eq!(read_to_end(&mut download).await, Err(too_large.clone()));
    assert!(download.position() <= most);
    // An error stays.
    assert_eq!(download.next().await, Err(too_large.clone()));
    let beyond = session.files.get(path, most + 1, None).await;
    assert_eq!(beyond.err(), Some(too_large));
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn a_download_goes_on_only_with_the_same_file() {
    let data = content(100_000);
    let session = connect(Disk::new([("/srv/a", file(&data))]), Manner::default()).await;
    let files = &session.files;
    let mark = Mark {
        size: 100_000,
        modified: Some(1_700_000_000),
    };
    let mut download = files.get(b"/srv/a", 40_000, Some(mark)).await.unwrap();
    assert_eq!(Mark::of(download.attributes()), Some(mark));
    assert!(read_to_end(&mut download).await.as_deref() == Ok(&data[40_000..]));
    // From its end on there is nothing, and that is no error.
    let mut download = files.get(b"/srv/a", 100_000, Some(mark)).await.unwrap();
    assert_eq!(download.next().await, Ok(None));

    for other in [
        Mark { size: 1, ..mark },
        Mark {
            modified: Some(5),
            ..mark
        },
    ] {
        let changed = files.get(b"/srv/a", 10, Some(other)).await;
        assert_eq!(changed.err(), Some(FileError::Changed));
    }
    let shorter = files.get(b"/srv/a", 100_001, None).await;
    assert_eq!(shorter.err(), Some(FileError::Changed));
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn only_files_are_opened() {
    let session = connect(
        Disk::new([
            ("/srv/pipe", Node::Pipe),
            ("/srv/link", Node::Link(b"pipe".to_vec())),
        ]),
        Manner::default(),
    )
    .await;
    // The fake server stops the test when a pipe is opened.
    for path in [&b"/srv/pipe"[..], b"/srv/link", b"/srv"] {
        let got = session.files.get(path, 0, None).await;
        assert_eq!(got.err(), Some(FileError::NotAFile));
        let partial = Partial {
            offset: 1,
            sent: u64::MAX,
            owner: Some((1000, 100)),
            modified: Some(0),
        };
        let put = session.files.put(path, Some(partial)).await;
        assert_eq!(put.err(), Some(FileError::Changed));
    }
    let gone = session.files.get(b"/srv/none", 0, None).await;
    assert_eq!(gone.err(), Some(FileError::NotFound));
    assert_eq!(session.disk().count(OPEN), 0);
}

#[tokio::test(start_paused = true)]
async fn an_upload_is_private_until_it_is_whole() {
    let data = content(2_000_000);
    let session = connect(Disk::new([]), shuffled(5)).await;
    let mut upload = session.files.put(b"/srv/a", None).await.unwrap();
    assert_eq!(upload.piece(), 261_120);
    upload.write(&data[..1_500_000]).await.unwrap();
    assert_eq!(upload.position(), 1_500_000);
    session.settle().await;
    assert_eq!(session.disk().mode("/srv/a"), 0o600);
    upload.write(&data[1_500_000..]).await.unwrap();
    assert!(upload.arrived() >= 1_044_480, "{}", upload.arrived());
    let finished = upload.finish(Some(0o100_755), Some(1_234_567_890)).await;
    assert_eq!(
        finished,
        Ok(Finished {
            length: 2_000_000,
            mode_refused: false,
            modified_refused: false,
        })
    );
    assert_eq!(upload.arrived(), 2_000_000);
    {
        let disk = session.disk();
        assert!(disk.data("/srv/a") == data);
        assert_eq!(disk.mode("/srv/a"), 0o755);
        // No write came after it.
        assert_eq!(disk.modified("/srv/a"), 1_234_567_890);
        // The rights, the time, the flush and the close, in this order, after the last byte.
        let end: Vec<u8> = disk
            .seen
            .iter()
            .rev()
            .take(5)
            .map(|seen| seen.kind)
            .collect();
        assert_eq!(end, [CLOSE, EXTENDED, FSETSTAT, FSETSTAT, WRITE]);
    }
    session.is_clean().await;
    // Finished is finished.
    assert_eq!(upload.write(b"x").await, Err(FileError::Ended));
    assert_eq!(upload.finish(None, None).await, Err(FileError::Ended));
}

#[tokio::test(start_paused = true)]
async fn an_upload_replaces_nothing() {
    let session = connect(Disk::new([("/srv/a", file(b"old"))]), Manner::default()).await;
    let there = session.files.put(b"/srv/a", None).await;
    assert_eq!(there.err(), Some(FileError::Exists));
    // A link that leads nowhere is a name that is taken too.
    session
        .disk()
        .nodes
        .insert(b"/srv/l".to_vec(), Node::Link(b"/home/deploy/new".to_vec()));
    let through = session.files.put(b"/srv/l", None).await;
    assert_eq!(through.err(), Some(FileError::Exists));
    assert_eq!(session.disk().data("/srv/a"), b"old");
    assert!(!session.disk().has("/home/deploy/new"));
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn an_upload_goes_on_over_what_has_holes() {
    let data = content(50_000);
    // What came behind the first 20,000 bytes is not what was sent, and there is too much of it.
    let mut partial = data[..20_000].to_vec();
    partial.resize(60_000, 0);
    let session = connect(Disk::new([("/srv/a", file(&partial))]), Manner::default()).await;
    let partial = Partial {
        offset: 20_000,
        sent: 60_000,
        owner: Some((1000, 100)),
        modified: Some(1_700_000_000),
    };
    let mut upload = session.files.put(b"/srv/a", Some(partial)).await.unwrap();
    assert_eq!((upload.position(), upload.arrived()), (20_000, 20_000));
    upload.write(&data[20_000..]).await.unwrap();
    // It is cut, and only then it gets its time.
    let finished = upload.finish(None, Some(77)).await.unwrap();
    assert_eq!(finished.length, 50_000);
    assert_eq!(session.disk().modified("/srv/a"), 77);
    assert!(session.disk().data("/srv/a") == data);
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn refused_rights_are_told_and_are_no_error() {
    let session = connect(
        Disk::new([]),
        Manner::with_fault(|seen, _| match seen.kind {
            FSETSTAT | SETSTAT => Act::Refuse(status::PERMISSION_DENIED),
            EXTENDED if seen.name == LSETSTAT.as_bytes() => Act::Refuse(status::PERMISSION_DENIED),
            _ => Act::AsItShould,
        }),
    )
    .await;
    let mut upload = session.files.put(b"/srv/a", None).await.unwrap();
    upload.write(b"abc").await.unwrap();
    let finished = upload.finish(Some(0o644), None).await.unwrap();
    // What was not asked for was not refused.
    assert!(finished.mode_refused && !finished.modified_refused);
    assert_eq!(session.disk().mode("/srv/a"), 0o600);
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn a_full_disk_is_called_one() {
    let data = content(3_000_000);
    for (room_is_told, expected) in [(true, FileError::NoSpace), (false, failure())] {
        let mut disk = Disk::new([]);
        disk.room = Some(1_000_000);
        let manner = if room_is_told {
            Manner::default()
        } else {
            Manner::plain()
        };
        let session = connect(disk, manner).await;
        let mut upload = session.files.put(b"/srv/a", None).await.unwrap();
        let mut written = write_all(&mut upload, &data).await;
        if written.is_ok() {
            written = upload.finish(None, None).await.map(|_| ());
        }
        assert_eq!(written, Err(expected.clone()));
        // Up to here the server has everything.
        let arrived = usize::try_from(upload.arrived()).unwrap();
        assert!(arrived > 0 && session.disk().data("/srv/a")[..arrived] == data[..arrived]);
        // An error stays.
        assert_eq!(upload.write(b"more").await, Err(expected));
        session.is_clean().await;
    }
}

fn failure() -> FileError {
    FileError::Server {
        code: status::FAILURE,
        text: "Failure".into(),
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_part_leaves_no_gap_in_what_arrived() {
    let data = content(400_000);
    let mut writes = 0;
    let session = connect(
        Disk::new([]),
        Manner {
            limits: [34_000, 10_000, 10_000, 0],
            fault: Box::new(move |seen, _| {
                writes += usize::from(seen.kind == WRITE);
                if seen.kind == WRITE && writes == 7 {
                    Act::Refuse(status::FAILURE)
                } else {
                    Act::AsItShould
                }
            }),
            ..shuffled(11)
        },
    )
    .await;
    let mut upload = session.files.put(b"/srv/a", None).await.unwrap();
    let mut written = write_all(&mut upload, &data).await;
    if written.is_ok() {
        written = upload.finish(None, None).await.map(|_| ());
    }
    assert_eq!(written, Err(failure()));
    assert_eq!(upload.arrived(), 60_000);
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn two_transfers_run_and_the_third_waits() {
    let session = connect(
        Disk::new([("/srv/a", file(b"a")), ("/srv/b", file(b"b"))]),
        Manner::default(),
    )
    .await;
    let files = &session.files;
    let first = files.get(b"/srv/a", 0, None).await.unwrap();
    let _second = files.put(b"/srv/c", None).await.unwrap();
    let wait = Duration::from_secs(5);
    let third = tokio::time::timeout(wait, files.get(b"/srv/b", 0, None)).await;
    assert!(third.is_err());
    // Everything else goes on beside them.
    assert!(files.look(b"/srv/b", false).await.is_ok());
    drop(first);
    assert_eq!(get(files, "/srv/b").await, Ok(b"b".to_vec()));
}
