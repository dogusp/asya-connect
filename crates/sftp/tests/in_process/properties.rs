//! What holds for every order of answers, every size and every moment of a loss.

use asya_connect_sftp::{FileError, Mark, SftpError};
use proptest::prelude::*;

use crate::fake::{Act, Disk, Manner, Node, Order, READ, WRITE, connect, file};
use crate::transfers::{content, read_to_end, write_all};

/// Runs a test's future on a clock that is wound on.
fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future)
}

/// Small pieces, so that a small file has many.
fn manner(seed: u64, piece: u64, most_read: usize) -> Manner {
    Manner {
        order: Order::Shuffled(seed),
        limits: [34_000, piece, piece, 0],
        most_read,
        ..Manner::default()
    }
}

/// Ends the connection with the answer to the `last`th request of this kind.
fn until(manner: Manner, kind: u8, last: usize) -> Manner {
    let mut count = 0;
    Manner {
        fault: Box::new(move |seen, _| {
            count += usize::from(seen.kind == kind);
            if count >= last {
                Act::LastOne
            } else {
                Act::AsItShould
            }
        }),
        ..manner
    }
}

proptest! {
    /// Answers in any order, and in any pieces, give the same file.
    #[test]
    fn any_order_of_answers_gives_the_same_file(
        length in 0_usize..60_000,
        seed in any::<u64>(),
        piece in 64_u64..8_000,
        most_read in 1_000_usize..9_000,
        offset in any::<prop::sample::Index>(),
    ) {
        let data = content(length);
        let offset = offset.index(length + 1);
        block_on(async {
            let disk = Disk::new([("/srv/a", file(&data))]);
            let session = connect(disk, manner(seed, piece, most_read)).await;
            let mut download = session.files.get(b"/srv/a", offset as u64, None).await.unwrap();
            let found = read_to_end(&mut download).await;
            assert!(found.as_deref() == Ok(&data[offset..]));

            let mut upload = session.files.put(b"/srv/b", None).await.unwrap();
            write_all(&mut upload, &data).await.unwrap();
            let _ = upload.finish(Some(0o640), None).await.unwrap();
            assert!(session.disk().data("/srv/b") == data);
            assert!(session.disk().most_waiting <= 64);
            session.is_clean().await;
        });
    }

    /// Whenever the connection is lost, what was given out is the beginning of the file, and going on
    /// from there gives the rest.
    #[test]
    fn a_download_that_goes_on_gives_the_same_file(
        length in 1_usize..60_000,
        seed in any::<u64>(),
        piece in 64_u64..8_000,
        last in 1_usize..40,
    ) {
        let data = content(length);
        block_on(async {
            let disk = || Disk::new([("/srv/a", file(&data))]);
            let breaks = until(manner(seed, piece, usize::MAX), READ, last);
            let session = connect(disk(), breaks).await;
            let mut download = session.files.get(b"/srv/a", 0, None).await.unwrap();
            let mark = Mark::of(download.attributes());
            let mut found = Vec::new();
            let lost = loop {
                match download.next().await {
                    Ok(Some(piece)) => found.extend(piece),
                    Ok(None) => break false,
                    Err(error) => {
                        assert_eq!(error, FileError::Ended);
                        break true;
                    }
                }
            };
            assert_eq!(download.position(), found.len() as u64);
            assert!(data.starts_with(&found));
            if lost {
                // Whichever side of the stream notices first.
                let end = session.end.await.unwrap();
                assert!(matches!(end, SftpError::Ended | SftpError::Io(_)), "{end:?}");
                let session = connect(disk(), manner(seed, piece, usize::MAX)).await;
                let path = b"/srv/a";
                let mut download = session.files.get(path, found.len() as u64, mark).await.unwrap();
                found.extend(read_to_end(&mut download).await.unwrap());
            }
            assert!(found == data);
        });
    }

    /// The same for what is sent: everything before `arrived` is there, and what lies behind it is
    /// written again.
    #[test]
    fn an_upload_that_goes_on_gives_the_same_file(
        length in 1_usize..60_000,
        seed in any::<u64>(),
        piece in 64_u64..8_000,
        last in 1_usize..40,
    ) {
        let data = content(length);
        block_on(async {
            let breaks = until(manner(seed, piece, usize::MAX), WRITE, last);
            let session = connect(Disk::new([]), breaks).await;
            let mut upload = session.files.put(b"/srv/a", None).await.unwrap();
            let mut sent = write_all(&mut upload, &data).await;
            if sent.is_ok() {
                sent = upload.finish(None, None).await.map(|_| ());
            }
            let arrived = upload.arrived() as usize;
            let node = session.disk().nodes.get(&b"/srv/a"[..]).cloned().unwrap();
            let Node::File { data: there, .. } = &node else { panic!("{node:?}") };
            assert!(there[..arrived] == data[..arrived]);
            let partial = upload.partial();
            // There is something to go on with after a loss, and only then.
            assert_eq!(partial.is_some(), sent.is_err() && arrived > 0);
            if sent == Err(FileError::Ended) && let Some(partial) = partial {
                assert_eq!(partial.offset, arrived as u64);
                let disk = Disk::new([("/srv/a", node.clone())]);
                let session = connect(disk, manner(seed, piece, usize::MAX)).await;
                let mut upload = session.files.put(b"/srv/a", Some(partial)).await.unwrap();
                write_all(&mut upload, &data[arrived..]).await.unwrap();
                let _ = upload.finish(None, None).await.unwrap();
                assert!(session.disk().data("/srv/a") == data);
            }
        });
    }

    /// Bytes of any kind after a good beginning never stop the client from ending.
    #[test]
    fn any_bytes_end_or_are_waited_out(
        bytes in prop::collection::vec(prop_oneof![4 => 0_u8..8, 2 => 100_u8..106, 1 => any::<u8>()], 0..400),
    ) {
        use asya_connect_sftp::{Client, ClientLimits};
        use tokio::io::AsyncWriteExt;
        block_on(async {
            let (ours, mut theirs) = tokio::io::duplex(1 << 20);
            theirs.write_all(&crate::fake::version(&Manner::plain())).await.unwrap();
            theirs.write_all(&bytes).await.unwrap();
            let Ok((client, _)) = Client::start(ours, ClientLimits::default()).await else {
                panic!("the beginning is good");
            };
            let (files, requests) = client.files();
            let run = tokio::spawn(client.run(requests));
            let _ = files.look(b"/srv", false).await;
            if let Ok(mut listing) = files.list(b"/srv").await {
                let _ = listing.next(10).await;
            }
            drop(files);
            run.await.unwrap();
            drop(theirs);
        });
    }
}
