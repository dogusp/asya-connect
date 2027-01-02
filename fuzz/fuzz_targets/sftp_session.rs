//! A whole SFTP session (crates/sftp, `Client`) against a server written by the fuzzer: folders listed,
//! files read, written and replaced. Never a panic and never a wait without an end, whatever comes; no
//! more requests without an answer than are allowed; no handle used that is not open; and when the client
//! ends by itself, every handle the server gave was closed.
//!
//! The first byte chooses. Odd: the rest are the server's bytes as they are, after a good beginning.
//! Even: each further byte says how the next request is answered, so that the ids are right and the fuzzer
//! gets further in; when they are used up, every request fails. The clock is tokio's paused one, so waiting
//! takes no time.

#![no_main]

use std::collections::BTreeSet;
use std::time::Duration;

use asya_connect_sftp::{Client, ClientLimits, FileError, Files, SftpError};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

const CLOSE: u8 = 4;
/// What has a handle as its first field: close, read, write, fstat, fsetstat, readdir.
const WITH_HANDLE: [u8; 6] = [CLOSE, 5, 6, 8, 10, 12];
/// 256, and those that only close.
const MOST_WAITING: usize = 256 + 16;
/// Longer than any script can make the client wait.
const FOR_EVER: Duration = Duration::from_secs(300 * 24 * 60 * 60);

fn string(bytes: &[u8]) -> Vec<u8> {
    let length = u32::try_from(bytes.len()).expect("short");
    [&length.to_be_bytes()[..], bytes].concat()
}

fn frame(kind: u8, id: &[u8], body: &[u8]) -> Vec<u8> {
    string(&[&[kind][..], id, body].concat())
}

fn status(id: &[u8], code: u8) -> Vec<u8> {
    frame(101, id, &[&[0, 0, 0, code][..], &[0; 8]].concat())
}

/// Version 3 with the extensions that change what the client does.
fn version(extensions: bool) -> Vec<u8> {
    let mut body = Vec::new();
    if extensions {
        for (name, data) in [
            ("posix-rename@openssh.com", "1"),
            ("fsync@openssh.com", "1"),
            ("fstatvfs@openssh.com", "2"),
            ("lsetstat@openssh.com", "1"),
        ] {
            body.extend(string(name.as_bytes()));
            body.extend(string(data.as_bytes()));
        }
    }
    frame(2, &[0, 0, 0, 3], &body)
}

/// Attributes with a size and a mode.
fn attributes(mode: u16, size: u8) -> Vec<u8> {
    let mut body = vec![0, 0, 0, 5, 0, 0, 0, 0, 0, 0, size, 0, 0, 0];
    body.extend(mode.to_be_bytes());
    body
}

fn names(names: &[&[u8]], mode: u16) -> Vec<u8> {
    let mut body = u32::try_from(names.len())
        .expect("few")
        .to_be_bytes()
        .to_vec();
    for name in names {
        body.extend([string(name), string(b""), attributes(mode, 1)].concat());
    }
    body
}

async fn read_packet(stream: &mut DuplexStream) -> Option<Vec<u8>> {
    let length = stream.read_u32().await.ok()?;
    let mut packet = vec![0; length as usize];
    stream.read_exact(&mut packet).await.ok()?;
    Some(packet)
}

/// Answers as the script says, until the client is gone. The handles that are still open.
async fn scripted(mut stream: DuplexStream, script: Vec<u8>) -> BTreeSet<Vec<u8>> {
    let mut script = script.into_iter();
    let mut open = BTreeSet::new();
    let mut given = 0_u32;
    let mut waiting = 0;
    while let Some(packet) = read_packet(&mut stream).await {
        let kind = packet[0];
        if kind == 1 {
            let hello = version(script.next().is_some_and(|byte| byte & 1 == 1));
            let _ = stream.write_all(&hello).await;
            continue;
        }
        let id = &packet[1..5];
        if WITH_HANDLE.contains(&kind) {
            let length = u32::from_be_bytes(packet[5..9].try_into().expect("four")) as usize;
            let handle = &packet[9..9 + length];
            assert!(open.contains(handle), "a handle that is not open");
            if kind == CLOSE {
                open.remove(handle);
            }
        }
        waiting += 1;
        assert!(waiting <= MOST_WAITING);
        let step = script.next();
        let parameter = step.map_or(0, |step| step >> 4);
        let answer = match step.map(|step| step & 0x0f) {
            None => status(id, 4),
            Some(0) => status(id, 0),
            Some(1) => status(id, 1),
            Some(2) => status(id, parameter),
            Some(3) => {
                given += 1;
                // Only an answer to opening makes it one.
                if kind == 3 || kind == 11 {
                    open.insert(given.to_be_bytes().to_vec());
                }
                frame(102, id, &string(&given.to_be_bytes()))
            }
            Some(4) => frame(
                103,
                id,
                &string(&vec![parameter; usize::from(parameter) * 1000]),
            ),
            Some(5) => frame(
                104,
                id,
                &names(&[b".", b"..", b"a", &[b'b', parameter]], 0o100_644),
            ),
            Some(6) => frame(104, id, &names(&[b"link", b"other"], 0o120_777)),
            Some(7) => frame(104, id, &names(&[b"/srv/there"], 0)),
            Some(8) => frame(105, id, &attributes(0o100_644, parameter)),
            Some(9) => frame(105, id, &attributes(0o040_755, parameter)),
            Some(10) => frame(201, id, &[parameter; 88]),
            // Nothing is said.
            Some(11) => continue,
            Some(12) => [status(id, 4), status(id, 4)].concat(),
            Some(13) => status(&[parameter; 4], 0),
            // The answer as the script has it; no handle, as this server would have to know of it.
            Some(14) => {
                let body: Vec<u8> = script.by_ref().take(usize::from(parameter) * 2).collect();
                frame(
                    [100, 101, 103, 104, 105, 201][usize::from(parameter) % 6],
                    id,
                    &body,
                )
            }
            // The server ends, and everything that is open with it.
            Some(_) => return BTreeSet::new(),
        };
        waiting -= 1;
        // The client may have ended. What it sent before that is read all the same.
        let _ = stream.write_all(&answer).await;
    }
    open
}

/// Writes the bytes and then only reads.
async fn raw(mut stream: DuplexStream, bytes: Vec<u8>) -> BTreeSet<Vec<u8>> {
    let hello = version(true);
    if stream.write_all(&[hello, bytes].concat()).await.is_ok() {
        while read_packet(&mut stream).await.is_some() {}
    }
    BTreeSet::new()
}

/// Everything a user can do. What fails is let go, and the next thing is tried.
async fn use_it(files: Files) {
    let _ = files.real_path(b".").await;
    if let Ok(mut listing) = files.list(b"/srv").await {
        for _ in 0..20 {
            match listing.next(3).await {
                Ok(page) => {
                    assert!(page.entries.len() <= 3);
                    if page.last {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
    if let Ok(mut download) = files.get(b"/srv/a", 7, None).await {
        let mut position = 7;
        // Dropped in the middle, if there is so much.
        for _ in 0..40 {
            let data = match download.next().await {
                Ok(Some(data)) => data,
                // A file that ends like a whole one has what was stated.
                Ok(None) => {
                    let stated = download.attributes().size.unwrap_or(0);
                    assert!(stated <= position);
                    break;
                }
                Err(FileError::Short { stated, arrived }) => {
                    assert!(arrived == position && stated > arrived);
                    break;
                }
                Err(_) => break,
            };
            assert!(!data.is_empty());
            position += data.len() as u64;
            assert_eq!(download.position(), position);
        }
    }
    if let Ok(mut upload) = files.put(b"/srv/b", None).await {
        let data = vec![1; 100_000];
        if upload.write(&data).await.is_ok() && upload.finish(Some(0o644), Some(5)).await.is_ok() {
            assert_eq!(upload.arrived(), 100_000);
        }
        assert!(upload.arrived() <= upload.position());
        if let Some(partial) = upload.partial() {
            assert_eq!(partial.offset, upload.arrived());
            assert!(partial.offset > 0 && partial.offset <= partial.sent);
            if let Ok(mut rest) = files.put(b"/srv/b", Some(partial)).await {
                assert_eq!(rest.position(), partial.offset);
                let _ = rest.write(&data[..1000]).await;
                let _ = rest.finish(None, None).await;
            }
        }
    }
    let _ = files.rename(b"/srv/b", b"/srv/a", true).await;
    let _ = files.make_folder(b"/srv/c", 0o755).await;
    let _ = files.look(b"/srv/c", false).await;
    let _ = files.set(b"/srv/c", false, Some(0o700), None).await;
}

fuzz_target!(|bytes: &[u8]| {
    let Some((first, rest)) = bytes.split_first() else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        // Large enough that a server that only writes is never held up.
        let (ours, theirs) = duplex(1024 * 1024);
        let rest = rest.to_vec();
        let server = if first & 1 == 1 {
            tokio::spawn(raw(theirs, rest))
        } else {
            tokio::spawn(scripted(theirs, rest))
        };
        let session = async {
            let Ok((client, _)) = Client::start(ours, ClientLimits::default()).await else {
                return None;
            };
            let (files, requests) = client.files();
            let (end, ()) = tokio::join!(client.run(requests), use_it(files));
            Some(end)
        };
        let end = tokio::time::timeout(FOR_EVER, session)
            .await
            .expect("the session ends");
        let open = server.await.expect("the server saw nothing wrong");
        if end == Some(SftpError::Unneeded) {
            assert!(open.is_empty(), "left open: {open:?}");
        }
    });
});
