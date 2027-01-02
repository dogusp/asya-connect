//! Servers that lie.

use asya_connect_sftp::wire::{MAX_PACKET, WireError};
use asya_connect_sftp::{Client, ClientLimits, FileError, SftpError};
use tokio::io::{AsyncWriteExt, duplex};

use crate::fake::{
    Act, CLOSE, DATA, Disk, EXTENDED, HANDLE, LSTAT, Manner, NAME, OPEN, OPENDIR, READ, READDIR,
    REALPATH, WRITE, connect, file, frame, item, status, string, version,
};
use crate::transfers::get;

/// What `Client::start` makes of these bytes, after which the server ends or stays silent.
async fn start(bytes: &[u8], ends: bool) -> SftpError {
    let (ours, mut theirs) = duplex(1024 * 1024);
    theirs.write_all(bytes).await.unwrap();
    if ends {
        theirs.shutdown().await.unwrap();
    }
    let started = Client::start(ours, ClientLimits::default()).await;
    drop(theirs);
    started.expect_err("it was taken for a server")
}

#[tokio::test(start_paused = true)]
async fn what_comes_first_has_to_be_a_version() {
    let text = SftpError::NotSftp { text: true };
    let other = SftpError::NotSftp { text: false };
    let cases: &[(&[u8], &SftpError)] = &[
        (b"Welcome to web-01\n", &text),
        (b"\n*** Maintenance tonight ***\n", &text),
        ("Günaydın\n".as_bytes(), &text),
        (&[0xff; 64], &other),
        (&[0, 0, 0, 0], &other),
        (&frame(HANDLE, 1, &[&string(b"h")]), &other),
        (&frame(2, 6, &[]), &other),
        (&frame(2, 3, &[&string(b"only-a-name")]), &other),
        (&frame(2, 2, &[]), &SftpError::TooOld { version: 2 }),
        (&frame(2, 0, &[]), &SftpError::TooOld { version: 0 }),
    ];
    for (bytes, expected) in cases {
        for ends in [false, true] {
            assert_eq!(&start(bytes, ends).await, *expected, "{bytes:?}");
        }
    }
    // Shorter than a length.
    assert_eq!(start(b"hi\n", true).await, text);
    assert_eq!(start(b"", true).await, SftpError::Ended);
    assert_eq!(start(&[0, 0], true).await, SftpError::Ended);
    // And nothing more.
    for begun in [&b""[..], &[0, 0], &[0, 0, 1, 0, 2, 0, 0]] {
        assert_eq!(start(begun, false).await, SftpError::NoAnswer);
    }
}

#[tokio::test(start_paused = true)]
async fn limits_that_are_announced_need_an_answer_that_fits() {
    let hello = version(&Manner::default());
    let after = |answer: Vec<u8>| [&hello[..], &answer].concat();
    assert_eq!(start(&hello, false).await, SftpError::NoAnswer);
    assert_eq!(start(&hello, true).await, SftpError::Ended);
    assert_eq!(
        start(&after(status(2, 4)), false).await,
        SftpError::Broken(WireError::UnknownId)
    );
    assert_eq!(
        start(&after(frame(HANDLE, 1, &[&string(b"h")])), false).await,
        SftpError::Broken(WireError::Kind(HANDLE))
    );
    // A refusal is none: the usual sizes are used.
    let refuses = connect(
        Disk::new([]),
        Manner::with_fault(|seen, _| match seen.kind {
            EXTENDED => Act::Refuse(8),
            _ => Act::AsItShould,
        }),
    )
    .await;
    assert_eq!(refuses.info.limits.read, 32_768);
}

/// A server that answers one kind of request with something else.
fn says(kind: u8, what: impl Fn(u32) -> Vec<u8> + Send + 'static) -> Manner {
    Manner::with_fault(move |seen, _| {
        if seen.kind == kind {
            Act::Say(what(seen.id))
        } else {
            Act::AsItShould
        }
    })
}

/// What breaks the protocol ends the file service, and whoever waits is told.
async fn breaks(manner: Manner, expected: WireError) {
    let session = connect(Disk::new([("/srv/a", file(&[7; 500_000]))]), manner).await;
    let files = session.files.clone();
    let asked = async {
        let mut listing = files.list(b"/srv").await?;
        listing.next(10).await?;
        get(&files, "/srv/a").await?;
        let mut upload = files.put(b"/srv/b", None).await?;
        upload.write(b"b").await?;
        let _ = upload.finish(None, None).await?;
        files.real_path(b".").await
    };
    assert_eq!(asked.await, Err(FileError::Ended), "{expected:?}");
    assert_eq!(session.end.await.unwrap(), SftpError::Broken(expected));
    // And everything after it.
    assert_eq!(files.real_path(b".").await, Err(FileError::Ended));
}

#[tokio::test(start_paused = true)]
async fn what_breaks_the_protocol_ends_it() {
    let twice = |id| [status(id, 0), status(id, 0)].concat();
    breaks(says(CLOSE, twice), WireError::UnknownId).await;
    breaks(
        says(READ, |id| status(id.wrapping_add(1000), 1)),
        WireError::UnknownId,
    )
    .await;
    breaks(says(OPEN, |id| status(id, 0)), WireError::Empty).await;
    breaks(
        says(OPENDIR, |id| frame(HANDLE, id, &[&string(&[1; 257])])),
        WireError::Handle(257),
    )
    .await;
    breaks(
        says(READ, |id| frame(DATA, id, &[&string(&[0; 261_121])])),
        WireError::TooMuch,
    )
    .await;
    breaks(
        says(READ, |id| frame(NAME, id, &[&[0; 4]])),
        WireError::Kind(NAME),
    )
    .await;
    breaks(
        says(WRITE, |id| frame(DATA, id, &[&string(b"")])),
        WireError::Kind(DATA),
    )
    .await;
    breaks(
        says(REALPATH, |id| frame(NAME, id, &[&[0; 4]])),
        WireError::Path,
    )
    .await;
    let length = MAX_PACKET as u32 + 1;
    breaks(
        says(OPENDIR, move |_| length.to_be_bytes().to_vec()),
        WireError::Length(length),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_name_that_leads_elsewhere_ends_it() {
    let long = "x".repeat(64 * 1024);
    for name in ["../../x", "a/b", "/etc/passwd", "a\0b", "", &long] {
        let name = name.as_bytes().to_vec();
        let list = move |id| {
            let items = [item(b"good", &[0; 4]), item(&name, &[0; 4])].concat();
            frame(NAME, id, &[&2_u32.to_be_bytes(), &items])
        };
        breaks(says(READDIR, list), WireError::Name).await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_nobody_asked_for_ends_it() {
    let and_one_more = |id: u32| [status(id, 2), status(id.wrapping_add(50), 0)].concat();
    let session = connect(Disk::new([]), says(LSTAT, and_one_more)).await;
    let first = session.files.look(b"/srv", false).await;
    assert_eq!(first, Err(FileError::NotFound));
    let end = session.end.await.unwrap();
    assert_eq!(end, SftpError::Broken(WireError::UnknownId));
}

#[tokio::test(start_paused = true)]
async fn answers_that_lead_nowhere_are_given_up() {
    let empty = |id| frame(DATA, id, &[&string(b"")]);
    let session = connect(Disk::new([("/srv/a", file(b"a"))]), says(READ, empty)).await;
    let nothing = get(&session.files, "/srv/a").await;
    assert_eq!(nothing, Err(FileError::Nonsense));
    session.is_clean().await;

    let dots = |id| {
        let items = [item(b".", &[0; 4]), item(b"..", &[0; 4])].concat();
        frame(NAME, id, &[&2_u32.to_be_bytes(), &items])
    };
    let session = connect(Disk::new([]), says(READDIR, dots)).await;
    let mut listing = session.files.list(b"/srv").await.unwrap();
    assert_eq!(listing.next(10).await, Err(FileError::Nonsense));
    session.is_clean().await;
    // No names at all are the end, as OpenSSH's client has it.
    let none = |id| frame(NAME, id, &[&[0; 4]]);
    let session = connect(Disk::new([]), says(READDIR, none)).await;
    let mut listing = session.files.list(b"/srv").await.unwrap();
    assert!(listing.next(10).await.unwrap().last);
}

#[tokio::test(start_paused = true)]
async fn the_words_of_a_server_are_kept_short() {
    let words = |id| {
        let text = [&[b'x'; 200_000][..], b"\xff"].concat();
        frame(
            crate::fake::STATUS,
            id,
            &[&[0, 0, 0, 4], &string(&text), &string(b"")],
        )
    };
    let session = connect(Disk::new([]), says(REALPATH, words)).await;
    let Err(FileError::Server { code: 4, text }) = session.files.real_path(b".").await else {
        panic!("no failure");
    };
    assert_eq!(text.as_str().len(), 1024);
}
