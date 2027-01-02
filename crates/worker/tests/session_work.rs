//! What a protocol will do in a session, through the session manager and a worker that is locked in:
//! answer on connections, use the session's folders, draw. No protocol is in the worker yet, so
//! `asya-connect-test-worker` does it with the same code around it.

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use asya_connect_broker::{Broker, BrokerConfig, BrokeredSocket, SessionId, SharedFolder, Target};
use asya_connect_core::{EndCause, Session, SessionEvent, SessionManager, WorkerExit};
use common::{ended, fast_timeouts, misbehaving, process_gone, start};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const LIMIT: Duration = Duration::from_secs(20);

/// Waits for `what`, at most [`LIMIT`].
async fn soon<T>(what: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, what).await.expect("in time")
}

/// A connection as the broker makes it, and its server's end.
async fn connection(manager: &SessionManager) -> (BrokeredSocket, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a listener");
    let port = listener.local_addr().expect("its address").port();
    let broker = Broker::new(BrokerConfig::default(), manager.resolver())
        .expect("a valid broker configuration");
    let target = Target::parse("127.0.0.1", port).expect("a valid target");
    let made = broker
        .open(SessionId(1), &target)
        .await
        .expect("it connects");
    let (server, _) = listener.accept().await.expect("the connection");
    (made.into_socket(), server)
}

/// Sends `bytes` and reads the same back.
async fn comes_back(server: &mut TcpStream, bytes: &[u8]) {
    let (mut from, mut to) = server.split();
    let mut back = vec![0; bytes.len()];
    let (sent, read) =
        soon(async { tokio::join!(to.write_all(bytes), from.read_exact(&mut back)) }).await;
    sent.expect("the worker reads");
    read.expect("the worker answers");
    assert!(back == bytes, "other bytes came back");
}

#[tokio::test]
async fn a_worker_talks_to_servers_on_the_connections_it_is_given() {
    let (_folder, manager) = misbehaving("echoes", fast_timeouts());
    let mut session = start(&manager).await;
    let (socket, mut first) = connection(&manager).await;
    let first_id = session.give_connection(socket).await.expect("it is taken");
    let (socket, mut second) = connection(&manager).await;
    let second_id = session.give_connection(socket).await.expect("it is taken");
    assert_ne!(first_id, second_id);

    // More than any buffer on the way holds.
    let many: Vec<u8> = (0..1_000_000_u32).map(|n| (n % 251) as u8).collect();
    comes_back(&mut first, &many).await;
    comes_back(&mut second, b"hello").await;

    // One server says that it is done: the worker's end follows, and the other connection goes on.
    first.shutdown().await.expect("the end is sent");
    let mut rest = Vec::new();
    soon(first.read_to_end(&mut rest))
        .await
        .expect("an orderly end");
    assert!(rest.is_empty());
    comes_back(&mut second, b"still here").await;

    // The session's end is the connection's.
    session.close();
    let end = ended(&mut session, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Ended);
    let last = soon(second.read(&mut [0; 16])).await;
    assert!(matches!(last, Ok(0) | Err(_)), "{last:?}");
}

#[tokio::test]
async fn a_connection_for_a_session_that_has_ended_is_closed() {
    let (_folder, manager) = misbehaving("echoes", fast_timeouts());
    let mut session = start(&manager).await;
    session.close();
    ended(&mut session, LIMIT).await;
    let (socket, mut server) = connection(&manager).await;
    let refused = session.give_connection(socket).await;
    assert!(
        matches!(refused, Err(asya_connect_core::ConnectionRefused::Ended)),
        "{refused:?}"
    );
    let last = soon(server.read(&mut [0; 16])).await;
    assert!(matches!(last, Ok(0) | Err(_)), "{last:?}");
}

/// The steps are the test worker's: its exit status says which one went wrong.
#[tokio::test]
async fn a_worker_uses_the_folders_it_is_given_and_no_other() {
    let place = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a folder");
    let [writable, readable, outside] =
        ["writable", "readable", "outside"].map(|name| place.path().join(name));
    for folder in [&writable, &readable, &outside] {
        std::fs::create_dir(folder).expect("a folder");
    }
    for folder in [&readable, &outside] {
        std::fs::write(folder.join("file"), "from the test").expect("a file");
    }
    let (_folder, manager) = misbehaving("uses-folders", fast_timeouts());
    let mut session = manager
        .start(vec![
            SharedFolder {
                path: writable.clone(),
                read_only: false,
            },
            SharedFolder {
                path: readable.clone(),
                read_only: true,
            },
        ])
        .await
        .expect("the worker starts");
    let end = ended(&mut session, LIMIT).await;
    assert!(matches!(end.cause, EndCause::WorkerEnded), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Failed { status: 42 });

    let names = |folder: &std::path::Path| -> Vec<_> {
        std::fs::read_dir(folder)
            .expect("the folder")
            .map(|entry| entry.expect("an entry").file_name())
            .collect()
    };
    assert_eq!(names(&writable), ["moved"]);
    assert_eq!(
        std::fs::read_to_string(writable.join("moved")).expect("the worker's file"),
        "from the worker"
    );
    assert_eq!(names(&readable), ["file"]);
    assert_eq!(names(&outside), ["file"]);
}

/// The next frame: its rectangles, and whether every pixel in them is the worker's. Given back.
async fn frame(session: &mut Session) -> Vec<(u32, u32, u32, u32)> {
    let frame = match soon(session.next_event()).await {
        Some(SessionEvent::Frame(frame)) => frame,
        other => panic!("expected a frame, got {other:?}"),
    };
    let rects = frame
        .rects()
        .iter()
        .map(|rect| {
            let bytes = (rect.width() * rect.height() * 4) as usize;
            let mut pixels = vec![0; bytes];
            frame
                .buffer()
                .copy_rect(rect, &mut pixels)
                .expect("a rectangle of the screen");
            assert!(pixels.iter().all(|byte| *byte == 0x5a));
            (rect.x(), rect.y(), rect.width(), rect.height())
        })
        .collect();
    session.release(frame);
    rects
}

#[tokio::test]
async fn a_worker_draws_into_the_memory_it_asked_for() {
    let (_folder, manager) = misbehaving("draws", fast_timeouts());
    let mut session = start(&manager).await;
    let pid = session.pid();
    // All of the new screen, then what changed since; each buffer comes back and is used again.
    assert_eq!(frame(&mut session).await, [(0, 0, 64, 48)]);
    for _ in 0..3 {
        assert_eq!(frame(&mut session).await, [(1, 2, 3, 4)]);
    }
    // One that is held when the session is dropped does no harm.
    let held = soon(session.next_event()).await;
    assert!(matches!(held, Some(SessionEvent::Frame(_))), "{held:?}");
    drop(session);
    common::goes(pid, LIMIT).await;
    assert!(process_gone(pid));
    drop(held);
}
