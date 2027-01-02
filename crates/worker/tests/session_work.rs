//! What a protocol will do in a session, through the session manager and a worker that is locked in:
//! answer on connections, use the session's folders, draw. No protocol is in the worker yet, so
//! `asya-connect-test-worker` does it with the same code around it.

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use asya_connect_broker::{Broker, BrokerConfig, BrokeredSocket, SessionId, SharedFolder, Target};
use asya_connect_core::{
    ConnectionRefused, EndCause, Session, SessionEvent, SessionEvents, SessionManager, WorkerExit,
};
use asya_connect_ipc::MAX_UNTAKEN_STREAMS;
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
    let (session, mut events) = start(&manager).await;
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
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Ended);
    let last = soon(second.read(&mut [0; 16])).await;
    assert!(matches!(last, Ok(0) | Err(_)), "{last:?}");
}

#[tokio::test]
async fn a_connection_for_a_session_that_has_ended_is_closed() {
    let (_folder, manager) = misbehaving("echoes", fast_timeouts());
    let (session, mut events) = start(&manager).await;
    session.close();
    ended(&mut events, LIMIT).await;
    let (socket, mut server) = connection(&manager).await;
    let refused = session.give_connection(socket).await;
    assert!(
        matches!(refused, Err(ConnectionRefused::Ended)),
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
    let (_session, mut events) = manager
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
    let end = ended(&mut events, LIMIT).await;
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
async fn frame(session: &Session, events: &mut SessionEvents) -> Vec<(u32, u32, u32, u32)> {
    let frame = match soon(events.next()).await {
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
    let (session, mut events) = start(&manager).await;
    let pid = session.pid();
    // All of the new screen, then what changed since; each buffer comes back and is used again.
    assert_eq!(frame(&session, &mut events).await, [(0, 0, 64, 48)]);
    for _ in 0..3 {
        assert_eq!(frame(&session, &mut events).await, [(1, 2, 3, 4)]);
    }
    // One that is held when the session is dropped does no harm.
    let held = soon(events.next()).await;
    assert!(matches!(held, Some(SessionEvent::Frame(_))), "{held:?}");
    drop(session);
    common::goes(pid, LIMIT).await;
    assert!(process_gone(pid));
    drop(held);
}

/// A session whose worker has sent as many frames as it can without getting one back, and of which
/// nobody takes one: as many as events wait. Also the server's end of a connection that it has.
async fn flooded(manager: &SessionManager) -> (Session, SessionEvents, TcpStream) {
    let (session, events) = start(manager).await;
    let (socket, mut server) = connection(manager).await;
    soon(session.give_connection(socket))
        .await
        .expect("it is taken");
    // It answers only after its last frame, which then waits in front of everything that comes now.
    comes_back(&mut server, b"all sent").await;
    (session, events, server)
}

/// The four frames of [`flooded`], which wait for whoever comes late.
async fn take_the_flood(session: &Session, events: &mut SessionEvents) {
    for expected in [(0, 0, 64, 48), (1, 2, 3, 4), (0, 0, 96, 48), (1, 2, 3, 4)] {
        assert_eq!(frame(session, events).await, [expected]);
    }
}

#[tokio::test]
async fn a_connection_is_given_while_nobody_takes_the_frames() {
    let (_folder, manager) = misbehaving("floods-frames", fast_timeouts());
    let (session, mut events, mut first) = flooded(&manager).await;
    let (socket, mut second) = connection(&manager).await;
    soon(session.give_connection(socket))
        .await
        .expect("it is taken");
    comes_back(&mut second, b"hello").await;
    take_the_flood(&session, &mut events).await;
    comes_back(&mut first, b"still here").await;
    session.close();
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
}

#[tokio::test]
async fn whoever_gives_a_connection_hears_of_the_end_while_nobody_takes_the_frames() {
    let (_folder, manager) = misbehaving("floods-frames", fast_timeouts());
    let (session, mut events, _first) = flooded(&manager).await;
    // One that is asked for at the same moment is answered as well, whatever the answer.
    let (socket, _server) = connection(&manager).await;
    session.close();
    let _ = soon(session.give_connection(socket)).await;
    common::goes(session.pid(), LIMIT).await;
    // The end itself still waits for room.
    let (socket, mut server) = connection(&manager).await;
    let refused = soon(session.give_connection(socket)).await;
    assert!(
        matches!(refused, Err(ConnectionRefused::Ended)),
        "{refused:?}"
    );
    let last = soon(server.read(&mut [0; 16])).await;
    assert!(matches!(last, Ok(0) | Err(_)), "{last:?}");
    take_the_flood(&session, &mut events).await;
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
}

/// Gives the session so many connections at the same time, as a program behind a tunnel can, and says
/// which it took, with their servers' ends. The others are closed.
async fn give_at_once(manager: &SessionManager, session: &Session, count: usize) -> Vec<TcpStream> {
    let mut made = Vec::new();
    for _ in 0..count {
        made.push(connection(manager).await);
    }
    let giving: Vec<_> = made
        .into_iter()
        .map(|(socket, server)| {
            let session = session.clone();
            tokio::spawn(async move { (session.give_connection(socket).await, server) })
        })
        .collect();
    let mut taken = Vec::new();
    for given in giving {
        let (result, mut server) = soon(given).await.expect("it does not fail");
        match result {
            Ok(_) => taken.push(server),
            Err(ConnectionRefused::TooMany) => {
                let last = soon(server.read(&mut [0; 16])).await;
                assert!(matches!(last, Ok(0) | Err(_)), "{last:?}");
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    taken
}

#[tokio::test]
async fn one_connection_too_many_on_its_way_is_refused_and_the_session_goes_on() {
    let mut timeouts = fast_timeouts();
    // It takes nothing, and no liveness check finds that out here.
    timeouts.ping_interval = Duration::from_secs(60);
    timeouts.shutdown_grace = Duration::from_millis(300);
    let (_folder, manager) = misbehaving("unresponsive", timeouts);
    let (session, mut events) = start(&manager).await;
    let taken = give_at_once(&manager, &session, MAX_UNTAKEN_STREAMS + 1).await;
    assert_eq!(taken.len(), MAX_UNTAKEN_STREAMS);
    let quiet = tokio::time::timeout(Duration::from_millis(300), events.next()).await;
    assert!(quiet.is_err(), "the session ended: {quiet:?}");
    session.close();
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
}

#[tokio::test]
async fn a_worker_that_takes_its_connections_keeps_its_session_however_many_come() {
    let (_folder, manager) = misbehaving("echoes", fast_timeouts());
    let (session, mut events) = start(&manager).await;
    let mut taken = give_at_once(&manager, &session, MAX_UNTAKEN_STREAMS + 1).await;
    assert!(taken.len() >= MAX_UNTAKEN_STREAMS);
    for server in &mut taken {
        comes_back(server, b"hello").await;
    }
    // Those were taken, so there is room again.
    let (socket, mut one_more) = connection(&manager).await;
    soon(session.give_connection(socket))
        .await
        .expect("it is taken");
    comes_back(&mut one_more, b"hello").await;
    session.close();
    let end = ended(&mut events, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
}
