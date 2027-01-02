//! A connection as a worker on this system really gets it: the socket, or two pipes with the relay.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asya_connect_ipc::{ServerStream, StreamEnd};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::config::KeepAlive;
use crate::socket::{Connect as _, TcpConnector};

/// What the relay said of the end; nothing where there is no relay.
type Told = Arc<Mutex<Option<StreamEnd>>>;

/// A connection of the broker's, and its server.
async fn connected() -> (BrokeredSocket, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let connector = TcpConnector {
        keepalive: KeepAlive::default(),
    };
    let socket = connector
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, from) = listener.accept().await.unwrap();
    assert_eq!(from, socket.stream.local_addr().unwrap());
    (socket, server)
}

/// The same as its worker has it.
async fn handed_over() -> (ServerStream, TcpStream, Told) {
    let (socket, server) = connected().await;
    let handover = hand_over(socket).unwrap();
    assert_eq!(handover.relay.is_some(), cfg!(windows));
    assert_eq!(handover.kind, StreamKind::Server);
    let worker = handover.handles.into_stream().unwrap();
    let told = Told::default();
    if let Some(relay) = handover.relay {
        let tell = Arc::clone(&told);
        tokio::spawn(relay.run(move |why| async move {
            *tell.lock().unwrap() = Some(why);
        }));
    }
    (worker, server, told)
}

/// Waits for `what`, and fails the test if it hangs.
async fn soon<F: Future>(what: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), what)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_worker_closes_its_half_first() {
    let (mut worker, mut server, _) = handed_over().await;
    worker.write_all(b"the question").await.unwrap();
    worker.shutdown().await.unwrap();
    let mut heard = Vec::new();
    soon(server.read_to_end(&mut heard)).await.unwrap();
    assert_eq!(heard, b"the question");
    server.write_all(b"the answer").await.unwrap();
    drop(server);
    let mut answer = Vec::new();
    soon(worker.read_to_end(&mut answer)).await.unwrap();
    assert_eq!(answer, b"the answer");
}

#[tokio::test]
async fn the_server_closes_its_half_first() {
    let (mut worker, mut server, told) = handed_over().await;
    server.write_all(b"goodbye").await.unwrap();
    server.shutdown().await.unwrap();
    let mut heard = Vec::new();
    soon(worker.read_to_end(&mut heard)).await.unwrap();
    assert_eq!(heard, b"goodbye");
    assert_eq!(
        *told.lock().unwrap(),
        cfg!(windows).then_some(StreamEnd::Closed)
    );
    worker.write_all(b"one thing more").await.unwrap();
    worker.shutdown().await.unwrap();
    let mut rest = Vec::new();
    soon(server.read_to_end(&mut rest)).await.unwrap();
    assert_eq!(rest, b"one thing more");
}

/// On Linux and macOS the worker's own socket says that it was a reset; on Windows the message does.
#[tokio::test]
async fn a_reset_is_known_as_one() {
    let (mut worker, server, told) = handed_over().await;
    server.set_zero_linger().unwrap();
    drop(server);
    let mut room = [0; 1];
    match soon(worker.read(&mut room)).await {
        Ok(count) => {
            assert_eq!(count, 0);
            assert_eq!(*told.lock().unwrap(), Some(StreamEnd::Reset));
        }
        Err(error) => assert_eq!(StreamEnd::of(&error), StreamEnd::Reset),
    }
}

/// A worker that closes the connection ends it for a server that is silent.
#[tokio::test]
async fn a_worker_that_lets_go_ends_the_connection() {
    let (mut worker, mut server, _) = handed_over().await;
    worker.write_all(b"last words").await.unwrap();
    drop(worker);
    let mut heard = Vec::new();
    soon(server.read_to_end(&mut heard)).await.unwrap();
    assert_eq!(heard, b"last words");
    // Nobody is there any more: a write is refused once the answer to an earlier one came back.
    soon(async {
        while server.write_all(b"x").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// More than every buffer on the way holds, to a worker that reads slowly.
#[tokio::test]
async fn a_slow_worker_gets_every_byte() {
    let (mut worker, mut server, _) = handed_over().await;
    let sent: Vec<u8> = (0..8 * 1024 * 1024_usize)
        .map(|n| (n * 31 % 251) as u8)
        .collect();
    let bytes = sent.clone();
    let writing = tokio::spawn(async move {
        server.write_all(&bytes).await.unwrap();
    });
    let mut got = Vec::new();
    let mut room = vec![0; 300_000];
    loop {
        let count = soon(worker.read(&mut room)).await.unwrap();
        if count == 0 {
            break;
        }
        got.extend_from_slice(&room[..count]);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    writing.await.unwrap();
    assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
}

/// Handles that were never sent, and a relay that never ran: the server sees the end.
#[tokio::test]
async fn a_handover_that_is_dropped_closes_the_connection() {
    let (socket, mut server) = connected().await;
    drop(hand_over(socket).unwrap());
    let mut heard = Vec::new();
    soon(server.read_to_end(&mut heard)).await.unwrap();
    assert!(heard.is_empty());
}
