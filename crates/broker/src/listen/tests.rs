use std::io::Write as _;
use std::net::{TcpListener as StdListener, TcpStream as StdStream};

use tokio::io::AsyncReadExt as _;

use super::*;
use crate::hand_over;

/// A port free now (bound and closed again).
fn free_port() -> u16 {
    StdListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .unwrap()
        .port()
}

fn has_ipv6_loopback() -> bool {
    StdListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

fn open(host: LoopbackHost, port: u16) -> Result<LoopbackListeners, ListenError> {
    let limits = Limits {
        at_once: 16,
        in_all: Some(256),
    };
    listen_loopback(host, port, limits)
}

/// The next connection, or a failed test if none comes.
async fn next(listeners: &mut LoopbackListeners) -> Option<Accepted> {
    tokio::time::timeout(Duration::from_secs(10), listeners.accept())
        .await
        .unwrap()
}

#[tokio::test]
async fn localhost_listens_on_both_loopback_addresses_and_gives_what_connects() {
    let port = free_port();
    let mut listeners = open(LoopbackHost::Localhost, port).unwrap();
    let mut expected = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
    if has_ipv6_loopback() {
        expected.push(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
    }
    assert_eq!(listeners.addresses().collect::<Vec<_>>(), expected);
    assert_eq!(listeners.len(), expected.len());
    for address in expected {
        let mut browser = StdStream::connect(address).unwrap();
        browser.write_all(b"GET /").unwrap();
        let Accepted { socket, .. } = next(&mut listeners).await.unwrap();
        assert_eq!(socket.peer(), browser.local_addr().unwrap());
        drop(browser);
        // What a worker gets of it reads what the browser wrote, and its end.
        let handover = hand_over(socket).unwrap();
        let mut worker = handover.handles.into_stream().unwrap();
        if let Some(relay) = handover.relay {
            tokio::spawn(relay.run(|_| async {}));
        }
        let mut request = Vec::new();
        worker.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"GET /");
    }
}

#[tokio::test]
async fn no_more_connections_are_accepted_in_all_than_allowed_and_the_port_stays_taken() {
    let port = free_port();
    let limits = Limits {
        at_once: 16,
        in_all: Some(2),
    };
    let mut listeners = listen_loopback(LoopbackHost::Ipv4, port, limits).unwrap();
    let address = (Ipv4Addr::LOCALHOST, port);
    let _browsers = [
        StdStream::connect(address).unwrap(),
        StdStream::connect(address).unwrap(),
        StdStream::connect(address).unwrap(),
    ];
    assert!(next(&mut listeners).await.is_some());
    assert!(next(&mut listeners).await.is_some());
    assert!(next(&mut listeners).await.is_none());
    assert!(next(&mut listeners).await.is_none());
    assert!(matches!(
        open(LoopbackHost::Ipv4, port),
        Err(ListenError::InUse { .. })
    ));
}

/// Those that live count, not those that were: a page that connects again and again does not keep the
/// browser's own return out, and what lasts never stops for good.
#[tokio::test]
async fn a_connection_that_ended_makes_room_for_the_next() {
    let port = free_port();
    let limits = Limits {
        at_once: 2,
        in_all: None,
    };
    let mut listeners = listen_loopback(LoopbackHost::Ipv4, port, limits).unwrap();
    let connect = || StdStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    let _hostile = [connect(), connect()];
    let first = next(&mut listeners).await.unwrap();
    let mut living = next(&mut listeners).await.unwrap();
    // The browser's return waits in the system's queue while both live.
    let browser = connect();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listeners.accept())
            .await
            .is_err()
    );
    // The socket alone is not the end: somebody else has it by then.
    let Accepted { socket, place } = first;
    drop(socket);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listeners.accept())
            .await
            .is_err()
    );
    drop(place);
    let accepted = next(&mut listeners).await.unwrap();
    assert_eq!(accepted.socket.peer(), browser.local_addr().unwrap());
    // One after the other there are more than would fit at once.
    drop(accepted);
    for _ in 0..5 {
        let another = connect();
        living = next(&mut listeners).await.unwrap();
        assert_eq!(living.socket.peer(), another.local_addr().unwrap());
    }
    drop(living);
}

/// A queue that is full on one address does not hold up the other.
#[tokio::test]
#[allow(clippy::print_stderr, reason = "a test that cannot run says so")]
async fn the_listeners_take_turns() {
    if !has_ipv6_loopback() {
        eprintln!("not tested: this computer has no IPv6 loopback");
        return;
    }
    let port = free_port();
    let mut listeners = open(LoopbackHost::Localhost, port).unwrap();
    let flood: Vec<_> = (0..4)
        .map(|_| StdStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap())
        .collect();
    let browser = StdStream::connect((Ipv6Addr::LOCALHOST, port)).unwrap();
    let mut peers = Vec::new();
    for _ in 0..3 {
        peers.push(next(&mut listeners).await.unwrap().socket.peer());
    }
    assert!(
        peers.contains(&browser.local_addr().unwrap()),
        "{peers:?} {}",
        flood.len()
    );
}

/// Giving up the wait loses nothing: whoever connects meanwhile is there at the next one.
#[tokio::test]
async fn a_wait_that_is_given_up_loses_no_connection() {
    let port = free_port();
    let mut listeners = open(LoopbackHost::Ipv4, port).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listeners.accept())
            .await
            .is_err()
    );
    let browser = StdStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    let accepted = next(&mut listeners).await.unwrap();
    assert_eq!(accepted.socket.peer(), browser.local_addr().unwrap());
}

#[tokio::test]
async fn ipv4_loopback_listens_on_one_address() {
    let port = free_port();
    let listeners = open(LoopbackHost::Ipv4, port).unwrap();
    assert_eq!(
        listeners.addresses().collect::<Vec<_>>(),
        [SocketAddr::from((Ipv4Addr::LOCALHOST, port))]
    );
}

#[tokio::test]
async fn a_port_held_by_another_program_is_refused_not_shared() {
    let other = StdListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = other.local_addr().unwrap().port();
    assert_eq!(
        open(LoopbackHost::Localhost, port).err(),
        Some(ListenError::InUse {
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, port))
        })
    );
    // The same for `::1` alone: the browser may go there.
    if has_ipv6_loopback() {
        let other = StdListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let port = other.local_addr().unwrap().port();
        if StdListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            assert_eq!(
                open(LoopbackHost::Localhost, port).err(),
                Some(ListenError::InUse {
                    address: SocketAddr::from((Ipv6Addr::LOCALHOST, port))
                })
            );
        }
    }
    // Our own listeners hold the port too: a second sign-in on it fails, and so does any other
    // program.
    let port = free_port();
    let first = open(LoopbackHost::Ipv4, port).unwrap();
    assert!(matches!(
        open(LoopbackHost::Ipv4, port),
        Err(ListenError::InUse { .. })
    ));
    assert!(StdListener::bind((Ipv4Addr::LOCALHOST, port)).is_err());
    drop(first);
    assert!(open(LoopbackHost::Ipv4, port).is_ok());
    assert_eq!(open(LoopbackHost::Ipv4, 0).err(), Some(ListenError::NoPort));
}
