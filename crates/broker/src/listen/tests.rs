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

const LIMITS: Limits = Limits {
    at_once: 4,
    in_all: None,
};

#[test]
fn where_a_tunnel_listens_is_an_address_or_localhost() {
    let localhost = Some(ListenOn::Loopback(LoopbackHost::Localhost));
    for (host, wanted) in [
        ("localhost", localhost),
        ("LocalHost", localhost),
        (
            "127.0.0.1",
            Some(ListenOn::Address(Ipv4Addr::LOCALHOST.into())),
        ),
        ("::1", Some(ListenOn::Address(Ipv6Addr::LOCALHOST.into()))),
        ("192.0.2.7", Some(ListenOn::Address([192, 0, 2, 7].into()))),
        ("0.0.0.0", Some(ListenOn::AllIpv4)),
        ("::", Some(ListenOn::All)),
        ("0:0::0", Some(ListenOn::All)),
        // Each of these could come to mean every address, or means nothing.
        ("localhost.", None),
        ("web-01.example.internal", None),
        ("localhost.example.internal", None),
        ("*", None),
        ("", None),
        ("0", None),
        ("127.1", None),
        ("[::1]", None),
        (" 127.0.0.1", None),
    ] {
        assert_eq!(ListenOn::parse(host), wanted, "{host:?}");
    }
}

/// What an address means does not depend on how it was put together.
#[test]
fn every_address_is_one_socket_for_each_family() {
    let v4 = IpAddr::from(Ipv4Addr::UNSPECIFIED);
    let v6 = IpAddr::from(Ipv6Addr::UNSPECIFIED);
    assert!(ListenOn::All.addresses().starts_with(&[v4, v6]));
    assert_eq!(ListenOn::Address(v6).addresses(), ListenOn::All.addresses());
    assert!(ListenOn::AllIpv4.addresses().starts_with(&[v4]));
    assert!(ListenOn::AllIpv4.addresses().iter().all(IpAddr::is_ipv4));
    assert_eq!(
        ListenOn::Address(v4).addresses(),
        ListenOn::AllIpv4.addresses()
    );
}

/// Otherwise a program of this computer would reach the other one, and believe that it is the tunnel.
#[tokio::test]
async fn a_port_of_every_address_is_shared_with_nobody_on_the_loopback_one() {
    let other = StdListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = other.local_addr().unwrap().port();
    for on in [ListenOn::AllIpv4, ListenOn::All] {
        assert!(matches!(
            listen(on, port, LIMITS),
            Err(ListenError::InUse { .. })
        ));
    }
    drop(other);
    let _ours = listen(ListenOn::AllIpv4, port, LIMITS).unwrap();
    assert!(StdListener::bind((Ipv4Addr::LOCALHOST, port)).is_err());
}

/// On every address of this computer, the loopback ones among them. IPv4 comes to the IPv4 socket and is
/// told with its own address, never as a mapped one.
#[tokio::test]
async fn every_address_takes_connections_of_both_families() {
    let port = free_port();
    let mut listeners = listen(ListenOn::All, port, LIMITS).unwrap();
    let mut targets = vec![IpAddr::from(Ipv4Addr::LOCALHOST)];
    if has_ipv6_loopback() {
        targets.push(Ipv6Addr::LOCALHOST.into());
    }
    for target in targets {
        let program = StdStream::connect((target, port)).unwrap();
        let accepted = next(&mut listeners).await.unwrap();
        assert_eq!(accepted.socket.peer(), program.local_addr().unwrap());
    }
}

#[tokio::test]
async fn an_address_of_another_computer_is_not_listened_on() {
    // RFC 5737: nobody has it.
    let on = ListenOn::Address([192, 0, 2, 7].into());
    let port = free_port();
    assert_eq!(
        listen(on, port, LIMITS).err(),
        Some(ListenError::NotHere {
            address: ([192, 0, 2, 7], port).into()
        })
    );
    assert_eq!(free_port_after(on, port), None);
}

#[test]
fn what_the_system_says_is_told_apart() {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 80));
    assert_eq!(
        refused(address, sys::INVALID),
        ListenError::Failed {
            address,
            errno: sys::INVALID
        }
    );
    let right = ListenError::NoRight { address }.to_string();
    assert!(right.contains("administrator"), "{right}");
    let here = ListenError::NotHere { address }.to_string();
    assert_eq!(here, "this computer has no address 127.0.0.1");
}

/// Where this user may have no port under 1024, that is what is said.
#[cfg(unix)]
#[tokio::test]
#[allow(clippy::print_stderr, reason = "a test that cannot run says so")]
async fn a_port_that_takes_rights_is_told_as_one() {
    match listen(ListenOn::Loopback(LoopbackHost::Ipv4), 1, LIMITS) {
        Err(ListenError::NoRight { address }) => assert_eq!(address.port(), 1),
        other => eprintln!("not tested: this user may have port 1, or it is taken: {other:?}"),
    }
}

#[tokio::test]
async fn the_next_free_port_is_one_that_can_be_opened() {
    let taken = StdListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let on = ListenOn::Loopback(LoopbackHost::Ipv4);
    let port = taken.local_addr().unwrap().port();
    // Somebody may have all twenty, or there are none after it.
    if let Some(free) = free_port_after(on, port) {
        assert!(free > port && free - port <= TRIES, "{free} after {port}");
        assert!(listen(on, free, LIMITS).is_ok());
    }
    assert_eq!(free_port_after(on, u16::MAX), None);
}
