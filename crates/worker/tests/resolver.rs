//! The broker with what the session manager gives it to look names up. On Linux that is the resolver
//! role of the real `asya-connect-worker` executable.

// Failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use asya_connect_broker::{Broker, BrokerConfig, Connection, SessionId, Target};
use common::{fast_timeouts, manager};

async fn connect_to(name: &str, port: u16) -> Connection {
    let manager = manager(fast_timeouts());
    let broker = Broker::new(BrokerConfig::default(), manager.resolver())
        .expect("a valid broker configuration");
    let target = Target::parse(name, port).expect("a valid target");
    broker
        .open(SessionId(1), &target)
        .await
        .unwrap_or_else(|error| panic!("{name} resolves and connects: {error:?}"))
}

/// Nobody is asked for this name. Its IPv6 address is refused here, and the other one takes over.
#[tokio::test]
async fn this_computer_is_reached_by_its_usual_name() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let address = listener.local_addr().expect("its address");
    let connection = connect_to("localhost", address.port()).await;
    assert_eq!(connection.peer(), address);
}

/// This computer's own name goes through the helper: the system's files or its `myhostname` module know
/// it without a network.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_broker_resolves_through_the_worker_executable() {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").expect("this computer's name");
    // Whichever of its addresses the name stands for.
    let listener = std::net::TcpListener::bind("[::]:0")
        .or_else(|_| std::net::TcpListener::bind("0.0.0.0:0"))
        .expect("a listener");
    let port = listener.local_addr().expect("its address").port();
    let connection = connect_to(name.trim(), port).await;
    assert_eq!(connection.peer().port(), port);
    assert!(connection.resolved_after().is_some());
}
