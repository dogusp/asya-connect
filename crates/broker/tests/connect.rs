//! The broker against real sockets on this computer: listeners on the loopback addresses, a port
//! nothing listens on, and `localhost` through the system's resolver (the one name looked up for
//! real, which the system answers itself, RFC 6761 section 6.3). Nothing here leaves the machine or
//! asks a name server. What one system alone has or can show is in `connect/`: on Linux scripted
//! and hostile resolver helpers, and a server that never answers.
//!
//! Harness-less: on Linux the binary is also the resolver helper the broker starts (`common`).

#![allow(clippy::print_stderr, reason = "a harness-less test reports on stderr")]

mod common;
#[cfg_attr(target_os = "linux", path = "connect/linux.rs")]
#[cfg_attr(target_os = "macos", path = "connect/macos.rs")]
#[cfg_attr(windows, path = "connect/windows.rs")]
mod system;

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::process::ExitCode;

use asya_connect_broker::{
    AttemptFailure, Broker, BrokerConfig, ConnectError, Connection, GaveUp, Host, Port, SessionId,
    Target, hand_over,
};
use common::{Scenario, TestResult, block_on, open_handles};
use tokio::io::AsyncReadExt;

const SCENARIOS: &[Scenario] = &[
    ("connects_to_an_ipv4_literal", connects_to_an_ipv4_literal),
    (
        "connects_to_an_ipv6_literal_bracketed_and_zoned",
        connects_to_an_ipv6_literal_bracketed_and_zoned,
    ),
    (
        "a_zone_naming_a_missing_interface_is_a_typed_error",
        a_zone_naming_a_missing_interface_is_a_typed_error,
    ),
    (
        "localhost_by_name_falls_back_across_families",
        localhost_by_name_falls_back_across_families,
    ),
    (
        "a_port_with_nothing_listening_is_refused",
        a_port_with_nothing_listening_is_refused,
    ),
    (
        "a_literal_is_checked_whatever_it_came_from",
        a_literal_is_checked_whatever_it_came_from,
    ),
    (
        "ports_and_hosts_are_validated_before_connecting",
        ports_and_hosts_are_validated_before_connecting,
    ),
    (
        "nothing_stays_open_however_a_connect_ends",
        nothing_stays_open_however_a_connect_ends,
    ),
];

fn main() -> ExitCode {
    common::main("connect", &[SCENARIOS, system::SCENARIOS].concat())
}

fn ensure(condition: bool, what: impl std::fmt::Display) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(what.to_string().into())
    }
}

fn broker() -> Result<Broker, Box<dyn std::error::Error>> {
    Ok(Broker::new(BrokerConfig::default(), common::resolver()?)?)
}

fn unreachable(
    result: Result<Connection, ConnectError>,
) -> Result<asya_connect_broker::Unreachable, Box<dyn std::error::Error>> {
    match result {
        Err(ConnectError::Unreachable(u)) => Ok(*u),
        other => Err(format!("expected Unreachable, got {other:?}").into()),
    }
}

/// A port on `ip` where nothing listens: bound, then closed.
fn closed_port(ip: IpAddr) -> std::io::Result<u16> {
    let listener = TcpListener::bind((ip, 0))?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

/// Checks what the broker promises about the connection it hands out, and that it really goes to
/// `listener`, the way a worker gets it.
fn check_connection(connection: Connection, listener: &TcpListener) -> TestResult {
    system::check_options(connection.socket())?;
    let peer = connection.peer();
    let (mut accepted, _) = listener.accept()?;
    ensure(
        accepted.local_addr()?.ip() == peer.ip() && accepted.local_addr()?.port() == peer.port(),
        format!("accepted on {}, not {peer}", accepted.local_addr()?),
    )?;
    accepted.write_all(b"hello")?;
    drop(accepted);
    block_on(async {
        let handover = hand_over(connection.into_socket())?;
        let mut worker = handover.handles.into_stream()?;
        if let Some(relay) = handover.relay {
            tokio::spawn(relay.run(|_| async {}));
        }
        let mut heard = Vec::new();
        worker.read_to_end(&mut heard).await?;
        ensure(heard == b"hello", "data")
    })?
}

fn connects_to_an_ipv4_literal() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let target = Target::parse("127.0.0.1", port)?;
    let connection = block_on(broker()?.open(SessionId(1), &target))??;
    ensure(
        connection.peer() == SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        "peer",
    )?;
    ensure(
        connection.failed_attempts().is_empty(),
        "no failed attempts",
    )?;
    ensure(connection.resolved_after().is_none(), "no resolution")?;
    check_connection(connection, &listener)
}

fn connects_to_an_ipv6_literal_bracketed_and_zoned() -> TestResult {
    let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let target = Target::parse("[::1]", port)?;
    let connection = block_on(broker()?.open(SessionId(2), &target))??;
    ensure(
        connection.peer() == SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        "peer",
    )?;
    check_connection(connection, &listener)?;

    // A zone naming the loopback interface is looked up and accepted.
    let target = Target::parse(&format!("::1%{}", system::LOOPBACK_ZONE), port)?;
    let connection = block_on(broker()?.open(SessionId(2), &target))??;
    check_connection(connection, &listener)
}

fn a_zone_naming_a_missing_interface_is_a_typed_error() -> TestResult {
    let target = Target::parse("fe80::1%nosuchif0", 22)?;
    match block_on(broker()?.open(SessionId(3), &target))? {
        Err(ConnectError::UnknownInterface { name }) => {
            ensure(name.as_str() == "nosuchif0", "name")
        }
        other => Err(format!("{other:?}").into()),
    }
}

fn localhost_by_name_falls_back_across_families() -> TestResult {
    // Only IPv4 listens. If localhost also resolves to ::1 (it does on most systems), that
    // attempt is refused and IPv4 is tried. On Linux both lookups ran in resolver helpers.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let target = Target::parse("localhost", port)?;
    let connection = block_on(broker()?.open(SessionId(4), &target))??;
    ensure(
        connection.peer() == SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        "peer",
    )?;
    ensure(connection.resolved_after().is_some(), "resolved")?;
    for attempt in connection.failed_attempts() {
        ensure(
            attempt.address.ip() == IpAddr::V6(Ipv6Addr::LOCALHOST)
                && attempt.failure == AttemptFailure::Refused,
            format!("{attempt:?}"),
        )?;
    }
    check_connection(connection, &listener)?;
    system::check_nothing_is_left()
}

fn a_port_with_nothing_listening_is_refused() -> TestResult {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let port = closed_port(ip)?;
        let target = Target::new(Host::from_ip(ip)?, Port::new(port)?);
        let u = unreachable(block_on(broker()?.open(SessionId(5), &target))?)?;
        ensure(u.gave_up == GaveUp::AllFailed, "all failed")?;
        ensure(
            u.common_failure() == Some(AttemptFailure::Refused),
            format!("{u}"),
        )?;
        ensure(u.attempts.len() == 1, "one attempt")?;
        ensure(
            u.attempts[0].address == SocketAddr::new(ip, port),
            "address",
        )?;
    }
    Ok(())
}

/// Addresses that are not a single host cannot become a `Host`, from text or from an address.
fn a_literal_is_checked_whatever_it_came_from() -> TestResult {
    for ip in [
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::",
        "::ffff:0.0.0.0",
        "ff02::1",
    ] {
        let ip: IpAddr = ip.parse()?;
        ensure(Host::from_ip(ip).is_err(), format!("{ip} became a host"))?;
        ensure(
            Target::parse(&ip.to_string(), 22).is_err(),
            format!("{ip} parsed"),
        )?;
    }
    // `::ffff:127.0.0.1` is 127.0.0.1, and connects as IPv4.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let host = Host::from_ip("::ffff:127.0.0.1".parse()?)?;
    let connection =
        block_on(broker()?.open(SessionId(16), &Target::new(host, Port::new(port)?)))??;
    ensure(
        connection.peer() == SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        format!("{}", connection.peer()),
    )
}

fn ports_and_hosts_are_validated_before_connecting() -> TestResult {
    ensure(Target::parse("server.example", 0).is_err(), "port 0")?;
    ensure(Target::parse("0.0.0.0", 22).is_err(), "unspecified")?;
    ensure(
        Target::parse("::ffff:0.0.0.0%1", 22).is_err(),
        "mapped unspecified",
    )?;
    ensure(Target::parse("127.1", 22).is_err(), "inet_aton shorthand")?;
    ensure(Target::parse("bad host", 22).is_err(), "space")
}

/// Connections made, refused, given up and handed over without being sent leave no descriptor.
fn nothing_stays_open_however_a_connect_ends() -> TestResult {
    // The first runtime opens what Tokio keeps for the whole process.
    block_on(async {})?;
    let before = open_handles()?;
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let open = Target::parse("127.0.0.1", listener.local_addr()?.port())?;
        let closed = Target::parse("127.0.0.1", closed_port(Ipv4Addr::LOCALHOST.into())?)?;
        let broker = broker()?;
        block_on(async {
            drop(broker.open(SessionId(40), &open).await?);
            ensure(
                broker.open(SessionId(41), &closed).await.is_err(),
                "a closed port",
            )?;
            // Given up after its first step.
            let given_up = broker.open(SessionId(42), &open);
            let _ = tokio::time::timeout(std::time::Duration::ZERO, given_up).await;
            let connection = broker.open(SessionId(43), &open).await?;
            drop(hand_over(connection.into_socket())?);
            Ok::<(), Box<dyn std::error::Error>>(())
        })??;
    }
    let after = open_handles()?;
    ensure(
        after == before,
        format!("{before:?} descriptors before, {after:?} after"),
    )
}
