//! The broker: the one place in the main process that opens connections for session workers.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use crate::config::{BrokerConfig, ConfigError};
use crate::error::{ConnectError, FailedAttempt};
use crate::eyeballs::race;
use crate::resolve::SystemResolver;
use crate::socket::{BrokeredSocket, TcpConnector};
use crate::sys;
use crate::target::{HostKind, HostName, InterfaceName, Target, Zone};

/// Names the session a connection is opened for. The core assigns it; the broker writes it into
/// its log lines so a session's log (Show log) can be told apart from the others'.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An open connection and the facts the interface shows about it.
#[derive(Debug)]
pub struct Connection {
    socket: BrokeredSocket,
    failed_attempts: Vec<FailedAttempt>,
    elapsed: Duration,
    resolved_after: Option<Duration>,
}

impl Connection {
    /// The address the connection reached (the DESIGN's "Found host, 192.0.2.60").
    pub fn peer(&self) -> SocketAddr {
        self.socket.peer()
    }

    /// The attempts that failed before this one succeeded (other addresses of the same name), in
    /// the order they started, for the session's log.
    pub fn failed_attempts(&self) -> &[FailedAttempt] {
        &self.failed_attempts
    }

    /// The time from the start of [`Broker::open`] until connected.
    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// When the first addresses were known and connecting began; `None` for an address literal.
    pub fn resolved_after(&self) -> Option<Duration> {
        self.resolved_after
    }

    /// The socket, still here.
    pub fn socket(&self) -> &BrokeredSocket {
        &self.socket
    }

    /// The socket, to hand to a worker with [`hand_over`](crate::hand_over).
    pub fn into_socket(self) -> BrokeredSocket {
        self.socket
    }
}

/// Opens TCP connections for session workers (ARCHITECTURE section 2.2).
///
/// It connects only to a [`Target`] the core gives it, which the core takes from the
/// connection's configuration; a worker has no message that names a destination.
#[derive(Debug, Clone)]
pub struct Broker {
    config: BrokerConfig,
    resolver: SystemResolver,
    connector: TcpConnector,
}

impl Broker {
    /// A broker with `config`, checked, that looks names up through `resolver` (address literals
    /// need no lookup).
    pub fn new(config: BrokerConfig, resolver: SystemResolver) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            resolver,
            connector: TcpConnector {
                keepalive: config.keepalive,
            },
        })
    }

    /// Its settings.
    pub fn config(&self) -> &BrokerConfig {
        &self.config
    }

    /// Opens a connection to `target` for `session`: asks the system for the name
    /// (once per address family), races the addresses (Happy Eyeballs, RFC 8305) within the
    /// configured timeouts, and returns the first connection made, set up as [`BrokeredSocket`]
    /// describes. `localhost` and the names below it are this computer's two loopback addresses, and
    /// nobody is asked for them (RFC 6761 section 6.3): a name server, or a search domain, that
    /// answered for them would send the session elsewhere.
    ///
    /// Cancel it by dropping the future: the lookups are given up ([`SystemResolver`]) and every
    /// socket still connecting is closed at once.
    ///
    /// # Panics
    ///
    /// When it is not polled on a Tokio runtime with I/O and time enabled, as every Tokio socket
    /// and timer.
    pub async fn open(
        &self,
        session: SessionId,
        target: &Target,
    ) -> Result<Connection, ConnectError> {
        let port = target.port().get();
        let (name, literal) = match target.host().kind() {
            HostKind::Name(name) if is_localhost(name) => {
                return self.open_addresses(session, target, &loopback(port)).await;
            }
            HostKind::Name(name) => (Some(name), None),
            HostKind::Ipv4(v4) => (None, Some(SocketAddr::new(IpAddr::V4(v4), port))),
            HostKind::Ipv6 { addr, zone } => {
                let scope = match zone {
                    None => 0,
                    Some(Zone::Index(index)) => index.get(),
                    Some(Zone::Interface(name)) => interface_index(name)?,
                };
                (
                    None,
                    Some(SocketAddr::V6(SocketAddrV6::new(addr, port, 0, scope))),
                )
            }
        };
        let literals: Vec<SocketAddr> = literal.into_iter().collect();
        finish(
            session,
            target,
            race(
                &self.resolver.for_session(session),
                &self.connector,
                &self.config.timeouts,
                target,
                name,
                &literals,
            )
            .await,
        )
    }

    /// Opens a connection for `session` to exactly `addresses`, raced as resolved addresses are
    /// (Happy Eyeballs, RFC 8305 sections 4 and 5) without any lookup: for a destination whose
    /// addresses are fixed by a rule of its own, such as `localhost` in a Vault address, which
    /// is `127.0.0.1` and `::1` and is never handed to the system resolver (RFC 6761 section
    /// 6.3; `asya_connect_hashivault::VaultAddress::connect_target`). `target` names the
    /// destination in errors and logs; its host is not resolved. Every address is checked as a
    /// resolved one is, and must carry `target`'s port.
    ///
    /// # Errors
    ///
    /// [`ConnectError::Unreachable`] when no address connects, or `addresses` is empty.
    ///
    /// # Panics
    ///
    /// As [`open`](Self::open).
    pub async fn open_addresses(
        &self,
        session: SessionId,
        target: &Target,
        addresses: &[SocketAddr],
    ) -> Result<Connection, ConnectError> {
        let result = race(
            &self.resolver,
            &self.connector,
            &self.config.timeouts,
            target,
            None,
            addresses,
        )
        .await;
        finish(session, target, result)
    }
}

/// Logs a race's end and makes its connection.
fn finish(
    session: SessionId,
    target: &Target,
    result: Result<crate::eyeballs::Established<crate::socket::BrokeredSocket>, ConnectError>,
) -> Result<Connection, ConnectError> {
    match result {
        Ok(done) => {
            tracing::debug!(
                %session,
                %target,
                peer = %done.peer,
                failed_attempts = done.failed.len(),
                elapsed_ms = done.elapsed.as_millis(),
                "connected"
            );
            Ok(Connection {
                socket: done.stream,
                failed_attempts: done.failed,
                elapsed: done.elapsed,
                resolved_after: done.resolved_after,
            })
        }
        Err(error) => {
            tracing::debug!(%session, %target, %error, "connect failed");
            Err(error)
        }
    }
}

/// Whether a name is `localhost`, or ends in it as a domain does; with or without the dot of the root.
fn is_localhost(name: &HostName) -> bool {
    let name = name.as_str();
    let name = name.strip_suffix('.').unwrap_or(name);
    name.rsplit('.')
        .next()
        .is_some_and(|last| last.eq_ignore_ascii_case("localhost"))
}

/// What `localhost` stands for.
fn loopback(port: u16) -> [SocketAddr; 2] {
    [
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
    ]
}

/// The index of the interface an IPv6 zone names.
fn interface_index(name: &InterfaceName) -> Result<u32, ConnectError> {
    match sys::interface_index(name.as_str()) {
        Ok(Some(index)) => Ok(index),
        Ok(None) => Err(ConnectError::UnknownInterface { name: name.clone() }),
        Err(error) => Err(ConnectError::InterfaceLookupFailed {
            name: name.clone(),
            errno: error.raw_os_error().unwrap_or(sys::NO_CODE),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The resolver of this system; no test here looks up a name.
    #[cfg(target_os = "linux")]
    fn resolver() -> SystemResolver {
        let program = asya_connect_sandbox::linux::WorkerProgram::open("/usr/bin/true").unwrap();
        SystemResolver::new(crate::ResolverHelper::new(program, ["--resolver"]))
    }

    #[cfg(not(target_os = "linux"))]
    fn resolver() -> SystemResolver {
        SystemResolver::new()
    }

    #[test]
    fn an_invalid_config_is_refused() {
        let mut config = BrokerConfig::default();
        config.keepalive.count = 0;
        assert_eq!(
            Broker::new(config, resolver()).err(),
            Some(ConfigError::KeepAliveCount)
        );
    }

    #[test]
    fn a_zone_of_no_interface_is_a_typed_error() {
        let missing = InterfaceName::new("nosuchif0").unwrap();
        assert_eq!(
            interface_index(&missing),
            Err(ConnectError::UnknownInterface { name: missing })
        );
    }

    #[test]
    fn localhost_and_the_names_below_it() {
        for name in [
            "localhost",
            "localhost.",
            "LocalHost",
            "printer.localhost",
            "a.b.LOCALHOST.",
        ] {
            assert!(is_localhost(&HostName::new(name).unwrap()), "{name}");
        }
        for name in [
            "localhost.example",
            "notlocalhost",
            "local.host",
            "localhost.localdomain",
        ] {
            assert!(!is_localhost(&HostName::new(name).unwrap()), "{name}");
        }
    }

    /// The system is not asked: a lookup would take a helper that gives no answer (Linux), and no
    /// system's own resolver answers for a name below `localhost` everywhere.
    #[tokio::test]
    async fn localhost_is_this_computer_without_a_lookup() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let broker = Broker::new(BrokerConfig::default(), resolver()).unwrap();
        for name in ["localhost", "a.localhost"] {
            let target = Target::parse(name, address.port()).unwrap();
            let connection = broker.open(SessionId(1), &target).await.unwrap();
            assert_eq!(connection.peer(), address);
            assert_eq!(connection.resolved_after(), None);
        }
    }

    fn assert_send<T: Send>(_: &T) {}

    #[test]
    fn open_is_send_so_the_core_can_spawn_it() {
        let broker = Broker::new(BrokerConfig::default(), resolver()).unwrap();
        let target = Target::parse("192.0.2.1", 22).unwrap();
        let future = broker.open(SessionId(1), &target);
        assert_send(&future);
    }
}
