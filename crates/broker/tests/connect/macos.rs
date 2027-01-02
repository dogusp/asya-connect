//! macOS: the options of a socket, asked from outside.

use std::os::fd::AsFd;
use std::time::Duration;

use asya_connect_broker::BrokeredSocket;
use rustix::io::FdFlags;
use rustix::net::sockopt;

use crate::common::{Scenario, TestResult};
use crate::ensure;

/// The loopback interface, as a zone.
pub(crate) const LOOPBACK_ZONE: &str = "lo0";

/// Nothing that only this system has.
pub(crate) const SCENARIOS: &[Scenario] = &[];

/// What the broker promises about the socket it hands out. The limit for data nobody acknowledges
/// has no name in rustix; `sys/macos.rs` tests it.
pub(crate) fn check_options(socket: &BrokeredSocket) -> TestResult {
    let fd = socket.as_fd();
    ensure(
        rustix::io::fcntl_getfd(fd)?.contains(FdFlags::CLOEXEC),
        "close-on-exec",
    )?;
    ensure(sockopt::tcp_nodelay(fd)?, "TCP_NODELAY")?;
    ensure(sockopt::socket_keepalive(fd)?, "SO_KEEPALIVE")?;
    ensure(
        sockopt::tcp_keepidle(fd)? == Duration::from_secs(60),
        "TCP_KEEPALIVE",
    )?;
    if socket.peer().is_ipv6() {
        ensure(sockopt::ipv6_v6only(fd)?, "IPV6_V6ONLY")?;
    }
    Ok(())
}

/// A lookup here leaves no process behind.
pub(crate) fn check_nothing_is_left() -> TestResult {
    Ok(())
}
