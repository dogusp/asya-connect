//! Linux: the options of a connected socket, and the numbers of network interfaces.

use std::io;
use std::net::TcpStream;

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType, sockopt};

use crate::config::KeepAlive;

#[path = "unix.rs"]
mod unix;

pub(crate) use unix::{
    INVALID, NO_CODE, failure, has_no_ipv6, is_forbidden, is_not_here, is_out_of_room, is_taken,
    only_ipv6, prepare_listener, silent_peer_end,
};

/// Whether another program can listen on `127.0.0.1` while this one listens on the same port of every
/// address. Not here, whatever options both set (`ip(7)`, `socket(7)`).
pub(crate) const EVERY_ADDRESS_LEAVES_LOOPBACK: bool = false;

/// Sets how a connection notices a peer that went silent: keep-alive while it is idle,
/// `TCP_USER_TIMEOUT` (RFC 5482) for data nobody acknowledges.
pub(crate) fn configure(stream: &TcpStream, keepalive: &KeepAlive) -> io::Result<()> {
    sockopt::set_socket_keepalive(stream, true)?;
    sockopt::set_tcp_keepidle(stream, keepalive.idle)?;
    sockopt::set_tcp_keepintvl(stream, keepalive.interval)?;
    sockopt::set_tcp_keepcnt(stream, keepalive.count)?;
    // `BrokerConfig::validate` bounds the sum well below u32::MAX milliseconds.
    let user_timeout = u32::try_from(keepalive.user_timeout().as_millis()).unwrap_or(u32::MAX);
    sockopt::set_tcp_user_timeout(stream, user_timeout)?;
    Ok(())
}

/// The index of the interface called `name`, `None` if there is none (`SIOCGIFINDEX`, which any
/// socket can ask; a datagram socket that is never connected sends nothing).
pub(crate) fn interface_index(name: &str) -> io::Result<Option<u32>> {
    let socket =
        |family| rustix::net::socket_with(family, SocketType::DGRAM, SocketFlags::CLOEXEC, None);
    let probe = socket(AddressFamily::INET6).or_else(|_| socket(AddressFamily::INET))?;
    match rustix::net::netdevice::name_to_index(&probe, name) {
        Ok(index) => Ok(Some(index)),
        Err(Errno::NODEV) => Ok(None),
        Err(errno) => Err(errno.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_loopback_interface_has_an_index_and_a_missing_one_does_not() {
        assert!(interface_index("lo").unwrap().unwrap() > 0);
        assert_eq!(interface_index("nosuchif0").unwrap(), None);
    }

    #[test]
    fn a_connection_gets_every_limit() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        configure(&stream, &KeepAlive::default()).unwrap();
        assert!(sockopt::socket_keepalive(&stream).unwrap());
        assert_eq!(
            sockopt::tcp_keepidle(&stream).unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            sockopt::tcp_keepintvl(&stream).unwrap(),
            Duration::from_secs(15)
        );
        assert_eq!(sockopt::tcp_keepcnt(&stream).unwrap(), 4);
        assert_eq!(sockopt::tcp_user_timeout(&stream).unwrap(), 120_000);
    }
}
