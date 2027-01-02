//! macOS: the options of a connected socket, and the numbers of network interfaces.

use std::io;
use std::net::TcpStream;

use rustix::net::sockopt;

use crate::config::KeepAlive;

#[path = "../raw/macos.rs"]
mod raw;
#[path = "unix.rs"]
mod unix;

pub(crate) use raw::interface_index;
pub(crate) use unix::{
    INVALID, NO_CODE, failure, has_no_ipv6, is_forbidden, is_not_here, is_out_of_room, is_taken,
    only_ipv6, prepare_listener, silent_peer_end,
};

/// Whether another program can listen on `127.0.0.1` while this one listens on the same port of every
/// address. Here it can, as `SO_REUSEADDR` compares addresses to the letter on BSD, and the more exact
/// address gets the connections. The same holds for each other address of this computer, which is not
/// guarded against: programs of this computer are set to the loopback ones.
pub(crate) const EVERY_ADDRESS_LEAVES_LOOPBACK: bool = true;

/// Sets how a connection notices a peer that went silent: keep-alive while it is idle (rustix sets
/// the idle time with `TCP_KEEPALIVE`, this system's name for it), and a limit for data nobody
/// acknowledges.
pub(crate) fn configure(stream: &TcpStream, keepalive: &KeepAlive) -> io::Result<()> {
    sockopt::set_socket_keepalive(stream, true)?;
    sockopt::set_tcp_keepidle(stream, keepalive.idle)?;
    sockopt::set_tcp_keepintvl(stream, keepalive.interval)?;
    sockopt::set_tcp_keepcnt(stream, keepalive.count)?;
    silent_peer_limit(stream, keepalive)
}

/// Ends a connection whose data nobody acknowledged for that long (`TCP_RXT_CONNDROPTIME`, in
/// seconds). That it does is measured by `silent-peer` (N1).
fn silent_peer_limit(stream: &TcpStream, keepalive: &KeepAlive) -> io::Result<()> {
    let seconds = i32::try_from(keepalive.user_timeout().as_secs()).unwrap_or(i32::MAX);
    raw::set_drop_time(stream, seconds)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_loopback_interface_has_an_index_and_a_missing_one_does_not() {
        assert!(interface_index("lo0").unwrap().unwrap() > 0);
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
        assert_eq!(raw::drop_time(&stream).unwrap(), 120);
    }
}
