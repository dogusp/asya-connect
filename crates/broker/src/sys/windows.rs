//! Windows: the options of sockets, the numbers of network interfaces, and Winsock's error codes.

use std::io;
use std::net::TcpStream;
use std::os::windows::io::AsSocket;

use asya_connect_ipc::StreamEnd;
use tokio::net::TcpSocket;
use windows_sys::Win32::Networking::WinSock::{
    IPPROTO_IPV6, IPPROTO_TCP, IPV6_V6ONLY, SO_EXCLUSIVEADDRUSE, SO_KEEPALIVE, SOL_SOCKET,
    TCP_KEEPCNT, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_MAXRT, WSA_NOT_ENOUGH_MEMORY, WSAEACCES,
    WSAEADDRINUSE, WSAEADDRNOTAVAIL, WSAEAFNOSUPPORT, WSAECONNREFUSED, WSAECONNRESET, WSAEHOSTDOWN,
    WSAEHOSTUNREACH, WSAEINVAL, WSAEMFILE, WSAENETDOWN, WSAENETRESET, WSAENETUNREACH, WSAENOBUFS,
    WSAETIMEDOUT,
};

use crate::config::KeepAlive;
use crate::error::{AttemptFailure, Family};
use crate::raw::{not_inherited, set_option};

pub(crate) use crate::raw::interface_index;

/// Whether another program can listen on `127.0.0.1` while this one listens on the same port of every
/// address. Not here, with `SO_EXCLUSIVEADDRUSE`.
pub(crate) const EVERY_ADDRESS_LEAVES_LOOPBACK: bool = false;

/// The error code when there is none to give: `ERROR_GEN_FAILURE`, "a device attached to the
/// system is not functioning".
pub(crate) const NO_CODE: i32 = 31;

/// The error code for an address that cannot be used as it is.
pub(crate) const INVALID: i32 = WSAEINVAL;

/// Makes an IPv6 socket reach IPv6 alone, before it is connected or bound.
pub(crate) fn only_ipv6(socket: &TcpSocket) -> io::Result<()> {
    set_option(socket.as_socket(), IPPROTO_IPV6, IPV6_V6ONLY, 1)
}

/// Prepares a socket that will listen, before it is bound. `SO_REUSEADDR` means something else
/// here: another program could bind the same port and get the browser's answer. This option is the
/// one that keeps everybody else away.
pub(crate) fn prepare_listener(socket: &TcpSocket) -> io::Result<()> {
    set_option(socket.as_socket(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)
}

/// Whether binding failed because somebody else has the port. `WSAEACCES` is the answer when the
/// other one holds it for itself alone, or when the system set the port aside.
pub(crate) fn is_taken(code: i32) -> bool {
    matches!(code, WSAEADDRINUSE | WSAEACCES)
}

/// Whether binding failed because this user may not have the port. Every user may have every port here; the
/// code that says "no right" elsewhere means that the port is somebody's ([`is_taken`]).
pub(crate) fn is_forbidden(_code: i32) -> bool {
    false
}

/// Whether binding failed because the address is none of this computer's.
pub(crate) fn is_not_here(code: i32) -> bool {
    code == WSAEADDRNOTAVAIL
}

/// Whether binding `::1` or `::` failed because this computer has no IPv6.
pub(crate) fn has_no_ipv6(code: i32) -> bool {
    matches!(code, WSAEAFNOSUPPORT | WSAEADDRNOTAVAIL)
}

/// Whether the system, or this process, has no room for one more connection.
pub(crate) fn is_out_of_room(code: i32) -> bool {
    failure(code, Family::Ipv4) == AttemptFailure::LocalResources
}

/// Makes sure that no process inherits the socket, and sets how a connection notices a peer that went
/// silent: keep-alive while it is idle, and a limit for data nobody acknowledges.
///
/// Winsock gives a socket that is inherited unless it is asked not to, and what an accepted one is,
/// is not documented. The runtime asks for its own; here nobody has to rely on that.
pub(crate) fn configure(stream: &TcpStream, keepalive: &KeepAlive) -> io::Result<()> {
    not_inherited(stream)?;
    let socket = stream.as_socket();
    set_option(socket, SOL_SOCKET, SO_KEEPALIVE, 1)?;
    // `BrokerConfig::validate` allows at most 32,767 seconds.
    let seconds = |time: std::time::Duration| u32::try_from(time.as_secs()).unwrap_or(u32::MAX);
    set_option(socket, IPPROTO_TCP, TCP_KEEPIDLE, seconds(keepalive.idle))?;
    set_option(
        socket,
        IPPROTO_TCP,
        TCP_KEEPINTVL,
        seconds(keepalive.interval),
    )?;
    set_option(socket, IPPROTO_TCP, TCP_KEEPCNT, keepalive.count)?;
    silent_peer_limit(stream, seconds(keepalive.user_timeout()))
}

/// Ends a connection whose data nobody acknowledged for that long (`TCP_MAXRT`, in seconds). That
/// it does is measured by `silent-peer` (N1).
fn silent_peer_limit(stream: &TcpStream, seconds: u32) -> io::Result<()> {
    set_option(stream.as_socket(), IPPROTO_TCP, TCP_MAXRT, seconds)
}

/// Why an open connection ended with `error`. `WSAENETRESET` is documented as "the connection has
/// been broken due to keep-alive activity detecting a failure", so it is silence, not a reset.
/// Which code `TCP_MAXRT` gives is measured by `silent-peer` (N1).
pub(crate) fn silent_peer_end(error: &io::Error) -> StreamEnd {
    if error.raw_os_error() == Some(WSAENETRESET) {
        StreamEnd::TimedOut
    } else {
        StreamEnd::of(error)
    }
}

/// What an error code of a connection attempt means.
pub(crate) fn failure(code: i32, family: Family) -> AttemptFailure {
    match code {
        WSAECONNREFUSED => AttemptFailure::Refused,
        WSAETIMEDOUT => AttemptFailure::TimedOut,
        WSAENETUNREACH | WSAENETDOWN => AttemptFailure::NetworkUnreachable,
        WSAEHOSTUNREACH | WSAEHOSTDOWN => AttemptFailure::HostUnreachable,
        WSAEACCES => AttemptFailure::Blocked,
        WSAEADDRNOTAVAIL => AttemptFailure::NoLocalAddress,
        WSAEAFNOSUPPORT => AttemptFailure::FamilyUnavailable(family),
        WSAECONNRESET => AttemptFailure::Reset,
        WSAEMFILE | WSAENOBUFS | WSA_NOT_ENOUGH_MEMORY => AttemptFailure::LocalResources,
        errno => AttemptFailure::Other { errno },
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;
    use crate::raw::{is_inherited, make_inherited, option};

    #[test]
    fn error_codes() {
        let of = |code| failure(code, Family::Ipv6);
        assert_eq!(of(WSAECONNREFUSED), AttemptFailure::Refused);
        assert_eq!(of(WSAETIMEDOUT), AttemptFailure::TimedOut);
        assert_eq!(of(WSAENETUNREACH), AttemptFailure::NetworkUnreachable);
        assert_eq!(of(WSAEHOSTUNREACH), AttemptFailure::HostUnreachable);
        assert_eq!(of(WSAEACCES), AttemptFailure::Blocked);
        assert_eq!(of(WSAEADDRNOTAVAIL), AttemptFailure::NoLocalAddress);
        assert_eq!(
            of(WSAEAFNOSUPPORT),
            AttemptFailure::FamilyUnavailable(Family::Ipv6)
        );
        assert_eq!(of(WSAECONNRESET), AttemptFailure::Reset);
        assert_eq!(of(WSAENOBUFS), AttemptFailure::LocalResources);
        assert_eq!(of(WSAEINVAL), AttemptFailure::Other { errno: WSAEINVAL });
    }

    #[test]
    fn the_ends_of_a_connection() {
        let of = |code| silent_peer_end(&io::Error::from_raw_os_error(code));
        assert_eq!(of(WSAENETRESET), StreamEnd::TimedOut);
        assert_eq!(of(WSAETIMEDOUT), StreamEnd::TimedOut);
        assert_eq!(of(WSAECONNRESET), StreamEnd::Reset);
        assert_eq!(of(WSAENETDOWN), StreamEnd::Other);
    }

    #[test]
    fn the_loopback_interface_has_an_index_and_a_missing_one_does_not() {
        assert!(interface_index("loopback_0").unwrap().unwrap() > 0);
        assert_eq!(interface_index("nosuchif0").unwrap(), None);
    }

    /// One that was made here and one that was accepted, whatever they were before.
    #[test]
    fn no_process_inherits_a_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let connected = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        for stream in [connected, accepted] {
            make_inherited(&stream).unwrap();
            assert!(is_inherited(&stream).unwrap());
            configure(&stream, &KeepAlive::default()).unwrap();
            assert!(!is_inherited(&stream).unwrap());
        }
    }

    #[test]
    fn only_a_lack_of_room_is_one() {
        for code in [WSAEMFILE, WSAENOBUFS, WSA_NOT_ENOUGH_MEMORY] {
            assert!(is_out_of_room(code));
        }
        for code in [WSAECONNRESET, WSAEINVAL, WSAEACCES] {
            assert!(!is_out_of_room(code));
        }
    }

    #[test]
    fn binding() {
        assert!(is_taken(WSAEADDRINUSE));
        assert!(is_taken(WSAEACCES));
        assert!(!is_forbidden(WSAEACCES));
        assert!(is_not_here(WSAEADDRNOTAVAIL));
        assert!(!is_not_here(WSAEADDRINUSE));
    }

    #[test]
    fn a_connection_gets_every_limit() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        configure(&stream, &KeepAlive::default()).unwrap();
        let of = |name| option(stream.as_socket(), IPPROTO_TCP, name).unwrap();
        assert_ne!(
            option(stream.as_socket(), SOL_SOCKET, SO_KEEPALIVE).unwrap(),
            0
        );
        assert_eq!(of(TCP_KEEPIDLE), 60);
        assert_eq!(of(TCP_KEEPINTVL), 15);
        assert_eq!(of(TCP_KEEPCNT), 4);
        assert_eq!(of(TCP_MAXRT), 120);
    }
}
