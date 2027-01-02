//! What Linux and macOS answer alike: error numbers, and the options before a socket is connected
//! or bound.

use std::io;

use asya_connect_ipc::StreamEnd;
use rustix::io::Errno;
use rustix::net::sockopt;
use tokio::net::TcpSocket;

use crate::error::{AttemptFailure, Family};

/// The error number when there is none to give.
pub(crate) const NO_CODE: i32 = Errno::IO.raw_os_error();

/// The error number for an address that cannot be used as it is.
pub(crate) const INVALID: i32 = Errno::INVAL.raw_os_error();

/// Makes an IPv6 socket reach IPv6 alone, before it is connected or bound.
pub(crate) fn only_ipv6(socket: &TcpSocket) -> io::Result<()> {
    Ok(sockopt::set_ipv6_v6only(socket, true)?)
}

/// Prepares a socket that will listen, before it is bound. `SO_REUSEADDR` lets a port be bound
/// again that the last sign-in left in `TIME_WAIT`; neither system lets two sockets listen on one
/// address and port with it. Never `SO_REUSEPORT`, which would.
pub(crate) fn prepare_listener(socket: &TcpSocket) -> io::Result<()> {
    socket.set_reuseaddr(true)
}

/// Whether binding failed because somebody else has the port.
pub(crate) fn is_taken(code: i32) -> bool {
    Errno::from_raw_os_error(code) == Errno::ADDRINUSE
}

/// Whether binding failed because this user may not have the port.
pub(crate) fn is_forbidden(code: i32) -> bool {
    matches!(Errno::from_raw_os_error(code), Errno::ACCESS | Errno::PERM)
}

/// Whether binding failed because the address is none of this computer's.
pub(crate) fn is_not_here(code: i32) -> bool {
    Errno::from_raw_os_error(code) == Errno::ADDRNOTAVAIL
}

/// Whether binding `::1` or `::` failed because this computer has no IPv6.
pub(crate) fn has_no_ipv6(code: i32) -> bool {
    matches!(
        Errno::from_raw_os_error(code),
        Errno::AFNOSUPPORT | Errno::ADDRNOTAVAIL
    )
}

/// Whether the system, or this process, has no room for one more connection.
pub(crate) fn is_out_of_room(code: i32) -> bool {
    failure(code, Family::Ipv4) == AttemptFailure::LocalResources
}

/// What an error number of a connection attempt means.
pub(crate) fn failure(errno: i32, family: Family) -> AttemptFailure {
    match Errno::from_raw_os_error(errno) {
        Errno::CONNREFUSED => AttemptFailure::Refused,
        Errno::TIMEDOUT => AttemptFailure::TimedOut,
        Errno::NETUNREACH => AttemptFailure::NetworkUnreachable,
        Errno::HOSTUNREACH | Errno::HOSTDOWN => AttemptFailure::HostUnreachable,
        Errno::ACCESS | Errno::PERM => AttemptFailure::Blocked,
        Errno::ADDRNOTAVAIL => AttemptFailure::NoLocalAddress,
        Errno::AFNOSUPPORT => AttemptFailure::FamilyUnavailable(family),
        Errno::CONNRESET => AttemptFailure::Reset,
        Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM => {
            AttemptFailure::LocalResources
        }
        _ => AttemptFailure::Other { errno },
    }
}

/// Why an open connection ended with `error`: one whose server went silent ends in `ETIMEDOUT`.
pub(crate) fn silent_peer_end(error: &io::Error) -> StreamEnd {
    StreamEnd::of(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_numbers() {
        let of = |errno: Errno| failure(errno.raw_os_error(), Family::Ipv6);
        assert_eq!(of(Errno::CONNREFUSED), AttemptFailure::Refused);
        assert_eq!(of(Errno::TIMEDOUT), AttemptFailure::TimedOut);
        assert_eq!(of(Errno::NETUNREACH), AttemptFailure::NetworkUnreachable);
        assert_eq!(of(Errno::HOSTUNREACH), AttemptFailure::HostUnreachable);
        assert_eq!(of(Errno::HOSTDOWN), AttemptFailure::HostUnreachable);
        assert_eq!(of(Errno::PERM), AttemptFailure::Blocked);
        assert_eq!(of(Errno::ACCESS), AttemptFailure::Blocked);
        assert_eq!(of(Errno::ADDRNOTAVAIL), AttemptFailure::NoLocalAddress);
        assert_eq!(
            of(Errno::AFNOSUPPORT),
            AttemptFailure::FamilyUnavailable(Family::Ipv6)
        );
        assert_eq!(of(Errno::CONNRESET), AttemptFailure::Reset);
        for errno in [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM] {
            assert_eq!(of(errno), AttemptFailure::LocalResources);
            assert!(is_out_of_room(errno.raw_os_error()));
        }
        // What one connection that is over already says.
        assert!(!is_out_of_room(Errno::CONNABORTED.raw_os_error()));
        assert_eq!(
            of(Errno::PROTO),
            AttemptFailure::Other {
                errno: Errno::PROTO.raw_os_error()
            }
        );
    }

    #[test]
    fn the_ends_of_a_connection() {
        let of = |errno: Errno| silent_peer_end(&errno.into());
        assert_eq!(of(Errno::TIMEDOUT), StreamEnd::TimedOut);
        assert_eq!(of(Errno::CONNRESET), StreamEnd::Reset);
        assert_eq!(of(Errno::PIPE), StreamEnd::Reset);
        assert_eq!(of(Errno::HOSTUNREACH), StreamEnd::Other);
    }

    #[test]
    fn binding() {
        assert!(is_taken(Errno::ADDRINUSE.raw_os_error()));
        assert!(!is_taken(Errno::ACCESS.raw_os_error()));
        assert!(is_forbidden(Errno::ACCESS.raw_os_error()));
        assert!(!is_forbidden(Errno::ADDRINUSE.raw_os_error()));
        assert!(is_not_here(Errno::ADDRNOTAVAIL.raw_os_error()));
        assert!(!is_not_here(Errno::ACCESS.raw_os_error()));
        assert!(has_no_ipv6(Errno::AFNOSUPPORT.raw_os_error()));
        assert!(has_no_ipv6(Errno::ADDRNOTAVAIL.raw_os_error()));
        assert!(!has_no_ipv6(Errno::ADDRINUSE.raw_os_error()));
    }
}
