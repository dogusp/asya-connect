//! Linux: glibc reads the DNS answer in the process that asks, so that is a confined helper process
//! (`helper.rs`), never this one. Killing the helper is how a lookup is given up; `getaddrinfo`
//! itself cannot be stopped.

use std::net::SocketAddr;

use super::LookupError;
use crate::error::Family;
use crate::target::HostName;

#[path = "unix.rs"]
mod unix;

pub use crate::helper::SystemResolver;

/// glibc's `EAI_ADDRFAMILY` (`<netdb.h>`, under `__USE_GNU`): the host has no address in the
/// family asked for. musl never returns it.
const EAI_ADDRFAMILY: i32 = -9;

/// One family's addresses of `name`, through nsswitch, `/etc/hosts` and systemd-resolved. Blocks.
/// Called by the resolver helper only.
pub(crate) fn getaddrinfo(name: &HostName, family: Family) -> Result<Vec<SocketAddr>, LookupError> {
    unix::lookup(name, family, EAI_ADDRFAMILY)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The one lookup through the real system resolver: `localhost`, which never touches the
    // network (RFC 6761 section 6.3; /etc/hosts or nss-myhostname). A name that does not exist
    // would ask a name server (glibc does not answer `.invalid` itself), so "not found" is
    // covered hermetically: `error_codes` in `unix.rs`, and a scripted helper in
    // `tests/connect.rs`.

    #[test]
    fn localhost_resolves_in_each_family() {
        let name = HostName::new("localhost").unwrap();
        let v4 = getaddrinfo(&name, Family::Ipv4).unwrap();
        assert!(
            v4.iter().all(|a| a.is_ipv4() && a.ip().is_loopback()),
            "{v4:?}"
        );
        assert!(!v4.is_empty());
        // IPv6 for localhost depends on /etc/hosts; when present it is ::1 and only IPv6.
        if let Ok(v6) = getaddrinfo(&name, Family::Ipv6) {
            assert!(
                v6.iter().all(|a| a.is_ipv6() && a.ip().is_loopback()),
                "{v6:?}"
            );
        }
    }
}
