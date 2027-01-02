//! Name resolution through the system's own resolver, so that everything the user's system is set
//! up with applies: its name servers, its `hosts` file, search domains, mDNS.
//!
//! Each address family is asked separately (IPv6 and IPv4), in parallel, because Happy Eyeballs
//! (RFC 8305 section 3) starts connecting as soon as one family's answer is in and does not wait
//! for a slow `AAAA` query when the `A` answer is there. The price: the system's RFC 6724 ordering
//! (and `/etc/gai.conf`) then applies within each family but not between them; RFC 8305 section 4
//! puts IPv6 first, which is RFC 6724's default policy, and its interleaving falls back to IPv4
//! within 250 ms when IPv6 is not usable.
//!
//! `AI_ADDRCONFIG` is not used: glibc ignores loopback addresses for it, so on a machine (or a
//! container) without a global address it would refuse `localhost`; an address family that is not
//! configured fails its attempt at once with "no route to the network" instead.
//!
//! **Where the question is asked** differs, because who reads the DNS answer, which a server wrote,
//! differs (docs/PORT.md 6.1, decision D9):
//!
//! - Linux (`resolve/linux.rs`): glibc reads it in the process that asks, so that is a confined
//!   helper process of its own ([`crate::helper`]), which is killed when the lookup is given up.
//! - Windows (`resolve/windows.rs`) and macOS (`resolve/macos.rs`): a service of the system reads
//!   it, and the process that asks gets addresses the service checked. It is asked from a thread
//!   of this process. Windows is told when the answer is no longer wanted; macOS cannot be, and its
//!   late answer is thrown away (`resolve/thread.rs` says how many such threads there can be).

use std::future::Future;
use std::net::{SocketAddr, SocketAddrV6};

use crate::error::{Family, ResolveFailure};
use crate::target::{HostName, is_link_scoped};

#[cfg_attr(target_os = "linux", path = "resolve/linux.rs")]
#[cfg_attr(target_os = "macos", path = "resolve/macos.rs")]
#[cfg_attr(windows, path = "resolve/windows.rs")]
mod system;
/// Linux asks in a process instead; its tests run the threads' all the same.
#[cfg(any(not(target_os = "linux"), test))]
mod thread;

pub use system::SystemResolver;
#[cfg(target_os = "linux")]
pub(crate) use system::getaddrinfo;

/// The most addresses kept from one family's answer; the rest are dropped. A name that resolves
/// to more is unusual, and every address is a connection attempt and a line in the error.
pub const MAX_ADDRESSES_PER_FAMILY: usize = 16;

/// The most lookups asked at once; further ones wait for one to end (the wait counts against their
/// resolve timeout).
pub const MAX_CONCURRENT_LOOKUPS: usize = 16;

/// What one family's lookup ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LookupError {
    /// The name has no address of this family, or does not exist.
    NotFound,
    /// The resolver failed.
    Failed(ResolveFailure),
}

/// Looks up the addresses of a name in one family; the port of every address is 0.
pub(crate) trait Resolve {
    /// Starts the lookup. The future owns everything it needs.
    fn lookup(
        &self,
        name: &HostName,
        family: Family,
    ) -> impl Future<Output = Result<Vec<SocketAddr>, LookupError>> + Send + 'static;
}

/// What is kept of the system's answer: the first [`MAX_ADDRESSES_PER_FAMILY`] addresses of the
/// family asked for, each with nothing but its zone, and that only where a zone means something.
fn kept(
    answer: impl Iterator<Item = SocketAddr>,
    family: Family,
) -> Result<Vec<SocketAddr>, LookupError> {
    let addresses: Vec<SocketAddr> = answer
        .filter(|address| Family::of(address) == family)
        .take(MAX_ADDRESSES_PER_FAMILY)
        .map(|address| match address {
            SocketAddr::V4(v4) => SocketAddr::from((*v4.ip(), 0)),
            SocketAddr::V6(v6) => {
                let scope = if is_link_scoped(*v6.ip()) {
                    v6.scope_id()
                } else {
                    0
                };
                SocketAddr::V6(SocketAddrV6::new(*v6.ip(), 0, 0, scope))
            }
        })
        .collect();
    if addresses.is_empty() {
        Err(LookupError::NotFound)
    } else {
        Ok(addresses)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_name_with_many_addresses_gives_its_first_sixteen() {
        let many =
            |count: u32| (0..count).map(|n| SocketAddr::from((Ipv4Addr::from(0xC000_0200 + n), 0)));
        let addresses = kept(many(1000), Family::Ipv4).unwrap();
        assert_eq!(addresses, many(16).collect::<Vec<_>>());
        // An endless list is not read to its end.
        let endless = std::iter::repeat(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        assert_eq!(kept(endless, Family::Ipv4).unwrap().len(), 16);
    }

    #[test]
    fn nothing_of_the_family_is_not_found() {
        assert_eq!(
            kept(std::iter::empty(), Family::Ipv4),
            Err(LookupError::NotFound)
        );
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        assert_eq!(
            kept([v4].into_iter(), Family::Ipv6),
            Err(LookupError::NotFound)
        );
    }

    #[test]
    fn a_zone_stays_only_on_an_address_that_can_have_one() {
        let with_zone = |ip: &str| SocketAddr::V6(SocketAddrV6::new(ip.parse().unwrap(), 9, 7, 3));
        let plain =
            |ip: &str, scope| SocketAddr::V6(SocketAddrV6::new(ip.parse().unwrap(), 0, 0, scope));
        assert_eq!(
            kept(
                [with_zone("fe80::1"), with_zone("2001:db8::1")].into_iter(),
                Family::Ipv6
            ),
            Ok(vec![plain("fe80::1", 3), plain("2001:db8::1", 0)])
        );
    }

    proptest! {
        #[test]
        fn what_is_kept_is_bounded_and_of_the_family(
            answer in proptest::collection::vec(any::<SocketAddr>(), 0..64),
            ipv6 in any::<bool>(),
        ) {
            let family = if ipv6 { Family::Ipv6 } else { Family::Ipv4 };
            if let Ok(addresses) = kept(answer.into_iter(), family) {
                prop_assert!((1..=MAX_ADDRESSES_PER_FAMILY).contains(&addresses.len()));
                for address in addresses {
                    prop_assert_eq!(Family::of(&address), family);
                    prop_assert_eq!(address.port(), 0);
                }
            }
        }
    }
}
