//! macOS: `mDNSResponder` reads the DNS answer, and this process gets the addresses from it
//! through `getaddrinfo(3)`. A call that waits cannot be stopped: one whose answer nobody wants any
//! more runs to its end on its thread, which is counted ([`super::thread`]), and its answer is thrown
//! away.

use std::future::Future;
use std::net::SocketAddr;

use super::thread::Lookups;
use super::{LookupError, Resolve};
use crate::broker::SessionId;
use crate::error::Family;
use crate::target::HostName;

#[path = "unix.rs"]
mod unix;

/// `EAI_ADDRFAMILY` of `<netdb.h>`: the host has no address in the family asked for.
const EAI_ADDRFAMILY: i32 = 1;

/// Asks this system for names.
#[derive(Debug, Clone, Default)]
pub struct SystemResolver {
    lookups: Lookups,
}

impl SystemResolver {
    /// A resolver, with a limit of its own on how many lookups run at once. Its clones share it.
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, for the names of one session: what it asks counts for it.
    pub(crate) fn for_session(&self, id: SessionId) -> Self {
        Self {
            lookups: self.lookups.for_session(id),
        }
    }
}

impl Resolve for SystemResolver {
    fn lookup(
        &self,
        name: &HostName,
        family: Family,
    ) -> impl Future<Output = Result<Vec<SocketAddr>, LookupError>> + Send + 'static {
        let lookups = self.lookups.clone();
        let name = name.clone();
        async move {
            lookups
                .run(move || unix::lookup(&name, family, EAI_ADDRFAMILY))
                .await
                .unwrap_or_else(|failure| Err(LookupError::Failed(failure)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn localhost_resolves_in_each_family() {
        let name = HostName::new("localhost").unwrap();
        for family in [Family::Ipv4, Family::Ipv6] {
            let addresses = SystemResolver::new().lookup(&name, family).await.unwrap();
            assert!(!addresses.is_empty());
            assert!(
                addresses
                    .iter()
                    .all(|a| Family::of(a) == family && a.ip().is_loopback()),
                "{addresses:?}"
            );
        }
    }
}
