//! Windows: the DNS Client service reads the DNS answer, and this process gets the addresses from
//! it through `GetAddrInfoExW`. A lookup whose answer nobody wants any more is told so with
//! `GetAddrInfoExCancel`.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use windows_sys::Win32::Networking::WinSock::{
    WSA_E_CANCELLED, WSA_NOT_ENOUGH_MEMORY, WSAHOST_NOT_FOUND, WSANO_DATA, WSANO_RECOVERY,
    WSATRY_AGAIN,
};

use super::thread::Lookups;
use super::{LookupError, Resolve, kept};
use crate::broker::SessionId;
use crate::error::{Family, ResolveFailure};
use crate::raw::{self, Stop};
use crate::target::HostName;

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

/// Ends the lookup when the future that waits for it is dropped. Harmless after its end.
struct StopWhenDropped(Arc<Stop>);

impl Drop for StopWhenDropped {
    fn drop(&mut self) {
        self.0.stop();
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
            let stop = Arc::new(Stop::new().map_err(|error| {
                LookupError::Failed(ResolveFailure::System {
                    errno: error.raw_os_error().unwrap_or(0),
                })
            })?);
            let _stop = StopWhenDropped(Arc::clone(&stop));
            lookups
                .run(move || {
                    let names = raw::getaddrinfo(name.as_str(), family, &stop).map_err(classify)?;
                    kept(names.addresses(), family)
                })
                .await
                .unwrap_or_else(|failure| Err(LookupError::Failed(failure)))
        }
    }
}

/// Maps a code of `GetAddrInfoExW`. The documentation gives Winsock's names for the `EAI_*` codes.
fn classify(code: i32) -> LookupError {
    match code {
        WSAHOST_NOT_FOUND | WSANO_DATA => LookupError::NotFound,
        WSATRY_AGAIN => LookupError::Failed(ResolveFailure::Temporary),
        WSANO_RECOVERY => LookupError::Failed(ResolveFailure::ServerFailed),
        WSA_NOT_ENOUGH_MEMORY => LookupError::Failed(ResolveFailure::OutOfMemory),
        WSA_E_CANCELLED => LookupError::Failed(ResolveFailure::Interrupted),
        errno => LookupError::Failed(ResolveFailure::System { errno }),
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Networking::WinSock::WSAEINVAL;

    use super::*;

    #[test]
    fn error_codes() {
        assert_eq!(classify(WSAHOST_NOT_FOUND), LookupError::NotFound);
        assert_eq!(classify(WSANO_DATA), LookupError::NotFound);
        assert_eq!(
            classify(WSATRY_AGAIN),
            LookupError::Failed(ResolveFailure::Temporary)
        );
        assert_eq!(
            classify(WSANO_RECOVERY),
            LookupError::Failed(ResolveFailure::ServerFailed)
        );
        assert_eq!(
            classify(WSA_E_CANCELLED),
            LookupError::Failed(ResolveFailure::Interrupted)
        );
        assert_eq!(
            classify(WSAEINVAL),
            LookupError::Failed(ResolveFailure::System { errno: WSAEINVAL })
        );
    }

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

    /// Whether the system was faster or not, the call comes back and everything is freed.
    #[test]
    fn a_lookup_stopped_before_it_starts_comes_back() {
        let stop = Stop::new().unwrap();
        stop.stop();
        if let Err(code) = raw::getaddrinfo("localhost", Family::Ipv4, &stop) {
            assert_eq!(code, WSA_E_CANCELLED);
        }
    }
}
