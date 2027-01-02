//! `getaddrinfo(3)` and its error codes, as Linux's helper process and macOS's threads ask it.

use std::net::SocketAddr;

use super::super::{LookupError, kept};
use crate::error::{Family, ResolveFailure};
use crate::raw::{self, LookupCode};
use crate::target::HostName;

/// One family's addresses of `name`. Blocks for as long as the system takes. `no_such_family` is
/// this system's `EAI_ADDRFAMILY`, which the `libc` crate has for neither.
pub(crate) fn lookup(
    name: &HostName,
    family: Family,
    no_such_family: i32,
) -> Result<Vec<SocketAddr>, LookupError> {
    let names = raw::getaddrinfo(name.as_str(), family)
        .map_err(|LookupCode { code, errno }| classify(code, errno, no_such_family))?;
    kept(names.addresses(), family)
}

/// Maps a `getaddrinfo` error code (and `errno`, for `EAI_SYSTEM`).
fn classify(code: i32, errno: i32, no_such_family: i32) -> LookupError {
    match code {
        libc::EAI_NONAME | libc::EAI_NODATA => LookupError::NotFound,
        code if code == no_such_family => LookupError::NotFound,
        libc::EAI_AGAIN => LookupError::Failed(ResolveFailure::Temporary),
        libc::EAI_FAIL => LookupError::Failed(ResolveFailure::ServerFailed),
        libc::EAI_MEMORY => LookupError::Failed(ResolveFailure::OutOfMemory),
        libc::EAI_SYSTEM => LookupError::Failed(ResolveFailure::System { errno }),
        code => LookupError::Failed(ResolveFailure::Other { code }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes() {
        let of = |code, errno| classify(code, errno, 12345);
        assert_eq!(of(libc::EAI_NONAME, 0), LookupError::NotFound);
        assert_eq!(of(libc::EAI_NODATA, 0), LookupError::NotFound);
        assert_eq!(of(12345, 0), LookupError::NotFound);
        assert_eq!(
            of(libc::EAI_AGAIN, 0),
            LookupError::Failed(ResolveFailure::Temporary)
        );
        assert_eq!(
            of(libc::EAI_FAIL, 0),
            LookupError::Failed(ResolveFailure::ServerFailed)
        );
        assert_eq!(
            of(libc::EAI_MEMORY, 0),
            LookupError::Failed(ResolveFailure::OutOfMemory)
        );
        assert_eq!(
            of(libc::EAI_SYSTEM, libc::EMFILE),
            LookupError::Failed(ResolveFailure::System {
                errno: libc::EMFILE
            })
        );
        assert_eq!(
            of(libc::EAI_SERVICE, 0),
            LookupError::Failed(ResolveFailure::Other {
                code: libc::EAI_SERVICE
            })
        );
    }
}
