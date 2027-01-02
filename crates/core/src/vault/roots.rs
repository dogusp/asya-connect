//! The authorities the system trusts, for the vault-client helper (docs/PORT.md 6.8).
//!
//! | | Who reads them | What counts |
//! | --- | --- | --- |
//! | Linux | the helper itself, from a file, before it locks itself in | the distribution's bundle |
//! | Windows | this process | the user's `ROOT` store, which has the computer's too: what is valid now and may identify a server, without what Microsoft withdrew and what is in `Disallowed` |
//! | macOS | this process | the trust settings of the user, then of the computer, then of the system: what is trusted as a root for every TLS server, not for one host or program alone |
//!
//! On Windows and macOS only libraries and services that a locked process cannot have know whom the
//! user trusts. What is read there goes to the helper as a CA file does. It was written by the system
//! and not by a server, and this process does not look into a certificate: it passes the bytes on, and
//! the helper decodes them.
//!
//! They are read anew for every request, so that an authority the user removed is not trusted for
//! longer. `SSL_CERT_FILE` and its like are read nowhere.
//!
//! **Windows learns of a rarely used authority only when one of its own programs meets it**, and then
//! downloads it. One that is not there yet is unknown here: the server's certificate is then refused,
//! and choosing the authority's file as the server's CA file is the way out.

use std::collections::BTreeSet;
use std::io;

use asya_connect_hashivault::{MAX_CA_CERTIFICATES, MAX_CA_FILE, encode_pem};

#[cfg(any(windows, test))]
mod marks;
#[cfg(any(target_os = "macos", test))]
mod settings;
#[cfg_attr(target_os = "linux", path = "roots/linux.rs")]
#[cfg_attr(target_os = "macos", path = "roots/macos.rs")]
#[cfg_attr(windows, path = "roots/windows.rs")]
mod sys;

/// Why the authorities this computer trusts are not known. No request is made then: without them no
/// server can be verified.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SystemRootsError {
    /// The system did not give them.
    #[error(
        "the certificate authorities this computer trusts could not be read; choose a CA file for this server"
    )]
    Unreadable(#[source] io::Error),
    /// There is none.
    #[error("this computer trusts no certificate authority; choose a CA file for this server")]
    None,
    /// There are more than any system has. None is left out silently, so none is used.
    #[error(
        "this computer trusts too many certificate authorities ({count}); choose a CA file for this server"
    )]
    TooMany {
        /// How many.
        count: usize,
    },
}

/// The system's authorities.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Roots {
    /// The helper reads them.
    ReadByHelper,
    /// They go with the request, as a CA file.
    Pem(Vec<u8>),
}

/// Reads them, which blocks.
pub(super) fn system_roots() -> Result<Roots, SystemRootsError> {
    match sys::certificates() {
        Ok(None) => Ok(Roots::ReadByHelper),
        Ok(Some(certificates)) => to_pem(certificates).map(Roots::Pem),
        Err(error) => Err(SystemRootsError::Unreadable(error)),
    }
}

/// The certificates as one file that the helper takes, each once.
fn to_pem(certificates: BTreeSet<Vec<u8>>) -> Result<Vec<u8>, SystemRootsError> {
    let count = certificates.len();
    if count == 0 {
        return Err(SystemRootsError::None);
    }
    if count > MAX_CA_CERTIFICATES {
        return Err(SystemRootsError::TooMany { count });
    }
    let pem = encode_pem(certificates.iter().map(Vec::as_slice));
    if pem.len() > MAX_CA_FILE {
        return Err(SystemRootsError::TooMany { count });
    }
    Ok(pem)
}

#[cfg(test)]
mod tests {
    use asya_connect_hashivault::Trust;

    use super::*;

    fn certificates(count: usize, size: usize) -> BTreeSet<Vec<u8>> {
        (0..count)
            .map(|number| {
                let mut certificate = vec![0; size];
                certificate[..8].copy_from_slice(&(number as u64).to_le_bytes());
                certificate
            })
            .collect()
    }

    #[test]
    fn all_are_passed_on_or_none() {
        assert!(matches!(
            to_pem(BTreeSet::new()),
            Err(SystemRootsError::None)
        ));
        let most = to_pem(certificates(MAX_CA_CERTIFICATES, 8)).unwrap();
        let begins = most.windows(10).filter(|part| part == b"-----BEGIN");
        assert_eq!(begins.count(), MAX_CA_CERTIFICATES);
        assert!(matches!(
            to_pem(certificates(MAX_CA_CERTIFICATES + 1, 8)),
            Err(SystemRootsError::TooMany { count }) if count == MAX_CA_CERTIFICATES + 1
        ));
        assert!(matches!(
            to_pem(certificates(2, MAX_CA_FILE / 2)),
            Err(SystemRootsError::TooMany { count: 2 })
        ));
    }

    #[test]
    fn this_system_s_are_ones_the_helper_takes() {
        let trust = match system_roots().unwrap() {
            Roots::ReadByHelper => Trust::system(),
            Roots::Pem(pem) => Trust::from_pem(&pem),
        };
        // A new Windows has a dozen or two, the other systems more than a hundred.
        assert!(trust.unwrap().len() >= 5);
    }
}
