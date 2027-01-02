//! macOS: whom the user trusts is in the keychains and the trust settings, which only the main process
//! can ask for. `/etc/ssl/cert.pem` exists, but it is the copy for command-line tools: a company CA
//! the user installed is not in it, and one the user distrusts still is.

/// None.
pub(super) const BUNDLES: &[&str] = &[];

#[cfg(test)]
mod tests {
    use crate::error::TlsError;
    use crate::tls::Trust;

    #[test]
    fn nobody_is_trusted_without_the_main_process() {
        assert_eq!(Trust::system().unwrap_err(), TlsError::NoSystemRoots);
    }
}
